// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestResolveTFETokenPrecedenceAndNeverReadsTerraformRC(t *testing.T) {
	home := t.TempDir()
	rc := `credentials "app.terraform.io" { token = "terraformrc-must-never-be-read" }`
	if err := os.WriteFile(filepath.Join(home, ".terraformrc"), []byte(rc), 0o600); err != nil {
		t.Fatalf("WriteFile(.terraformrc) error = %v", err)
	}

	// No env set -> must fail even though ~/.terraformrc exists.
	if _, err := resolveTFEToken("app.terraform.io", func(k string) string {
		if k == "HOME" {
			return home
		}
		return ""
	}); err == nil {
		t.Fatal("resolveTFEToken(no env, .terraformrc present) = nil, want error")
	}

	// Host-specific TF_TOKEN_<HOST> (dots -> _, hyphens -> __) takes highest
	// precedence BEFORE global ESHU_TFSTATE_TFE_TOKEN / TFE_TOKEN so multi-host
	// setups never send a global token to a host with its own token.
	got, err := resolveTFEToken("tfe.my-corp.example", func(k string) string {
		switch k {
		case "TF_TOKEN_tfe_my__corp_example":
			return "host-token-1"
		case "ESHU_TFSTATE_TFE_TOKEN":
			return "eshu-token-3"
		case "TFE_TOKEN":
			return "tfe-token-2"
		default:
			return ""
		}
	})
	if err != nil || got != "host-token-1" {
		t.Fatalf("resolveTFEToken(TF_TOKEN_* with globals) = (%q, %v), want host-token-1", got, err)
	}

	// Another host without its own TF_TOKEN_<HOST> falls back to ESHU_TFSTATE_TFE_TOKEN.
	got, err = resolveTFEToken("app.terraform.io", func(k string) string {
		switch k {
		case "TF_TOKEN_tfe_my__corp_example":
			return "host-token-1"
		case "ESHU_TFSTATE_TFE_TOKEN":
			return "eshu-token-3"
		case "TFE_TOKEN":
			return "tfe-token-2"
		default:
			return ""
		}
	})
	if err != nil || got != "eshu-token-3" {
		t.Fatalf("resolveTFEToken(other host fallback to ESHU_TFSTATE_TFE_TOKEN) = (%q, %v), want eshu-token-3", got, err)
	}

	// Without TF_TOKEN_<HOST> or ESHU_TFSTATE_TFE_TOKEN, falls back to TFE_TOKEN.
	got, err = resolveTFEToken("app.terraform.io", func(k string) string {
		if k == "TFE_TOKEN" {
			return "tfe-token-2"
		}
		return ""
	})
	if err != nil || got != "tfe-token-2" {
		t.Fatalf("resolveTFEToken(TFE_TOKEN fallback) = (%q, %v), want tfe-token-2", got, err)
	}
}

func TestHTTPTFEReaderListReadSingleRedirectStripsAuthAndCollectLive(t *testing.T) {
	t.Parallel()

	const wantToken = "tfe-super-secret-token-777"
	const stateBody = `{"version":4,"terraform_version":"1.9.8","serial":4,"lineage":"lin-tfe-1","resources":[{"mode":"managed","type":"aws_s3_bucket","name":"b","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]","instances":[{"attributes":{"arn":"arn:aws:s3:::tfe-b","acl":"private"}}]}]}`

	var archivistSawAuth string
	archivist := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		archivistSawAuth = r.Header.Get("Authorization")
		w.Header().Set("ETag", `"sv-etag-1"`)
		_, _ = w.Write([]byte(stateBody))
	}))
	defer archivist.Close()

	var tfeDownloadSawAuth string
	var tfeServer *httptest.Server
	tfeServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/organizations/acme-org/workspaces":
			if r.Header.Get("Authorization") != "Bearer "+wantToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Accept") != tfeJSONAPIContentType {
				http.Error(w, "bad accept", http.StatusNotAcceptable)
				return
			}
			if r.URL.Query().Get("page[number]") == "2" {
				_, _ = w.Write([]byte(`{"data":[{"id":"ws-2","attributes":{"name":"prod-app"}}],"meta":{"pagination":{"next-page":null}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"ws-1","attributes":{"name":"prod-vpc"}},{"id":"ws-3","attributes":{"name":"dev-vpc"}}],"meta":{"pagination":{"next-page":2}}}`))
		case "/api/v2/organizations/acme-org/workspaces/prod-vpc":
			if r.Header.Get("Authorization") != "Bearer "+wantToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"id":"ws-1","attributes":{"name":"prod-vpc"}}}`))
		case "/api/v2/workspaces/ws-1/current-state-version":
			if r.Header.Get("Authorization") != "Bearer "+wantToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"id":"sv-101","attributes":{"hosted-state-download-url":"` + tfeServer.URL + `/download/sv-101"}}}`))
		case "/download/sv-101":
			tfeDownloadSawAuth = r.Header.Get("Authorization")
			w.Header().Set("Location", archivist.URL+"/archivist/state.json?sig=abc")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tfeServer.Close()

	getenv := func(k string) string {
		switch k {
		case TFEEndpointEnv:
			return tfeServer.URL
		case "ESHU_TFSTATE_TFE_TOKEN":
			return wantToken
		default:
			return ""
		}
	}
	reader, err := NewHTTPTFEReader(getenv, nil)
	if err != nil {
		t.Fatalf("NewHTTPTFEReader() error = %v", err)
	}

	cands, err := reader.ListCandidates(context.Background(), DiscoveryBackendFilter{
		TargetScopeID: "hcp-prod",
		BackendKind:   BackendRemote,
		Hostname:      DefaultTFEHostname,
		Organization:  "acme-org",
		Prefix:        "prod-",
	})
	if err != nil {
		t.Fatalf("ListCandidates() error = %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("ListCandidates() len = %d (%+v), want 2 matching prefix prod-", len(cands), cands)
	}
	if cands[0].State.Locator != "tfe://app.terraform.io/acme-org/prod-vpc" || cands[1].State.Locator != "tfe://app.terraform.io/acme-org/prod-app" {
		t.Fatalf("ListCandidates() locators = [%s, %s]", cands[0].State.Locator, cands[1].State.Locator)
	}

	obj, err := reader.ReadState(context.Background(), cands[0])
	if err != nil {
		t.Fatalf("ReadState() error = %v", err)
	}
	if tfeDownloadSawAuth != "Bearer "+wantToken {
		t.Fatalf("same-host download Authorization = %q, want Bearer token", tfeDownloadSawAuth)
	}
	if archivistSawAuth != "" {
		t.Fatalf("redirected archivist received Authorization header %q, want stripped", archivistSawAuth)
	}
	if obj.ETag != "sv-etag-1" {
		t.Fatalf("obj.ETag = %q, want sv-etag-1", obj.ETag)
	}

	// End-to-end CollectLiveState using "cloud" alias normalized to "remote".
	live, err := ParseLiveConfig(map[string]any{
		"discovery": map[string]any{
			"seeds": []any{map[string]any{
				"kind":            "cloud",
				"target_scope_id": "hcp-prod",
				"organization":    "acme-org",
				"workspace":       "prod-vpc",
			}},
		},
		"target_scopes": []any{map[string]any{
			"target_scope_id":   "hcp-prod",
			"allowed_backends":  []any{"cloud"},
			"allowed_hostnames": []any{"app.terraform.io"},
		}},
	})
	if err != nil {
		t.Fatalf("ParseLiveConfig() error = %v", err)
	}
	res, err := CollectLiveState(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLiveState(remote) error = %v", err)
	}
	assertHostAccepts(t, res)
	if res.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", res.State)
	}
	raw, _ := json.Marshal(res.Facts)
	if strings.Contains(string(raw), wantToken) || strings.Contains(string(raw), "acme-org") {
		t.Fatalf("facts leaked TFE token or org: %s", raw)
	}
	wantHash := ScopeLocatorHash(BackendRemote, "tfe://app.terraform.io/acme-org/prod-vpc")
	for _, fact := range res.Facts {
		if fact.Kind == FactKindStateSnapshot {
			if fact.Payload["backend_kind"] != "remote" || fact.Payload["locator_hash"] != wantHash {
				t.Fatalf("snapshot = (%v, %v), want (remote, %s)", fact.Payload["backend_kind"], fact.Payload["locator_hash"], wantHash)
			}
		}
	}
}

func TestHTTPTFEReaderRedirectSafetyAndErrorRedaction(t *testing.T) {
	t.Parallel()

	const secretToken = "tfe-secret-tok-redacted"

	// Chained 2nd redirect must fail closed.
	hop2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.invalid/hop3")
		w.WriteHeader(http.StatusFound)
	}))
	defer hop2.Close()

	var downloadLocation string
	var statusMode int
	var apiServer *httptest.Server
	apiServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusMode != 0 {
			w.WriteHeader(statusMode)
			_, _ = w.Write([]byte("org-secret ws-secret " + secretToken))
			return
		}
		switch r.URL.Path {
		case "/api/v2/organizations/org-secret/workspaces/ws-secret":
			_, _ = w.Write([]byte(`{"data":{"id":"ws-9"}}`))
		case "/api/v2/workspaces/ws-9/current-state-version":
			_, _ = w.Write([]byte(`{"data":{"id":"sv-9","attributes":{"hosted-state-download-url":"` + apiServer.URL + `/dl"}}}`))
		case "/dl":
			w.Header().Set("Location", downloadLocation)
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiServer.Close()

	reader, err := NewHTTPTFEReader(func(k string) string {
		switch k {
		case TFEEndpointEnv:
			return apiServer.URL
		case "TFE_TOKEN":
			return secretToken
		default:
			return ""
		}
	}, nil)
	if err != nil {
		t.Fatalf("NewHTTPTFEReader() error = %v", err)
	}
	cand := DiscoveryCandidate{State: StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org-secret/ws-secret"}}

	// Redirect to metadata IP must fail closed.
	downloadLocation = "http://169.254.169.254/latest/meta-data"
	if _, err := reader.ReadState(context.Background(), cand); err == nil {
		t.Fatal("redirect to metadata IP = nil, want refusal")
	}

	// 2nd redirect must fail closed.
	downloadLocation = hop2.URL + "/step2"
	if _, err := reader.ReadState(context.Background(), cand); err == nil {
		t.Fatal("second redirect = nil, want refusal")
	}

	// Status mappings & redaction.
	statusMode = http.StatusNotFound
	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateMissing) {
		t.Fatalf("404 err = %v, want ErrStateMissing", err)
	}
	statusMode = http.StatusTooManyRequests
	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateTransient) {
		t.Fatalf("429 err = %v, want ErrStateTransient", err)
	}
	statusMode = http.StatusForbidden
	_, err = reader.ReadState(context.Background(), cand)
	if err == nil {
		t.Fatal("403 err = nil, want hard error")
	}
	for _, secret := range []string{"org-secret", "ws-secret", secretToken} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("403 error leaked %q: %v", secret, err)
		}
	}

	// External-host download URL (different from TFE host) must NEVER receive Authorization.
	var extSawAuth string
	extHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extSawAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"version":4,"serial":1,"lineage":"lin-ext","resources":[]}`))
	}))
	defer extHost.Close()

	extAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/organizations/acme/workspaces/ws":
			_, _ = w.Write([]byte(`{"data":{"id":"ws-ext"}}`))
		case "/api/v2/state-versions/sv-pinned-42":
			_, _ = w.Write([]byte(`{"data":{"id":"sv-pinned-42","attributes":{"hosted-state-download-url":"` + extHost.URL + `/state.json"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer extAPI.Close()

	extReader, err := NewHTTPTFEReader(func(k string) string {
		switch k {
		case TFEEndpointEnv:
			return extAPI.URL
		case "TFE_TOKEN":
			return secretToken
		default:
			return ""
		}
	}, nil)
	if err != nil {
		t.Fatalf("NewHTTPTFEReader(ext) error = %v", err)
	}
	extObj, err := extReader.ReadState(context.Background(), DiscoveryCandidate{
		State: StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/acme/ws", VersionID: "sv-pinned-42"},
	})
	if err != nil {
		t.Fatalf("ReadState(external download host) error = %v", err)
	}
	if extSawAuth != "" {
		t.Fatalf("external download host received Authorization %q, want empty", extSawAuth)
	}
	if extObj.ETag != "sv-pinned-42" {
		t.Fatalf("extObj.ETag = %q, want sv-pinned-42 fallback", extObj.ETag)
	}

	// Default apiBaseURL without custom endpoint uses https://<hostname>.
	defaultReader, err := NewHTTPTFEReader(func(string) string { return "" }, nil)
	if err != nil {
		t.Fatalf("NewHTTPTFEReader(default) error = %v", err)
	}
	u, err := defaultReader.apiBaseURL("")
	if err != nil || u.String() != "https://app.terraform.io" {
		t.Fatalf("apiBaseURL(\"\") = (%v, %v), want https://app.terraform.io", u, err)
	}
}

func TestHTTPTFEReaderRedactsPresignedDownloadURLOnFetchError(t *testing.T) {
	t.Parallel()

	closedDownload := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedDownload.URL
	closedDownload.Close()

	const presignedSig = "presigned-secret-sig-999"
	presignedDownload := closedURL + "/state.json?X-Amz-Signature=" + presignedSig

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/organizations/acme-org/workspaces/prod-ws":
			_, _ = w.Write([]byte(`{"data":{"id":"ws-1"}}`))
		case "/api/v2/workspaces/ws-1/current-state-version":
			_, _ = w.Write([]byte(`{"data":{"id":"sv-1","attributes":{"hosted-state-download-url":"` + presignedDownload + `"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	reader, err := NewHTTPTFEReader(func(k string) string {
		switch k {
		case TFEEndpointEnv:
			return api.URL
		case "TFE_TOKEN":
			return "tok-super-secret-777"
		default:
			return ""
		}
	}, nil)
	if err != nil {
		t.Fatalf("NewHTTPTFEReader() error = %v", err)
	}

	_, err = reader.ReadState(context.Background(), DiscoveryCandidate{
		State: StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/acme-org/prod-ws"},
	})
	if err == nil {
		t.Fatal("ReadState(closed download server) error = nil, want transport error")
	}
	for _, secret := range []string{presignedSig, presignedDownload, "acme-org", "prod-ws", "tok-super-secret-777"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("download error leaked %q: %v", secret, err)
		}
	}
}
