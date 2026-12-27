// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"golang.org/x/oauth2"
)

func TestHTTPGCSReaderListReadAndCollectLive(t *testing.T) {
	t.Parallel()

	const wantToken = "gcs-secret-bearer-token-999"
	const stateBody = `{"version":4,"terraform_version":"1.9.8","serial":21,"lineage":"lin-gcs-1","resources":[{"mode":"managed","type":"google_storage_bucket","name":"logs","provider":"provider[\"registry.terraform.io/hashicorp/google\"]","instances":[{"attributes":{"id":"bkt-1","name":"logs-bucket","location":"US"}}]}]}`

	var sawGeneration string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch {
		case r.URL.Path == "/storage/v1/b/tf-state-bkt/o":
			if got := r.URL.Query().Get("fields"); got != "items(name),nextPageToken" {
				http.Error(w, "unexpected fields="+got, http.StatusBadRequest)
				return
			}
			if got := r.URL.Query().Get("maxResults"); got != "1000" {
				http.Error(w, "unexpected maxResults="+got, http.StatusBadRequest)
				return
			}
			pageToken := r.URL.Query().Get("pageToken")
			if pageToken == "" {
				_, _ = w.Write([]byte(`{"items":[{"name":"envs/prod/"},{"name":"envs/prod/default.tflock"},{"name":"envs/prod/default.tfstate.backup"},{"name":"envs/prod/custom-state"}],"nextPageToken":"p2"}`))
				return
			}
			if pageToken == "p2" {
				_, _ = w.Write([]byte(`{"items":[{"name":"envs/prod/app.tfstate"}]}`))
				return
			}
		case strings.HasPrefix(r.URL.EscapedPath(), "/storage/v1/b/tf-state-bkt/o/") && r.URL.Query().Get("alt") == "media":
			sawGeneration = r.URL.Query().Get("generation")
			if strings.Contains(r.URL.EscapedPath(), "missing") {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("ETag", `"gcs-etag-7"`)
			_, _ = w.Write([]byte(stateBody))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	reader, err := NewHTTPGCSReader(func(key string) string {
		if key == GCSEndpointEnv {
			return server.URL
		}
		return ""
	}, server.Client())
	if err != nil {
		t.Fatalf("NewHTTPGCSReader() error = %v", err)
	}
	reader.TokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: wantToken})

	cands, err := reader.ListCandidates(context.Background(), DiscoveryBackendFilter{
		TargetScopeID: "gcp-prod",
		BackendKind:   BackendGCS,
		Bucket:        "tf-state-bkt",
		Prefix:        "envs/prod/",
	})
	if err != nil {
		t.Fatalf("ListCandidates() error = %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("ListCandidates() len = %d (%+v), want 2 (skipping dir, .tflock, .tfstate.backup)", len(cands), cands)
	}
	if cands[0].State.Locator != "gs://tf-state-bkt/envs/prod/custom-state" || cands[1].State.Locator != "gs://tf-state-bkt/envs/prod/app.tfstate" {
		t.Fatalf("ListCandidates() locators = [%s, %s]", cands[0].State.Locator, cands[1].State.Locator)
	}

	obj, err := reader.ReadState(context.Background(), DiscoveryCandidate{
		State: StateKey{
			BackendKind: BackendGCS,
			Locator:     "gs://tf-state-bkt/envs/prod/custom-state",
			VersionID:   "1700000000123",
		},
	})
	if err != nil {
		t.Fatalf("ReadState() error = %v", err)
	}
	if sawGeneration != "1700000000123" || obj.ETag != "gcs-etag-7" {
		t.Fatalf("ReadState() generation=%q etag=%q, want 1700000000123 / gcs-etag-7", sawGeneration, obj.ETag)
	}

	// End-to-end CollectLiveState with exact GCS seed.
	live := LiveConfig{
		Seeds: []DiscoverySeed{{
			Kind:          BackendGCS,
			TargetScopeID: "gcp-prod",
			Bucket:        "tf-state-bkt",
			Key:           "envs/prod/custom-state",
		}},
		TargetScopes: []TargetScope{{TargetScopeID: "gcp-prod", AllowedBackends: []string{"gcs"}}},
	}
	res, err := CollectLiveState(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLiveState(gcs) error = %v", err)
	}
	assertHostAccepts(t, res)
	if res.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", res.State)
	}
	raw, _ := json.Marshal(res.Facts)
	if strings.Contains(string(raw), "tf-state-bkt") || strings.Contains(string(raw), wantToken) {
		t.Fatalf("facts leaked bucket or token: %s", raw)
	}
	wantHash := ScopeLocatorHash(BackendGCS, "gs://tf-state-bkt/envs/prod/custom-state")
	var sawSnap bool
	for _, fact := range res.Facts {
		if fact.Kind == FactKindStateSnapshot {
			sawSnap = true
			if fact.Payload["backend_kind"] != "gcs" || fact.Payload["locator_hash"] != wantHash {
				t.Fatalf("snapshot = (%v, %v), want (gcs, %s)", fact.Payload["backend_kind"], fact.Payload["locator_hash"], wantHash)
			}
		}
	}
	if !sawSnap {
		t.Fatal("missing snapshot fact for GCS")
	}
}

func TestHTTPGCSReaderErrorsRedirectsAndEndpointTrust(t *testing.T) {
	t.Parallel()

	const secretToken = "gcs-super-secret-tok-123"
	var redirectHit bool
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	statusCode := http.StatusNotFound
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusCode == http.StatusFound {
			w.Header().Set("Location", redirectTarget.URL+"/steal")
			w.WriteHeader(http.StatusFound)
			return
		}
		if statusCode == http.StatusRequestEntityTooLarge {
			w.Header().Set("Content-Length", "40000000")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte("error for secret-bkt and secret-obj with " + secretToken))
	}))
	defer server.Close()

	reader, err := NewHTTPGCSReader(func(key string) string {
		if key == GCSEndpointEnv {
			return server.URL
		}
		return ""
	}, nil)
	if err != nil {
		t.Fatalf("NewHTTPGCSReader() error = %v", err)
	}
	reader.TokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: secretToken})
	cand := DiscoveryCandidate{State: StateKey{BackendKind: BackendGCS, Locator: "gs://secret-bkt/secret-obj"}}

	statusCode = http.StatusNotFound
	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateMissing) {
		t.Fatalf("404 err = %v, want ErrStateMissing", err)
	}

	statusCode = http.StatusTooManyRequests
	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateTransient) {
		t.Fatalf("429 err = %v, want ErrStateTransient", err)
	}

	statusCode = http.StatusForbidden
	_, err = reader.ReadState(context.Background(), cand)
	if err == nil {
		t.Fatal("403 err = nil, want hard error")
	}
	for _, secret := range []string{"secret-bkt", "secret-obj", secretToken} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("403 error leaked %q: %v", secret, err)
		}
	}

	statusCode = http.StatusFound
	if _, err := reader.ReadState(context.Background(), cand); err == nil {
		t.Fatal("302 redirect err = nil, want refusal")
	}
	if redirectHit {
		t.Fatal("GCS reader followed 302 redirect")
	}

	statusCode = http.StatusRequestEntityTooLarge
	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateTooLarge) {
		t.Fatalf("oversized Content-Length err = %v, want ErrStateTooLarge", err)
	}

	// Endpoint trust checks.
	for _, bad := range []string{
		"http://storage.googleapis.com",
		"https://user:pass@storage.googleapis.com",
		"http://169.254.169.254",
		"https://metadata.google.internal",
		"https://storage.googleapis.com?foo=bar",
	} {
		if _, err := NewHTTPGCSReader(func(k string) string {
			if k == GCSEndpointEnv {
				return bad
			}
			return ""
		}, nil); err == nil {
			t.Errorf("NewHTTPGCSReader(%q) = nil, want untrusted endpoint error", bad)
		}
	}
}
