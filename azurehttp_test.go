// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

type staticAzureCredential struct {
	token string
	scope string
}

func (c *staticAzureCredential) GetToken(_ context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if len(opts.Scopes) > 0 {
		c.scope = opts.Scopes[0]
	}
	return azcore.AccessToken{Token: c.token, ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestHTTPAzureRMReaderListReadAndCollectLive(t *testing.T) {
	t.Parallel()

	const wantToken = "azure-secret-token-456"
	const stateBody = `{"version":4,"terraform_version":"1.9.8","serial":8,"lineage":"lin-az-1","resources":[{"mode":"managed","type":"azurerm_storage_account","name":"sa","provider":"provider[\"registry.terraform.io/hashicorp/azurerm\"]","instances":[{"attributes":{"id":"/subscriptions/s/rg/sa","name":"tfstateprod01","location":"eastus"}}]}]}`

	var sawVersionHeader, sawVersionID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sawVersionHeader = r.Header.Get("x-ms-version")
		if r.URL.Path == "/tfstateprod01/tfstate" && r.URL.Query().Get("comp") == "list" {
			if got := r.URL.Query().Get("maxresults"); got != "1000" {
				http.Error(w, "missing maxresults=1000: "+got, http.StatusBadRequest)
				return
			}
			marker := r.URL.Query().Get("marker")
			if marker == "" {
				_, _ = w.Write([]byte(`<EnumerationResults><Blobs><Blob><Name>prod/lock.tflock</Name></Blob><Blob><Name>prod/old.tfstate.backup</Name></Blob><Blob><Name>prod/custom-blob</Name></Blob></Blobs><NextMarker>m2</NextMarker></EnumerationResults>`))
				return
			}
			if marker == "m2" {
				_, _ = w.Write([]byte(`<EnumerationResults><Blobs><Blob><Name>prod/app.tfstate</Name></Blob></Blobs></EnumerationResults>`))
				return
			}
		}
		if r.URL.Path == "/tfstateprod01/tfstate/prod/custom-blob" {
			sawVersionID = r.URL.Query().Get("versionid")
			w.Header().Set("ETag", `"0x8DC123"`)
			_, _ = w.Write([]byte(stateBody))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	cred := &staticAzureCredential{token: wantToken}
	reader, err := NewHTTPAzureRMReader(func(key string) string {
		if key == AzureBlobEndpointEnv {
			return server.URL
		}
		return ""
	}, server.Client())
	if err != nil {
		t.Fatalf("NewHTTPAzureRMReader() error = %v", err)
	}
	reader.Credential = cred

	cands, err := reader.ListCandidates(context.Background(), DiscoveryBackendFilter{
		TargetScopeID:      "az-prod",
		BackendKind:        BackendAzureRM,
		StorageAccountName: "tfstateprod01",
		ContainerName:      "tfstate",
		Prefix:             "prod/",
	})
	if err != nil {
		t.Fatalf("ListCandidates() error = %v", err)
	}
	if cred.scope != azureStorageScope {
		t.Fatalf("Azure token scope = %q, want %q", cred.scope, azureStorageScope)
	}
	if sawVersionHeader != azureBlobAPIVersion {
		t.Fatalf("x-ms-version = %q, want %q", sawVersionHeader, azureBlobAPIVersion)
	}
	if len(cands) != 2 {
		t.Fatalf("ListCandidates() len = %d (%+v), want 2", len(cands), cands)
	}
	if cands[0].State.Locator != "azurerm://tfstateprod01/tfstate/prod/custom-blob" || cands[1].State.Locator != "azurerm://tfstateprod01/tfstate/prod/app.tfstate" {
		t.Fatalf("ListCandidates() locators = [%s, %s]", cands[0].State.Locator, cands[1].State.Locator)
	}

	obj, err := reader.ReadState(context.Background(), DiscoveryCandidate{
		State: StateKey{
			BackendKind: BackendAzureRM,
			Locator:     "azurerm://tfstateprod01/tfstate/prod/custom-blob",
			VersionID:   "2026-01-01T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatalf("ReadState() error = %v", err)
	}
	if sawVersionID != "2026-01-01T00:00:00Z" || obj.ETag != "0x8DC123" {
		t.Fatalf("ReadState() versionid=%q etag=%q", sawVersionID, obj.ETag)
	}

	live := LiveConfig{
		Seeds: []DiscoverySeed{{
			Kind:               BackendAzureRM,
			TargetScopeID:      "az-prod",
			StorageAccountName: "tfstateprod01",
			ContainerName:      "tfstate",
			Key:                "prod/custom-blob",
		}},
		TargetScopes: []TargetScope{{TargetScopeID: "az-prod", AllowedBackends: []string{"azurerm"}}},
	}
	res, err := CollectLiveState(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLiveState(azurerm) error = %v", err)
	}
	assertHostAccepts(t, res)
	if res.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", res.State)
	}
	wantHash := ScopeLocatorHash(BackendAzureRM, "azurerm://tfstateprod01/tfstate/prod/custom-blob")
	raw, _ := json.Marshal(res.Facts)
	if strings.Contains(string(raw), wantToken) {
		t.Fatalf("facts leaked azure token: %s", raw)
	}
	for _, fact := range res.Facts {
		if fact.Kind == FactKindStateSnapshot {
			if fact.Payload["backend_kind"] != "azurerm" || fact.Payload["locator_hash"] != wantHash {
				t.Fatalf("snapshot = (%v, %v), want (azurerm, %s)", fact.Payload["backend_kind"], fact.Payload["locator_hash"], wantHash)
			}
		}
	}
}

func TestHTTPAzureRMReaderCloudsErrorsAndRedirects(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		env  string
		want string
	}{
		{"", "core.windows.net"},
		{"public", "core.windows.net"},
		{"usgovernment", "core.usgovcloudapi.net"},
		{"china", "core.chinacloudapi.cn"},
	} {
		got, err := resolveAzureStorageSuffix(func(k string) string {
			if k == "AZURE_ENVIRONMENT" {
				return tc.env
			}
			return ""
		})
		if err != nil || got != tc.want {
			t.Errorf("resolveAzureStorageSuffix(%q) = (%q, %v), want (%q, nil)", tc.env, got, err, tc.want)
		}
	}
	if _, err := resolveAzureStorageSuffix(func(string) string { return "marscloud" }); err == nil {
		t.Fatal("resolveAzureStorageSuffix(marscloud) = nil, want error")
	}

	const secretToken = "az-super-secret-token"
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
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte("fault secretacct01 secretcontainer secretkey " + secretToken))
	}))
	defer server.Close()

	reader, err := NewHTTPAzureRMReader(func(k string) string {
		if k == AzureBlobEndpointEnv {
			return server.URL
		}
		return ""
	}, nil)
	if err != nil {
		t.Fatalf("NewHTTPAzureRMReader() error = %v", err)
	}
	reader.Credential = &staticAzureCredential{token: secretToken}
	cand := DiscoveryCandidate{State: StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://secretacct01/secretcontainer/secretkey"}}

	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateMissing) {
		t.Fatalf("404 err = %v, want ErrStateMissing", err)
	}
	statusCode = http.StatusServiceUnavailable
	if _, err := reader.ReadState(context.Background(), cand); !errors.Is(err, ErrStateTransient) {
		t.Fatalf("503 err = %v, want ErrStateTransient", err)
	}
	statusCode = http.StatusForbidden
	_, err = reader.ReadState(context.Background(), cand)
	if err == nil {
		t.Fatal("403 err = nil, want error")
	}
	for _, secret := range []string{"secretacct01", "secretcontainer", "secretkey", secretToken} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("403 error leaked %q: %v", secret, err)
		}
	}
	statusCode = http.StatusFound
	if _, err := reader.ReadState(context.Background(), cand); err == nil {
		t.Fatal("302 err = nil, want refusal")
	}
	if redirectHit {
		t.Fatal("AzureRM reader followed 302 redirect")
	}
}

func TestHTTPAzureRMReaderListPaginatesNearOneMiBCapWithMaxResults(t *testing.T) {
	t.Parallel()

	buildPage := func(pageIdx int, count int, nextMarker string) []byte {
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>`)
		pad := strings.Repeat("x", 700)
		for i := 0; i < count; i++ {
			_, _ = fmt.Fprintf(&b, "<Blob><Name>envs/p%d/b%04d.tfstate</Name><Properties><Metadata>%s</Metadata></Properties></Blob>", pageIdx, i, pad)
		}
		b.WriteString(`</Blobs>`)
		if nextMarker != "" {
			_, _ = fmt.Fprintf(&b, "<NextMarker>%s</NextMarker>", nextMarker)
		}
		b.WriteString(`</EnumerationResults>`)
		return []byte(b.String())
	}

	page1 := buildPage(1, 1000, "page-2")
	page2 := buildPage(2, 1000, "")
	if int64(len(page1)) < 700<<10 || int64(len(page1)) >= maxListResponseBytes {
		t.Fatalf("page1 size = %d bytes, want near 1 MiB cap", len(page1))
	}
	if int64(len(page1)+len(page2)) <= maxListResponseBytes {
		t.Fatalf("combined pages = %d bytes, want > 1 MiB to prove pagination avoids cap", len(page1)+len(page2))
	}

	var maxResultsSeen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		maxResultsSeen = append(maxResultsSeen, r.URL.Query().Get("maxresults"))
		if r.URL.Query().Get("maxresults") != "1000" {
			http.Error(w, "maxresults=1000 required", http.StatusBadRequest)
			return
		}
		switch r.URL.Query().Get("marker") {
		case "":
			_, _ = w.Write(page1)
		case "page-2":
			_, _ = w.Write(page2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	reader, err := NewHTTPAzureRMReader(func(key string) string {
		if key == AzureBlobEndpointEnv {
			return server.URL
		}
		return ""
	}, server.Client())
	if err != nil {
		t.Fatalf("NewHTTPAzureRMReader() error = %v", err)
	}
	reader.Credential = &staticAzureCredential{token: "azure-page-token"}

	cands, err := reader.ListCandidates(context.Background(), DiscoveryBackendFilter{
		TargetScopeID:      "az-prod",
		BackendKind:        BackendAzureRM,
		StorageAccountName: "tfstateprod01",
		ContainerName:      "tfstate",
		Prefix:             "envs/",
	})
	if err != nil {
		t.Fatalf("ListCandidates() error = %v", err)
	}
	if len(cands) != 2000 {
		t.Fatalf("ListCandidates() len = %d, want 2000 across 2 pages", len(cands))
	}
	if len(maxResultsSeen) != 2 || maxResultsSeen[0] != "1000" || maxResultsSeen[1] != "1000" {
		t.Fatalf("maxresults query values = %v, want [1000 1000]", maxResultsSeen)
	}
}
