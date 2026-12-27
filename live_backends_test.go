// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"strings"
	"testing"
)

func TestStateKeyValidateEnterpriseBackendsAndTFLockRefusal(t *testing.T) {
	t.Parallel()

	valid := []StateKey{
		{BackendKind: BackendGCS, Locator: "gs://tf-state-prod/network/default.tfstate", VersionID: "1700000000000000"},
		{BackendKind: BackendAzureRM, Locator: "azurerm://tfstateprod01/tfstate/network/terraform.tfstate", VersionID: "2026-01-01T00:00:00.0000000Z"},
		{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/acme-org/prod-vpc", VersionID: "sv-abc123"},
		{BackendKind: BackendRemote, Locator: "tfe://tfe.internal.example/acme-org/prod-vpc"},
	}
	for _, key := range valid {
		if err := key.Validate(); err != nil {
			t.Errorf("StateKey(%+v).Validate() error = %v, want nil", key, err)
		}
	}

	invalid := []struct {
		name    string
		key     StateKey
		wantErr string
	}{
		{"gcs wrong scheme", StateKey{BackendKind: BackendGCS, Locator: "s3://b/k"}, "gs://"},
		{"gcs trailing slash", StateKey{BackendKind: BackendGCS, Locator: "gs://b/prefix/"}, "exact object"},
		{"gcs missing object", StateKey{BackendKind: BackendGCS, Locator: "gs://b"}, "bucket and object"},
		{"gcs tflock", StateKey{BackendKind: BackendGCS, Locator: "gs://b/env/default.tflock"}, "state locator must not target a .tflock lock file"},
		{"s3 tflock", StateKey{BackendKind: BackendS3, Locator: "s3://b/env/terraform.tfstate.tflock"}, "state locator must not target a .tflock lock file"},
		{"s3 TFLOCK upper", StateKey{BackendKind: BackendS3, Locator: "s3://b/env/state.TFLOCK"}, "state locator must not target a .tflock lock file"},
		{"local tflock", StateKey{BackendKind: BackendLocal, Locator: "/tmp/terraform.tfstate.tflock"}, "state locator must not target a .tflock lock file"},
		{"azurerm wrong scheme", StateKey{BackendKind: BackendAzureRM, Locator: "https://acct/c/k"}, "azurerm://"},
		{"azurerm uppercase acct", StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://BadAcct01/tfstate/k"}, "storage account"},
		{"azurerm short acct", StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://ab/tfstate/k"}, "storage account"},
		{"azurerm long acct", StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://abcdefghijklmnopqrstuvwxy/tfstate/k"}, "storage account"},
		{"azurerm hyphen acct", StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://bad-acct/tfstate/k"}, "storage account"},
		{"azurerm trailing slash", StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://acct123/tfstate/dir/"}, "exact object"},
		{"azurerm tflock", StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://acct123/tfstate/app.tflock"}, "state locator must not target a .tflock lock file"},
		{"remote wrong scheme", StateKey{BackendKind: BackendRemote, Locator: "https://app.terraform.io/org/ws"}, "tfe://"},
		{"remote missing workspace", StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org"}, "organization and workspace"},
		{"remote nested slash", StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org/ws/extra"}, "organization and workspace"},
		{"remote userinfo", StateKey{BackendKind: BackendRemote, Locator: "tfe://user:pass@app.terraform.io/org/ws"}, "hostname"},
		{"remote metadata ip", StateKey{BackendKind: BackendRemote, Locator: "tfe://169.254.169.254/org/ws"}, "hostname"},
		{"remote metadata host", StateKey{BackendKind: BackendRemote, Locator: "tfe://metadata.google.internal/org/ws"}, "hostname"},
	}
	for _, tc := range invalid {
		err := tc.key.Validate()
		if err == nil {
			t.Errorf("StateKey(%s).Validate() = nil, want error containing %q", tc.name, tc.wantErr)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
			t.Errorf("StateKey(%s).Validate() error = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
		}
	}
}

func TestParseLiveConfigEnterpriseBackendsAliasesAndCredentialRejection(t *testing.T) {
	t.Parallel()

	cfg := map[string]any{
		"discovery": map[string]any{
			"seeds": []any{
				map[string]any{
					"kind":            "gcs",
					"target_scope_id": "gcp-prod",
					"bucket":          "gcp-state-bkt",
					"key":             "prod/network.tfstate",
					"version_id":      "12345",
				},
				map[string]any{
					"kind":            "azurerm",
					"target_scope_id": "az-prod",
					"storage_account": "azstateprod01",
					"container":       "tfstate",
					"key":             "prod/app.tfstate",
				},
				map[string]any{
					"kind":            "cloud",
					"target_scope_id": "hcp-prod",
					"organization":    "acme-org",
					"workspace":       "prod-core",
				},
			},
			"backend_filters": []any{
				map[string]any{
					"target_scope_id": "gcp-prod",
					"backend_kind":    "gcs",
					"bucket":          "gcp-state-bkt",
					"prefix":          "envs/prod",
				},
				map[string]any{
					"target_scope_id":      "az-prod",
					"backend_kind":         "azurerm",
					"storage_account_name": "azstateprod01",
					"container_name":       "tfstate",
					"prefix":               "envs/",
				},
				map[string]any{
					"target_scope_id": "hcp-prod",
					"backend_kind":    "cloud",
					"organization":    "acme-org",
					"prefix":          "prod-",
				},
			},
		},
		"target_scopes": []any{
			map[string]any{
				"target_scope_id":  "gcp-prod",
				"provider":         "gcp",
				"allowed_backends": []any{"gcs"},
				"allowed_regions":  []any{"us-east-1"}, // ignored for non-S3
			},
			map[string]any{
				"target_scope_id":  "az-prod",
				"provider":         "azure",
				"allowed_backends": []any{"azurerm"},
			},
			map[string]any{
				"target_scope_id":   "hcp-prod",
				"provider":          "tfe",
				"allowed_backends":  []any{"cloud"},
				"allowed_hostnames": []any{"app.terraform.io"},
			},
		},
	}

	live, err := ParseLiveConfig(cfg)
	if err != nil {
		t.Fatalf("ParseLiveConfig() error = %v", err)
	}
	if live.Seeds[2].Kind != BackendRemote {
		t.Fatalf("cloud seed Kind = %q, want %q", live.Seeds[2].Kind, BackendRemote)
	}
	if live.BackendFilters[2].BackendKind != BackendRemote {
		t.Fatalf("cloud filter BackendKind = %q, want %q", live.BackendFilters[2].BackendKind, BackendRemote)
	}
	if live.TargetScopes[2].AllowedBackends[0] != string(BackendRemote) {
		t.Fatalf("cloud allowed_backends = %v, want [%q]", live.TargetScopes[2].AllowedBackends, BackendRemote)
	}

	exact, listings, err := ResolveLiveCandidates(live)
	if err != nil {
		t.Fatalf("ResolveLiveCandidates() error = %v", err)
	}
	if len(exact) != 3 || len(listings) != 3 {
		t.Fatalf("ResolveLiveCandidates() = (%d exact, %d listings), want (3, 3)", len(exact), len(listings))
	}
	wantLocators := map[string]bool{
		"gs://gcp-state-bkt/prod/network.tfstate":          false,
		"azurerm://azstateprod01/tfstate/prod/app.tfstate": false,
		"tfe://app.terraform.io/acme-org/prod-core":        false,
	}
	for _, cand := range exact {
		if _, ok := wantLocators[cand.State.Locator]; !ok {
			t.Fatalf("unexpected resolved locator %q", cand.State.Locator)
		}
		wantLocators[cand.State.Locator] = true
	}
	for loc, seen := range wantLocators {
		if !seen {
			t.Fatalf("missing resolved locator %q", loc)
		}
	}

	// Verify AllowedHostnames rejects disallowed TFE hostname.
	badHost := LiveConfig{
		Seeds: []DiscoverySeed{{
			Kind:          BackendRemote,
			TargetScopeID: "hcp-prod",
			Hostname:      "evil.example.com",
			Organization:  "acme-org",
			Workspace:     "prod-core",
		}},
		TargetScopes: live.TargetScopes,
	}
	if _, _, err := ResolveLiveCandidates(badHost); err == nil {
		t.Fatal("ResolveLiveCandidates(disallowed TFE hostname) = nil, want error")
	}

	// Verify credential keys anywhere in config fail closed (exact, hyphenated, and suffixed).
	for _, credKey := range []string{
		"token", "secret", "password", "access_key", "secret_access_key",
		"client_secret", "sas_token", "account_key", "credentials", "connection_string",
		"tfe_token", "api_token", "access_token", "client-secret", "private_key",
		"aws_access_key", "aws_secret_key", "service_api_key", "storage_sas_key",
		"db_password", "gcp_credentials", "azure_connection_string",
	} {
		t.Run("reject_"+credKey, func(t *testing.T) {
			badCfg := map[string]any{
				"discovery": map[string]any{
					"seeds": []any{
						map[string]any{
							"kind":   "gcs",
							"bucket": "b",
							"key":    "k.tfstate",
							credKey:  "should-never-be-in-config",
						},
					},
				},
			}
			if _, err := ParseLiveConfig(badCfg); err == nil {
				t.Fatalf("ParseLiveConfig with %q = nil, want fail-closed error", credKey)
			}
		})
	}

	// Verify legitimate non-credential config keys are NOT rejected.
	legitCfg := map[string]any{
		"key":                  "prod/app.tfstate",
		"workspace_key_prefix": "env:/",
		"storage_account_name": "azstateprod01",
		"container_name":       "tfstate",
		"target_scope_id":      "az-prod",
		"credential_mode":      "local_workload_identity",
	}
	if err := rejectConfigCredentialKeys(legitCfg); err != nil {
		t.Fatalf("rejectConfigCredentialKeys(legitimate keys) error = %v, want nil", err)
	}
}

type stubStateReader struct {
	backend BackendKind
	body    []byte
	cands   []DiscoveryCandidate
}

func (s stubStateReader) ReadState(_ context.Context, cand DiscoveryCandidate) (StateObject, error) {
	return StateObject{Body: s.body, ETag: string(s.backend) + "-etag"}, nil
}

func (s stubStateReader) ListCandidates(_ context.Context, _ DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	return s.cands, nil
}

func TestMultiBackendReaderDispatchesAllBackends(t *testing.T) {
	t.Parallel()

	multi := &MultiBackendReader{
		S3:      &fakeLiveReader{objects: map[string][]byte{"b/k": []byte(`{"serial":1,"lineage":"l"}`)}, lists: map[string][]string{"b/": {"k"}}},
		GCS:     stubStateReader{backend: BackendGCS, body: []byte("gcs-body"), cands: []DiscoveryCandidate{{State: StateKey{BackendKind: BackendGCS, Locator: "gs://b/k"}}}},
		AzureRM: stubStateReader{backend: BackendAzureRM, body: []byte("az-body"), cands: []DiscoveryCandidate{{State: StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://acct123/c/k"}}}},
		Remote:  stubStateReader{backend: BackendRemote, body: []byte("tfe-body"), cands: []DiscoveryCandidate{{State: StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org/ws"}}}},
	}
	scoped := multi.ForTargetScope(TargetScope{TargetScopeID: "s"})
	if scoped == nil {
		t.Fatal("ForTargetScope returned nil")
	}

	for _, tc := range []struct {
		cand     DiscoveryCandidate
		filter   DiscoveryBackendFilter
		wantBody string
	}{
		{
			cand:     DiscoveryCandidate{State: StateKey{BackendKind: BackendS3, Locator: "s3://b/k"}, Region: "us-east-1"},
			filter:   DiscoveryBackendFilter{BackendKind: BackendS3, Bucket: "b", Region: "us-east-1"},
			wantBody: `{"serial":1,"lineage":"l"}`,
		},
		{
			cand:     DiscoveryCandidate{State: StateKey{BackendKind: BackendGCS, Locator: "gs://b/k"}},
			filter:   DiscoveryBackendFilter{BackendKind: BackendGCS, Bucket: "b"},
			wantBody: "gcs-body",
		},
		{
			cand:     DiscoveryCandidate{State: StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://acct123/c/k"}},
			filter:   DiscoveryBackendFilter{BackendKind: BackendAzureRM, StorageAccountName: "acct123", ContainerName: "c"},
			wantBody: "az-body",
		},
		{
			cand:     DiscoveryCandidate{State: StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org/ws"}},
			filter:   DiscoveryBackendFilter{BackendKind: BackendRemote, Organization: "org"},
			wantBody: "tfe-body",
		},
	} {
		obj, err := scoped.ReadState(context.Background(), tc.cand)
		if err != nil || string(obj.Body) != tc.wantBody {
			t.Fatalf("ReadState(%s) = (%q, %v), want %q", tc.cand.State.BackendKind, string(obj.Body), err, tc.wantBody)
		}
		cands, err := scoped.ListCandidates(context.Background(), tc.filter)
		if err != nil || len(cands) != 1 {
			t.Fatalf("ListCandidates(%s) = (%+v, %v), want 1 candidate", tc.filter.BackendKind, cands, err)
		}
	}

	if _, err := multi.GetObject(context.Background(), "b", "k", "us-east-1"); err != nil {
		t.Fatalf("MultiBackendReader.GetObject error = %v", err)
	}
	if keys, err := multi.ListKeys(context.Background(), "b", "us-east-1", ""); err != nil || len(keys) != 1 {
		t.Fatalf("MultiBackendReader.ListKeys = (%v, %v), want [k]", keys, err)
	}

	if _, err := NewMultiBackendReader(func(string) string { return "" }, nil); err != nil {
		t.Fatalf("NewMultiBackendReader(default env) error = %v", err)
	}
}
