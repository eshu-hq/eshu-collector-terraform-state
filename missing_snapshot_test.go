// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestCollectLiveUnmatchedStateSnapshotReturnsClassifiedStateMissingPartial(t *testing.T) {
	t.Parallel()

	const wantHash = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
	const wantScopeID = "state_snapshot:s3:" + wantHash
	const wantSource = "terraform-state:s3:" + wantHash

	live := LiveConfig{
		BackendFilters: []DiscoveryBackendFilter{
			{TargetScopeID: "scope-a", BackendKind: BackendS3, Bucket: "example-private-bucket", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{
			{TargetScopeID: "scope-a", AllowedRegions: []string{"us-east-1"}, AllowedBackends: []string{"s3"}},
		},
	}

	cases := []struct {
		name string
		keys []string
	}{
		{name: "bucket_has_other_states", keys: []string{"other/terraform.tfstate", "another/terraform.tfstate"}},
		{name: "bucket_is_empty", keys: nil},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			claim := liveTestClaim()
			claim.Scope = sdk.Scope{ID: wantScopeID, Kind: "state_snapshot"}
			fake := &fakeLiveReader{lists: map[string][]string{"example-private-bucket/": tc.keys}}

			result, err := CollectLive(context.Background(), claim, live, fake, CollectOptions{ObservedAt: time.Now().UTC()})
			if err != nil {
				t.Fatalf("CollectLive(%s) error = %v, want nil with classified ResultPartial", tc.name, err)
			}
			if result.State != sdk.ResultPartial {
				t.Fatalf("State = %q, want %q", result.State, sdk.ResultPartial)
			}
			if result.Generation.FreshnessHint != "states=0" {
				t.Fatalf("FreshnessHint = %q, want %q", result.Generation.FreshnessHint, "states=0")
			}
			if len(result.Statuses) != 1 || result.Statuses[0].Class != sdk.StatusWarning || !result.Statuses[0].Partial || result.Statuses[0].WarningCount != 1 || result.Statuses[0].FactCount != 1 {
				t.Fatalf("Statuses = %+v, want single partial warning status", result.Statuses)
			}
			if len(result.Facts) != 1 || result.Facts[0].Kind != FactKindStateWarning {
				t.Fatalf("Facts = %+v, want single terraform_state_warning fact", result.Facts)
			}
			fact := result.Facts[0]
			if fact.Payload["warning_kind"] != WarningKindStateMissing {
				t.Fatalf("warning_kind = %#v, want %q", fact.Payload["warning_kind"], WarningKindStateMissing)
			}
			if fact.Payload["reason"] != ReasonSourceMissing {
				t.Fatalf("reason = %#v, want %q", fact.Payload["reason"], ReasonSourceMissing)
			}
			if fact.Payload["severity"] != SeverityBlocking || fact.Payload["actionability"] != ActionabilityBlockingEvidence {
				t.Fatalf("classification = (%#v, %#v), want (%q, %q)", fact.Payload["severity"], fact.Payload["actionability"], SeverityBlocking, ActionabilityBlockingEvidence)
			}
			if fact.Payload["source"] != wantSource || fact.SourceRef.URI != wantSource {
				t.Fatalf("source/URI = (%#v, %q), want %q", fact.Payload["source"], fact.SourceRef.URI, wantSource)
			}
			if strings.Contains(fact.StableKey, "example-private-bucket") || strings.Contains(fact.SourceRef.URI, "example-private-bucket") {
				t.Fatalf("warning leaked bucket name: stable_key=%q uri=%q", fact.StableKey, fact.SourceRef.URI)
			}
			assertHostAccepts(t, result)
		})
	}
}

func TestCollectLiveUnmatchedStateSnapshotKeepsFailClosedOnAmbiguityAndTransientList(t *testing.T) {
	t.Parallel()

	// Transient S3 list error still maps to ResultRetryable, never state_missing.
	live := LiveConfig{
		BackendFilters: []DiscoveryBackendFilter{
			{TargetScopeID: "scope-a", BackendKind: BackendS3, Bucket: "example-bucket", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{
			{TargetScopeID: "scope-a", AllowedRegions: []string{"us-east-1"}, AllowedBackends: []string{"s3"}},
		},
	}
	claim := liveTestClaim()
	claim.Scope = sdk.Scope{ID: "state_snapshot:s3:deadbeef", Kind: "state_snapshot"}
	transientFake := &fakeLiveReader{listErr: ErrStateTransient}
	res, err := CollectLive(context.Background(), claim, live, transientFake, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive(transient list) error = %v, want nil with retryable", err)
	}
	if res.State != sdk.ResultRetryable {
		t.Fatalf("CollectLive(transient list) State = %q, want retryable", res.State)
	}

	// Multiple exact seeds matching one state_snapshot scope still fail closed.
	locator := "s3://example-bucket/env/terraform.tfstate"
	scopeID := "state_snapshot:s3:" + ScopeLocatorHash(BackendS3, locator)
	dupLive := LiveConfig{
		Seeds: []DiscoverySeed{
			{Kind: BackendS3, TargetScopeID: "scope-a", Bucket: "example-bucket", Key: "env/terraform.tfstate", Region: "us-east-1", VersionID: "v1"},
			{Kind: BackendS3, TargetScopeID: "scope-a", Bucket: "example-bucket", Key: "env/terraform.tfstate", Region: "us-east-1", VersionID: "v2"},
		},
		TargetScopes: []TargetScope{
			{TargetScopeID: "scope-a", AllowedRegions: []string{"us-east-1"}, AllowedBackends: []string{"s3"}},
		},
	}
	claim.Scope = sdk.Scope{ID: scopeID, Kind: "state_snapshot"}
	if _, err := CollectLive(context.Background(), claim, dupLive, &fakeLiveReader{}, CollectOptions{ObservedAt: time.Now().UTC()}); err == nil || !strings.Contains(err.Error(), "cannot merge multiple versions") {
		t.Fatalf("CollectLive(multi-version collision) error = %v, want fail-closed version error", err)
	}

	// Malformed state_snapshot scope hashes never echo raw input into source/URI.
	if got := sourceURIFromSnapshotScopeID("state_snapshot:s3:not-hex/../../secret"); strings.Contains(got, "secret") || !strings.HasPrefix(got, "terraform-state:s3:") {
		t.Fatalf("sourceURIFromSnapshotScopeID(malformed) = %q, want hashed terraform-state:s3:* fallback", got)
	}
}
