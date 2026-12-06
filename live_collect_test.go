// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

// fakeLiveReader is an in-memory SourceReader for single-state claim tests.
type fakeLiveReader struct {
	objects   map[string][]byte
	etags     map[string]string
	missing   map[string]bool
	tooLarge  map[string]bool
	transient map[string]bool
	lists     map[string][]string
	listErr   error
}

func (reader *fakeLiveReader) GetObject(_ context.Context, bucket, key, _ string) (StateObject, error) {
	identity := bucket + "/" + key
	switch {
	case reader.transient[identity]:
		return StateObject{}, ErrStateTransient
	case reader.missing[identity]:
		return StateObject{}, ErrStateMissing
	case reader.tooLarge[identity]:
		return StateObject{}, ErrStateTooLarge
	}
	body, ok := reader.objects[identity]
	if !ok {
		return StateObject{}, ErrStateMissing
	}
	return StateObject{Body: body, ETag: reader.etags[identity]}, nil
}

func (reader *fakeLiveReader) ListKeys(_ context.Context, bucket, _region, prefix string) ([]string, error) {
	if reader.listErr != nil {
		return nil, reader.listErr
	}
	return reader.lists[bucket+"/"+prefix], nil
}

func liveTestClaim() sdk.Claim {
	return sdk.Claim{
		ComponentID:   ComponentID,
		InstanceID:    "terraform-state-primary",
		CollectorKind: CollectorKind,
		SourceSystem:  SourceSystem,
		Scope:         sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"},
		GenerationID:  "generation-9",
		WorkItemID:    "work-item-9",
		FencingToken:  "fence-9",
		ConfigHandle:  "config-9",
		SourceRunID:   "source-run-9",
		Attempt:       1,
		Deadline:      time.Now().Add(time.Hour).UTC(),
	}
}

func assertHostAccepts(t *testing.T, result sdk.Result) {
	t.Helper()
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("host validation rejected result: %v", err)
	}
	if result.State == sdk.ResultComplete || result.State == sdk.ResultPartial {
		if err := conformance.ValidatePayloadSchemas(corePayloadSchemas(t), result); err != nil {
			t.Fatalf("payload schema validation rejected result: %v", err)
		}
	}
}

// TestCollectLiveSingleStateBySnapshotScope proves a multi-object bucket filter
// deterministically selects and collects ONLY the state matching the claimed
// state_snapshot scope ID without multi-state fan-in merging.
func TestCollectLiveSingleStateBySnapshotScope(t *testing.T) {
	t.Parallel()

	one := `{"serial": 7, "lineage": "lin-one", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{"attributes": {"acl": "private"}}]}]}`
	two := `{"serial": 9, "lineage": "lin-two", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "two", "instances": [{"attributes": {"acl": "private"}}]}]}`
	live := LiveConfig{
		Seeds: []DiscoverySeed{
			{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "one/terraform.tfstate", Region: "us-east-1"},
			{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "two/terraform.tfstate", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{{TargetScopeID: "s"}},
	}
	reader := &fakeLiveReader{
		objects: map[string][]byte{
			"b/one/terraform.tfstate": []byte(one),
			"b/two/terraform.tfstate": []byte(two),
		},
		etags: map[string]string{
			"b/two/terraform.tfstate": `"etag-two"`,
		},
	}

	targetLocator := "s3://b/two/terraform.tfstate"
	targetHash := ScopeLocatorHash(BackendS3, targetLocator)
	claim := liveTestClaim()
	claim.Scope = sdk.Scope{ID: "state_snapshot:s3:" + targetHash, Kind: "state_snapshot"}

	result, err := CollectLive(context.Background(), claim, live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	if want := "lineage=lin-two serial=9"; result.Generation.FreshnessHint != want {
		t.Fatalf("FreshnessHint = %q, want %q", result.Generation.FreshnessHint, want)
	}
	if len(result.Facts) != 2 {
		t.Fatalf("facts = %d, want 1 snapshot + 1 resource", len(result.Facts))
	}
	for _, fact := range result.Facts {
		if raw, _ := json.Marshal(fact); strings.Contains(string(raw), "b/two/terraform.tfstate") {
			t.Fatalf("fact leaks S3 bucket/key: %s", raw)
		}
		if fact.Kind == FactKindStateSnapshot {
			if fact.Payload["backend_kind"] != "s3" || fact.Payload["locator_hash"] != targetHash {
				t.Fatalf("snapshot identity = (%v, %v), want (s3, %s)", fact.Payload["backend_kind"], fact.Payload["locator_hash"], targetHash)
			}
			if fact.Payload["etag"] != `"etag-two"` {
				t.Fatalf("snapshot etag = %v, want %q", fact.Payload["etag"], `"etag-two"`)
			}
		}
	}
	assertHostAccepts(t, result)
}

// TestCollectLiveRejectsUnscopedMultiCandidate proves single-state live claims
// fail closed instead of merging multiple candidates when no snapshot scope narrows them.
func TestCollectLiveRejectsUnscopedMultiCandidate(t *testing.T) {
	t.Parallel()

	state := `{"serial": 3, "lineage": "lin-one", "resources": []}`
	live := LiveConfig{
		Seeds: []DiscoverySeed{
			{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "one/terraform.tfstate", Region: "us-east-1"},
			{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "two/terraform.tfstate", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{{TargetScopeID: "s"}},
	}
	reader := &fakeLiveReader{objects: map[string][]byte{
		"b/one/terraform.tfstate": []byte(state),
		"b/two/terraform.tfstate": []byte(state),
	}}
	if _, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()}); err == nil {
		t.Fatal("CollectLive(unscoped multi-candidate) error = nil, want rejection")
	}
}

// TestCollectLiveMissingBecomesPartial proves a vanished object degrades the
// single-state claim to partial with a schema-valid state_missing warning.
func TestCollectLiveMissingBecomesPartial(t *testing.T) {
	t.Parallel()

	live := LiveConfig{
		Seeds: []DiscoverySeed{
			{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "gone/terraform.tfstate", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{{TargetScopeID: "s"}},
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, &fakeLiveReader{}, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial for a missing object", result.State)
	}
	warnings := 0
	for _, fact := range result.Facts {
		if fact.Kind == FactKindStateWarning && fact.Payload["warning_kind"] == "state_missing" {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("state_missing warnings = %d, want 1", warnings)
	}
	assertHostAccepts(t, result)
}

// TestCollectLiveTransientBecomesRetryable proves a throttled source releases
// the claim for a bounded retry instead of failing it.
func TestCollectLiveTransientBecomesRetryable(t *testing.T) {
	t.Parallel()

	live := LiveConfig{
		Seeds: []DiscoverySeed{
			{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "hot/terraform.tfstate", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{{TargetScopeID: "s"}},
	}
	reader := &fakeLiveReader{transient: map[string]bool{"b/hot/terraform.tfstate": true}}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	if result.State != sdk.ResultRetryable {
		t.Fatalf("State = %q, want retryable for a transient source", result.State)
	}
	assertHostAccepts(t, result)
}

// TestCollectLiveBucketListingCollectsKeys proves the ops-qa shape end to end:
// a bucket filter resolves a single key, validates schema, and detects unchanged serials.
func TestCollectLiveBucketListingCollectsKeys(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	state := `{"serial": 5, "lineage": "lin-opsqa", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{}]}]}`
	reader := &fakeLiveReader{
		objects: map[string][]byte{"bg-ops-qa-terraform-state/env/terraform.tfstate": []byte(state)},
		lists:   map[string][]string{"bg-ops-qa-terraform-state/": {"env/terraform.tfstate"}},
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	if len(result.Facts) != 2 {
		t.Fatalf("facts = %d, want one resource plus one snapshot", len(result.Facts))
	}
	assertHostAccepts(t, result)

	unchanged, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{
		ObservedAt:     time.Now().UTC(),
		PreviousDigest: result.Generation.FreshnessHint,
	})
	if err != nil {
		t.Fatalf("CollectLive(unchanged) error = %v", err)
	}
	if unchanged.State != sdk.ResultUnchanged {
		t.Fatalf("unchanged State = %q, want unchanged", unchanged.State)
	}
}

// TestCollectLiveEmptyListingIsAuthoritativeEmpty proves a bucket with no keys
// emits an authoritative complete snapshot with zero records.
func TestCollectLiveEmptyListingIsAuthoritativeEmpty(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, &fakeLiveReader{}, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete for an empty listing", result.State)
	}
	if len(result.Facts) != 1 || result.Facts[0].Kind != FactKindStateSnapshot {
		t.Fatalf("facts = %+v, want exactly the snapshot", result.Facts)
	}
	if want := "states=0"; result.Generation.FreshnessHint != want {
		t.Fatalf("FreshnessHint = %q, want %q for the authoritative empty listing", result.Generation.FreshnessHint, want)
	}
	assertHostAccepts(t, result)
}

// TestCollectLiveFailsClosedWithoutReaderOrDiscovery proves nil readers
// and sourceless configs error instead of emitting.
func TestCollectLiveFailsClosedWithoutReaderOrDiscovery(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	if _, err := CollectLive(context.Background(), liveTestClaim(), live, nil, CollectOptions{}); err == nil {
		t.Fatal("CollectLive(nil reader) error = nil, want failure")
	}
	if _, err := CollectLive(context.Background(), liveTestClaim(), LiveConfig{}, &fakeLiveReader{}, CollectOptions{}); err == nil {
		t.Fatal("CollectLive(empty config) error = nil, want failure")
	}
}
