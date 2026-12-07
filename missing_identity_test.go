// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestMissingLineageReturnsTypedErrorAndNeverEmitsSnapshot proves missing,
// empty, whitespace-only, and null lineage values fail closed with
// ErrStateMissingIdentity across ReadSnapshotIdentity, Parse, and Collect
// without ever emitting an empty-identity snapshot fact.
func TestMissingLineageReturnsTypedErrorAndNeverEmitsSnapshot(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"omitted lineage":    `{"format_version":"1.0","serial":7,"resources":[]}`,
		"empty lineage":      `{"format_version":"1.0","serial":7,"lineage":"","resources":[]}`,
		"whitespace lineage": `{"format_version":"1.0","serial":7,"lineage":"   ","resources":[]}`,
		"null lineage":       `{"format_version":"1.0","serial":7,"lineage":null,"resources":[]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := ReadSnapshotIdentity(context.Background(), strings.NewReader(body)); !errors.Is(err, ErrStateMissingIdentity) {
				t.Fatalf("ReadSnapshotIdentity(%s) error = %v, want ErrStateMissingIdentity", name, err)
			}

			parseOpts := testParseOptions(t, StateKey{BackendKind: BackendS3, Locator: "s3://b/no-lineage.tfstate"}, nil, nil)
			if _, err := Parse(context.Background(), strings.NewReader(body), parseOpts); !errors.Is(err, ErrStateMissingIdentity) {
				t.Fatalf("Parse(%s) error = %v, want ErrStateMissingIdentity", name, err)
			}

			result, err := Collect(testClaim(), strings.NewReader(body), CollectOptions{
				ObservedAt: testObservedAt(),
				SourceURI:  "s3://b/no-lineage.tfstate",
			})
			if !errors.Is(err, ErrStateMissingIdentity) {
				t.Fatalf("Collect(%s) error = %v, want ErrStateMissingIdentity", name, err)
			}
			if len(result.Facts) != 0 {
				t.Fatalf("Collect(%s) emitted %d facts on error, want 0", name, len(result.Facts))
			}
		})
	}
}

// TestClassifyWarningMissingIdentity proves state_missing_identity/missing_lineage
// is classified as blocking_evidence while unknown reasons remain unclassified.
func TestClassifyWarningMissingIdentity(t *testing.T) {
	t.Parallel()

	classification, ok := ClassifyWarning(WarningKindMissingIdentity, ReasonMissingLineage)
	if !ok {
		t.Fatalf("ClassifyWarning(%q, %q) = false, want true", WarningKindMissingIdentity, ReasonMissingLineage)
	}
	if classification.Severity != SeverityBlocking || classification.Actionability != ActionabilityBlockingEvidence {
		t.Fatalf("classification = %+v, want blocking/blocking_evidence", classification)
	}
	if _, ok := ClassifyWarning(WarningKindMissingIdentity, "unknown_reason"); ok {
		t.Fatalf("ClassifyWarning(%q, unknown_reason) = true, want false", WarningKindMissingIdentity)
	}
}

// TestCollectLiveMissingLineageSurfacesBlockingWarning proves live discovery
// degrades a real state file lacking lineage to ResultPartial with a classified
// blocking terraform_state_warning instead of silently emitting an empty-lineage
// snapshot or crashing without a warning fact.
func TestCollectLiveMissingLineageSurfacesBlockingWarning(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"omitted lineage":    `{"format_version":"1.0","serial":7,"resources":[{"mode":"managed","type":"aws_s3_bucket","name":"one","instances":[{}]}]}`,
		"empty lineage":      `{"format_version":"1.0","serial":7,"lineage":"","resources":[]}`,
		"whitespace lineage": `{"format_version":"1.0","serial":7,"lineage":" \t ","resources":[]}`,
		"null lineage":       `{"format_version":"1.0","serial":7,"lineage":null,"resources":[]}`,
	}

	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := LiveConfig{
				Seeds: []DiscoverySeed{
					{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "missing-id/terraform.tfstate", Region: "us-east-1"},
				},
				TargetScopes: []TargetScope{{TargetScopeID: "s"}},
			}
			reader := &fakeLiveReader{
				objects: map[string][]byte{"b/missing-id/terraform.tfstate": []byte(body)},
			}
			result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: testObservedAt()})
			if err != nil {
				t.Fatalf("CollectLive(%s) error = %v, want nil with partial warning result", name, err)
			}
			if result.State != sdk.ResultPartial {
				t.Fatalf("State = %q, want partial", result.State)
			}
			if len(result.Facts) != 1 {
				t.Fatalf("facts = %d (%+v), want exactly 1 warning fact and 0 snapshot facts", len(result.Facts), result.Facts)
			}
			fact := result.Facts[0]
			if fact.Kind != FactKindStateWarning {
				t.Fatalf("fact kind = %q, want %q", fact.Kind, FactKindStateWarning)
			}
			if fact.Payload["warning_kind"] != WarningKindMissingIdentity {
				t.Fatalf("warning_kind = %#v, want %q", fact.Payload["warning_kind"], WarningKindMissingIdentity)
			}
			if fact.Payload["reason"] != ReasonMissingLineage {
				t.Fatalf("reason = %#v, want %q", fact.Payload["reason"], ReasonMissingLineage)
			}
			if fact.Payload["severity"] != SeverityBlocking {
				t.Fatalf("severity = %#v, want %q", fact.Payload["severity"], SeverityBlocking)
			}
			if fact.Payload["actionability"] != ActionabilityBlockingEvidence {
				t.Fatalf("actionability = %#v, want %q", fact.Payload["actionability"], ActionabilityBlockingEvidence)
			}
			if raw, _ := json.Marshal(result); strings.Contains(string(raw), "missing-id/terraform.tfstate") {
				t.Fatalf("warning result leaks S3 bucket/key: %s", raw)
			}
			assertHostAccepts(t, result)
		})
	}
}

// TestMissingIdentityPartialResultMatchesLiveContract proves file-mode callers
// can construct the same classified blocking terraform_state_warning ResultPartial
// without leaking local paths or breaching claim bounds.
func TestMissingIdentityPartialResultMatchesLiveContract(t *testing.T) {
	t.Parallel()

	result, err := MissingIdentityPartialResult(testClaim(), CollectOptions{
		ObservedAt:  testObservedAt(),
		SourceURI:   "https://example.invalid/source/terraform-state",
		BackendKind: BackendLocal,
		Locator:     "/var/private/prod/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("MissingIdentityPartialResult() error = %v", err)
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial", result.State)
	}
	if len(result.Facts) != 1 || result.Facts[0].Kind != FactKindStateWarning {
		t.Fatalf("facts = %+v, want 1 warning fact", result.Facts)
	}
	payload := result.Facts[0].Payload
	if payload["warning_kind"] != WarningKindMissingIdentity || payload["reason"] != ReasonMissingLineage ||
		payload["severity"] != SeverityBlocking || payload["actionability"] != ActionabilityBlockingEvidence {
		t.Fatalf("warning payload = %#v, want classified missing-identity blocking warning", payload)
	}
	if raw, _ := json.Marshal(result); strings.Contains(string(raw), "/var/private/prod/terraform.tfstate") {
		t.Fatalf("warning result leaks local file path: %s", raw)
	}
	assertHostAccepts(t, result)

	expired := testClaim()
	expired.Deadline = testObservedAt().Add(-time.Minute)
	term, err := MissingIdentityPartialResult(expired, CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
	})
	if err != nil || term.State != sdk.ResultTerminal {
		t.Fatalf("MissingIdentityPartialResult(expired) = (%+v, %v), want terminal", term, err)
	}
}

// TestEmptyDiscoverySnapshotMarksEmptyDiscovery proves a 0-candidate bucket
// listing preserves authoritative empty-discovery behavior while explicitly
// marking empty_discovery=true on the snapshot payload, and that a real state
// snapshot does not carry that marker.
func TestEmptyDiscoverySnapshotMarksEmptyDiscovery(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	emptyRes, err := CollectLive(context.Background(), liveTestClaim(), live, &fakeLiveReader{}, CollectOptions{ObservedAt: testObservedAt()})
	if err != nil {
		t.Fatalf("CollectLive(empty) error = %v", err)
	}
	if emptyRes.State != sdk.ResultComplete || len(emptyRes.Facts) != 1 || emptyRes.Facts[0].Kind != FactKindStateSnapshot {
		t.Fatalf("empty discovery result = (%q, %+v), want complete with 1 snapshot", emptyRes.State, emptyRes.Facts)
	}
	if got := emptyRes.Facts[0].Payload["empty_discovery"]; got != true {
		t.Fatalf("empty discovery payload[empty_discovery] = %#v, want true", got)
	}
	assertHostAccepts(t, emptyRes)

	realRes, err := Collect(testClaim(), strings.NewReader(`{"serial":1,"lineage":"lin-real","resources":[]}`), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/real.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect(real) error = %v", err)
	}
	if _, exists := realRes.Facts[0].Payload["empty_discovery"]; exists {
		t.Fatalf("real snapshot unexpectedly carried empty_discovery: %#v", realRes.Facts[0].Payload)
	}
}
