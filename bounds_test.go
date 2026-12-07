// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestRetryAndPartial proves bounded-retry and partial-failure shapes.
func TestRetryAndPartial(t *testing.T) {
	t.Parallel()

	retryable := CollectRetryable(testClaim(), testObservedAt(), 30)
	if retryable.State != sdk.ResultRetryable {
		t.Fatalf("State = %q, want retryable", retryable.State)
	}
	partial, err := CollectPartial(testClaim(), bytes.NewReader(mustReadFixture(t, "partial.json")),
		CollectOptions{ObservedAt: testObservedAt(), SourceURI: "https://example.invalid/source/terraform-state"}, "source-degraded")
	if err != nil {
		t.Fatalf("CollectPartial() error = %v", err)
	}
	if partial.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial", partial.State)
	}
	foundWarning := false
	for _, status := range partial.Statuses {
		if status.Class == sdk.StatusWarning && status.Partial {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatal("partial result missing warning status")
	}
	foundReason := false
	for _, fact := range partial.Facts {
		if fact.Kind == FactKindStateWarning && fact.Payload["reason"] == "source-degraded" {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("partial result missing warning fact carrying the cause: %#v", partial.Facts)
	}
	withheld, err := CollectPartial(testClaim(), bytes.NewReader(mustReadFixture(t, "partial.json")),
		CollectOptions{ObservedAt: testObservedAt(), SourceURI: "https://example.invalid/source/terraform-state"}, "password=hunter2")
	if err != nil {
		t.Fatalf("CollectPartial() error = %v", err)
	}
	for _, fact := range withheld.Facts {
		raw, _ := json.Marshal(fact.Payload)
		if strings.Contains(string(raw), "hunter2") {
			t.Fatalf("partial warning leaks unshareable cause: %s", raw)
		}
	}
}

// TestSnapshotPayloadBound proves an unbounded snapshot field cannot slip
// past the payload budget inside the snapshot fact.
func TestSnapshotPayloadBound(t *testing.T) {
	t.Parallel()

	oversizedVersion := strings.Repeat("v", 70000)
	state := `{"format_version":"1.0","terraform_version":"` + oversizedVersion + `","serial":1,"lineage":"lin-big","resources":[]}`
	result, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if result.State != sdk.ResultTerminal {
		t.Fatalf("State = %q, want terminal for snapshot-budget breach", result.State)
	}
}

// TestPartialLimitsKeepCustomValues proves Collect defaults Limits per field.
func TestPartialLimitsKeepCustomValues(t *testing.T) {
	t.Parallel()

	result, err := Collect(testClaim(), bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
		Limits:     ResourceUse{MaxRecordsPerClaim: 1},
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if result.State != sdk.ResultTerminal {
		t.Fatalf("State = %q, want terminal: custom MaxRecordsPerClaim 1 lost", result.State)
	}
	if len(result.Statuses) != 1 || result.Statuses[0].FailureClass != "record-budget-exceeded" {
		t.Fatalf("Statuses = %#v, want record-budget-exceeded", result.Statuses)
	}

	result, err = Collect(testClaim(), bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
		Limits:     ResourceUse{MaxPayloadBytes: 8},
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if result.State != sdk.ResultTerminal {
		t.Fatalf("State = %q, want terminal: custom MaxPayloadBytes 8 lost", result.State)
	}
	if len(result.Statuses) != 1 || result.Statuses[0].FailureClass != "payload-budget-exceeded" {
		t.Fatalf("Statuses = %#v, want payload-budget-exceeded", result.Statuses)
	}
}

// TestCollectRefusesOversizedInput proves state documents past the streaming read
// ceiling fail instead of decoding unbounded input.
func TestCollectRefusesOversizedInput(t *testing.T) {
	t.Parallel()

	oversized := io.MultiReader(
		strings.NewReader(`{"serial":1,"lineage":"lin-big","resources":[`),
		strings.NewReader(strings.Repeat(" ", int(maxStateBytes)+1)),
		strings.NewReader(`]}`),
	)
	if _, err := Collect(testClaim(), oversized, CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
	}); err == nil {
		t.Fatal("Collect(oversized) error = nil, want failure")
	}
}

// TestParseMaxFactsPerClaimAccountsForSnapshotAndStopsRetaining proves Parse
// counts the unconditional snapshot fact against MaxFactsPerClaim and stops
// retaining facts once the cap is tripped.
func TestParseMaxFactsPerClaimAccountsForSnapshotAndStopsRetaining(t *testing.T) {
	t.Parallel()

	raw := mustReadFixture(t, "complete.json")
	baseOpts := testParseOptions(t, StateKey{BackendKind: "s3", Locator: "bucket/env.tfstate"}, nil, nil)
	full, err := Parse(context.Background(), bytes.NewReader(raw), baseOpts)
	if err != nil {
		t.Fatalf("Parse(unbounded) error = %v", err)
	}
	if len(full.Facts) < 3 {
		t.Fatalf("expected at least 3 facts in complete.json, got %d", len(full.Facts))
	}
	bodyCount := len(full.Facts) - 1

	// MaxFactsPerClaim == bodyCount must trip ExceedsRecordCap because snapshot + bodyCount == bodyCount+1.
	cappedOpts := baseOpts
	cappedOpts.MaxFactsPerClaim = bodyCount
	capped, err := Parse(context.Background(), bytes.NewReader(raw), cappedOpts)
	if err != nil {
		t.Fatalf("Parse(capped) error = %v", err)
	}
	if !capped.ExceedsRecordCap {
		t.Fatalf("ExceedsRecordCap = false for MaxFactsPerClaim=%d with %d total facts, want true", bodyCount, len(full.Facts))
	}

	// Exact fit MaxFactsPerClaim == len(full.Facts) succeeds without tripping.
	exactOpts := baseOpts
	exactOpts.MaxFactsPerClaim = len(full.Facts)
	exact, err := Parse(context.Background(), bytes.NewReader(raw), exactOpts)
	if err != nil {
		t.Fatalf("Parse(exact) error = %v", err)
	}
	if exact.ExceedsRecordCap {
		t.Fatalf("ExceedsRecordCap = true for exact MaxFactsPerClaim=%d, want false", len(full.Facts))
	}

	// Direct emitBodyFact check: once exceedsRecordCap trips, seenFacts stops growing.
	parser := &stateParser{
		options:   ParseOptions{MaxFactsPerClaim: 2},
		seenFacts: make(map[string]sdk.Fact),
	}
	for i, key := range []string{"k1", "k2", "k3", "k4"} {
		if err := parser.emitBodyFact(sdk.Fact{Kind: FactKindStateResource, StableKey: key}); err != nil {
			t.Fatalf("emitBodyFact(%d) error = %v", i, err)
		}
	}
	if !parser.exceedsRecordCap {
		t.Fatal("expected exceedsRecordCap=true for MaxFactsPerClaim=2 after 2nd body fact")
	}
	if len(parser.seenFacts) != 1 || len(parser.bodyFacts) != 1 {
		t.Fatalf("expected 1 retained body fact after cap trip, got seen=%d body=%d", len(parser.seenFacts), len(parser.bodyFacts))
	}
}
