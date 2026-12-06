// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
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
