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
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

func assertUnconfirmedSentinel(t *testing.T, update *scopecursor.Update) {
	t.Helper()
	if update == nil {
		t.Fatal("cursor update = nil, want unconfirmed sentinel")
	}
	if update.Hold {
		t.Fatalf("cursor update Hold = true (%+v), want false so host clears prior validators", update)
	}
	if update.CursorValue != CursorUnconfirmedValue {
		t.Fatalf("cursor update CursorValue = %q, want %q", update.CursorValue, CursorUnconfirmedValue)
	}
	if update.ETag != "" || update.Serial != "" || update.WatermarkAt != "" || len(update.Metadata) != 0 {
		t.Fatalf("cursor update = %+v, want empty etag, serial, watermark_at, and metadata", update)
	}
	if err := scopecursor.ValidateUpdate(update); err != nil {
		t.Fatalf("ValidateUpdate(unconfirmed sentinel) error = %v", err)
	}
}

// TestResolveCursorUpdateEmitsUnconfirmedSentinelOnDegradedOrPartial proves
// partial results, complete results carrying warnings, and claims observing
// no state emit the unconfirmed sentinel advance instead of holding the prior
// cursor.
func TestResolveCursorUpdateEmitsUnconfirmedSentinelOnDegradedOrPartial(t *testing.T) {
	t.Parallel()

	obs := &CursorObservation{Observed: true, Lineage: "l", Serial: "1", StateRef: "r"}
	warning := sdk.Fact{Kind: FactKindStateWarning}
	cases := map[string]struct {
		result     sdk.Result
		wantReason string
	}{
		"partial":               {result: sdk.Result{State: sdk.ResultPartial, Statuses: []sdk.Status{{Class: sdk.StatusWarning, Partial: true}}}, wantReason: "partial"},
		"complete with warning": {result: completeResult(warning), wantReason: "degraded"},
		"warning count status":  {result: sdk.Result{State: sdk.ResultComplete, Statuses: []sdk.Status{{Class: sdk.StatusComplete, WarningCount: 1}}}, wantReason: "degraded"},
		"warning class status":  {result: sdk.Result{State: sdk.ResultComplete, Statuses: []sdk.Status{{Class: sdk.StatusWarning}}}, wantReason: "degraded"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			update, decision, reason := ResolveCursorUpdate(tc.result, obs, cursorGuardForTest())
			assertUnconfirmedSentinel(t, update)
			if decision != scopecursor.DecisionHeld || reason != tc.wantReason {
				t.Fatalf("decision = %q reason = %q, want %q/%q", decision, reason, scopecursor.DecisionHeld, tc.wantReason)
			}
		})
	}
	t.Run("nothing observed", func(t *testing.T) {
		t.Parallel()
		update, decision, reason := ResolveCursorUpdate(completeResult(), &CursorObservation{}, cursorGuardForTest())
		assertUnconfirmedSentinel(t, update)
		if decision != scopecursor.DecisionHeld || reason != "no_state_observed" {
			t.Fatalf("decision = %q reason = %q, want held/no_state_observed", decision, reason)
		}
	})
}

// TestCollectLiveStateSourceWarningsSkipConditionalGET proves library callers
// passing opts.SourceWarnings never send If-None-Match so warnings cannot be
// dropped by a 304 Not Modified shortcut, and the degraded result emits the
// unconfirmed sentinel.
func TestCollectLiveStateSourceWarningsSkipConditionalGET(t *testing.T) {
	t.Parallel()

	reader := &fakeConditionalStateReader{body: cursorDoc("lin-1", "7"), etag: "etag-7"}
	prior := &PriorCursor{Lineage: "lin-1", Serial: "7", ETag: "etag-7", StateRef: liveStateRef()}
	var obs CursorObservation
	opts := cursorLiveOpts(&obs, prior)
	opts.SourceWarnings = []SourceWarning{{
		WarningKind: "state_in_vcs",
		Reason:      "committed",
		Source:      "s3://bkt/env/terraform.tfstate",
	}}
	result, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, opts)
	if err != nil {
		t.Fatalf("CollectLiveState() error = %v", err)
	}
	if strings.Join(reader.reads, "|") != "" {
		t.Fatalf("reads = %v, want one unconditional read when SourceWarnings is non-empty", reader.reads)
	}
	if result.State != sdk.ResultComplete || obs.MatchedPrior {
		t.Fatalf("result = %s matched = %v, want complete with warning facts and no prior match", result.State, obs.MatchedPrior)
	}
	sawWarning := false
	for _, fact := range result.Facts {
		if fact.Kind == FactKindStateWarning {
			sawWarning = true
			break
		}
	}
	if !sawWarning {
		t.Fatalf("facts = %d with no %s fact, want SourceWarnings preserved", len(result.Facts), FactKindStateWarning)
	}
	update, decision, reason := ResolveCursorUpdate(result, &obs, cursorGuardForTest())
	assertUnconfirmedSentinel(t, update)
	if decision != scopecursor.DecisionHeld || reason != "degraded" {
		t.Fatalf("decision = %q reason = %q, want held/degraded", decision, reason)
	}
}

// TestUnconfirmedSentinelNeverMatchesOrTriggersConditionalGET proves a stored
// unconfirmed sentinel can never build a PriorCursor, never sends If-None-Match,
// never preserves a bogus cursor on unchanged, and serializes cleanly without
// hold/etag/serial/watermark_at/metadata.
func TestUnconfirmedSentinelNeverMatchesOrTriggersConditionalGET(t *testing.T) {
	t.Parallel()

	emptySentinel := scopecursor.State{CursorValue: CursorUnconfirmedValue}
	if prior := PriorFromState(emptySentinel); prior != nil {
		t.Fatalf("PriorFromState(empty sentinel) = %+v, want nil", prior)
	}
	// Defense-in-depth: even if synthetic validator fields were somehow
	// attached alongside the unconfirmed sentinel, PriorFromState rejects it.
	populatedSentinel := scopecursor.State{
		CursorValue: CursorUnconfirmedValue,
		ETag:        "etag-7",
		Serial:      "7",
		Metadata: map[string]string{
			CursorMetaLineage:  "lin-1",
			CursorMetaStateRef: liveStateRef(),
		},
	}
	if prior := PriorFromState(populatedSentinel); prior != nil {
		t.Fatalf("PriorFromState(populated sentinel) = %+v, want nil", prior)
	}

	// Guard against preserving a sentinel as an unchanged cursor.
	guard := cursorGuardForTest()
	guard.Stored = &emptySentinel
	update, decision, reason := ResolveCursorUpdate(sdk.Result{State: sdk.ResultUnchanged}, &CursorObservation{MatchedPrior: true}, guard)
	assertUnconfirmedSentinel(t, update)
	if decision != scopecursor.DecisionHeld || reason != "cursor_unconfirmed" {
		t.Fatalf("decision = %q reason = %q, want held/cursor_unconfirmed", decision, reason)
	}

	// Verify wire JSON of the sentinel carries only cursor_value.
	payload, err := scopecursor.MarshalResult(sdk.Result{State: sdk.ResultPartial}, update)
	if err != nil {
		t.Fatalf("MarshalResult() error = %v", err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(payload, &wire); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}
	if got := string(wire["cursor"]); got != `{"cursor_value":"terraform-state-unconfirmed"}` {
		t.Fatalf("wire cursor = %s, want exact sentinel JSON without hold/etag/serial/watermark_at/metadata", got)
	}
}

// TestCleanDegradedCleanLiveLibraryFlow proves clean(A) -> degraded(SourceWarnings) -> clean(A)
// clears the host cursor on the degraded generation so Claim 3 performs an
// unconditional read, emits A in full, and advances cleanly.
func TestCleanDegradedCleanLiveLibraryFlow(t *testing.T) {
	t.Parallel()

	applyHost := func(current *scopecursor.State, emitted *scopecursor.Update) *scopecursor.State {
		if emitted == nil || emitted.Hold {
			return current
		}
		next := &scopecursor.State{
			CursorValue: emitted.CursorValue,
			ETag:        emitted.ETag,
			Serial:      emitted.Serial,
			Metadata:    emitted.Metadata,
		}
		return next
	}

	reader := &fakeConditionalStateReader{body: cursorDoc("lin-1", "7"), etag: "etag-7"}
	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// Claim 1: clean A advances cursor.
	var obs1 CursorObservation
	res1, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, cursorLiveOpts(&obs1, nil))
	if err != nil {
		t.Fatalf("Claim 1 error = %v", err)
	}
	upd1, dec1, _ := ResolveCursorUpdate(res1, &obs1, CursorGuard{ConfigFingerprint: "fp", DigestVersion: CursorDigestVersion, Now: t0})
	if dec1 != scopecursor.DecisionAdvanced || upd1 == nil || upd1.ETag != "etag-7" {
		t.Fatalf("Claim 1 decision = %q update = %+v, want advanced with etag-7", dec1, upd1)
	}
	hostCursor := applyHost(nil, upd1)

	// Claim 2: degraded complete (SourceWarnings) commits warning facts and clears cursor to sentinel.
	reader.reads = nil
	var obs2 CursorObservation
	opts2 := cursorLiveOpts(&obs2, PriorFromState(*hostCursor))
	opts2.SourceWarnings = []SourceWarning{{WarningKind: "state_in_vcs", Reason: "committed", Source: "s3://bkt/env/terraform.tfstate"}}
	res2, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, opts2)
	if err != nil {
		t.Fatalf("Claim 2 error = %v", err)
	}
	upd2, _, _ := ResolveCursorUpdate(res2, &obs2, CursorGuard{ConfigFingerprint: "fp", DigestVersion: CursorDigestVersion, Now: t0.Add(time.Hour), Stored: hostCursor})
	assertUnconfirmedSentinel(t, upd2)
	hostCursor = applyHost(hostCursor, upd2)

	// Claim 3: clean A returns. Must NOT send If-None-Match or emit unchanged.
	reader.reads = nil
	var obs3 CursorObservation
	res3, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, cursorLiveOpts(&obs3, PriorFromState(*hostCursor)))
	if err != nil {
		t.Fatalf("Claim 3 error = %v", err)
	}
	if strings.Join(reader.reads, "|") != "" {
		t.Fatalf("Claim 3 reads = %v, want unconditional read (no If-None-Match)", reader.reads)
	}
	if res3.State != sdk.ResultComplete || len(res3.Facts) == 0 || obs3.MatchedPrior {
		t.Fatalf("Claim 3 result = %s facts = %d matched = %v, want full complete emit", res3.State, len(res3.Facts), obs3.MatchedPrior)
	}
	upd3, dec3, _ := ResolveCursorUpdate(res3, &obs3, CursorGuard{ConfigFingerprint: "fp", DigestVersion: CursorDigestVersion, Now: t0.Add(2 * time.Hour), Stored: hostCursor})
	if dec3 != scopecursor.DecisionAdvanced || upd3 == nil || upd3.Hold || upd3.ETag != "etag-7" || upd3.Serial != "7" {
		t.Fatalf("Claim 3 decision = %q update = %+v, want clean advance to etag-7/serial 7", dec3, upd3)
	}
}
