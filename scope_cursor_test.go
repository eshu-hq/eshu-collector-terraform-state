// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-collector-terraform-state/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

const cursorStateDoc = `{"version":4,"serial":%SERIAL%,"lineage":"%LINEAGE%","resources":[{"mode":"managed","type":"aws_s3_bucket","name":"one","instances":[{}]}]}`

func cursorDoc(lineage string, serial string) []byte {
	doc := strings.NewReplacer("%SERIAL%", serial, "%LINEAGE%", lineage).Replace(cursorStateDoc)
	return []byte(doc)
}

func cursorBaseOpts(obs *CursorObservation, prior *PriorCursor, etag string) CollectOptions {
	return CollectOptions{
		ObservedAt:  testObservedAt(),
		SourceURI:   "s3://bkt/env/terraform.tfstate",
		BackendKind: BackendS3,
		Locator:     "s3://bkt/env/terraform.tfstate",
		ETag:        etag,
		Prior:       prior,
		CursorObs:   obs,
	}
}

// priorFrom turns an observation into the stored cursor a later claim sees.
func priorFrom(obs CursorObservation) *PriorCursor {
	return &PriorCursor{Lineage: obs.Lineage, Serial: obs.Serial, ETag: obs.ETag, StateRef: obs.StateRef}
}

// TestCollectFirstClaimObservesCursorTokens proves a claim with no prior
// cursor emits facts and records the lineage, serial, ETag, and state ref the
// caller turns into a cursor.
func TestCollectFirstClaimObservesCursorTokens(t *testing.T) {
	t.Parallel()

	var obs CursorObservation
	result, err := Collect(testClaim(), bytes.NewReader(cursorDoc("lin-1", "7")), cursorBaseOpts(&obs, nil, "etag-7"))
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
		t.Fatalf("result = %s with %d facts, want a complete full emit", result.State, len(result.Facts))
	}
	if !obs.Observed || obs.Lineage != "lin-1" || obs.Serial != "7" || obs.ETag != "etag-7" || obs.MatchedPrior {
		t.Fatalf("observation = %+v, want observed lin-1/7/etag-7 and no prior match", obs)
	}
	if want := StateRefHash(StateKey{BackendKind: BackendS3, Locator: "s3://bkt/env/terraform.tfstate"}); obs.StateRef != want {
		t.Fatalf("StateRef = %q, want %q", obs.StateRef, want)
	}
}

// TestCollectPriorMatchIsUnchangedWithZeroFacts proves a matching
// (lineage, serial, ETag, state ref) returns ResultUnchanged: zero facts and
// a single progress status, accepted by the SDK validator.
func TestCollectPriorMatchIsUnchangedWithZeroFacts(t *testing.T) {
	t.Parallel()

	var first CursorObservation
	if _, err := Collect(testClaim(), bytes.NewReader(cursorDoc("lin-1", "7")), cursorBaseOpts(&first, nil, "etag-7")); err != nil {
		t.Fatalf("Collect(first) error = %v", err)
	}
	var second CursorObservation
	result, err := Collect(testClaim(), bytes.NewReader(cursorDoc("lin-1", "7")), cursorBaseOpts(&second, priorFrom(first), "etag-7"))
	if err != nil {
		t.Fatalf("Collect(second) error = %v", err)
	}
	if result.State != sdk.ResultUnchanged || len(result.Facts) != 0 {
		t.Fatalf("result = %s with %d facts, want unchanged with 0 facts", result.State, len(result.Facts))
	}
	if len(result.Statuses) != 1 || result.Statuses[0].Class != sdk.StatusProgress || result.Statuses[0].FactCount != 0 {
		t.Fatalf("statuses = %+v, want one progress status with FactCount 0", result.Statuses)
	}
	if !second.MatchedPrior {
		t.Fatal("MatchedPrior = false, want true")
	}
	assertHostAccepts(t, result)
}

// TestCollectPriorMismatchForcesFullEmit proves any difference in lineage,
// serial, ETag, or state ref forces a full emit.
func TestCollectPriorMismatchForcesFullEmit(t *testing.T) {
	t.Parallel()

	var first CursorObservation
	if _, err := Collect(testClaim(), bytes.NewReader(cursorDoc("lin-1", "7")), cursorBaseOpts(&first, nil, "etag-7")); err != nil {
		t.Fatalf("Collect(first) error = %v", err)
	}
	cases := []struct {
		name   string
		doc    []byte
		etag   string
		mutate func(*PriorCursor)
	}{
		{"lineage changed", cursorDoc("lin-2", "7"), "etag-7", nil},
		{"serial changed", cursorDoc("lin-1", "8"), "etag-7", nil},
		{"etag changed", cursorDoc("lin-1", "7"), "etag-8", nil},
		{"etag appeared", cursorDoc("lin-1", "7"), "etag-7", func(p *PriorCursor) { p.ETag = "" }},
		{"etag vanished", cursorDoc("lin-1", "7"), "", nil},
		{"state ref changed", cursorDoc("lin-1", "7"), "etag-7", func(p *PriorCursor) { p.StateRef = "other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prior := priorFrom(first)
			if tc.mutate != nil {
				tc.mutate(prior)
			}
			result, err := Collect(testClaim(), bytes.NewReader(tc.doc), cursorBaseOpts(&CursorObservation{}, prior, tc.etag))
			if err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
				t.Fatalf("result = %s with %d facts, want a full complete emit", result.State, len(result.Facts))
			}
		})
	}
}

// TestCollectSourceWarningsBypassCursorUnchanged proves discovery warnings
// are never swallowed by a matching cursor.
func TestCollectSourceWarningsBypassCursorUnchanged(t *testing.T) {
	t.Parallel()

	var first CursorObservation
	if _, err := Collect(testClaim(), bytes.NewReader(cursorDoc("lin-1", "7")), cursorBaseOpts(&first, nil, "etag-7")); err != nil {
		t.Fatalf("Collect(first) error = %v", err)
	}
	opts := cursorBaseOpts(&CursorObservation{}, priorFrom(first), "etag-7")
	opts.SourceWarnings = []SourceWarning{{WarningKind: "state_in_vcs", Reason: "committed", Source: "s3://bkt/env/terraform.tfstate"}}
	result, err := Collect(testClaim(), bytes.NewReader(cursorDoc("lin-1", "7")), opts)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("result = %s, want complete so the warning fact is emitted", result.State)
	}
}

func cursorGuardForTest() CursorGuard {
	return CursorGuard{
		ConfigFingerprint: "cfg-fp",
		DigestVersion:     CursorDigestVersion,
		Now:               time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
	}
}

func completeResult(facts ...sdk.Fact) sdk.Result {
	return sdk.Result{State: sdk.ResultComplete, Facts: facts, Statuses: []sdk.Status{{Class: sdk.StatusComplete}}}
}

// TestResolveCursorUpdateAdvancesOnCleanComplete proves a full clean emit
// advances the cursor with etag, serial, cursor_value, and guard metadata,
// and that no value carries a URL, hostname, or locator.
func TestResolveCursorUpdateAdvancesOnCleanComplete(t *testing.T) {
	t.Parallel()

	obs := &CursorObservation{Observed: true, Lineage: "lin-1", Serial: "7", ETag: "etag-7", StateRef: "ref-1"}
	update, decision, _ := ResolveCursorUpdate(completeResult(), obs, cursorGuardForTest())
	if decision != scopecursor.DecisionAdvanced || update == nil {
		t.Fatalf("decision = %q update = %v, want advanced", decision, update)
	}
	if update.ETag != "etag-7" || update.Serial != "7" || update.CursorValue == "" || update.Hold {
		t.Fatalf("update = %+v, want etag/serial/cursor_value and no hold", update)
	}
	meta := update.Metadata
	if meta[scopecursor.MetaConfigFingerprint] != "cfg-fp" || meta[scopecursor.MetaDigestVersion] != CursorDigestVersion ||
		meta[scopecursor.MetaFullAt] != "2026-12-27T12:00:00Z" || meta[CursorMetaLineage] != "lin-1" || meta[CursorMetaStateRef] != "ref-1" {
		t.Fatalf("metadata = %v, want guards, full_at, lineage, state_ref", meta)
	}
	for key, value := range meta {
		if strings.Contains(value, "://") {
			t.Fatalf("metadata[%s] = %q looks like a URL", key, value)
		}
	}
	if err := scopecursor.ValidateUpdate(update); err != nil {
		t.Fatalf("ValidateUpdate() error = %v", err)
	}
}

// TestResolveCursorUpdateHoldsOnDegradedOrPartial proves partial results and
// complete results carrying warnings hold the cursor instead of advancing it.
func TestResolveCursorUpdateHoldsOnDegradedOrPartial(t *testing.T) {
	t.Parallel()

	obs := &CursorObservation{Observed: true, Lineage: "l", Serial: "1", StateRef: "r"}
	warning := sdk.Fact{Kind: FactKindStateWarning}
	cases := map[string]sdk.Result{
		"partial":               {State: sdk.ResultPartial, Statuses: []sdk.Status{{Class: sdk.StatusWarning, Partial: true}}},
		"complete with warning": completeResult(warning),
		"warning status":        {State: sdk.ResultComplete, Statuses: []sdk.Status{{Class: sdk.StatusComplete, WarningCount: 1}}},
	}
	for name, result := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			update, decision, _ := ResolveCursorUpdate(result, obs, cursorGuardForTest())
			if update == nil || !update.Hold || decision != scopecursor.DecisionHeld {
				t.Fatalf("update = %+v decision = %q, want an explicit hold", update, decision)
			}
		})
	}
	t.Run("nothing observed", func(t *testing.T) {
		t.Parallel()
		update, decision, _ := ResolveCursorUpdate(completeResult(), &CursorObservation{}, cursorGuardForTest())
		if update == nil || !update.Hold || decision != scopecursor.DecisionHeld {
			t.Fatalf("update = %+v decision = %q, want hold when no state was observed", update, decision)
		}
	})
}

// TestResolveCursorUpdateNeverCursorsRetryableOrTerminal proves failure
// outcomes never carry a cursor.
func TestResolveCursorUpdateNeverCursorsRetryableOrTerminal(t *testing.T) {
	t.Parallel()

	obs := &CursorObservation{Observed: true, Lineage: "l", Serial: "1", StateRef: "r", MatchedPrior: true}
	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal} {
		update, decision, _ := ResolveCursorUpdate(sdk.Result{State: state}, obs, cursorGuardForTest())
		if update != nil || decision != "" {
			t.Fatalf("%s: update = %+v decision = %q, want none", state, update, decision)
		}
	}
}

// TestResolveCursorUpdateUnchangedPreservesStoredFullAt proves an unchanged
// claim re-emits the stored cursor with its original full_at, so the 24h
// backstop clock is never refreshed by a freshness check.
func TestResolveCursorUpdateUnchangedPreservesStoredFullAt(t *testing.T) {
	t.Parallel()

	stored := scopecursor.State{
		CursorValue: "cv",
		ETag:        "etag-7",
		Serial:      "7",
		Metadata: map[string]string{
			scopecursor.MetaConfigFingerprint: "cfg-fp",
			scopecursor.MetaDigestVersion:     CursorDigestVersion,
			scopecursor.MetaFullAt:            "2026-12-26T13:00:00Z",
			CursorMetaLineage:                 "lin-1",
			CursorMetaStateRef:                "ref-1",
		},
	}
	guard := cursorGuardForTest()
	guard.Stored = &stored
	obs := &CursorObservation{MatchedPrior: true}
	update, decision, _ := ResolveCursorUpdate(sdk.Result{State: sdk.ResultUnchanged}, obs, guard)
	if decision != scopecursor.DecisionUnchanged || update == nil {
		t.Fatalf("decision = %q update = %v, want unchanged with a preserved cursor", decision, update)
	}
	if update.Metadata[scopecursor.MetaFullAt] != "2026-12-26T13:00:00Z" || update.CursorValue != "cv" || update.ETag != "etag-7" || update.Serial != "7" {
		t.Fatalf("update = %+v, want the stored fields and the original full_at", update)
	}
	update.Metadata["mutated"] = "x"
	if _, leaked := stored.Metadata["mutated"]; leaked {
		t.Fatal("preserved metadata aliases the stored map")
	}
	// A static-digest unchanged (no cursor match) carries no cursor.
	if update, decision, _ := ResolveCursorUpdate(sdk.Result{State: sdk.ResultUnchanged}, &CursorObservation{}, guard); update != nil || decision != "" {
		t.Fatalf("static unchanged: update = %+v decision = %q, want none", update, decision)
	}
}

// TestResolveCursorUpdateBoundsOversizedTokens proves an oversized lineage or
// ETag never turns a successful collection into a failed run.
func TestResolveCursorUpdateBoundsOversizedTokens(t *testing.T) {
	t.Parallel()

	longLineage := LineageToken(strings.Repeat("l", 400))
	if !strings.HasPrefix(longLineage, "sha256:") || len(longLineage) > scopecursor.MaxMetadataValBytes {
		t.Fatalf("LineageToken(long) = %q, want a bounded hash token", longLineage)
	}
	if LineageToken("lin-1") != "lin-1" || LineageToken(strings.Repeat("l", 400)) != longLineage {
		t.Fatal("LineageToken must be identity for short values and deterministic for long ones")
	}
	if got := CursorETag(strings.Repeat("e", 600)); got != "" {
		t.Fatalf("CursorETag(600B) = %q, want empty", got)
	}
	if got := CursorETag("a\nb"); got != "" {
		t.Fatalf("CursorETag(newline) = %q, want empty", got)
	}
	obs := &CursorObservation{Observed: true, Lineage: longLineage, Serial: "1", ETag: "", StateRef: "r"}
	update, decision, _ := ResolveCursorUpdate(completeResult(), obs, cursorGuardForTest())
	if decision != scopecursor.DecisionAdvanced || update == nil {
		t.Fatalf("decision = %q update = %+v, want advanced with a hashed lineage", decision, update)
	}

	// A token that still fails wire validation degrades to a hold.
	bad := &CursorObservation{Observed: true, Lineage: "l", Serial: strings.Repeat("9", 300), StateRef: "r"}
	update, decision, reason := ResolveCursorUpdate(completeResult(), bad, cursorGuardForTest())
	if update == nil || !update.Hold || decision != scopecursor.DecisionHeld || reason != "cursor_invalid" {
		t.Fatalf("update = %+v decision = %q reason = %q, want a cursor_invalid hold", update, decision, reason)
	}
}

func TestPriorFromStateRequiresLineageSerialAndStateRef(t *testing.T) {
	t.Parallel()

	full := scopecursor.State{Serial: "3", ETag: "e", Metadata: map[string]string{CursorMetaLineage: "l", CursorMetaStateRef: "r"}}
	if prior := PriorFromState(full); prior == nil || prior.Lineage != "l" || prior.Serial != "3" || prior.ETag != "e" || prior.StateRef != "r" {
		t.Fatalf("PriorFromState(full) = %+v", prior)
	}
	for name, state := range map[string]scopecursor.State{
		"no lineage":   {Serial: "3", Metadata: map[string]string{CursorMetaStateRef: "r"}},
		"no serial":    {Metadata: map[string]string{CursorMetaLineage: "l", CursorMetaStateRef: "r"}},
		"no state ref": {Serial: "3", Metadata: map[string]string{CursorMetaLineage: "l"}},
	} {
		if PriorFromState(state) != nil {
			t.Fatalf("PriorFromState(%s) != nil, want nil", name)
		}
	}
}

// fakeConditionalStateReader is a StateReader that honors the stored ETag the
// way the HTTP readers do and records what it was asked.
type fakeConditionalStateReader struct {
	body        []byte
	etag        string
	conditionOf error
	transient   bool
	reads       []string
}

func (reader *fakeConditionalStateReader) ListCandidates(context.Context, DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	return nil, nil
}

func (reader *fakeConditionalStateReader) ReadState(_ context.Context, candidate DiscoveryCandidate) (StateObject, error) {
	reader.reads = append(reader.reads, candidate.IfNoneMatch)
	if reader.transient {
		return StateObject{}, ErrStateTransient
	}
	if candidate.IfNoneMatch != "" {
		if reader.conditionOf != nil {
			return StateObject{}, reader.conditionOf
		}
		if candidate.IfNoneMatch == reader.etag {
			return StateObject{ETag: reader.etag, NotModified: true}, nil
		}
	}
	return StateObject{Body: reader.body, ETag: reader.etag}, nil
}

func cursorLiveConfig() LiveConfig {
	return LiveConfig{Seeds: []DiscoverySeed{{Kind: BackendS3, Bucket: "bkt", Key: "env/terraform.tfstate", Region: "us-east-1"}}}
}

func cursorLiveOpts(obs *CursorObservation, prior *PriorCursor) CollectOptions {
	return CollectOptions{ObservedAt: testObservedAt(), Prior: prior, CursorObs: obs}
}

func liveStateRef() string {
	return StateRefHash(StateKey{BackendKind: BackendS3, Locator: "s3://bkt/env/terraform.tfstate"})
}

// TestCollectLiveStateHTTP304IsUnchangedWithoutParsing proves a stored ETag
// that still matches sends If-None-Match, returns ResultUnchanged on the 304
// without parsing any body, and records the prior match.
func TestCollectLiveStateHTTP304IsUnchangedWithoutParsing(t *testing.T) {
	t.Parallel()

	reader := &fakeConditionalStateReader{body: []byte("not json: must never be parsed"), etag: "etag-7"}
	prior := &PriorCursor{Lineage: "lin-1", Serial: "7", ETag: "etag-7", StateRef: liveStateRef()}
	var obs CursorObservation
	result, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, cursorLiveOpts(&obs, prior))
	if err != nil {
		t.Fatalf("CollectLiveState() error = %v", err)
	}
	if result.State != sdk.ResultUnchanged || len(result.Facts) != 0 || !obs.MatchedPrior {
		t.Fatalf("result = %s facts = %d matched = %v, want unchanged/0/true", result.State, len(result.Facts), obs.MatchedPrior)
	}
	if strings.Join(reader.reads, "|") != "etag-7" {
		t.Fatalf("reads = %v, want exactly one conditional read", reader.reads)
	}
	if result.Generation.FreshnessHint != "lineage=lin-1 serial=7" {
		t.Fatalf("FreshnessHint = %q, want the stored identity", result.Generation.FreshnessHint)
	}
	assertHostAccepts(t, result)
}

// TestCollectLiveStateSendsNoConditionWhenCursorCannotProveIdentity proves a
// prior without an ETag, or bound to a different state ref, reads in full.
func TestCollectLiveStateSendsNoConditionWhenCursorCannotProveIdentity(t *testing.T) {
	t.Parallel()

	doc := cursorDoc("lin-1", "7")
	cases := map[string]*PriorCursor{
		"no etag":     {Lineage: "lin-1", Serial: "7", StateRef: liveStateRef()},
		"other state": {Lineage: "lin-1", Serial: "7", ETag: "etag-7", StateRef: "different-object"},
		"no prior":    nil,
		"unsafe etag": {Lineage: "lin-1", Serial: "7", ETag: `a"b`, StateRef: liveStateRef()},
	}
	for name, prior := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reader := &fakeConditionalStateReader{body: doc, etag: "etag-7"}
			result, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, cursorLiveOpts(&CursorObservation{}, prior))
			if err != nil {
				t.Fatalf("CollectLiveState() error = %v", err)
			}
			if strings.Join(reader.reads, "|") != "" {
				t.Fatalf("reads = %v, want one unconditional read", reader.reads)
			}
			if name == "other state" && result.State != sdk.ResultComplete {
				t.Fatalf("result = %s, want a full emit for a different state ref", result.State)
			}
		})
	}
}

// TestCollectLiveStateConditionFailureFallsBackToFullRead proves 412/410 on a
// conditional read retries once without the condition and emits in full.
func TestCollectLiveStateConditionFailureFallsBackToFullRead(t *testing.T) {
	t.Parallel()

	reader := &fakeConditionalStateReader{body: cursorDoc("lin-1", "7"), etag: "etag-7", conditionOf: ErrStateConditionFailed}
	prior := &PriorCursor{Lineage: "lin-1", Serial: "7", ETag: "etag-7", StateRef: liveStateRef()}
	var obs CursorObservation
	result, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, cursorLiveOpts(&obs, prior))
	if err != nil {
		t.Fatalf("CollectLiveState() error = %v", err)
	}
	if strings.Join(reader.reads, "|") != "etag-7|" {
		t.Fatalf("reads = %v, want a conditional read then an unconditional retry", reader.reads)
	}
	// The retried body is identical to the stored cursor, yet the claim must
	// still emit in full: the validator was rejected, so it proves nothing.
	if result.State != sdk.ResultComplete || len(result.Facts) == 0 || obs.MatchedPrior {
		t.Fatalf("result = %s facts = %d matched = %v, want a full complete emit", result.State, len(result.Facts), obs.MatchedPrior)
	}
	if !obs.Observed {
		t.Fatal("observation.Observed = false, want the body parsed after the fallback")
	}
}

// TestCollectLiveStateTransientConditionalReadIsRetryable proves a transient
// failure on a conditional read stays retryable.
func TestCollectLiveStateTransientConditionalReadIsRetryable(t *testing.T) {
	t.Parallel()

	reader := &fakeConditionalStateReader{transient: true, etag: "etag-7"}
	prior := &PriorCursor{Lineage: "lin-1", Serial: "7", ETag: "etag-7", StateRef: liveStateRef()}
	result, err := CollectLiveState(context.Background(), liveTestClaim(), cursorLiveConfig(), reader, cursorLiveOpts(&CursorObservation{}, prior))
	if err != nil {
		t.Fatalf("CollectLiveState() error = %v", err)
	}
	if result.State != sdk.ResultRetryable {
		t.Fatalf("result = %s, want retryable", result.State)
	}
	update, decision, _ := ResolveCursorUpdate(result, &CursorObservation{}, cursorGuardForTest())
	if update != nil || decision != "" {
		t.Fatalf("retryable: update = %+v decision = %q, want no cursor", update, decision)
	}
}

// brokenNotModifiedReader returns NotModified even for unconditional reads.
type brokenNotModifiedReader struct{ fakeConditionalStateReader }

func (reader *brokenNotModifiedReader) ReadState(context.Context, DiscoveryCandidate) (StateObject, error) {
	return StateObject{NotModified: true}, nil
}

// TestReadLiveStateRejectsNotModifiedWithoutCondition proves a reader that
// answers not-modified to an unconditional read fails closed.
func TestReadLiveStateRejectsNotModifiedWithoutCondition(t *testing.T) {
	t.Parallel()

	_, _, err := readLiveState(context.Background(), &brokenNotModifiedReader{}, DiscoveryCandidate{}, "")
	if err == nil || errors.Is(err, ErrStateConditionFailed) {
		t.Fatalf("readLiveState() error = %v, want a not-modified-without-condition error", err)
	}
}

func TestConditionalETagHeaderQuotesAndRejectsUnsafeValues(t *testing.T) {
	t.Parallel()

	if got := ConditionalETagHeader("abc"); got != `"abc"` {
		t.Fatalf("ConditionalETagHeader(abc) = %q", got)
	}
	for _, unsafe := range []string{"", `a"b`, "a\r\nb", "a\x00b"} {
		if got := ConditionalETagHeader(unsafe); got != "" {
			t.Fatalf("ConditionalETagHeader(%q) = %q, want empty", unsafe, got)
		}
	}
}
