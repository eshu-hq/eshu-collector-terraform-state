// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	"github.com/eshu-hq/eshu-collector-terraform-state/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// conditionalStubReader is a live SourceReader that honors If-None-Match the
// way the HTTP readers do.
type conditionalStubReader struct {
	body      []byte
	etag      string
	missing   bool
	transient bool
	rejectIf  bool
	reads     []string
}

func (stub *conditionalStubReader) GetObject(context.Context, string, string, string) (collector.StateObject, error) {
	stub.reads = append(stub.reads, "")
	if stub.transient {
		return collector.StateObject{}, collector.ErrStateTransient
	}
	if stub.missing {
		return collector.StateObject{}, collector.ErrStateMissing
	}
	return collector.StateObject{Body: stub.body, ETag: stub.etag}, nil
}

func (stub *conditionalStubReader) GetObjectIfNoneMatch(_ context.Context, _, _, _, etag string) (collector.StateObject, error) {
	stub.reads = append(stub.reads, etag)
	if stub.transient {
		return collector.StateObject{}, collector.ErrStateTransient
	}
	if stub.missing {
		return collector.StateObject{}, collector.ErrStateMissing
	}
	if stub.rejectIf {
		return collector.StateObject{}, collector.ErrStateConditionFailed
	}
	if etag == stub.etag {
		return collector.StateObject{ETag: etag, NotModified: true}, nil
	}
	return collector.StateObject{Body: stub.body, ETag: stub.etag}, nil
}

func (stub *conditionalStubReader) ListKeys(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

func liveCursorConfig() map[string]any {
	return map[string]any{
		"discovery": map[string]any{"backend_filters": []any{
			map[string]any{"backend_kind": "s3", "bucket": "tf-state", "key": "env/terraform.tfstate", "region": "us-east-1"},
		}},
	}
}

func withLiveReader(t *testing.T, stub *conditionalStubReader) {
	t.Helper()
	previous := liveReaderFactory
	liveReaderFactory = func() (collector.SourceReader, error) { return stub, nil }
	t.Cleanup(func() { liveReaderFactory = previous })
}

// TestLiveClaimAdvancesETagThenUnchangedOn304 proves the live path end to end:
// the first claim stores the ETag; the second sends it as If-None-Match, gets
// the 304, and returns unchanged with zero facts and no body parsed.
func TestLiveClaimAdvancesETagThenUnchangedOn304(t *testing.T) {
	stub := &conditionalStubReader{body: []byte(`{"serial":4,"lineage":"lin-live","resources":[]}`), etag: "etag-live-4"}
	withLiveReader(t, stub)

	first := runCursorClaim(t, liveCursorConfig(), cursorT0)
	if first.Result.State != sdk.ResultComplete || first.Cursor == nil || first.Cursor.ETag != "etag-live-4" || first.Cursor.Serial != "4" {
		t.Fatalf("first = %s cursor = %+v, want complete with etag-live-4 / serial 4", first.Result.State, first.Cursor)
	}
	stub.body = []byte("not json: a 304 must never parse the body")
	second := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), first.Cursor), cursorT0.Add(time.Hour))
	if second.Result.State != sdk.ResultUnchanged || len(second.Result.Facts) != 0 {
		t.Fatalf("second = %s facts = %d, want unchanged", second.Result.State, len(second.Result.Facts))
	}
	if got := strings.Join(stub.reads, "|"); got != "|etag-live-4" {
		t.Fatalf("reads = %q, want an unconditional then a conditional read", got)
	}
	if second.Cursor == nil || second.Cursor.Metadata[scopecursor.MetaFullAt] != cursorT0.Format(time.RFC3339) {
		t.Fatalf("cursor = %+v, want the original full_at preserved", second.Cursor)
	}
}

// TestLiveClaimETagChangeAnd412FallBackToFullEmit proves a changed object and
// a rejected condition both emit in full.
func TestLiveClaimETagChangeAnd412FallBackToFullEmit(t *testing.T) {
	stub := &conditionalStubReader{body: []byte(`{"serial":4,"lineage":"lin-live","resources":[]}`), etag: "etag-live-4"}
	withLiveReader(t, stub)
	first := runCursorClaim(t, liveCursorConfig(), cursorT0)

	t.Run("etag changed", func(t *testing.T) {
		stub.body = []byte(`{"serial":5,"lineage":"lin-live","resources":[]}`)
		stub.etag = "etag-live-5"
		out := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), first.Cursor), cursorT0.Add(time.Hour))
		if out.Result.State != sdk.ResultComplete || len(out.Result.Facts) == 0 || out.Cursor == nil || out.Cursor.ETag != "etag-live-5" || out.Cursor.Serial != "5" {
			t.Fatalf("out = %s cursor = %+v, want a full emit advancing to etag-live-5 / serial 5", out.Result.State, out.Cursor)
		}
	})
	t.Run("412 rejects the condition", func(t *testing.T) {
		stub.body = []byte(`{"serial":4,"lineage":"lin-live","resources":[]}`)
		stub.etag = "etag-live-4"
		stub.rejectIf = true
		stub.reads = nil
		out := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), first.Cursor), cursorT0.Add(time.Hour))
		if out.Result.State != sdk.ResultComplete || len(out.Result.Facts) == 0 {
			t.Fatalf("out = %s facts = %d, want a full emit after a 412", out.Result.State, len(out.Result.Facts))
		}
		if got := strings.Join(stub.reads, "|"); got != "etag-live-4|" {
			t.Fatalf("reads = %q, want a conditional read then a full retry", got)
		}
	})
}

// TestLiveRetryableEmitsNoCursor proves a transient conditional read is a
// retryable result with no cursor object.
func TestLiveRetryableEmitsNoCursor(t *testing.T) {
	stub := &conditionalStubReader{body: []byte(`{"serial":4,"lineage":"lin-live","resources":[]}`), etag: "etag-live-4"}
	withLiveReader(t, stub)
	first := runCursorClaim(t, liveCursorConfig(), cursorT0)

	stub.transient = true
	out := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), first.Cursor), cursorT0.Add(time.Hour))
	if out.Result.State != sdk.ResultRetryable {
		t.Fatalf("result = %s, want retryable", out.Result.State)
	}
	if out.HasCursor {
		t.Fatalf("cursor = %+v, want no cursor object on a retryable result", out.Cursor)
	}
}

func assertUnconfirmedSentinel(t *testing.T, update *scopecursor.Update) {
	t.Helper()
	if update == nil {
		t.Fatal("cursor = nil, want unconfirmed sentinel")
	}
	if update.Hold {
		t.Fatalf("cursor = %+v, want hold=false so host clears prior validators", update)
	}
	if update.CursorValue != collector.CursorUnconfirmedValue {
		t.Fatalf("cursor_value = %q, want %q", update.CursorValue, collector.CursorUnconfirmedValue)
	}
	if update.ETag != "" || update.Serial != "" || update.WatermarkAt != "" || len(update.Metadata) != 0 {
		t.Fatalf("cursor = %+v, want empty etag, serial, watermark_at, and metadata", update)
	}
	if err := scopecursor.ValidateUpdate(update); err != nil {
		t.Fatalf("ValidateUpdate(unconfirmed sentinel) error = %v", err)
	}
}

// applyHostCursorUpdate models core Eshu's collector_scope_cursors persistence:
// hold=true (or omitted cursor) leaves the stored cursor pinned to the prior
// row, whereas hold=false overwrites cursor_value, etag, serial, and metadata.
func applyHostCursorUpdate(current, emitted *scopecursor.Update) *scopecursor.Update {
	if emitted == nil || emitted.Hold {
		return current
	}
	return emitted
}

// TestLiveCleanPartialCleanDoesNotStrandOnStaleCursor is the regression test
// for the arbiter-eshu stale-cursor sentinel ruling:
// clean(A) -> partial(B) -> clean(A) must NOT send If-None-Match or emit
// ResultUnchanged on Claim 3, must commit A in full, and must advance cleanly.
func TestLiveCleanPartialCleanDoesNotStrandOnStaleCursor(t *testing.T) {
	cleanBody := []byte(`{"version":4,"serial":4,"lineage":"lin-live","resources":[{"mode":"managed","type":"aws_s3_bucket","name":"one","instances":[{}]}]}`)
	cases := []struct {
		name      string
		degrade   func(stub *conditionalStubReader)
		restore   func(stub *conditionalStubReader)
		wantReads string
	}{
		{
			name: "missing_state_between_clean_claims",
			degrade: func(stub *conditionalStubReader) {
				stub.missing = true
			},
			restore: func(stub *conditionalStubReader) {
				stub.missing = false
			},
			wantReads: "",
		},
		{
			name: "missing_lineage_between_clean_claims",
			degrade: func(stub *conditionalStubReader) {
				stub.body = []byte(`{"version":4,"serial":5,"resources":[]}`)
				stub.etag = "etag-bad-5"
			},
			restore: func(stub *conditionalStubReader) {
				stub.body = cleanBody
				stub.etag = "etag-live-4"
			},
			wantReads: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &conditionalStubReader{body: cleanBody, etag: "etag-live-4"}
			withLiveReader(t, stub)

			// Claim 1: clean A commits in full and advances cursor with etag/serial.
			first := runCursorClaim(t, liveCursorConfig(), cursorT0)
			if first.Result.State != sdk.ResultComplete || len(first.Result.Facts) == 0 {
				t.Fatalf("claim 1 = %s facts = %d, want full complete emit", first.Result.State, len(first.Result.Facts))
			}
			if first.Cursor == nil || first.Cursor.Hold || first.Cursor.ETag != "etag-live-4" || first.Cursor.Serial != "4" {
				t.Fatalf("claim 1 cursor = %+v, want clean advance with etag-live-4/serial 4", first.Cursor)
			}
			hostCursor := applyHostCursorUpdate(nil, first.Cursor)

			// Claim 2: partial B commits degraded generation and emits unconfirmed sentinel.
			tc.degrade(stub)
			second := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), hostCursor), cursorT0.Add(time.Hour))
			if second.Result.State != sdk.ResultPartial {
				t.Fatalf("claim 2 = %s, want partial", second.Result.State)
			}
			assertUnconfirmedSentinel(t, second.Cursor)
			assertDecisions(t, second.Stderr, "held:partial")
			hostCursor = applyHostCursorUpdate(hostCursor, second.Cursor)

			// Claim 3: clean A returns. Even with a matching static previousDigest,
			// the stored sentinel must force an unconditional read and full commit.
			tc.restore(stub)
			stub.reads = nil
			claim3Cfg := cursorConfig(t, liveCursorConfig(), hostCursor)
			claim3Cfg["freshness"] = map[string]any{"previousDigest": "lineage=lin-live serial=4"}
			t2 := cursorT0.Add(2 * time.Hour)
			third := runCursorClaim(t, claim3Cfg, t2)
			if got := strings.Join(stub.reads, "|"); got != tc.wantReads {
				t.Fatalf("claim 3 reads = %q, want %q (must not send If-None-Match)", got, tc.wantReads)
			}
			if third.Result.State != sdk.ResultComplete || len(third.Result.Facts) == 0 {
				t.Fatalf("claim 3 = %s facts = %d, want full complete emit (must not emit unchanged)", third.Result.State, len(third.Result.Facts))
			}
			if third.Cursor == nil || third.Cursor.Hold || third.Cursor.ETag != "etag-live-4" || third.Cursor.Serial != "4" {
				t.Fatalf("claim 3 cursor = %+v, want clean advance to etag-live-4/serial 4", third.Cursor)
			}
			if third.Cursor.Metadata[scopecursor.MetaFullAt] != t2.Format(time.RFC3339) {
				t.Fatalf("claim 3 full_at = %q, want %q", third.Cursor.Metadata[scopecursor.MetaFullAt], t2.Format(time.RFC3339))
			}
			assertDecisions(t, third.Stderr, "backstop_forced:cursor_unconfirmed", "advanced")
		})
	}
}

// TestLiveStoredSentinelNeverShortcutsWhenClaim3AlsoDegraded proves that when
// a stored unconfirmed sentinel is followed by another degraded/partial claim,
// Claim 3 still performs an unconditional fetch, never emits ResultUnchanged,
// and keeps the unconfirmed sentinel until a clean scan succeeds.
func TestLiveStoredSentinelNeverShortcutsWhenClaim3AlsoDegraded(t *testing.T) {
	cleanBody := []byte(`{"version":4,"serial":4,"lineage":"lin-live","resources":[]}`)
	stub := &conditionalStubReader{body: cleanBody, etag: "etag-live-4"}
	withLiveReader(t, stub)

	// Claim 1: clean A.
	first := runCursorClaim(t, liveCursorConfig(), cursorT0)
	hostCursor := applyHostCursorUpdate(nil, first.Cursor)

	// Claim 2: partial B -> emits unconfirmed sentinel.
	stub.missing = true
	second := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), hostCursor), cursorT0.Add(time.Hour))
	assertUnconfirmedSentinel(t, second.Cursor)
	hostCursor = applyHostCursorUpdate(hostCursor, second.Cursor)

	// Claim 3: still partial B2 -> must not send If-None-Match or emit unchanged.
	stub.reads = nil
	third := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), hostCursor), cursorT0.Add(2*time.Hour))
	if got := strings.Join(stub.reads, "|"); got != "" {
		t.Fatalf("claim 3 reads = %q, want unconditional read", got)
	}
	if third.Result.State != sdk.ResultPartial {
		t.Fatalf("claim 3 = %s, want partial (never unchanged)", third.Result.State)
	}
	assertUnconfirmedSentinel(t, third.Cursor)
	assertDecisions(t, third.Stderr, "backstop_forced:cursor_unconfirmed", "held:partial")
	hostCursor = applyHostCursorUpdate(hostCursor, third.Cursor)

	// Claim 4: clean A returns after consecutive partials -> unconditional read and clean advance.
	stub.missing = false
	stub.reads = nil
	fourth := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), hostCursor), cursorT0.Add(3*time.Hour))
	if got := strings.Join(stub.reads, "|"); got != "" {
		t.Fatalf("claim 4 reads = %q, want unconditional read", got)
	}
	if fourth.Result.State != sdk.ResultComplete || len(fourth.Result.Facts) == 0 {
		t.Fatalf("claim 4 = %s facts = %d, want full complete emit", fourth.Result.State, len(fourth.Result.Facts))
	}
	if fourth.Cursor == nil || fourth.Cursor.Hold || fourth.Cursor.ETag != "etag-live-4" || fourth.Cursor.Serial != "4" {
		t.Fatalf("claim 4 cursor = %+v, want clean advance to etag-live-4/serial 4", fourth.Cursor)
	}
	assertDecisions(t, fourth.Stderr, "backstop_forced:cursor_unconfirmed", "advanced")

	// Defense-in-depth: even if a stored sentinel somehow still carried etag/serial/metadata,
	// it must still never trigger a conditional GET or ResultUnchanged.
	syntheticSentinel := &scopecursor.Update{
		CursorValue: collector.CursorUnconfirmedValue,
		ETag:        "etag-live-4",
		Serial:      "4",
		Metadata:    first.Cursor.Metadata,
	}
	stub.reads = nil
	fifth := runCursorClaim(t, cursorConfig(t, liveCursorConfig(), syntheticSentinel), cursorT0.Add(4*time.Hour))
	if got := strings.Join(stub.reads, "|"); got != "" {
		t.Fatalf("claim 5 (synthetic sentinel) reads = %q, want unconditional read", got)
	}
	if fifth.Result.State != sdk.ResultComplete || len(fifth.Result.Facts) == 0 {
		t.Fatalf("claim 5 = %s facts = %d, want full complete emit", fifth.Result.State, len(fifth.Result.Facts))
	}
	assertDecisions(t, fifth.Stderr, "backstop_forced:cursor_unconfirmed", "advanced")
}
