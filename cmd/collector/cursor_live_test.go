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
	transient bool
	rejectIf  bool
	reads     []string
}

func (stub *conditionalStubReader) GetObject(context.Context, string, string, string) (collector.StateObject, error) {
	stub.reads = append(stub.reads, "")
	return collector.StateObject{Body: stub.body, ETag: stub.etag}, nil
}

func (stub *conditionalStubReader) GetObjectIfNoneMatch(_ context.Context, _, _, _, etag string) (collector.StateObject, error) {
	stub.reads = append(stub.reads, etag)
	if stub.transient {
		return collector.StateObject{}, collector.ErrStateTransient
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
