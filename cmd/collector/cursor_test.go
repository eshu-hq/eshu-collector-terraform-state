// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

var cursorT0 = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// cursorOutput is one decoded sdk-stdio claim output.
type cursorOutput struct {
	Result    sdk.Result
	Cursor    *scopecursor.Update
	HasCursor bool
	Stderr    string
}

func writeCursorState(t *testing.T, dir, name, lineage string, serial int) string {
	t.Helper()
	path := filepath.Join(dir, name)
	body := fmt.Sprintf(`{"version":4,"serial":%d,"lineage":%q,"resources":[{"mode":"managed","type":"aws_s3_bucket","name":"one","instances":[{}]}]}`, serial, lineage)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	return path
}

func fileConfig(path string) map[string]any {
	return map[string]any{"source": map[string]any{"input": path}}
}

// runCursorClaim runs one sdk-stdio claim with the given config at the given
// clock and decodes result, cursor object, and stderr.
func runCursorClaim(t *testing.T, config map[string]any, now time.Time) cursorOutput {
	t.Helper()
	request := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim: sdk.Claim{
			ComponentID:   collector.ComponentID,
			InstanceID:    "terraform-state-primary",
			CollectorKind: collector.CollectorKind,
			SourceSystem:  collector.SourceSystem,
			Scope:         sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"},
			SourceRunID:   "run-1",
			GenerationID:  "generation-1",
			WorkItemID:    "work-1",
			FencingToken:  "fence-1",
			Attempt:       1,
			Deadline:      cursorT0.Add(100 * time.Hour),
			ConfigHandle:  "component-config:terraform-state",
		},
		Config: config,
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := runAt([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, func() time.Time { return now }); err != nil {
		t.Fatalf("runAt() error = %v, stderr = %s", err, stderr.String())
	}
	out := cursorOutput{Stderr: stderr.String()}
	if err := json.Unmarshal(stdout.Bytes(), &out.Result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, stdout.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw result: %v", err)
	}
	if rawCursor, ok := raw["cursor"]; ok {
		out.HasCursor = true
		out.Cursor = &scopecursor.Update{}
		if err := json.Unmarshal(rawCursor, out.Cursor); err != nil {
			t.Fatalf("decode cursor: %v", err)
		}
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(out.Result); err != nil {
		t.Fatalf("SDK validation rejected the result: %v", err)
	}
	return out
}

// cursorConfig returns config plus the host cursor a previous claim emitted,
// round-tripped through JSON the way the host injects it.
func cursorConfig(t *testing.T, config map[string]any, update *scopecursor.Update) map[string]any {
	t.Helper()
	cursor := map[string]any{
		"cursor_value": update.CursorValue,
		"etag":         update.ETag,
		"serial":       update.Serial,
		"metadata":     update.Metadata,
		"cas_version":  1,
		"updated_at":   cursorT0.Format(time.RFC3339),
	}
	out := map[string]any{}
	for key, value := range config {
		out[key] = value
	}
	out["host_scope_cursor"] = cursor
	return out
}

func decisionsOf(stderr string) []string {
	var decisions []string
	for _, line := range strings.Split(stderr, "\n") {
		var record struct {
			Event    string `json:"event"`
			Decision string `json:"cursor_decision"`
			Reason   string `json:"reason"`
		}
		if json.Unmarshal([]byte(line), &record) != nil || record.Event != "scope_cursor" {
			continue
		}
		entry := record.Decision
		if record.Reason != "" {
			entry += ":" + record.Reason
		}
		decisions = append(decisions, entry)
	}
	return decisions
}

func assertDecisions(t *testing.T, stderr string, want ...string) {
	t.Helper()
	if got := strings.Join(decisionsOf(stderr), ","); got != strings.Join(want, ",") {
		t.Fatalf("cursor decisions = %q, want %q\nstderr: %s", got, strings.Join(want, ","), stderr)
	}
}

// TestFirstClaimEmitsFactsAndAdvancedCursor proves a cursor miss reads and
// emits in full and advances the cursor with the guard metadata.
func TestFirstClaimEmitsFactsAndAdvancedCursor(t *testing.T) {
	t.Parallel()

	path := writeCursorState(t, t.TempDir(), "a.tfstate", "lin-a", 7)
	out := runCursorClaim(t, fileConfig(path), cursorT0)
	if out.Result.State != sdk.ResultComplete || len(out.Result.Facts) == 0 {
		t.Fatalf("result = %s facts = %d, want a full complete emit", out.Result.State, len(out.Result.Facts))
	}
	if out.Cursor == nil || out.Cursor.Hold || out.Cursor.CursorValue == "" || out.Cursor.Serial != "7" {
		t.Fatalf("cursor = %+v, want an advanced cursor with cursor_value and serial 7", out.Cursor)
	}
	meta := out.Cursor.Metadata
	if meta[scopecursor.MetaFullAt] != cursorT0.Format(time.RFC3339) || meta[collector.CursorMetaLineage] != "lin-a" ||
		meta[scopecursor.MetaDigestVersion] != collector.CursorDigestVersion || meta[scopecursor.MetaConfigFingerprint] == "" {
		t.Fatalf("metadata = %v, want full_at, lineage, digest_version, config_fingerprint", meta)
	}
	for key, value := range meta {
		if strings.Contains(value, path) || strings.Contains(value, "://") {
			t.Fatalf("metadata[%s] = %q leaks a locator", key, value)
		}
	}
	assertDecisions(t, out.Stderr, "miss", "advanced")
}

// TestSecondClaimWithMatchingCursorIsUnchanged proves a matching cursor
// returns ResultUnchanged with zero facts, preserves the stored full_at, and
// wins over a static previousDigest.
func TestSecondClaimWithMatchingCursorIsUnchanged(t *testing.T) {
	t.Parallel()

	path := writeCursorState(t, t.TempDir(), "a.tfstate", "lin-a", 7)
	config := fileConfig(path)
	first := runCursorClaim(t, config, cursorT0)

	withDigest := cursorConfig(t, config, first.Cursor)
	withDigest["freshness"] = map[string]any{"previousDigest": "lineage=other serial=1"}
	second := runCursorClaim(t, withDigest, cursorT0.Add(time.Hour))
	if second.Result.State != sdk.ResultUnchanged || len(second.Result.Facts) != 0 {
		t.Fatalf("result = %s facts = %d, want unchanged with 0 facts", second.Result.State, len(second.Result.Facts))
	}
	if len(second.Result.Statuses) != 1 || second.Result.Statuses[0].Class != sdk.StatusProgress {
		t.Fatalf("statuses = %+v, want one progress status", second.Result.Statuses)
	}
	if second.Cursor == nil || second.Cursor.Metadata[scopecursor.MetaFullAt] != cursorT0.Format(time.RFC3339) ||
		second.Cursor.CursorValue != first.Cursor.CursorValue || second.Cursor.Serial != "7" {
		t.Fatalf("cursor = %+v, want the stored cursor with the original full_at", second.Cursor)
	}
	assertDecisions(t, second.Stderr, "unchanged")
}

// TestCursorChangesForceFullEmit proves each cursor mismatch forces a full
// emit, even when a static previousDigest says "unchanged", and that the new
// cursor restamps full_at.
func TestCursorChangesForceFullEmit(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
	config := fileConfig(path)
	first := runCursorClaim(t, config, cursorT0)

	cases := []struct {
		name       string
		config     func() map[string]any
		mutate     func(*scopecursor.Update)
		now        time.Time
		wantReason string
	}{
		{
			name: "lineage changed",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-b", 7)
				return config
			},
			now: cursorT0.Add(time.Hour),
		},
		{
			name: "serial changed",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 8)
				return config
			},
			now: cursorT0.Add(time.Hour),
		},
		{
			name: "config fingerprint changed",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
				return map[string]any{"source": map[string]any{"input": path, "sourceURI": "https://example.invalid/other"}}
			},
			now:        cursorT0.Add(time.Hour),
			wantReason: "other",
		},
		{
			name: "digest version changed",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
				return config
			},
			mutate:     func(u *scopecursor.Update) { u.Metadata[scopecursor.MetaDigestVersion] = "tfstate-cursor-v0" },
			now:        cursorT0.Add(time.Hour),
			wantReason: "other",
		},
		{
			name: "state ref changed",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
				return config
			},
			mutate: func(u *scopecursor.Update) { u.Metadata[collector.CursorMetaStateRef] = "other-object" },
			now:    cursorT0.Add(time.Hour),
		},
		{
			name: "full_at at the 24h backstop",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
				return config
			},
			now:        cursorT0.Add(24 * time.Hour),
			wantReason: "other",
		},
		{
			name: "full_at missing",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
				return config
			},
			mutate:     func(u *scopecursor.Update) { delete(u.Metadata, scopecursor.MetaFullAt) },
			now:        cursorT0.Add(time.Hour),
			wantReason: "other",
		},
		{
			name: "cursor lacks lineage",
			config: func() map[string]any {
				writeCursorState(t, dir, "a.tfstate", "lin-a", 7)
				return config
			},
			mutate:     func(u *scopecursor.Update) { delete(u.Metadata, collector.CursorMetaLineage) },
			now:        cursorT0.Add(time.Hour),
			wantReason: "other",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Not parallel: cases rewrite the shared state file in turn.
			stored := &scopecursor.Update{
				CursorValue: first.Cursor.CursorValue,
				ETag:        first.Cursor.ETag,
				Serial:      first.Cursor.Serial,
				Metadata:    map[string]string{},
			}
			for key, value := range first.Cursor.Metadata {
				stored.Metadata[key] = value
			}
			if tc.mutate != nil {
				tc.mutate(stored)
			}
			run := tc.config()
			// Config used for the second claim: fingerprint is computed from
			// it, so the "fingerprint changed" case differs from the first.
			claimConfig := cursorConfig(t, run, stored)
			claimConfig["freshness"] = map[string]any{"previousDigest": "lineage=lin-a serial=7"}
			out := runCursorClaim(t, claimConfig, tc.now)
			if out.Result.State != sdk.ResultComplete || len(out.Result.Facts) == 0 {
				t.Fatalf("result = %s facts = %d, want a full complete emit", out.Result.State, len(out.Result.Facts))
			}
			if out.Cursor == nil || out.Cursor.Hold || out.Cursor.Metadata[scopecursor.MetaFullAt] != tc.now.Format(time.RFC3339) {
				t.Fatalf("cursor = %+v, want a re-advanced cursor stamped at the claim time", out.Cursor)
			}
			if tc.wantReason != "" {
				if got := strings.Join(decisionsOf(out.Stderr), ","); !strings.Contains(got, "backstop_forced:"+tc.wantReason) {
					t.Fatalf("decisions = %q, want backstop_forced:%s", got, tc.wantReason)
				}
			}
		})
	}
}

// TestCursorJustInsideBackstopStaysUnchanged proves the 24h cap is exact:
// 23h59m after full_at still short-circuits.
func TestCursorJustInsideBackstopStaysUnchanged(t *testing.T) {
	t.Parallel()

	path := writeCursorState(t, t.TempDir(), "a.tfstate", "lin-a", 7)
	first := runCursorClaim(t, fileConfig(path), cursorT0)
	second := runCursorClaim(t, cursorConfig(t, fileConfig(path), first.Cursor), cursorT0.Add(24*time.Hour-time.Minute))
	if second.Result.State != sdk.ResultUnchanged {
		t.Fatalf("result = %s, want unchanged just inside the 24h backstop", second.Result.State)
	}
}

// TestMalformedHostCursorFailsOpenToFullScan proves a malformed or oversized
// injected cursor never goes terminal: the claim reads in full, logs the
// closed reason, and advances a fresh cursor.
func TestMalformedHostCursorFailsOpenToFullScan(t *testing.T) {
	t.Parallel()

	path := writeCursorState(t, t.TempDir(), "a.tfstate", "lin-a", 7)
	cases := map[string]struct {
		value  any
		reason string
	}{
		"not an object":  {"nope", scopecursor.InvalidReasonNotObject},
		"unknown field":  {map[string]any{"cursor_value": "x", "surprise": true}, scopecursor.InvalidReasonDecodeFailed},
		"oversized etag": {map[string]any{"etag": strings.Repeat("e", 600)}, scopecursor.InvalidReasonBoundsExceeded},
		"bad timestamp":  {map[string]any{"watermark_at": "yesterday"}, scopecursor.InvalidReasonInvalidTime},
		"bad metadata":   {map[string]any{"metadata": map[string]any{"": "x"}}, scopecursor.InvalidReasonInvalidMetadata},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := fileConfig(path)
			config["host_scope_cursor"] = tc.value
			out := runCursorClaim(t, config, cursorT0)
			if out.Result.State != sdk.ResultComplete || len(out.Result.Facts) == 0 {
				t.Fatalf("result = %s facts = %d, want a full complete emit", out.Result.State, len(out.Result.Facts))
			}
			if out.Cursor == nil || out.Cursor.Hold || out.Cursor.CursorValue == "" {
				t.Fatalf("cursor = %+v, want a fresh advance after an ignored cursor", out.Cursor)
			}
			assertDecisions(t, out.Stderr, "ignored_invalid:"+tc.reason, "advanced")
		})
	}
	t.Run("null cursor is a miss", func(t *testing.T) {
		t.Parallel()
		config := fileConfig(path)
		config["host_scope_cursor"] = nil
		out := runCursorClaim(t, config, cursorT0)
		assertDecisions(t, out.Stderr, "miss", "advanced")
	})
}

// TestStaticPreviousDigestStillAppliesWithoutAValidCursor proves the existing
// freshness.previousDigest behavior is untouched on a miss or an ignored
// cursor, and emits no cursor object.
func TestStaticPreviousDigestStillAppliesWithoutAValidCursor(t *testing.T) {
	t.Parallel()

	path := writeCursorState(t, t.TempDir(), "a.tfstate", "lin-a", 7)
	for name, host := range map[string]any{"miss": nil, "invalid cursor": "garbage"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := fileConfig(path)
			config["freshness"] = map[string]any{"previousDigest": "lineage=lin-a serial=7"}
			if host != nil {
				config["host_scope_cursor"] = host
			}
			out := runCursorClaim(t, config, cursorT0)
			if out.Result.State != sdk.ResultUnchanged || len(out.Result.Facts) != 0 {
				t.Fatalf("result = %s facts = %d, want the static unchanged result", out.Result.State, len(out.Result.Facts))
			}
			if len(out.Result.Statuses) != 1 || out.Result.Statuses[0].Class != sdk.StatusComplete {
				t.Fatalf("statuses = %+v, want the existing complete status", out.Result.Statuses)
			}
			if out.HasCursor {
				t.Fatalf("cursor = %+v, want no cursor object on a static unchanged", out.Cursor)
			}
		})
	}
}

// TestPartialResultEmitsUnconfirmedSentinel proves a partial claim emits the
// unconfirmed sentinel advance (hold=false, empty etag/serial/watermark_at/metadata)
// rather than holding a prior clean cursor.
func TestPartialResultEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := filepath.Join(dir, "no-lineage.tfstate")
	if err := os.WriteFile(missing, []byte(`{"version":4,"serial":3,"resources":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runCursorClaim(t, fileConfig(missing), cursorT0)
	if out.Result.State != sdk.ResultPartial {
		t.Fatalf("result = %s, want partial", out.Result.State)
	}
	assertUnconfirmedSentinel(t, out.Cursor)
	assertDecisions(t, out.Stderr, "miss", "held:other")
}

// TestDegradedCompleteEmitsUnconfirmedSentinel proves a complete result
// carrying a warning fact emits the unconfirmed sentinel rather than advancing
// or holding a prior clean cursor.
func TestDegradedCompleteEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	claim := cursorClaim{obs: &collector.CursorObservation{Observed: true, Lineage: "l", Serial: "1", StateRef: "r"}, now: cursorT0}
	result := sdk.Result{
		State:    sdk.ResultComplete,
		Facts:    []sdk.Fact{{Kind: collector.FactKindStateWarning}},
		Statuses: []sdk.Status{{Class: sdk.StatusComplete, FactCount: 1}},
	}
	var stderr bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&stderr, nil))
	update := claim.finish(context.Background(), logger, result)
	assertUnconfirmedSentinel(t, update)
	assertDecisions(t, stderr.String(), "held:other")
}

// TestTerminalResultEmitsNoCursor proves a terminal claim carries no cursor
// object even when a valid host cursor was injected.
func TestTerminalResultEmitsNoCursor(t *testing.T) {
	t.Parallel()

	path := writeCursorState(t, t.TempDir(), "a.tfstate", "lin-a", 7)
	first := runCursorClaim(t, fileConfig(path), cursorT0)
	config := cursorConfig(t, fileConfig(path), first.Cursor)
	config["limits"] = map[string]any{"maxRecordsPerClaim": 1.0}
	// The limits block is part of the fingerprint, so this claim is a guard
	// mismatch: a full read that then trips the record budget.
	out := runCursorClaim(t, config, cursorT0.Add(time.Hour))
	if out.Result.State != sdk.ResultTerminal {
		t.Fatalf("result = %s, want terminal", out.Result.State)
	}
	if out.HasCursor {
		t.Fatalf("cursor = %+v, want no cursor object on a terminal result", out.Cursor)
	}
}

func TestNewCursorClaimForcedReasons(t *testing.T) {
	t.Parallel()

	cfg := fileConfig("/tmp/state.tfstate")
	fp := configFingerprint(cfg, "scope-1")
	validMeta := func(extra map[string]string) map[string]string {
		return scopecursor.NewMetadata(fp, collector.CursorDigestVersion, cursorT0, extra)
	}
	cases := []struct {
		name  string
		state scopecursor.State
		now   time.Time
		want  string
	}{
		{"cursor_unconfirmed", scopecursor.State{CursorValue: collector.CursorUnconfirmedValue}, cursorT0.Add(time.Hour), reasonCursorUnconfirmed},
		{"guard_mismatch", scopecursor.State{CursorValue: "v", Serial: "7", Metadata: scopecursor.NewMetadata("wrong-fp", collector.CursorDigestVersion, cursorT0, nil)}, cursorT0.Add(time.Hour), reasonGuardMismatch},
		{"backstop_age", scopecursor.State{CursorValue: "v", Serial: "7", Metadata: validMeta(map[string]string{collector.CursorMetaLineage: "lin-a"})}, cursorT0.Add(24 * time.Hour), reasonBackstopAge},
		{"cursor_incomplete", scopecursor.State{CursorValue: "v", Serial: "7", Metadata: validMeta(nil)}, cursorT0.Add(time.Hour), reasonCursorIncomplete},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claim := newCursorClaim(tc.state, true, "", cfg, "scope-1", tc.now)
			if claim.forcedReason != tc.want || claim.prior != nil {
				t.Fatalf("forcedReason=%q prior=%+v, want %q and nil prior", claim.forcedReason, claim.prior, tc.want)
			}
		})
	}
}
