// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package scopecursor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestWireBoundsMatchCoreLiterals(t *testing.T) {
	t.Parallel()

	if HostConfigKey != "host_scope_cursor" {
		t.Fatalf("HostConfigKey = %q, want host_scope_cursor", HostConfigKey)
	}
	if MaxCursorValueBytes != 4096 || MaxETagBytes != 512 || MaxSerialBytes != 256 ||
		MaxMetadataEntries != 16 || MaxMetadataKeyBytes != 64 || MaxMetadataValBytes != 256 ||
		MaxMetadataJSONBytes != 4096 {
		t.Fatalf("wire bounds drifted from core extensionhost/scope_cursor.go literals")
	}
}

func TestValidateUpdateBoundsTable(t *testing.T) {
	t.Parallel()

	metaOfSize := func(entries, keyLen, valLen int) map[string]string {
		m := make(map[string]string, entries)
		for i := range entries {
			prefix := fmt.Sprintf("k%02d", i)
			k := prefix + strings.Repeat("a", max(0, keyLen-len(prefix)))
			m[k] = strings.Repeat("v", valLen)
		}
		return m
	}

	metaExactJSON := func(target int) map[string]string {
		// 16 entries with 20-byte keys and 230-byte values sit right under 4096
		// compact JSON bytes while keeping every key <= 64 and every value <= 256.
		m := make(map[string]string, MaxMetadataEntries)
		for i := range MaxMetadataEntries {
			m[fmt.Sprintf("k%02d%s", i, strings.Repeat("a", 17))] = strings.Repeat("v", 230)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("metaExactJSON(%d) marshal: %v", target, err)
		}
		diff := target - len(raw)
		m["k15"+strings.Repeat("a", 17)] = strings.Repeat("v", 230+diff)
		check, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("metaExactJSON(%d) check marshal: %v", target, err)
		}
		if len(check) != target {
			t.Fatalf("metaExactJSON(%d) built %d bytes", target, len(check))
		}
		return m
	}

	cases := []struct {
		name    string
		update  *Update
		wantErr bool
	}{
		{name: "nil update", update: nil, wantErr: false},
		{name: "hold only", update: Hold(), wantErr: false},
		{name: "hold with cursor_value rejected", update: &Update{Hold: true, CursorValue: "x"}, wantErr: true},
		{name: "hold with etag rejected", update: &Update{Hold: true, ETag: "x"}, wantErr: true},
		{name: "hold with serial rejected", update: &Update{Hold: true, Serial: "1"}, wantErr: true},
		{name: "hold with watermark rejected", update: &Update{Hold: true, WatermarkAt: "2026-12-27T00:00:00Z"}, wantErr: true},
		{name: "hold with metadata rejected", update: &Update{Hold: true, Metadata: map[string]string{"a": "b"}}, wantErr: true},
		{name: "empty non-hold rejected", update: &Update{}, wantErr: true},
		{name: "whitespace only non-hold rejected", update: &Update{CursorValue: "   "}, wantErr: true},

		// cursor_value: -1, exact, +1, NUL
		{name: "cursor_value limit-1", update: &Update{CursorValue: strings.Repeat("c", MaxCursorValueBytes-1)}, wantErr: false},
		{name: "cursor_value exact", update: &Update{CursorValue: strings.Repeat("c", MaxCursorValueBytes)}, wantErr: false},
		{name: "cursor_value limit+1", update: &Update{CursorValue: strings.Repeat("c", MaxCursorValueBytes+1)}, wantErr: true},
		{name: "cursor_value NUL", update: &Update{CursorValue: "abc\x00def"}, wantErr: true},

		// etag: -1, exact, +1, CR/LF/NUL
		{name: "etag limit-1", update: &Update{ETag: strings.Repeat("e", MaxETagBytes-1)}, wantErr: false},
		{name: "etag exact", update: &Update{ETag: strings.Repeat("e", MaxETagBytes)}, wantErr: false},
		{name: "etag limit+1", update: &Update{ETag: strings.Repeat("e", MaxETagBytes+1)}, wantErr: true},
		{name: "etag CR", update: &Update{ETag: "a\rb"}, wantErr: true},
		{name: "etag LF", update: &Update{ETag: "a\nb"}, wantErr: true},
		{name: "etag NUL", update: &Update{ETag: "a\x00b"}, wantErr: true},

		// serial: -1, exact, +1, CR/LF/NUL
		{name: "serial limit-1", update: &Update{Serial: strings.Repeat("s", MaxSerialBytes-1)}, wantErr: false},
		{name: "serial exact", update: &Update{Serial: strings.Repeat("s", MaxSerialBytes)}, wantErr: false},
		{name: "serial limit+1", update: &Update{Serial: strings.Repeat("s", MaxSerialBytes+1)}, wantErr: true},
		{name: "serial LF", update: &Update{Serial: "1\n2"}, wantErr: true},

		// watermark_at
		{name: "watermark valid RFC3339", update: &Update{WatermarkAt: "2026-12-27T12:00:00Z"}, wantErr: false},
		{name: "watermark valid RFC3339Nano", update: &Update{WatermarkAt: "2026-12-27T12:00:00.123456789Z"}, wantErr: false},
		{name: "watermark invalid", update: &Update{WatermarkAt: "not-a-time"}, wantErr: true},
		{name: "watermark LF", update: &Update{WatermarkAt: "2026-12-27T12:00:00Z\n"}, wantErr: true},

		// metadata entries: -1, exact, +1
		{name: "metadata entries limit-1", update: &Update{CursorValue: "ok", Metadata: metaOfSize(MaxMetadataEntries-1, 4, 4)}, wantErr: false},
		{name: "metadata entries exact", update: &Update{CursorValue: "ok", Metadata: metaOfSize(MaxMetadataEntries, 4, 4)}, wantErr: false},
		{name: "metadata entries limit+1", update: &Update{CursorValue: "ok", Metadata: metaOfSize(MaxMetadataEntries+1, 4, 4)}, wantErr: true},

		// metadata key len: empty, -1, exact, +1, NUL
		{name: "metadata empty key", update: &Update{CursorValue: "ok", Metadata: map[string]string{"": "v"}}, wantErr: true},
		{name: "metadata key limit-1", update: &Update{CursorValue: "ok", Metadata: map[string]string{strings.Repeat("k", MaxMetadataKeyBytes-1): "v"}}, wantErr: false},
		{name: "metadata key exact", update: &Update{CursorValue: "ok", Metadata: map[string]string{strings.Repeat("k", MaxMetadataKeyBytes): "v"}}, wantErr: false},
		{name: "metadata key limit+1", update: &Update{CursorValue: "ok", Metadata: map[string]string{strings.Repeat("k", MaxMetadataKeyBytes+1): "v"}}, wantErr: true},
		{name: "metadata key NUL", update: &Update{CursorValue: "ok", Metadata: map[string]string{"k\x001": "v"}}, wantErr: true},

		// metadata value len: -1, exact, +1, NUL
		{name: "metadata val limit-1", update: &Update{CursorValue: "ok", Metadata: map[string]string{"k": strings.Repeat("v", MaxMetadataValBytes-1)}}, wantErr: false},
		{name: "metadata val exact", update: &Update{CursorValue: "ok", Metadata: map[string]string{"k": strings.Repeat("v", MaxMetadataValBytes)}}, wantErr: false},
		{name: "metadata val limit+1", update: &Update{CursorValue: "ok", Metadata: map[string]string{"k": strings.Repeat("v", MaxMetadataValBytes+1)}}, wantErr: true},
		{name: "metadata val NUL", update: &Update{CursorValue: "ok", Metadata: map[string]string{"k": "v\x001"}}, wantErr: true},

		// metadata JSON bytes: -1, exact, +1
		{name: "metadata JSON limit-1", update: &Update{CursorValue: "ok", Metadata: metaExactJSON(MaxMetadataJSONBytes - 1)}, wantErr: false},
		{name: "metadata JSON exact", update: &Update{CursorValue: "ok", Metadata: metaExactJSON(MaxMetadataJSONBytes)}, wantErr: false},
		{name: "metadata JSON limit+1", update: &Update{CursorValue: "ok", Metadata: metaExactJSON(MaxMetadataJSONBytes + 1)}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateUpdate(tc.update)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateUpdate(%s) = nil, want error", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateUpdate(%s) unexpected error: %v", tc.name, err)
			}
		})
	}
}

func TestExtractFromConfigStripsAndFailsOpen(t *testing.T) {
	t.Parallel()

	t.Run("absent key leaves map unchanged", func(t *testing.T) {
		t.Parallel()
		cfg := map[string]any{"targets": []string{"a"}}
		state, found, stripped, reason := ExtractFromConfig(cfg)
		if found || reason != "" || state.CASVersion != 0 {
			t.Fatalf("got (%+v, %v, %q), want miss", state, found, reason)
		}
		if len(stripped) != 1 {
			t.Fatalf("stripped len = %d, want 1", len(stripped))
		}
	})

	t.Run("valid cursor stripped without mutating input", func(t *testing.T) {
		t.Parallel()
		cfg := map[string]any{
			"targets": []string{"a"},
			HostConfigKey: map[string]any{
				"cursor_value": "sha256:abc",
				"etag":         `W/"123"`,
				"serial":       "42",
				"watermark_at": "2026-12-27T10:00:00Z",
				"metadata": map[string]any{
					MetaConfigFingerprint: "cfg-1",
					MetaDigestVersion:     "v1",
					MetaFullAt:            "2026-12-27T09:00:00Z",
				},
				"cas_version": 3,
				"updated_at":  "2026-12-27T10:00:00Z",
			},
		}
		state, found, stripped, reason := ExtractFromConfig(cfg)
		if !found || reason != "" {
			t.Fatalf("got found=%v reason=%q, want found=true reason=''", found, reason)
		}
		if _, present := stripped[HostConfigKey]; present {
			t.Fatal("host_scope_cursor was not stripped")
		}
		if _, present := cfg[HostConfigKey]; !present {
			t.Fatal("caller config map was mutated")
		}
		if state.CursorValue != "sha256:abc" || state.ETag != `W/"123"` || state.Serial != "42" || state.CASVersion != 3 {
			t.Fatalf("unexpected state: %+v", state)
		}
		if state.WatermarkAt == nil || state.WatermarkAt.Format(time.RFC3339) != "2026-12-27T10:00:00Z" {
			t.Fatalf("unexpected watermark: %v", state.WatermarkAt)
		}
		if !GuardMatch(state, "cfg-1", "v1") {
			t.Fatal("GuardMatch = false, want true")
		}
	})

	t.Run("malformed and oversized values fail open", func(t *testing.T) {
		t.Parallel()
		badCases := []struct {
			name       string
			raw        any
			wantReason string
		}{
			{name: "not object", raw: "bogus", wantReason: InvalidReasonNotObject},
			{name: "unknown field", raw: map[string]any{"bogus": 1}, wantReason: InvalidReasonDecodeFailed},
			{name: "oversized etag", raw: map[string]any{"etag": strings.Repeat("e", MaxETagBytes+1)}, wantReason: InvalidReasonBoundsExceeded},
			{name: "bad watermark", raw: map[string]any{"watermark_at": "nope"}, wantReason: InvalidReasonInvalidTime},
			{name: "too many metadata", raw: map[string]any{"metadata": map[string]string{
				"a": "1", "b": "1", "c": "1", "d": "1", "e": "1", "f": "1", "g": "1", "h": "1",
				"i": "1", "j": "1", "k": "1", "l": "1", "m": "1", "n": "1", "o": "1", "p": "1", "q": "1",
			}}, wantReason: InvalidReasonInvalidMetadata},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := map[string]any{"keep": true, HostConfigKey: tc.raw}
				_, found, stripped, reason := ExtractFromConfig(cfg)
				if found {
					t.Fatalf("found = true for %s, want false", tc.name)
				}
				if reason != tc.wantReason {
					t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
				}
				if _, stillThere := stripped[HostConfigKey]; stillThere {
					t.Fatal("host_scope_cursor was not stripped on invalid cursor")
				}
				if stripped["keep"] != true {
					t.Fatal("other config keys were dropped")
				}
			})
		}
	})
}

func TestGuardMatchAndBackstopDue(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	state := State{
		Metadata: NewMetadata("cfg-a", "v1", now.Add(-5*time.Hour), nil),
	}
	if !GuardMatch(state, "cfg-a", "v1") {
		t.Fatal("expected guard match")
	}
	if GuardMatch(state, "cfg-b", "v1") {
		t.Fatal("config fingerprint mismatch must fail guard")
	}
	if GuardMatch(state, "cfg-a", "v2") {
		t.Fatal("digest version mismatch must fail guard")
	}
	if BackstopDue(state, now, 6*time.Hour) {
		t.Fatal("5h elapsed < 6h maxAge should not trigger backstop")
	}
	if !BackstopDue(state, now, 5*time.Hour) {
		t.Fatal("5h elapsed == 5h maxAge must trigger backstop")
	}
	if !BackstopDue(State{}, now, 6*time.Hour) {
		t.Fatal("missing full_at must trigger backstop")
	}
}

func TestEncodeAndPagedMarshalRules(t *testing.T) {
	t.Parallel()

	base := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
	}

	// Nil cursor matches json.Marshal(result) byte-for-byte.
	wantNoCursor, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("json.Marshal(base) error: %v", err)
	}
	gotNoCursor, err := MarshalResult(base, nil)
	if err != nil {
		t.Fatalf("MarshalResult(nil) error: %v", err)
	}
	if !bytes.Equal(gotNoCursor, wantNoCursor) {
		t.Fatalf("nil cursor bytes differ:\ngot:  %s\nwant: %s", gotNoCursor, wantNoCursor)
	}

	// Complete + cursor encodes top-level "cursor".
	var buf bytes.Buffer
	if err := Encode(&buf, base, &Update{CursorValue: "sha256:1"}); err != nil {
		t.Fatalf("Encode error: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("decode wire JSON: %v", err)
	}
	if _, ok := decoded["cursor"]; !ok {
		t.Fatalf("missing top-level cursor in %s", buf.String())
	}

	// Retryable and terminal must refuse any cursor.
	for _, st := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal} {
		r := base
		r.State = st
		if _, err := MarshalResult(r, Hold()); err == nil {
			t.Fatalf("MarshalResult(%s, hold) = nil, want error", st)
		}
		if _, err := MarshalResult(r, &Update{CursorValue: "x"}); err == nil {
			t.Fatalf("MarshalResult(%s, update) = nil, want error", st)
		}
	}

	// Intermediate page must refuse cursor.
	if _, err := MarshalPagedResult(base, map[string]any{"more": true}, true, &Update{CursorValue: "x"}); err == nil {
		t.Fatal("MarshalPagedResult(more=true, cursor) = nil, want error")
	}

	// Final page allows cursor.
	if _, err := MarshalPagedResult(base, map[string]any{"more": false}, false, &Update{CursorValue: "x"}); err != nil {
		t.Fatalf("MarshalPagedResult(more=false, cursor) unexpected error: %v", err)
	}

	// LogDecision emits bounded JSON line.
	var logBuf bytes.Buffer
	LogDecision(&logBuf, DecisionIgnoredInvalid, InvalidReasonBoundsExceeded)
	if !strings.Contains(logBuf.String(), `"cursor_decision":"ignored_invalid"`) {
		t.Fatalf("unexpected log line: %s", logBuf.String())
	}
}
