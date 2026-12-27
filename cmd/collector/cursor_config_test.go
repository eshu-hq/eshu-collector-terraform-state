// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestHostCursorKeyIsStrippedBeforeConfigDecoding proves the injected cursor
// never reaches the strict config decoders or the fingerprint.
func TestHostCursorKeyIsStrippedBeforeConfigDecoding(t *testing.T) {
	t.Parallel()

	config := map[string]any{
		"discovery": map[string]any{"backend_filters": []any{
			map[string]any{"backend_kind": "s3", "bucket": "b", "key": "k.tfstate", "region": "us-east-1"},
		}},
		"host_scope_cursor": map[string]any{"cursor_value": "x", "etag": "e", "serial": "1", "metadata": map[string]any{"token": "t"}},
	}
	request := sdkRequest{ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: sdk.Claim{Scope: sdk.Scope{ID: "s"}}, Config: config}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatal(err)
	}
	plan, err := parseSDKStdio(&stdin)
	if err != nil {
		t.Fatalf("parseSDKStdio() error = %v, want the cursor key stripped before credential-key rejection", err)
	}
	if !plan.live || plan.cursor.stored == nil || plan.previousDigest != "" {
		t.Fatalf("plan = live %v stored %v previousDigest %q, want a live plan owning the cursor", plan.live, plan.cursor.stored, plan.previousDigest)
	}
	stripped := map[string]any{"discovery": config["discovery"]}
	if configFingerprint(stripped, "s") != plan.cursor.configFP {
		t.Fatal("fingerprint covers the host cursor, want it computed from the stripped config")
	}
}

func TestConfigFingerprintStableAndSensitive(t *testing.T) {
	t.Parallel()

	base := map[string]any{
		"source":        map[string]any{"input": "/x.tfstate"},
		"limits":        map[string]any{"maxRecordsPerClaim": 10.0},
		"target_scopes": []any{map[string]any{"target_scope_id": "a", "role_arn": "arn:r", "external_id": "ext-1"}},
	}
	want := configFingerprint(base, "scope-1")
	if want == "" || want != configFingerprint(base, "scope-1") {
		t.Fatal("fingerprint must be non-empty and deterministic")
	}
	same := map[string]any{
		"source":        map[string]any{"input": "/x.tfstate"},
		"limits":        map[string]any{"maxRecordsPerClaim": 10.0},
		"freshness":     map[string]any{"previousDigest": "d"},
		"target_scopes": []any{map[string]any{"target_scope_id": "a", "role_arn": "arn:r", "external_id": "ext-2"}},
	}
	if configFingerprint(same, "scope-1") != want {
		t.Fatal("fingerprint must ignore freshness and external_id")
	}
	if configFingerprint(base, "scope-2") == want {
		t.Fatal("fingerprint must cover the scope ID")
	}
	changed := map[string]any{"source": map[string]any{"input": "/y.tfstate"}, "limits": base["limits"], "target_scopes": base["target_scopes"]}
	if configFingerprint(changed, "scope-1") == want {
		t.Fatal("fingerprint must cover the source")
	}
}
