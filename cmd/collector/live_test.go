// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestParseSDKStdioLiveConfigWithoutSourceInput proves a host-shaped
// activation request carrying discovery/target_scopes (and no source.input
// file) parses into a live plan instead of failing with a missing
// source.input error. This is the staging shape: an s3 backend filter plus
// target scopes, resolved and fetched at claim time.
func TestParseSDKStdioLiveConfigWithoutSourceInput(t *testing.T) {
	t.Parallel()

	request := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           sdk.Claim{Scope: sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"}},
		Config: map[string]any{
			"discovery": map[string]any{
				"backend_filters": []any{
					map[string]any{
						"target_scope_id": "staging-aws",
						"backend_kind":    "s3",
						"bucket":          "example-terraform-state",
						"region":          "us-east-1",
					},
				},
			},
			"target_scopes": []any{
				map[string]any{
					"target_scope_id":  "staging-aws",
					"provider":         "aws",
					"deployment_mode":  "account_local",
					"allowed_regions":  []any{"us-east-1"},
					"allowed_backends": []any{"s3"},
				},
			},
			"limits": map[string]any{"claimTimeoutSeconds": 60.0},
		},
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("json.Encode(request) error = %v", err)
	}
	plan, err := parseSDKStdio(&stdin)
	if err != nil {
		t.Fatalf("parseSDKStdio(live config) error = %v, want a live plan without source.input", err)
	}
	if plan.inputPath != "" {
		t.Fatalf("plan.inputPath = %q, want empty for a live plan", plan.inputPath)
	}
	if !plan.live {
		t.Fatal("plan.live = false, want true for a discovery/target_scopes request")
	}
}

// stubLiveReader serves one canned state object and listing without a
// network so the stdio live path proves out end to end.
type stubLiveReader struct {
	body []byte
}

func (stub stubLiveReader) GetObject(_ context.Context, _, _, _ string) (collector.StateObject, error) {
	return collector.StateObject{Body: stub.body}, nil
}

func (stub stubLiveReader) ListKeys(_ context.Context, _, _, _ string) ([]string, error) {
	return []string{"env/terraform.tfstate"}, nil
}

// TestRunSDKStdioLiveClaimCollects proves the staging host shape collects
// end to end: discovery plus target scopes with no source.input exits 0
// and emits a complete result instead of the old exit-1 missing-input
// failure. It is not parallel: it swaps the process-wide reader factory.
func TestRunSDKStdioLiveClaimCollects(t *testing.T) {
	previous := liveReaderFactory
	liveReaderFactory = func() (collector.SourceReader, error) {
		return stubLiveReader{body: []byte(`{"serial": 1, "lineage": "lin-live-stdio", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{}]}]}`)}, nil
	}
	defer func() { liveReaderFactory = previous }()

	request := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           sdk.Claim{Scope: sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"}},
		Config: map[string]any{
			"discovery": map[string]any{
				"backend_filters": []any{
					map[string]any{
						"target_scope_id": "staging-aws",
						"backend_kind":    "s3",
						"bucket":          "example-terraform-state",
						"region":          "us-east-1",
					},
				},
			},
			"target_scopes": []any{
				map[string]any{
					"target_scope_id":  "staging-aws",
					"provider":         "aws",
					"deployment_mode":  "account_local",
					"allowed_regions":  []any{"us-east-1"},
					"allowed_backends": []any{"s3"},
				},
			},
			"limits": map[string]any{"claimTimeoutSeconds": 60.0},
		},
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("json.Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
		t.Fatalf("run(--sdk-stdio live) error = %v, want exit 0", err)
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("json.Unmarshal(result) error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete for the live fixture run", result.State)
	}
	if len(result.Facts) != 2 {
		t.Fatalf("facts = %d, want one resource plus one snapshot", len(result.Facts))
	}
	if !strings.Contains(stderr.String(), `"claim_timeout_seconds":60`) {
		t.Fatalf("health snapshot missing the request timeout: %q", stderr.String())
	}
}

// TestRunSDKStdioLiveMissingLineageSurfacesWarning proves live stdio claims
// against a state file lacking lineage emit a classified blocking warning
// ResultPartial on stdout and a structured warning line on stderr instead of
// emitting an empty-lineage snapshot or crashing without warning facts.
func TestRunSDKStdioLiveMissingLineageSurfacesWarning(t *testing.T) {
	previous := liveReaderFactory
	liveReaderFactory = func() (collector.SourceReader, error) {
		return stubLiveReader{body: []byte(`{"serial": 5, "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{}]}]}`)}, nil
	}
	defer func() { liveReaderFactory = previous }()

	request := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           sdk.Claim{Scope: sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"}},
		Config: map[string]any{
			"discovery": map[string]any{
				"backend_filters": []any{
					map[string]any{
						"target_scope_id": "staging-aws",
						"backend_kind":    "s3",
						"bucket":          "example-terraform-state",
						"region":          "us-east-1",
					},
				},
			},
			"target_scopes": []any{
				map[string]any{
					"target_scope_id":  "staging-aws",
					"provider":         "aws",
					"deployment_mode":  "account_local",
					"allowed_regions":  []any{"us-east-1"},
					"allowed_backends": []any{"s3"},
				},
			},
		},
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("json.Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
		t.Fatalf("run(--sdk-stdio live missing lineage) error = %v, want nil with partial warning", err)
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("json.Unmarshal(result) error = %v", err)
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial", result.State)
	}
	if len(result.Facts) != 1 || result.Facts[0].Kind != collector.FactKindStateWarning {
		t.Fatalf("facts = %+v, want 1 warning fact and 0 snapshots", result.Facts)
	}
	if result.Facts[0].Payload["warning_kind"] != collector.WarningKindMissingIdentity {
		t.Fatalf("warning_kind = %#v, want %q", result.Facts[0].Payload["warning_kind"], collector.WarningKindMissingIdentity)
	}
	if !strings.Contains(stderr.String(), "collector warning: ") || !strings.Contains(stderr.String(), `"warning_kind":"state_missing_identity"`) {
		t.Fatalf("stderr missing structured warning line: %q", stderr.String())
	}
	_ = stderrHealth(t, stderr.String())
}

// TestRunSDKStdioLiveUnmatchedStateSnapshotSurfacesWarning proves a live stdio
// claim targeting a graph-planned state_snapshot:* scope absent from S3
// discovery exits 0 with a classified blocking state_missing ResultPartial on
// stdout and a structured warning line on stderr, instead of crashing exit 1.
func TestRunSDKStdioLiveUnmatchedStateSnapshotSurfacesWarning(t *testing.T) {
	previous := liveReaderFactory
	liveReaderFactory = func() (collector.SourceReader, error) {
		return stubLiveReader{body: []byte(`{"serial": 1, "lineage": "lin-other", "resources": []}`)}, nil
	}
	defer func() { liveReaderFactory = previous }()

	const scopeID = "state_snapshot:s3:deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
	request := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           sdk.Claim{Scope: sdk.Scope{ID: scopeID, Kind: "state_snapshot"}},
		Config: map[string]any{
			"discovery": map[string]any{
				"backend_filters": []any{
					map[string]any{
						"target_scope_id": "example-aws",
						"backend_kind":    "s3",
						"bucket":          "example-terraform-state",
						"region":          "us-east-1",
					},
				},
			},
			"target_scopes": []any{
				map[string]any{
					"target_scope_id":  "example-aws",
					"provider":         "aws",
					"deployment_mode":  "account_local",
					"allowed_regions":  []any{"us-east-1"},
					"allowed_backends": []any{"s3"},
				},
			},
		},
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("json.Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
		t.Fatalf("run(--sdk-stdio live unmatched snapshot) error = %v, want nil with partial warning", err)
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("json.Unmarshal(result) error = %v", err)
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial", result.State)
	}
	if len(result.Facts) != 1 || result.Facts[0].Kind != collector.FactKindStateWarning {
		t.Fatalf("facts = %+v, want 1 warning fact and 0 snapshots", result.Facts)
	}
	if result.Facts[0].Payload["warning_kind"] != collector.WarningKindStateMissing ||
		result.Facts[0].Payload["reason"] != collector.ReasonSourceMissing {
		t.Fatalf("warning payload = %#v, want state_missing/source_missing", result.Facts[0].Payload)
	}
	if !strings.Contains(stderr.String(), "collector warning: ") || !strings.Contains(stderr.String(), `"warning_kind":"state_missing"`) {
		t.Fatalf("stderr missing structured warning line: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "example-terraform-state") || strings.Contains(stdout.String(), "example-terraform-state") {
		t.Fatalf("output leaked bucket name")
	}
	_ = stderrHealth(t, stderr.String())
}
