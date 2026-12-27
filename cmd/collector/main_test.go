// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/health"
)

// TestNestedOptionalStringSeparatesMissingFromMalformed proves a missing key
// falls back to the placeholder while a present-but-malformed value fails
// closed instead of silently emitting against the placeholder.
func TestNestedOptionalStringSeparatesMissingFromMalformed(t *testing.T) {
	t.Parallel()

	value, present, err := nestedOptionalString(map[string]any{}, "source", "sourceURI")
	if err != nil || present || value != "" {
		t.Fatalf("missing key = (%q, %v, %v), want empty/absent/nil", value, present, err)
	}
	if _, _, err := nestedOptionalString(map[string]any{
		"source": map[string]any{"sourceURI": 42},
	}, "source", "sourceURI"); err == nil {
		t.Fatal("malformed value error = nil, want failure")
	}
	value, present, err = nestedOptionalString(map[string]any{
		"source": map[string]any{"sourceURI": "https://example.invalid/x"},
	}, "source", "sourceURI")
	if err != nil || !present || value != "https://example.invalid/x" {
		t.Fatalf("valid key = (%q, %v, %v), want value/present/nil", value, present, err)
	}
}

// TestNegativeLimitFlagsFailClosed proves negative CLI limits fail instead
// of silently selecting defaults, matching the config-file posture.
func TestNegativeLimitFlagsFailClosed(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	err := run([]string{"--max-records", "-5"}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "non-negative") {
		t.Fatalf("run(negative flag) error = %v, want non-negative rejection", err)
	}
}

// TestTerminalObservedAsFailure proves a terminal claim observes as a
// Monitor failure (never a success): failures increment and LastSuccessAt
// stays unset.
func TestTerminalObservedAsFailure(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	err := run([]string{"--input", "../../testdata/complete.json", "--max-records", "1"}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run() error = %v, want nil (terminal encodes, not errors)", err)
	}
	health := stderrHealth(t, stderr.String())
	if health["consecutive_failures"] != 1.0 {
		t.Fatalf("consecutive_failures = %v, want 1", health["consecutive_failures"])
	}
	// The SDK monitor tags last_success_at omitzero, so "unset" is an absent key.
	if _, present := health["last_success_at"]; present {
		t.Fatalf("last_success_at = %v after terminal, want it omitted", health["last_success_at"])
	}
	if health["last_error"] != "record-budget-exceeded" {
		t.Fatalf("last_error = %v, want the terminal failure class", health["last_error"])
	}
}

// TestUnchangedMovesNothing proves an unchanged outcome performs no Monitor
// observation at all: no success timestamp advance and no digest write, so a
// long-lived process never wipes its last good digest on a freshness check.
func TestUnchangedMovesNothing(t *testing.T) {
	t.Parallel()

	var firstOut, firstErr bytes.Buffer
	if err := run([]string{"--input", "../../testdata/complete.json"}, strings.NewReader(""), &firstOut, &firstErr); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	digest, ok := stderrHealth(t, firstErr.String())["last_digest"].(string)
	if !ok || digest == "" {
		t.Fatal("first run produced no digest to replay")
	}
	var secondOut, secondErr bytes.Buffer
	if err := run([]string{"--input", "../../testdata/complete.json", "--previous-digest", digest}, strings.NewReader(""), &secondOut, &secondErr); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	secondHealth := stderrHealth(t, secondErr.String())
	if _, present := secondHealth["last_success_at"]; present {
		t.Fatalf("unchanged run advanced last_success_at: %v", secondHealth)
	}
	if failures, ok := secondHealth["consecutive_failures"]; ok && failures != 0.0 {
		t.Fatalf("unchanged run recorded failures: %v", secondHealth)
	}
}

// TestWrongTypedIntermediateNodeFailsClosed proves a present-but-wrong-typed
// config node errors instead of silently selecting defaults.
func TestWrongTypedIntermediateNodeFailsClosed(t *testing.T) {
	t.Parallel()

	if _, _, err := nestedOptionalString(map[string]any{"source": 42.0}, "source", "sourceURI"); err == nil {
		t.Fatal("wrong-typed intermediate error = nil, want failure")
	}
	if _, _, err := nestedOptionalNumber(map[string]any{"limits": "many"}, "limits", "maxRecordsPerClaim"); err == nil {
		t.Fatal("wrong-typed limits error = nil, want failure")
	}
}

func stderrHealth(t *testing.T, stderr string) map[string]any {
	t.Helper()
	const prefix = "collector health: "
	index := strings.LastIndex(stderr, prefix)
	if index < 0 {
		t.Fatalf("stderr missing health snapshot: %q", stderr)
	}
	var envelope map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stderr[index+len(prefix):])), &envelope); err != nil {
		t.Fatalf("json.Unmarshal(health) error = %v", err)
	}
	health, ok := envelope["health"].(map[string]any)
	if !ok {
		t.Fatalf("health envelope shape wrong: %v", envelope)
	}
	return health
}

// TestNestedLimitsConsumesConfigBlock proves the limits block from
// config.example.yaml reaches CollectOptions: absent selects defaults,
// partial overrides per field, malformed fails closed.
func TestNestedLimitsConsumesConfigBlock(t *testing.T) {
	t.Parallel()

	deflated, err := nestedLimits(map[string]any{})
	if err != nil {
		t.Fatalf("nestedLimits(empty) error = %v", err)
	}
	if deflated != collector.DefaultResourceUse() {
		t.Fatalf("nestedLimits(empty) = %+v, want defaults", deflated)
	}
	partial, err := nestedLimits(map[string]any{
		"limits": map[string]any{"maxRecordsPerClaim": 7.0},
	})
	if err != nil {
		t.Fatalf("nestedLimits(partial) error = %v", err)
	}
	if partial.MaxRecordsPerClaim != 7 || partial.MaxPayloadBytes != collector.DefaultResourceUse().MaxPayloadBytes {
		t.Fatalf("nestedLimits(partial) = %+v, want override + defaults", partial)
	}
	if _, err := nestedLimits(map[string]any{
		"limits": map[string]any{"maxRecordsPerClaim": "many"},
	}); err == nil {
		t.Fatal("nestedLimits(malformed) error = nil, want failure")
	}
}

// TestRunWithTimeoutFailsSlowWork proves the shared wall-time runner fails
// a collection that outruns ClaimTimeoutSeconds instead of waiting
// unbounded. Both entry modes (local flags and SDK stdio) run through it,
// so one mechanism test covers the bound behind both.
func TestRunWithTimeoutFailsSlowWork(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	defer close(release)
	bounds := collector.DefaultResourceUse()
	bounds.ClaimTimeoutSeconds = 1
	_, err := runWithTimeout(func() (sdk.Result, error) {
		<-release
		return sdk.Result{}, nil
	}, bounds)
	if err == nil || !strings.Contains(err.Error(), "wall-time bound of 1 seconds exceeded") {
		t.Fatalf("runWithTimeout(slow) error = %v, want wall-time bound failure", err)
	}
}

// TestStdioPathCollectsRequest proves the --sdk-stdio path still collects
// after the parse/collect split and reports the request's limits: a host
// request against the complete fixture emits a complete result, and the
// request's custom claim timeout reaches the health snapshot.
func TestStdioPathCollectsRequest(t *testing.T) {
	t.Parallel()

	request := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           sdk.Claim{Scope: sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"}},
		Config: map[string]any{
			"source": map[string]any{"input": "../../testdata/complete.json"},
			"limits": map[string]any{"claimTimeoutSeconds": 60.0},
		},
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("json.Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
		t.Fatalf("run(--sdk-stdio) error = %v", err)
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("json.Unmarshal(result) error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete for the stdio fixture run", result.State)
	}
	if !strings.Contains(stderr.String(), `"claim_timeout_seconds":60`) {
		t.Fatalf("health snapshot missing the request timeout: %q", stderr.String())
	}
}

// TestMisconfiguredSchemaDirSurfacesErrorAndHealth proves an unreadable or
// missing ESHU_TERRAFORM_SCHEMA_DIR surfaces in both run's returned error and
// the stderr operator health snapshot instead of silently falling back.
func TestMisconfiguredSchemaDirSurfacesErrorAndHealth(t *testing.T) {
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", filepath.Join(t.TempDir(), "missing-schema-dir"))

	var stdout, stderr bytes.Buffer
	err := run([]string{"--input", "../../testdata/complete.json"}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("run() error = nil with invalid ESHU_TERRAFORM_SCHEMA_DIR, want error")
	}
	health := stderrHealth(t, stderr.String())
	if health["consecutive_failures"] != 1.0 {
		t.Fatalf("consecutive_failures = %v, want 1", health["consecutive_failures"])
	}
	lastError, _ := health["last_error"].(string)
	if !strings.Contains(lastError, "schema") {
		t.Fatalf("last_error = %q, want schema failure context", lastError)
	}
}

func TestLogHealthReportsRedactionKeyModeAndRuleSetVersion(t *testing.T) {
	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "")
	t.Setenv("ESHU_TFSTATE_REDACTION_RULE_SET_VERSION", "")
	var stderr bytes.Buffer
	logHealth(&stderr, health.Health{}, collector.ResourceUse{})
	var payload map[string]any
	line := strings.TrimPrefix(strings.TrimSpace(stderr.String()), "collector health: ")
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		t.Fatalf("json.Unmarshal(health line) error = %v (line=%q)", err, stderr.String())
	}
	if payload["redaction_key_mode"] != "ephemeral" {
		t.Fatalf("redaction_key_mode = %#v, want ephemeral", payload["redaction_key_mode"])
	}
	if payload["redaction_rule_set_version"] != "default-v1" {
		t.Fatalf("redaction_rule_set_version = %#v, want default-v1", payload["redaction_rule_set_version"])
	}

	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "prod-secret")
	t.Setenv("ESHU_TFSTATE_REDACTION_RULE_SET_VERSION", "ops-v3")
	stderr.Reset()
	logHealth(&stderr, health.Health{}, collector.ResourceUse{})
	line = strings.TrimPrefix(strings.TrimSpace(stderr.String()), "collector health: ")
	payload = nil
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		t.Fatalf("json.Unmarshal(health line 2) error = %v (line=%q)", err, stderr.String())
	}
	if payload["redaction_key_mode"] != "configured" {
		t.Fatalf("redaction_key_mode = %#v, want configured", payload["redaction_key_mode"])
	}
	if payload["redaction_rule_set_version"] != "ops-v3" {
		t.Fatalf("redaction_rule_set_version = %#v, want ops-v3", payload["redaction_rule_set_version"])
	}
}

// TestMissingLineageFileModeSurfacesWarningFactAndStderrLog proves both
// --input and --sdk-stdio file mode surface a classified blocking
// terraform_state_warning ResultPartial plus a structured stderr warning line
// instead of silently emitting an empty-lineage snapshot.
func TestMissingLineageFileModeSurfacesWarningFactAndStderrLog(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing-lineage.tfstate")
	if err := os.WriteFile(missingPath, []byte(`{"format_version":"1.0","serial":4,"lineage":null,"resources":[]}`), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}

	assertMissingIdentityOutput := func(t *testing.T, stdout, stderr string) {
		t.Helper()
		var result sdk.Result
		if err := json.Unmarshal([]byte(stdout), &result); err != nil {
			t.Fatalf("json.Unmarshal(result) error = %v (stdout=%q)", err, stdout)
		}
		if result.State != sdk.ResultPartial {
			t.Fatalf("State = %q, want partial", result.State)
		}
		if len(result.Facts) != 1 || result.Facts[0].Kind != collector.FactKindStateWarning {
			t.Fatalf("facts = %+v, want 1 terraform_state_warning and 0 snapshots", result.Facts)
		}
		payload := result.Facts[0].Payload
		if payload["warning_kind"] != collector.WarningKindMissingIdentity || payload["reason"] != collector.ReasonMissingLineage ||
			payload["severity"] != collector.SeverityBlocking || payload["actionability"] != collector.ActionabilityBlockingEvidence {
			t.Fatalf("warning payload = %#v", payload)
		}
		if strings.Contains(stdout, missingPath) || strings.Contains(stderr, missingPath) {
			t.Fatalf("output leaked local state path %q", missingPath)
		}
		if !strings.Contains(stderr, "collector warning: ") || !strings.Contains(stderr, `"warning_kind":"state_missing_identity"`) {
			t.Fatalf("stderr missing structured warning line: %q", stderr)
		}
		// Health JSON parsing must still succeed cleanly after warning line.
		_ = stderrHealth(t, stderr)
	}

	t.Run("local flags", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if err := run([]string{"--input", missingPath}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("run(--input missing lineage) error = %v, want nil with partial warning", err)
		}
		assertMissingIdentityOutput(t, stdout.String(), stderr.String())
	})

	t.Run("sdk-stdio file input", func(t *testing.T) {
		request := sdkRequest{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           sdk.Claim{Scope: sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"}},
			Config: map[string]any{
				"source": map[string]any{"input": missingPath},
			},
		}
		var stdin bytes.Buffer
		if err := json.NewEncoder(&stdin).Encode(request); err != nil {
			t.Fatalf("json.Encode(request) error = %v", err)
		}
		var stdout, stderr bytes.Buffer
		if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
			t.Fatalf("run(--sdk-stdio file missing lineage) error = %v, want nil with partial warning", err)
		}
		assertMissingIdentityOutput(t, stdout.String(), stderr.String())
	})
}

// TestParseSDKStdioUsesSharedDecodeContract pins the SDK stdio decode and
// protocol gate parseSDKStdio delegates to: error prefixes, the untrimmed
// protocol value in the message, unknown-field rejection, and the
// single-value rule.
func TestParseSDKStdioUsesSharedDecodeContract(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		input   string
		wantMsg string
	}{
		{"unknown field", `{"protocol_version":"collector-sdk/v1alpha1","surprise":1}`, "decode SDK request:"},
		{"trailing value", `{"protocol_version":"collector-sdk/v1alpha1"} {}`, "decode SDK request: trailing JSON value"},
		{"trailing garbage", `{"protocol_version":"collector-sdk/v1alpha1"} [`, "decode SDK request trailer:"},
		{"unsupported protocol", `{"protocol_version":" nope "}`, `protocol_version " nope " is unsupported`},
	}
	for _, tc := range cases {
		_, err := parseSDKStdio(strings.NewReader(tc.input))
		if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantMsg)
		}
	}
}

// TestLiveReaderFactoryWiresMultiBackendReaderAndBlockingWarnings proves the
// production liveReaderFactory constructs a MultiBackendReader across all
// supported backends (failing closed on untrusted enterprise backend endpoints)
// and that logBlockingWarnings logs encrypted and unsupported-version warnings.
func TestLiveReaderFactoryWiresMultiBackendReaderAndBlockingWarnings(t *testing.T) {
	t.Setenv("AWS_S3_ENDPOINT", "")
	t.Setenv("AWS_STS_ENDPOINT", "")
	t.Setenv(collector.GCSEndpointEnv, "")
	t.Setenv(collector.AzureBlobEndpointEnv, "")
	t.Setenv(collector.TFEEndpointEnv, "")

	reader, err := liveReaderFactory()
	if err != nil {
		t.Fatalf("liveReaderFactory() error = %v", err)
	}
	multi, ok := reader.(*collector.MultiBackendReader)
	if !ok {
		t.Fatalf("liveReaderFactory() returned %T, want *collector.MultiBackendReader", reader)
	}
	if multi.S3 == nil || multi.GCS == nil || multi.AzureRM == nil || multi.Remote == nil {
		t.Fatalf("MultiBackendReader missing backend reader: %+v", multi)
	}

	for _, envName := range []string{
		collector.GCSEndpointEnv,
		collector.AzureBlobEndpointEnv,
		collector.TFEEndpointEnv,
	} {
		t.Run("fail_closed_"+envName, func(t *testing.T) {
			t.Setenv(envName, "http://169.254.169.254")
			if _, err := liveReaderFactory(); err == nil {
				t.Fatalf("liveReaderFactory() with untrusted %s = nil, want error", envName)
			}
		})
	}

	var stderr bytes.Buffer
	logBlockingWarnings(&stderr, sdk.Result{
		Facts: []sdk.Fact{
			{
				Kind: collector.FactKindStateWarning,
				Payload: map[string]any{
					"warning_kind":  collector.WarningKindUnsupportedEncryptedState,
					"reason":        collector.ReasonEncryptedState,
					"severity":      collector.SeverityWarning,
					"actionability": collector.ActionabilityOperatorActionRequired,
					"source":        "state_snapshot",
				},
			},
			{
				Kind: collector.FactKindStateWarning,
				Payload: map[string]any{
					"warning_kind":  collector.WarningKindUnsupportedStateVersion,
					"reason":        collector.ReasonUnsupportedStateVersion,
					"severity":      collector.SeverityWarning,
					"actionability": collector.ActionabilityUpgradeStateFormat,
					"source":        "state_snapshot",
				},
			},
		},
	})
	out := stderr.String()
	for _, want := range []string{
		`"warning_kind":"unsupported_encrypted_state"`,
		`"warning_kind":"unsupported_state_version"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("logBlockingWarnings stderr missing %s: %q", want, out)
		}
	}
}
