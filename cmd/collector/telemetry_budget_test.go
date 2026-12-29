// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestMissingStatePathNeverLeaksToStderrOrStdout(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	const secretPath = "/nonexistent/secret-prod/terraform.tfstate"

	assertNoLeak := func(t *testing.T, err error, stdout, stderr string) {
		t.Helper()
		if err == nil {
			t.Fatal("expected error for missing state file, got nil")
		}
		if got := classifyErrorKind(err); got != errorKindInputOpenFailed {
			t.Fatalf("classifyErrorKind(err) = %q, want %q", got, errorKindInputOpenFailed)
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("errors.Is(err, os.ErrNotExist) = false, want wrapped cause preserved")
		}
		for _, surface := range []struct {
			name string
			body string
		}{
			{"stdout", stdout},
			{"stderr", stderr},
			{"err.Error()", err.Error()},
		} {
			if strings.Contains(surface.body, secretPath) || strings.Contains(surface.body, "secret-prod") {
				t.Fatalf("%s leaked raw state path: %q", surface.name, surface.body)
			}
		}
		h := stderrHealth(t, stderr)
		if h["last_error"] != errorKindInputOpenFailed {
			t.Fatalf("health.last_error = %v, want %q", h["last_error"], errorKindInputOpenFailed)
		}
	}

	t.Run("local_flags", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := runWithOptions([]string{"--input", secretPath}, strings.NewReader(""), &stdout, &stderr, runOptions{
			now:                    time.Now,
			disableGlobalProviders: true,
		})
		assertNoLeak(t, err, stdout.String(), stderr.String())
	})

	t.Run("sdk_stdio_file", func(t *testing.T) {
		req := sdkRequest{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           demoClaim(),
			Contract:        collector.Contract(),
			Config: map[string]any{
				"source": map[string]any{"input": secretPath},
			},
		}
		var stdin, stdout, stderr bytes.Buffer
		if err := json.NewEncoder(&stdin).Encode(req); err != nil {
			t.Fatalf("encode request: %v", err)
		}
		err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
			now:                    time.Now,
			disableGlobalProviders: true,
		})
		assertNoLeak(t, err, stdout.String(), stderr.String())
	})
}

func TestClassifyErrorKindClosedVocabulary(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"classified", &classifiedError{kind: errorKindEncodeFailed, cause: errors.New("broken pipe")}, errorKindEncodeFailed},
		{"deadline", context.DeadlineExceeded, errorKindClaimTimeout},
		{"schema", errors.New("load ESHU_TERRAFORM_SCHEMA_DIR /secret/dir: not found"), errorKindSchemaLoadFailed},
		{"path_error", &os.PathError{Op: "open", Path: "/secret/prod.tfstate", Err: os.ErrNotExist}, errorKindInputOpenFailed},
		{"fallback", errors.New("https://user:pass@internal.invalid/state"), errorKindCollectionFailed},
	}
	for _, tc := range cases {
		if got := classifyErrorKind(tc.err); got != tc.want {
			t.Errorf("%s: classifyErrorKind() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestStdoutBudgetDropsTelemetryPreservingFacts(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	newStdioInput := func(t *testing.T) *bytes.Buffer {
		t.Helper()
		req := sdkRequest{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           demoClaim(),
			Contract:        collector.Contract(),
			Config: map[string]any{
				"source": map[string]any{"input": "../../testdata/complete.json"},
			},
		}
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(req); err != nil {
			t.Fatalf("encode request: %v", err)
		}
		return &buf
	}

	// First run with default budget to measure sizes with and without telemetry.
	fixedNow := func() time.Time { return time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC) }
	var baseOut, baseErr bytes.Buffer
	if err := runWithOptions([]string{"--sdk-stdio"}, newStdioInput(t), &baseOut, &baseErr, runOptions{
		now:                    fixedNow,
		disableGlobalProviders: true,
	}); err != nil {
		t.Fatalf("baseline run error = %v", err)
	}
	var baseResult sdk.Result
	if err := json.Unmarshal(baseOut.Bytes(), &baseResult); err != nil {
		t.Fatalf("unmarshal baseline stdout: %v", err)
	}
	if baseResult.Telemetry == nil || len(baseResult.Facts) == 0 {
		t.Fatalf("baseline result missing telemetry (%v) or facts (%d)", baseResult.Telemetry != nil, len(baseResult.Facts))
	}
	withTelLen := baseOut.Len()
	noTelCopy := baseResult
	noTelCopy.Telemetry = nil
	noTelBytes, err := marshalOutput(true, noTelCopy, nil)
	if err != nil {
		t.Fatalf("marshal without telemetry: %v", err)
	}
	if len(noTelBytes) >= withTelLen {
		t.Fatalf("expected telemetry to add bytes: without=%d with=%d", len(noTelBytes), withTelLen)
	}

	// Cap sits at the midpoint between facts-only length and with-telemetry length
	// so minor float-formatting variance in duration_seconds never flakes the drop.
	capBytes := len(noTelBytes) + (withTelLen-len(noTelBytes))/2
	if capBytes >= withTelLen {
		capBytes = withTelLen - 1
	}
	var trimmedOut, trimmedErr bytes.Buffer
	if err := runWithOptions([]string{"--sdk-stdio"}, newStdioInput(t), &trimmedOut, &trimmedErr, runOptions{
		now:                    fixedNow,
		disableGlobalProviders: true,
		maxResultBytes:         capBytes,
	}); err != nil {
		t.Fatalf("budget-capped run error = %v", err)
	}
	if trimmedOut.Len() > capBytes {
		t.Fatalf("trimmed stdout = %d bytes, want <= %d", trimmedOut.Len(), capBytes)
	}
	var trimmedResult sdk.Result
	if err := json.Unmarshal(trimmedOut.Bytes(), &trimmedResult); err != nil {
		t.Fatalf("unmarshal trimmed stdout: %v", err)
	}
	if trimmedResult.Telemetry != nil {
		t.Fatal("expected Result.Telemetry to be dropped when over budget")
	}
	if len(trimmedResult.Facts) != len(baseResult.Facts) {
		t.Fatalf("trimmed facts = %d, want %d (facts must survive)", len(trimmedResult.Facts), len(baseResult.Facts))
	}

	logs := canonicalLogRecords(trimmedErr.String())
	foundDropWarn := false
	for _, rec := range logs {
		if rec["message"] == "collector.telemetry_dropped_over_budget" {
			foundDropWarn = true
			if rec["severity_text"] != "WARN" {
				t.Fatalf("drop warning severity_text = %v, want WARN", rec["severity_text"])
			}
			if rec["encoded_bytes"] == nil || rec["trimmed_bytes"] == nil || rec["max_result_bytes"] == nil {
				t.Fatalf("drop warning missing byte counts: %#v", rec)
			}
		}
	}
	if !foundDropWarn {
		t.Fatalf("stderr missing collector.telemetry_dropped_over_budget WARN: %q", trimmedErr.String())
	}
	// Health line must remain the final stderr line.
	_ = stderrHealth(t, trimmedErr.String())
}

func TestFinalizeWithCanceledContextStillCollectsAndShutsDown(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	var stderr bytes.Buffer
	sr := tracetest.NewSpanRecorder()
	req := sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Contract:        collector.Contract(),
	}
	telCtx, telRT := bootstrapTelemetry(context.Background(), &stderr, req, runOptions{
		now:                    time.Now,
		spanProcessor:          sr,
		disableGlobalProviders: true,
	})
	collectCtx, collectSpan := telRT.startCollectSpan(telCtx, modeStdioFile, string(collector.BackendLocal))
	_, readSpan := telRT.startReadSpan(collectCtx, modeStdioFile, string(collector.BackendLocal))
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           demoClaim(),
	}
	telRT.observeRun(collectCtx, collectSpan, readSpan, modeStdioFile, string(collector.BackendLocal), 25*time.Millisecond, result, nil)

	canceledCtx, cancel := context.WithCancel(telCtx)
	cancel()

	telRT.finalize(canceledCtx, &result)

	if result.Telemetry == nil {
		t.Fatal("finalize(canceledCtx) produced nil Result.Telemetry, want populated metrics")
	}
	if c, ok := findCounter(result.Telemetry, metricClaimsTotal, map[string]string{"mode": modeStdioFile, "outcome": outcomeComplete}); !ok || c.Value != 1 {
		t.Fatalf("claims counter after canceled finalize = (%+v, %v), want 1", c, ok)
	}
	if h, ok := findHistogram(result.Telemetry, metricReadDurationSeconds, map[string]string{"backend_kind": "local", "outcome": outcomeComplete}); !ok || h.Count != 1 {
		t.Fatalf("read_duration histogram after canceled finalize = (%+v, %v), want count 1", h, ok)
	}
	if findSpan(sr.Ended(), spanCollect) == nil || findSpan(sr.Ended(), spanRead) == nil {
		t.Fatalf("expected ended spans after canceled finalize, got %d", len(sr.Ended()))
	}
	if strings.Contains(stderr.String(), "collect_telemetry") {
		t.Fatalf("finalize(canceledCtx) logged unexpected snapshot error: %q", stderr.String())
	}
}

func TestReadDurationHistogramExplicitSecondsBounds(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	req := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Contract:        collector.Contract(),
		Config: map[string]any{
			"source": map[string]any{"input": "../../testdata/complete.json"},
		},
	}
	var stdin, stdout, stderr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(req); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
		now:                    time.Now,
		disableGlobalProviders: true,
	}); err != nil {
		t.Fatalf("runWithOptions() error = %v", err)
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal stdout: %v", err)
	}
	h, ok := findHistogram(result.Telemetry, metricReadDurationSeconds, map[string]string{
		"backend_kind": string(collector.BackendLocal),
		"outcome":      outcomeComplete,
	})
	if !ok {
		t.Fatalf("missing %s histogram in %+v", metricReadDurationSeconds, result.Telemetry)
	}
	wantBounds := []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
	if !slices.Equal(h.Bounds, wantBounds) {
		t.Fatalf("histogram Bounds = %v, want %v", h.Bounds, wantBounds)
	}
	if len(h.BucketCounts) != len(wantBounds)+1 {
		t.Fatalf("len(BucketCounts) = %d, want %d", len(h.BucketCounts), len(wantBounds)+1)
	}
	if h.Count != 1 {
		t.Fatalf("histogram Count = %d, want 1", h.Count)
	}
}

func TestBootstrapFailureDegradesNonFatallyWithoutLeakingOTLP(t *testing.T) {
	spy := &spyDefaultHandler{}
	prevDefault := slog.Default()
	slog.SetDefault(slog.New(spy))
	t.Cleanup(func() { slog.SetDefault(prevDefault) })

	cases := []struct {
		name      string
		endpoint  string
		protocol  string
		forbidden []string
	}{
		{
			name:      "malformed_endpoint_with_credentials",
			endpoint:  "http://user:otlp-super-secret@bad host:4318",
			protocol:  "http/protobuf",
			forbidden: []string{"otlp-super-secret", "bad host"},
		},
		{
			name:      "unsupported_protocol",
			endpoint:  "http://collector.internal:4318",
			protocol:  "ftp-secret-proto",
			forbidden: []string{"ftp-secret-proto", "collector.internal"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.endpoint)
			t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", tc.protocol)

			req := sdkRequest{
				ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
				Claim:           demoClaim(),
				Contract:        collector.Contract(),
				Config: map[string]any{
					"source": map[string]any{"input": "../../testdata/complete.json"},
				},
			}
			var stdin, stdout, stderr bytes.Buffer
			if err := json.NewEncoder(&stdin).Encode(req); err != nil {
				t.Fatalf("encode request: %v", err)
			}

			if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
				now:                    time.Now,
				disableGlobalProviders: true,
			}); err != nil {
				t.Fatalf("telemetry bootstrap failure must be non-fatal, got: %v", err)
			}

			var result sdk.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatalf("stdout invalid JSON under degraded telemetry: %v", err)
			}
			if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
				t.Fatalf("result = (state=%q, facts=%d), want complete with facts", result.State, len(result.Facts))
			}
			if result.Telemetry != nil {
				t.Fatalf("degraded bootstrap Result.Telemetry = %+v, want nil", result.Telemetry)
			}

			logs := canonicalLogRecords(stderr.String())
			foundWarn := false
			for _, rec := range logs {
				if rec["message"] == "collector.telemetry_bootstrap_degraded" &&
					rec["severity_text"] == "WARN" &&
					rec["error_kind"] == errorKindTelemetryBootstrapFailed {
					foundWarn = true
				}
			}
			if !foundWarn {
				t.Fatalf("stderr missing canonical degraded bootstrap WARN: %q", stderr.String())
			}
			combined := stdout.String() + "\n" + stderr.String()
			for _, bad := range tc.forbidden {
				if strings.Contains(combined, bad) {
					t.Fatalf("output leaked OTLP value %q", bad)
				}
			}
			_ = stderrHealth(t, stderr.String())
		})
	}
	if spy.count != 0 {
		t.Fatalf("slog.Default() received %d records, want 0", spy.count)
	}
}
