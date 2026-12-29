// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type spyDefaultHandler struct {
	mu    sync.Mutex
	count int
}

func (h *spyDefaultHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *spyDefaultHandler) Handle(context.Context, slog.Record) error {
	h.mu.Lock()
	h.count++
	h.mu.Unlock()
	return nil
}
func (h *spyDefaultHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *spyDefaultHandler) WithGroup(string) slog.Handler      { return h }

func canonicalLogRecords(stderr string) []map[string]any {
	var records []map[string]any
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec["service_name"] == collector.ServiceName {
			records = append(records, rec)
		}
	}
	return records
}

func findSpan(spans []sdktrace.ReadOnlySpan, name string) sdktrace.ReadOnlySpan {
	for _, s := range spans {
		if s.Name() == name {
			return s
		}
	}
	return nil
}

func labelsMatch(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func findCounter(tel *sdk.Telemetry, name string, wantLabels map[string]string) (sdk.CounterDelta, bool) {
	if tel == nil {
		return sdk.CounterDelta{}, false
	}
	for _, c := range tel.Counters {
		if c.Name == name && labelsMatch(c.Labels, wantLabels) {
			return c, true
		}
	}
	return sdk.CounterDelta{}, false
}

func findHistogram(tel *sdk.Telemetry, name string, wantLabels map[string]string) (sdk.HistogramDelta, bool) {
	if tel == nil {
		return sdk.HistogramDelta{}, false
	}
	for _, h := range tel.Histograms {
		if h.Name == name && labelsMatch(h.Labels, wantLabels) {
			return h, true
		}
	}
	return sdk.HistogramDelta{}, false
}

type lockSkippingStubReader struct {
	body []byte
}

func (s lockSkippingStubReader) GetObject(_ context.Context, _, _, _ string) (collector.StateObject, error) {
	return collector.StateObject{Body: s.body, ETag: "etag-telemetry-1"}, nil
}

func (s lockSkippingStubReader) ListKeys(_ context.Context, _, _, _ string) ([]string, error) {
	return []string{"envs/secret-key.tflock", "envs/secret-key.tfstate.backup", "envs/secret-key.tfstate"}, nil
}

func TestLiveStdioTelemetryTraceContextLogsAndRedaction(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	spy := &spyDefaultHandler{}
	prevDefault := slog.Default()
	slog.SetDefault(slog.New(spy))
	t.Cleanup(func() { slog.SetDefault(prevDefault) })

	prevFactory := liveReaderFactory
	liveReaderFactory = func() (collector.SourceReader, error) {
		return lockSkippingStubReader{
			body: []byte(`{"version":4,"serial":9,"lineage":"lin-telemetry-live","outputs":{"db_pass":{"sensitive":true,"value":"super-secret-db-pass-999"}},"resources":[{"mode":"managed","type":"aws_s3_bucket","name":"sensitive_bucket","instances":[{"attributes":{"id":"b-1","password":"super-secret-attr-888"}}]}]}`),
		}, nil
	}
	t.Cleanup(func() { liveReaderFactory = prevFactory })

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"

	req := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Contract:        collector.Contract(),
		TraceContext: &sdk.TraceContext{
			Traceparent: "00-" + wantTraceID + "-" + parentSpanID + "-01",
			Tracestate:  "eshu=host",
		},
		Config: map[string]any{
			"discovery": map[string]any{
				"backend_filters": []any{
					map[string]any{
						"target_scope_id": "prod-aws",
						"backend_kind":    "s3",
						"bucket":          "secret-prod-bucket",
						"region":          "us-east-1",
					},
				},
			},
			"target_scopes": []any{
				map[string]any{
					"target_scope_id":  "prod-aws",
					"provider":         "aws",
					"deployment_mode":  "account_local",
					"allowed_regions":  []any{"us-east-1"},
					"allowed_backends": []any{"s3"},
				},
			},
		},
	}

	var stdin, stdout, stderr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(req); err != nil {
		t.Fatalf("encode request: %v", err)
	}

	sr := tracetest.NewSpanRecorder()
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
		now:                    time.Now,
		spanProcessor:          sr,
		disableGlobalProviders: true,
	}); err != nil {
		t.Fatalf("runWithOptions() error = %v, stderr = %s", err, stderr.String())
	}

	// Zero records may touch slog.Default().
	if spy.count != 0 {
		t.Fatalf("slog.Default() received %d records, want 0", spy.count)
	}

	// stdout must be pure JSON decoding cleanly into sdk.Result.
	var result sdk.Result
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	if err := dec.Decode(&result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v (stdout=%q)", err, stdout.String())
	}
	if dec.More() {
		t.Fatalf("stdout contains trailing data after Result JSON: %q", stdout.String())
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK ValidateResult rejected Result.Telemetry: %v", err)
	}
	if result.Telemetry == nil {
		t.Fatal("Result.Telemetry = nil, want populated metrics")
	}

	for _, c := range result.Telemetry.Counters {
		if !strings.HasPrefix(c.Name, collector.MetricsPrefix) {
			t.Fatalf("counter %q lacks metrics prefix %q", c.Name, collector.MetricsPrefix)
		}
	}
	for _, h := range result.Telemetry.Histograms {
		if !strings.HasPrefix(h.Name, collector.MetricsPrefix) {
			t.Fatalf("histogram %q lacks metrics prefix %q", h.Name, collector.MetricsPrefix)
		}
	}
	if c, ok := findCounter(result.Telemetry, metricClaimsTotal, map[string]string{"mode": modeStdioLive, "outcome": outcomeComplete}); !ok || c.Value != 1 {
		t.Fatalf("claims counter = (%+v, %v), want value 1", c, ok)
	}
	if c, ok := findCounter(result.Telemetry, metricStatesReadTotal, map[string]string{"backend_kind": "s3", "outcome": outcomeComplete}); !ok || c.Value != 1 {
		t.Fatalf("states_read counter = (%+v, %v), want value 1", c, ok)
	}
	if h, ok := findHistogram(result.Telemetry, metricReadDurationSeconds, map[string]string{"backend_kind": "s3", "outcome": outcomeComplete}); !ok || h.Count != 1 {
		t.Fatalf("read_duration histogram = (%+v, %v), want count 1", h, ok)
	}
	if c, ok := findCounter(result.Telemetry, metricFactsEmittedTotal, map[string]string{"fact_kind": collector.FactKindStateResource}); !ok || c.Value != 1 {
		t.Fatalf("facts_emitted resource counter = (%+v, %v), want value 1", c, ok)
	}

	// Verify spans post-shutdown via tracetest.SpanRecorder.
	spans := sr.Ended()
	collectSpan := findSpan(spans, spanCollect)
	readSpan := findSpan(spans, spanRead)
	if collectSpan == nil || readSpan == nil {
		t.Fatalf("recorded spans = %d, want both %q and %q", len(spans), spanCollect, spanRead)
	}
	if collectSpan.SpanContext().TraceID().String() != wantTraceID {
		t.Fatalf("collect span trace_id = %s, want %s", collectSpan.SpanContext().TraceID(), wantTraceID)
	}
	if collectSpan.Parent().SpanID().String() != parentSpanID {
		t.Fatalf("collect span parent = %s, want %s", collectSpan.Parent().SpanID(), parentSpanID)
	}
	if collectSpan.SpanContext().TraceState().Get("eshu") != "host" {
		t.Fatalf("collect span tracestate = %q, want eshu=host", collectSpan.SpanContext().TraceState().String())
	}
	if readSpan.SpanContext().TraceID().String() != wantTraceID {
		t.Fatalf("read span trace_id = %s, want %s", readSpan.SpanContext().TraceID(), wantTraceID)
	}
	if readSpan.Parent().SpanID() != collectSpan.SpanContext().SpanID() {
		t.Fatalf("read span parent = %s, want collect span %s", readSpan.Parent().SpanID(), collectSpan.SpanContext().SpanID())
	}

	// Verify canonical JSON log on stderr with trace correlation and health line last.
	logs := canonicalLogRecords(stderr.String())
	if len(logs) == 0 {
		t.Fatalf("stderr missing canonical JSON log lines: %q", stderr.String())
	}
	if logs[0]["trace_id"] != wantTraceID {
		t.Fatalf("log trace_id = %v, want %s", logs[0]["trace_id"], wantTraceID)
	}
	if logs[0]["span_id"] != collectSpan.SpanContext().SpanID().String() {
		t.Fatalf("log span_id = %v, want %s", logs[0]["span_id"], collectSpan.SpanContext().SpanID().String())
	}
	_ = stderrHealth(t, stderr.String())

	// Redaction check: neither stdout, stderr, nor spans may leak secrets or bucket/key names.
	combined := stdout.String() + "\n" + stderr.String()
	for _, forbidden := range []string{
		"super-secret-db-pass-999",
		"super-secret-attr-888",
		"secret-prod-bucket",
		"secret-key.tfstate",
		"secret-key.tflock",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("output leaked sensitive value %q", forbidden)
		}
	}
}

func TestStdioTraceContextEnvFallbackPostShutdown(t *testing.T) {
	const envTraceID = "11111111111111111111111111111111"
	const envSpanID = "2222222222222222"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("TRACEPARENT", "00-"+envTraceID+"-"+envSpanID+"-01")
	t.Setenv("TRACESTATE", "vendor=env")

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

	sr := tracetest.NewSpanRecorder()
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
		now:                    time.Now,
		spanProcessor:          sr,
		disableGlobalProviders: true,
	}); err != nil {
		t.Fatalf("runWithOptions() error = %v", err)
	}

	collectSpan := findSpan(sr.Ended(), spanCollect)
	readSpan := findSpan(sr.Ended(), spanRead)
	if collectSpan == nil || readSpan == nil {
		t.Fatalf("expected %q and %q spans, got %d", spanCollect, spanRead, len(sr.Ended()))
	}
	if collectSpan.SpanContext().TraceID().String() != envTraceID || collectSpan.Parent().SpanID().String() != envSpanID {
		t.Fatalf("env fallback span context = trace:%s parent:%s", collectSpan.SpanContext().TraceID(), collectSpan.Parent().SpanID())
	}
	if collectSpan.SpanContext().TraceState().Get("vendor") != "env" {
		t.Fatalf("env fallback tracestate = %q, want vendor=env", collectSpan.SpanContext().TraceState().String())
	}

	logs := canonicalLogRecords(stderr.String())
	if len(logs) == 0 || logs[0]["trace_id"] != envTraceID {
		t.Fatalf("stderr canonical log missing env trace_id %s: %#v", envTraceID, logs)
	}
}

func TestTelemetryWarningsTerminalAndErrorOutcomes(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	t.Run("partial_warning_counter", func(t *testing.T) {
		prev := liveReaderFactory
		liveReaderFactory = func() (collector.SourceReader, error) {
			return stubLiveReader{body: []byte(`{"serial":4,"lineage":"lin-enc","encryption_version":"v0","encrypted_data":"CIPHER-SECRET"}`)}, nil
		}
		t.Cleanup(func() { liveReaderFactory = prev })

		req := sdkRequest{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           demoClaim(),
			Contract:        collector.Contract(),
			Config: map[string]any{
				"discovery": map[string]any{
					"backend_filters": []any{
						map[string]any{"backend_kind": "s3", "bucket": "enc-bkt", "key": "a.tfstate", "region": "us-east-1"},
					},
				},
			},
		}
		var stdin, stdout, stderr bytes.Buffer
		_ = json.NewEncoder(&stdin).Encode(req)
		sr := tracetest.NewSpanRecorder()
		if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
			now:                    time.Now,
			spanProcessor:          sr,
			disableGlobalProviders: true,
		}); err != nil {
			t.Fatalf("runWithOptions() error = %v", err)
		}
		var result sdk.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("unmarshal stdout: %v", err)
		}
		if c, ok := findCounter(result.Telemetry, metricWarningsTotal, map[string]string{"warning_kind": collector.WarningKindUnsupportedEncryptedState}); !ok || c.Value != 1 {
			t.Fatalf("warnings counter = (%+v, %v), want 1", c, ok)
		}
		if strings.Contains(stdout.String()+stderr.String(), "CIPHER-SECRET") {
			t.Fatal("output leaked encrypted_data ciphertext")
		}
	})

	t.Run("terminal_and_error_span_status", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		sr := tracetest.NewSpanRecorder()
		if err := runWithOptions([]string{"--input", "../../testdata/complete.json", "--max-records", "1"}, strings.NewReader(""), &stdout, &stderr, runOptions{
			now:                    time.Now,
			spanProcessor:          sr,
			disableGlobalProviders: true,
		}); err != nil {
			t.Fatalf("runWithOptions(terminal) error = %v", err)
		}
		if cs := findSpan(sr.Ended(), spanCollect); cs == nil || cs.Status().Code != codes.Error {
			t.Fatalf("terminal collect span = %v, want Error status", cs)
		}

		stdout.Reset()
		stderr.Reset()
		srErr := tracetest.NewSpanRecorder()
		if err := runWithOptions([]string{"--input", "/nonexistent/path/secret.tfstate"}, strings.NewReader(""), &stdout, &stderr, runOptions{
			now:                    time.Now,
			spanProcessor:          srErr,
			disableGlobalProviders: true,
		}); err == nil {
			t.Fatal("runWithOptions(missing file) error = nil, want error")
		}
		if cs := findSpan(srErr.Ended(), spanCollect); cs == nil || cs.Status().Code != codes.Error {
			t.Fatalf("error collect span = %v, want Error status", cs)
		}
		_ = stderrHealth(t, stderr.String())
	})
}

func TestBoundedNonFatalOTLPShutdownPreservesStdoutPurity(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+ln.Addr().String())
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")

	req := sdkRequest{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
		Contract:        collector.Contract(),
		Config: map[string]any{
			"source": map[string]any{"input": "../../testdata/complete.json"},
		},
	}
	var stdin, stdout, stderr bytes.Buffer
	_ = json.NewEncoder(&stdin).Encode(req)

	start := time.Now()
	if err := runWithOptions([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr, runOptions{
		now:                    time.Now,
		disableGlobalProviders: true,
		shutdownTimeout:        120 * time.Millisecond,
	}); err != nil {
		t.Fatalf("runWithOptions(blackhole OTLP) must not fail, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("bounded shutdown took %v, want < 2s", elapsed)
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("stdout corrupted under OTLP timeout: %v (stdout=%q)", err, stdout.String())
	}
	if result.State != sdk.ResultComplete || result.Telemetry == nil {
		t.Fatalf("result = (%q, tel=%v), want complete with telemetry", result.State, result.Telemetry)
	}
	_ = stderrHealth(t, stderr.String())
}

func TestClosedTelemetryLabelNormalizers(t *testing.T) {
	t.Parallel()

	if got := closedMode("unexpected-mode"); got != modeLocalFlags {
		t.Fatalf("closedMode(unknown) = %q, want %q", got, modeLocalFlags)
	}
	for in, want := range map[string]string{
		"s3": "s3", "GCS": "gcs", "azurerm": "azurerm", "cloud": "remote",
		"remote": "remote", "local": "local", "multi": "multi", "s3://secret-bucket": "unknown",
	} {
		if got := closedBackendKind(in); got != want {
			t.Fatalf("closedBackendKind(%q) = %q, want %q", in, got, want)
		}
	}
	for state, want := range map[sdk.ResultState]string{
		sdk.ResultComplete: outcomeComplete, sdk.ResultPartial: outcomePartial,
		sdk.ResultUnchanged: outcomeUnchanged, sdk.ResultRetryable: outcomeRetryable,
		sdk.ResultTerminal: outcomeTerminal, sdk.ResultState("bogus"): outcomeError,
	} {
		if got := closedOutcome(state, nil); got != want {
			t.Fatalf("closedOutcome(%q) = %q, want %q", state, got, want)
		}
	}
	if got := closedFactKind("secret.fact.kind"); got != "other" {
		t.Fatalf("closedFactKind(unknown) = %q, want other", got)
	}
	if got := closedWarningKind(collector.WarningKindProviderSchemaNotCovered); got != collector.WarningKindProviderSchemaNotCovered {
		t.Fatalf("closedWarningKind(provider_schema_not_covered) = %q, want %q", got, collector.WarningKindProviderSchemaNotCovered)
	}
	if got := closedWarningKind("secret-warning"); got != "other" {
		t.Fatalf("closedWarningKind(unknown) = %q, want other", got)
	}
	if got := liveBackendKind(collector.LiveConfig{}); got != backendKindUnknown {
		t.Fatalf("liveBackendKind(empty) = %q, want unknown", got)
	}
	if got := liveBackendKind(collector.LiveConfig{
		Seeds:          []collector.DiscoverySeed{{Kind: collector.BackendGCS}},
		BackendFilters: []collector.DiscoveryBackendFilter{{BackendKind: collector.BackendAzureRM}},
	}); got != backendKindMulti {
		t.Fatalf("liveBackendKind(mixed) = %q, want multi", got)
	}
}
