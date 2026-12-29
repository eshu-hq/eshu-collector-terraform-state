// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
)

func TestLoggerFromContextUsesInjectedCanonicalLoggerAndNeverSlogDefault(t *testing.T) {
	defaultHandler := &captureSlogHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(defaultHandler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// Calling without an injected logger uses the canonical fallback logger,
	// never slog.Default().
	fallback := LoggerFromContext(context.Background())
	if fallback == nil || fallback == slog.Default() {
		t.Fatalf("LoggerFromContext(empty) = %v, want non-nil canonical logger distinct from slog.Default()", fallback)
	}
	logSkippedStateObjects(context.Background(), BackendS3, 2)
	if len(defaultHandler.records) != 0 {
		t.Fatalf("slog.Default() received %d records on fallback path, want 0", len(defaultHandler.records))
	}

	// nil context and nil logger behave safely.
	//nolint:staticcheck // intentionally exercising nil context handling
	var nilCtx context.Context
	if got := WithLogger(nilCtx, nil); got == nil {
		t.Fatal("WithLogger(nil, nil) returned nil context")
	}
	if got := LoggerFromContext(nilCtx); got == nil {
		t.Fatal("LoggerFromContext(nil) returned nil logger")
	}

	// Injected canonical JSON logger receives structured records on its writer.
	var buf bytes.Buffer
	bootstrap, err := telemetrycontract.NewBootstrap(ServiceName)
	if err != nil {
		t.Fatalf("NewBootstrap() error = %v", err)
	}
	canonical := telemetrycontract.NewLoggerWithWriter(bootstrap, "collector", "collector", &buf)
	ctx := WithLogger(context.Background(), canonical)
	if got := LoggerFromContext(ctx); got != canonical {
		t.Fatal("LoggerFromContext(ctx) did not return the injected logger")
	}
	LoggerFromContext(ctx).InfoContext(ctx, "canonical test record", slog.String("backend_kind", string(BackendS3)))

	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &record); err != nil {
		t.Fatalf("canonical log is not valid JSON: %v (raw=%q)", err, buf.String())
	}
	if record["service_name"] != ServiceName || record["component"] != "collector" || record["runtime_role"] != "collector" {
		t.Fatalf("canonical log missing service metadata: %#v", record)
	}
	if record["backend_kind"] != "s3" || strings.TrimSpace(record["timestamp"].(string)) == "" {
		t.Fatalf("canonical log missing expected fields: %#v", record)
	}
}
