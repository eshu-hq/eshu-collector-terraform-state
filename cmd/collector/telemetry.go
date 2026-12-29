// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	nooptrace "go.opentelemetry.io/otel/trace/noop"
	"gopkg.in/yaml.v3"
)

const (
	// Metric names under manifest.yaml spec.telemetry.metricsPrefix
	// ("eshu_dp_tfstate_"). Every label value is drawn from a closed set.
	metricClaimsTotal         = collector.MetricsPrefix + "claims_total"
	metricStatesReadTotal     = collector.MetricsPrefix + "states_read_total"
	metricFactsEmittedTotal   = collector.MetricsPrefix + "facts_emitted_total"
	metricWarningsTotal       = collector.MetricsPrefix + "warnings_total"
	metricReadDurationSeconds = collector.MetricsPrefix + "read_duration_seconds"

	// Bounded span names for collector execution.
	spanCollect = "tfstate.collect"
	spanRead    = "tfstate.read"

	// Closed mode labels.
	modeStdioFile  = "stdio_file"
	modeStdioLive  = "stdio_live"
	modeLocalFlags = "local_flags"

	// Closed outcome labels.
	outcomeComplete  = "complete"
	outcomePartial   = "partial"
	outcomeUnchanged = "unchanged"
	outcomeRetryable = "retryable"
	outcomeTerminal  = "terminal"
	outcomeError     = "error"

	// Closed backend_kind fallback labels.
	backendKindMulti   = "multi"
	backendKindUnknown = "unknown"
)

type runOptions struct {
	now                    func() time.Time
	spanProcessor          sdktrace.SpanProcessor
	disableGlobalProviders bool
	shutdownTimeout        time.Duration
	maxResultBytes         int
}

type collectorTelemetry struct {
	rt                  *sdkotel.CollectorRuntime
	logger              *slog.Logger
	tracer              trace.Tracer
	claimsTotal         metric.Int64Counter
	statesReadTotal     metric.Int64Counter
	factsEmittedTotal   metric.Int64Counter
	warningsTotal       metric.Int64Counter
	readDurationSeconds metric.Float64Histogram
}

var readDurationBucketBounds = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

var (
	manifestVersionOnce sync.Once
	manifestVersionVal  string
)

func manifestVersion() string {
	manifestVersionOnce.Do(func() {
		var parsed struct {
			Metadata struct {
				Version string `yaml:"version"`
			} `yaml:"metadata"`
		}
		if err := yaml.Unmarshal(collector.ManifestYAML, &parsed); err == nil {
			manifestVersionVal = strings.TrimSpace(parsed.Metadata.Version)
		}
	})
	return manifestVersionVal
}

func bootstrapTelemetry(ctx context.Context, stderr io.Writer, req sdk.Request, opts runOptions) (context.Context, *collectorTelemetry) {
	if ctx == nil {
		ctx = context.Background()
	}
	tracedCtx, rt, err := sdkotel.BootstrapCollector(ctx, sdkotel.CollectorConfig{
		ServiceName:            collector.ServiceName,
		ServiceVersion:         manifestVersion(),
		Component:              "collector",
		RuntimeRole:            "collector",
		LogWriter:              stderr,
		ShutdownTimeout:        opts.shutdownTimeout,
		DisableGlobalProviders: opts.disableGlobalProviders,
	}, req)
	if err != nil {
		return degradedTelemetry(ctx, stderr, req)
	}
	if opts.spanProcessor != nil {
		rt.TracerProvider.RegisterSpanProcessor(opts.spanProcessor)
	}

	tel := &collectorTelemetry{
		rt:     rt,
		logger: rt.Logger,
		tracer: rt.Tracer(""),
	}
	if err := tel.registerInstruments(rt.Meter("")); err != nil {
		_ = rt.Shutdown(context.WithoutCancel(tracedCtx))
		return degradedTelemetry(ctx, stderr, req)
	}

	return collector.WithLogger(tracedCtx, rt.Logger), tel
}

func (t *collectorTelemetry) registerInstruments(meter metric.Meter) error {
	var err error
	t.claimsTotal, err = meter.Int64Counter(
		metricClaimsTotal,
		metric.WithUnit("{claim}"),
		metric.WithDescription("Terraform state collector claims processed by mode and outcome."),
	)
	if err != nil {
		return err
	}
	t.statesReadTotal, err = meter.Int64Counter(
		metricStatesReadTotal,
		metric.WithUnit("{state}"),
		metric.WithDescription("Per-claim Terraform state read step executions by backend kind and outcome."),
	)
	if err != nil {
		return err
	}
	t.factsEmittedTotal, err = meter.Int64Counter(
		metricFactsEmittedTotal,
		metric.WithUnit("{fact}"),
		metric.WithDescription("Terraform state facts emitted by declared fact kind."),
	)
	if err != nil {
		return err
	}
	t.warningsTotal, err = meter.Int64Counter(
		metricWarningsTotal,
		metric.WithUnit("{warning}"),
		metric.WithDescription("Terraform state warnings emitted by closed warning kind."),
	)
	if err != nil {
		return err
	}
	t.readDurationSeconds, err = meter.Float64Histogram(
		metricReadDurationSeconds,
		metric.WithUnit("s"),
		metric.WithDescription("Duration of Terraform state read and parse execution in seconds."),
		metric.WithExplicitBucketBoundaries(readDurationBucketBounds...),
	)
	return err
}

func degradedTelemetry(ctx context.Context, stderr io.Writer, req sdk.Request) (context.Context, *collectorTelemetry) {
	writer := stderr
	if writer == nil {
		writer = os.Stderr
	}
	bootstrap, err := telemetrycontract.NewBootstrap(collector.ServiceName)
	if err != nil {
		bootstrap = telemetrycontract.Bootstrap{
			ServiceName:      collector.ServiceName,
			ServiceNamespace: telemetrycontract.DefaultServiceNamespace,
			MeterName:        telemetrycontract.DefaultSignalName,
			TracerName:       telemetrycontract.DefaultSignalName,
			LoggerName:       telemetrycontract.DefaultSignalName,
		}
	}
	logger := telemetrycontract.NewLoggerWithWriter(bootstrap, "collector", "collector", writer)
	tracedCtx := sdkotel.ExtractTraceContext(ctx, req.TraceContext)
	loggedCtx := collector.WithLogger(tracedCtx, logger)
	logger.WarnContext(
		loggedCtx,
		"collector.telemetry_bootstrap_degraded",
		slog.String("error_kind", errorKindTelemetryBootstrapFailed),
	)
	return loggedCtx, &collectorTelemetry{
		logger: logger,
		tracer: nooptrace.NewTracerProvider().Tracer(""),
	}
}

func (t *collectorTelemetry) startCollectSpan(ctx context.Context, mode, backendKind string) (context.Context, trace.Span) {
	return t.tracer.Start(ctx, spanCollect, trace.WithAttributes(
		attribute.String("tfstate.mode", closedMode(mode)),
		attribute.String("tfstate.backend_kind", closedBackendKind(backendKind)),
	))
}

func (t *collectorTelemetry) startReadSpan(ctx context.Context, mode, backendKind string) (context.Context, trace.Span) {
	return t.tracer.Start(ctx, spanRead, trace.WithAttributes(
		attribute.String("tfstate.mode", closedMode(mode)),
		attribute.String("tfstate.backend_kind", closedBackendKind(backendKind)),
	))
}

func (t *collectorTelemetry) observeRun(
	ctx context.Context,
	collectSpan trace.Span,
	readSpan trace.Span,
	mode string,
	backendKind string,
	readDuration time.Duration,
	result sdk.Result,
	runErr error,
) {
	safeMode := closedMode(mode)
	safeBackend := closedBackendKind(backendKind)
	outcome := closedOutcome(result.State, runErr)

	if t.rt != nil {
		t.readDurationSeconds.Record(ctx, readDuration.Seconds(), metric.WithAttributes(
			attribute.String("backend_kind", safeBackend),
			attribute.String("outcome", outcome),
		))
		t.statesReadTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String("backend_kind", safeBackend),
			attribute.String("outcome", outcome),
		))
		t.claimsTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String("mode", safeMode),
			attribute.String("outcome", outcome),
		))
	}

	factCounts := make(map[string]int64)
	warningCounts := make(map[string]int64)
	totalWarnings := 0
	if runErr == nil {
		for _, fact := range result.Facts {
			factCounts[closedFactKind(fact.Kind)]++
			if fact.Kind == collector.FactKindStateWarning {
				totalWarnings++
				rawKind, _ := fact.Payload["warning_kind"].(string)
				warningCounts[closedWarningKind(rawKind)]++
			}
		}
		if t.rt != nil {
			for kind, count := range factCounts {
				t.factsEmittedTotal.Add(ctx, count, metric.WithAttributes(
					attribute.String("fact_kind", kind),
				))
			}
			for kind, count := range warningCounts {
				t.warningsTotal.Add(ctx, count, metric.WithAttributes(
					attribute.String("warning_kind", kind),
				))
			}
		}
	}

	readSpan.SetAttributes(attribute.String("tfstate.outcome", outcome))
	if runErr != nil {
		readSpan.SetStatus(codes.Error, "read-failed")
	} else if result.State == sdk.ResultTerminal {
		readSpan.SetStatus(codes.Error, "claim-terminal")
	}
	readSpan.End()

	collectSpan.SetAttributes(
		attribute.String("tfstate.outcome", outcome),
		attribute.Int("tfstate.fact_count", len(result.Facts)),
		attribute.Int("tfstate.warning_count", totalWarnings),
	)
	switch {
	case runErr != nil:
		collectSpan.SetStatus(codes.Error, "claim-error")
		t.logger.ErrorContext(
			ctx,
			"terraform state claim failed",
			slog.String("mode", safeMode),
			slog.String("backend_kind", safeBackend),
			slog.String("outcome", outcome),
			slog.String("error_kind", classifyErrorKind(runErr)),
		)
	case result.State == sdk.ResultTerminal:
		collectSpan.SetStatus(codes.Error, "claim-terminal")
		t.logger.WarnContext(
			ctx,
			"terraform state claim terminal",
			slog.String("mode", safeMode),
			slog.String("backend_kind", safeBackend),
			slog.String("outcome", outcome),
		)
	case result.State == sdk.ResultPartial || result.State == sdk.ResultRetryable:
		t.logger.WarnContext(
			ctx,
			"terraform state claim completed with degraded state",
			slog.String("mode", safeMode),
			slog.String("backend_kind", safeBackend),
			slog.String("outcome", outcome),
			slog.Int("fact_count", len(result.Facts)),
			slog.Int("warning_count", totalWarnings),
		)
	default:
		t.logger.InfoContext(
			ctx,
			"terraform state claim completed",
			slog.String("mode", safeMode),
			slog.String("backend_kind", safeBackend),
			slog.String("outcome", outcome),
			slog.Int("fact_count", len(result.Facts)),
			slog.Int("warning_count", totalWarnings),
		)
	}
	collectSpan.End()
}

func (t *collectorTelemetry) finalize(ctx context.Context, result *sdk.Result) {
	if t == nil || t.rt == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithoutCancel(ctx)
	if result != nil {
		tel, err := t.rt.CollectTelemetry(ctx)
		if err != nil {
			t.logger.WarnContext(ctx, "non-fatal collector telemetry snapshot error", slog.String("error_kind", "collect_telemetry"))
		} else {
			result.Telemetry = tel
		}
	}
	_ = t.rt.Shutdown(ctx)
}

func liveBackendKind(cfg collector.LiveConfig) string {
	seen := map[string]struct{}{}
	for _, seed := range cfg.Seeds {
		k := closedBackendKind(string(seed.Kind))
		if k != backendKindUnknown {
			seen[k] = struct{}{}
		}
	}
	for _, filter := range cfg.BackendFilters {
		raw := strings.TrimSpace(string(filter.BackendKind))
		if raw == "" {
			raw = string(collector.BackendS3)
		}
		k := closedBackendKind(raw)
		if k != backendKindUnknown {
			seen[k] = struct{}{}
		}
	}
	switch len(seen) {
	case 0:
		return backendKindUnknown
	case 1:
		for k := range seen {
			return k
		}
	}
	return backendKindMulti
}

func closedMode(mode string) string {
	switch mode {
	case modeStdioFile, modeStdioLive, modeLocalFlags:
		return mode
	default:
		return modeLocalFlags
	}
}

func closedBackendKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(collector.BackendLocal):
		return string(collector.BackendLocal)
	case string(collector.BackendS3):
		return string(collector.BackendS3)
	case string(collector.BackendGCS):
		return string(collector.BackendGCS)
	case string(collector.BackendAzureRM):
		return string(collector.BackendAzureRM)
	case string(collector.BackendRemote), "cloud":
		return string(collector.BackendRemote)
	case backendKindMulti:
		return backendKindMulti
	default:
		return backendKindUnknown
	}
}

func closedOutcome(state sdk.ResultState, runErr error) string {
	if runErr != nil {
		return outcomeError
	}
	switch state {
	case sdk.ResultComplete:
		return outcomeComplete
	case sdk.ResultPartial:
		return outcomePartial
	case sdk.ResultUnchanged:
		return outcomeUnchanged
	case sdk.ResultRetryable:
		return outcomeRetryable
	case sdk.ResultTerminal:
		return outcomeTerminal
	default:
		return outcomeError
	}
}

func closedFactKind(kind string) string {
	switch kind {
	case collector.FactKindStateSnapshot,
		collector.FactKindStateResource,
		collector.FactKindStateOutput,
		collector.FactKindStateModule,
		collector.FactKindStateProviderBinding,
		collector.FactKindStateTagObservation,
		collector.FactKindStateWarning,
		collector.FactKindIncidentAppliedPagerDutyResource,
		collector.FactKindIncidentAppliedAlertRoute:
		return kind
	default:
		return "other"
	}
}

func closedWarningKind(kind string) string {
	switch kind {
	case collector.WarningKindMissingIdentity,
		collector.WarningKindStateMissing,
		"state_too_large",
		collector.WarningKindUnsupportedEncryptedState,
		collector.WarningKindUnsupportedStateVersion,
		collector.WarningKindProviderSchemaNotCovered,
		"partial_collection",
		"schema_unavailable",
		"schema_drift":
		return kind
	default:
		return "other"
	}
}
