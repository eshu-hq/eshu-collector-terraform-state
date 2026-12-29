// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"log/slog"
	"os"
	"sync"

	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
)

// ServiceName is the canonical OpenTelemetry service.name for this collector.
const ServiceName = "eshu-collector-terraform-state"

type loggerContextKey struct{}

var (
	fallbackLoggerOnce sync.Once
	fallbackLogger     *slog.Logger
)

// WithLogger returns a child context carrying logger for canonical structured
// logging inside collector readers and helpers. When logger is nil, ctx is
// returned unchanged.
func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		return ctx
	}
	return context.WithValue(ctx, loggerContextKey{}, logger)
}

// LoggerFromContext returns the canonical structured logger carried by ctx, or
// a package-local canonical JSON logger writing to os.Stderr when none was
// attached. It never falls back to slog.Default() and never writes to stdout.
func LoggerFromContext(ctx context.Context) *slog.Logger {
	if ctx != nil {
		if logger, ok := ctx.Value(loggerContextKey{}).(*slog.Logger); ok && logger != nil {
			return logger
		}
	}
	return defaultCanonicalLogger()
}

func defaultCanonicalLogger() *slog.Logger {
	fallbackLoggerOnce.Do(func() {
		bootstrap, err := telemetrycontract.NewBootstrap(ServiceName)
		if err != nil {
			bootstrap = telemetrycontract.Bootstrap{
				ServiceName:      ServiceName,
				ServiceNamespace: telemetrycontract.DefaultServiceNamespace,
				MeterName:        telemetrycontract.DefaultSignalName,
				TracerName:       telemetrycontract.DefaultSignalName,
				LoggerName:       telemetrycontract.DefaultSignalName,
			}
		}
		fallbackLogger = telemetrycontract.NewLoggerWithWriter(bootstrap, "collector", "collector", os.Stderr)
	})
	return fallbackLogger
}
