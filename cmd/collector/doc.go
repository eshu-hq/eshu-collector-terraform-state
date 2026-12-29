// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package main is the terraform-state collector entrypoint: it serves the
// SDK stdio contract (claim in, facts and telemetry out) by bootstrapping
// OpenTelemetry via eshu-sdk/otel, loading state snapshots from local or
// remote backends, and delegating parsing, redaction, and fact emission to
// the parent collector package.
package main
