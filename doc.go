// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector is the standalone Eshu terraform-state collector: it
// observes Terraform state artifacts and emits the seven terraform_state_*
// fact kinds plus the two incident_routing kinds co-emitted from applied
// state (see manifest.yaml), all at schema 1.0.0 under producer
// dev.eshu.collector.terraform-state.
//
// Boundary: this module imports only the published SDK modules
// (eshu-sdk/collector, eshu-sdk/factschema, eshu-sdk/otel,
// eshu-sdk/runtimecontract, eshu-sdk/terraformschema), OpenTelemetry
// (go.opentelemetry.io/otel), cloud auth, and YAML libraries. It never
// imports go/internal, another collector implementation, or any core
// Postgres/graph/queue handle. Every one of those would fail the
// import-boundary test.
package collector
