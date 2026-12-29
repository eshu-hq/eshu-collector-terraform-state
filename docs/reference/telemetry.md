# Telemetry Reference

This collector uses `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapCollector`)
and `github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract` to emit
bounded in-process metrics, W3C-correlated spans, and canonical JSON logs on
`stderr` while keeping `stdout` strictly reserved for the single JSON
`collector.Result` payload.

## Bootstrap lifecycle

Each invocation of `./collector` (both `--sdk-stdio` and local-flag runs)
executes one short-lived telemetry lifecycle:

1. **W3C trace extraction**: `BootstrapCollector` extracts the parent span
   context from `Request.TraceContext` (`trace_context.traceparent` and
   `trace_context.tracestate`) when present, falling back to the
   `TRACEPARENT` and `TRACESTATE` environment variables when absent.
2. **In-process metrics**: Registers an `sdkmetric.ManualReader` under service
   name `eshu-collector-terraform-state` and namespace `eshu`.
3. **Span execution**: Wraps the claim in a `tfstate.collect` span and the
   state read/parse step in a child `tfstate.read` span.
4. **Result relay**: Snapshots recorded counters and histograms via
   `CollectorRuntime.CollectTelemetry(ctx)` into `collector.Result.Telemetry`
   before writing the JSON result to `stdout`.
5. **Bounded OTLP flush**: Calls `CollectorRuntime.Shutdown(ctx)` before the
   closing `collector health:` line on `stderr`. Flush wall time is bounded
   (default `500ms`) and strictly non-fatal so an unreachable OTLP endpoint
   never stalls or fails a claim.

## Metrics (`eshu_dp_tfstate_*`)

All metrics share the `manifest.yaml` prefix `spec.telemetry.metricsPrefix:
eshu_dp_tfstate_` and are validated by `collector.Telemetry.Validate()` before
emission on `collector.Result.Telemetry`.

| Metric | Type | Unit | Labels (closed set) | Meaning |
|---|---|---|---|---|
| `eshu_dp_tfstate_claims_total` | Counter (`int64`) | `{claim}` | `mode`, `outcome` | Collector claims processed |
| `eshu_dp_tfstate_states_read_total` | Counter (`int64`) | `{state}` | `backend_kind`, `outcome` | Terraform state read attempts |
| `eshu_dp_tfstate_facts_emitted_total` | Counter (`int64`) | `{fact}` | `fact_kind` | Emitted facts by declared fact kind |
| `eshu_dp_tfstate_warnings_total` | Counter (`int64`) | `{warning}` | `warning_kind` | Emitted `terraform_state_warning` facts |
| `eshu_dp_tfstate_read_duration_seconds` | Histogram (`float64`) | `s` | `backend_kind`, `outcome` | Wall-clock duration of state read and parse |

### Closed label vocabularies

Every label value is normalized through an explicit allowlist before recording:

- `mode`: `stdio_file`, `stdio_live`, `local_flags`
- `backend_kind`: `local`, `s3`, `gcs`, `azurerm`, `remote`, `multi`, `unknown`
- `outcome`: `complete`, `partial`, `unchanged`, `retryable`, `terminal`, `error`
- `fact_kind`: the nine fact kinds declared in [manifest.yaml](../../manifest.yaml),
  or `other`
- `warning_kind`: `state_missing_identity`, `state_missing`, `state_too_large`,
  `unsupported_encrypted_state`, `unsupported_state_version`,
  `partial_collection`, `schema_unavailable`, `schema_drift`, or `other`

## Spans

Spans are exported over OTLP only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set;
when unset, span export is a zero-overhead local no-op while trace/span IDs
still populate canonical JSON logs.

| Span | Parent | Attributes (closed set) | Error status |
|---|---|---|---|
| `tfstate.collect` | Host W3C `traceparent` (or new root) | `tfstate.mode`, `tfstate.backend_kind`, `tfstate.outcome`, `tfstate.fact_count`, `tfstate.warning_count` | `codes.Error` on `error` or `terminal` |
| `tfstate.read` | `tfstate.collect` | `tfstate.mode`, `tfstate.backend_kind`, `tfstate.outcome` | `codes.Error` on `error` or `terminal` |

## Canonical `stderr` JSON logs and `stdout` purity

- `BootstrapCollector` constructs `rt.Logger` via
  `telemetrycontract.NewLoggerWithWriter` targeting `stderr` (never `stdout`).
- Every canonical log line carries `timestamp`, `severity_text`, `message`,
  `service_name` (`eshu-collector-terraform-state`), `service_namespace`
  (`eshu`), `component` (`collector`), `runtime_role` (`collector`), and—when
  inside an active span—top-level `trace_id`, `span_id`, and `severity_number`.
- Library readers (`s3`, `gcs`, `azurerm`) read their logger from context via
  `collector.WithLogger` / `collector.LoggerFromContext`, falling back to a
  canonical JSON `stderr` logger when invoked standalone. Production code never
  calls `slog.Default()`.
- On `stderr`, canonical JSON logs, optional `collector warning:` lines, and
  `scope_cursor` diagnostic lines precede the closing `collector health:` JSON
  line.
- `stdout` receives only the single JSON `collector.Result` (with optional
  `cursor` and `telemetry` fields).

## Environment variables

Read by `eshu-sdk/otel` during `BootstrapCollector`:

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No | Unset (disabled) | OTLP collector endpoint (`host:port` or `http(s)://host:port[/path]`) for bounded trace export |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | No | `grpc` | OTLP transport protocol: `grpc` or `http/protobuf` |
| `OTEL_EXPORTER_OTLP_INSECURE` | No | `false` | Set `true` to disable TLS for bare `host:port` OTLP endpoints |
| `TRACEPARENT` | No | Unset | W3C `traceparent` fallback when `Request.TraceContext` is absent |
| `TRACESTATE` | No | Unset | W3C `tracestate` fallback when `Request.TraceContext` is absent |

## Redaction and cardinality guarantees

- Metric labels, span attributes, and canonical log fields never include state
  file paths, bucket or container names, object keys, TFE organizations or
  workspaces, Terraform resource names, lineage tokens, ciphertext, or secret
  values.
- Skipped `.tflock` and `.tfstate.backup` listing logs record only
  `backend_kind` and `skipped_count`.
- `collector.Telemetry.Validate()` rejects sensitive label keys, secret-like
  label values, and series counts exceeding SDK bounds (`256` series, `12`
  labels per series).
