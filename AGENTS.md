# Agent Rules

`eshu-collector-terraform-state` is a standalone Eshu collector satellite that
reads Terraform state from local files, S3, GCS, AzureRM, or HCP Terraform /
TFE and emits redacted evidence over the `collector-sdk/v1alpha1` stdio wire
contract.

## Boundaries and dependencies

- Keep this repository standalone: never import Eshu core internals or other
  collector implementations. `TestImportBoundaryRejectsCoreAndCrossCollectorImports`
  enforces the exact allowed import prefixes.
- Never add `replace` directives to `go.mod`; consume published SDK module
  versions only.
- Preserve `manifest.yaml` compatibility constraints (`spec.compatibleCore`,
  `spec.runtime.sdkProtocol`, digest-pinned artifacts, and
  `spec.telemetry.metricsPrefix: eshu_dp_tfstate_`).

## Redaction and secret-safety invariants

- Terraform state frequently contains secrets. Never weaken or skip
  `TestSourceURIRefusal`, `TestRedaction`, `TestIsHardSensitive*`, or schema
  redaction security tests.
- Never emit raw state file paths, bucket/container names, object keys,
  resource names, lineage strings, ciphertext, or credential values into logs,
  metric labels, span attributes, or error messages.
- Fail closed on untrusted backend endpoint overrides, credential keys in claim
  config, `.tflock` targets, and invalid `ESHU_TERRAFORM_SCHEMA_DIR`.

## Telemetry and stdio wire contract

- For claim runs (`--sdk-stdio` and local-flag mode), `stdout` is strictly
  reserved for the single JSON `collector.Result` payload (with optional
  top-level `cursor` and `telemetry`). Never write logs or diagnostics to
  `stdout`. (`collector seed` is the sole carve-out: it prints its one-line
  install summary to `stdout` and exits without bootstrapping telemetry.)
- Bootstrap telemetry through `github.com/eshu-hq/eshu-sdk/otel`
  (`BootstrapCollector`) with bounded non-fatal shutdown.
- Emit metrics strictly under `eshu_dp_tfstate_` with closed-set labels and
  relay them via `collector.Result.Telemetry`.
- Never use `slog.Default()` in production code; pass the canonical
  `telemetrycontract` JSON logger via context (`WithLogger` /
  `LoggerFromContext`) writing to `stderr`. Keep the `collector health:` JSON
  line last on `stderr`.

## Code hygiene and verification

- Every `.go` file must carry the MIT SPDX header (`SPDX-License-Identifier: MIT`)
  and stay at or below 500 lines (`wc -l`).
- Every non-test Go package must maintain an accurate `doc.go`.
- Never lower `COVERAGE_FLOOR` in `Makefile` or `.github/workflows/ci.yml`.
- Run `make ci` after the final edit and confirm zero lint issues, clean
  formatting (`gofumpt`), clean `go mod tidy -diff`, race-free tests, and
  coverage at or above `COVERAGE_FLOOR`.
