# NOT_PORTED.md — terraform-state logic port, core-owned / unported surface

Cutover base: `eshu-hq/eshu` at the port-branch HEAD. This repository pins
`eshu-sdk/collector` + `eshu-sdk/factschema` in `go.mod`.

Shim seam for every entry below: the published SDK pair
(`eshu-sdk/collector`, `eshu-sdk/factschema`) plus the `--sdk-stdio` host
protocol in `cmd/collector` (`PORT_PLAN.md` §4). No ported file may import
`go/internal`, core stores, or another collector (`boundary_test.go`).

Current port status:
- The live S3 path (`live.go`, `livediscovery.go`, `livereport.go`, `s3http.go`,
  `s3auth.go`, `s3endpoint.go`) covers read-only S3 discovery and fetch with
  a stdlib SigV4 client instead of porting `aws_s3.go`.
- The full streaming `tfstatev1` parser, attribute classifier, composite
  walker, HMAC-SHA256 redaction rule engine, schema directory loader,
  identity/join-key rules, warning classification, and applied incident
  routing emission are ported in the root package (`parser.go`, `parser_*.go`,
  `composite_walker.go`, `identity.go`, `redact.go`, `schema_resolver.go`,
  `warnings_classification.go`, `sensitive_attributes.go`, `snapshot_identity.go`,
  `encode_helpers.go`, `json_token.go`, `empty_state.go`, `local_candidates.go`,
  `time.go`).

Legend: **core-owned** = host control plane or git-owned fact path that
intentionally stays in `eshu-hq/eshu`. **unported-adapter** = core-only
runtime/source/telemetry adapter replaced or deferred in the standalone binary.

## Host control plane (`go/internal/collector/tfstateruntime/` and core `cmd/`)

| File / surface | Disposition | Core-owned reason / standalone counterpart |
|---|---|---|
| Host entry (`main.go`, `config.go`, `service.go`) | core-owned | Core bootstrap, Postgres handle, `workflow.DesiredCollectorInstance`, `collector.ClaimedService`. Satellite `cmd/collector/main.go` implements `--sdk-stdio` and local-file flags. |
| `source.go`, `source_helpers.go`, `fact_spool.go` | core-owned | Claim-lease control loop (`workflow.WorkItem`, `collector.CollectedGeneration`, `attestTrustedDeletion`). |
| `composite_capture_recorder.go`, `too_large_warning.go`, `metrics.go` | unported-adapter | Core OTel `telemetry.*` and `facts.Envelope` spooling; satellite emits `terraform_state_warning` facts in `parser_warnings.go` / `livereport.go` and stderr `collector health:` JSON snapshots via `health.go`. |

## Core-only `go/internal/collector/terraformstate/` surface

| File / surface | Disposition | Reason / standalone counterpart |
|---|---|---|
| `backend_config.go`, `backend_config_local.go`, `backend_config_resolution.go` | core-owned | HCL/git-repo backend config discovery producing `terraform_state_candidate` (never declared or emitted by this collector). |
| `source_s3.go`, `source_local.go`, `source_terragrunt.go`, `source_limit.go`, `discovery.go`, `candidate_identity.go`, `config.go` | unported-adapter | Core `aws-sdk-go-v2` S3 (`IfNoneMatch` conditional ETag reads), DynamoDB digest-only lock metadata reads, Terragrunt wrappers, and multi-source discovery. Replaced in the satellite by stdlib SigV4 S3 discovery/fetch in `live.go`, `livediscovery.go`, `livereport.go`, `s3http.go`, `s3auth.go`, `s3endpoint.go`. |
| `metrics.go` | unported-adapter | Direct OTel spans (`tfstate.collector.*`) and `eshu_dp_tfstate_*` OTel instruments; satellite reports liveness/freshness/failure/budget state via stderr `collector health:` JSON lines (`health.go`, `cmd/collector/main.go`). |
| `terraformschema.EmbeddedSchemasFS` (core dependency in `schema_resolver.go`) | unported-adapter | Core's binary-embedded provider schema bundle is not vendored in this repo. Satellite `schema_resolver.go` uses `NewDriftAllowlistSchemaResolver` plus optional operator-provided `ESHU_TERRAFORM_SCHEMA_DIR` `.json`/`.json.gz` bundles. |
