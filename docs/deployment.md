# Deployment, Configuration, and Operations

Start from [config.example.yaml](../config.example.yaml). With `source.input`
set, the collector reads one local state file. Without it, `discovery` plus
`target_scopes` takes the live remote-backend path across S3 (`s3`), Google
Cloud Storage (`gcs`), Azure Blob Storage (`azurerm`), and HCP Terraform / TFE
(`remote`, alias `cloud`). Each candidate must pass the target-scope allow-list
before it is read.

## Quickstart

```bash
go run ./cmd/collector --input ./testdata/complete.json
```

Reads the checked-in fixture without running Terraform. State records what
Terraform last applied, not live cloud truth.

## Seed and install

```bash
collector seed --dest DIR --image-ref ghcr.io/eshu-hq/eshu-collector-terraform-state@sha256:<digest>
```

Without `--image-ref`, `COLLECTOR_IMAGE_REF` supplies the reference. The image
entrypoint is `/usr/local/bin/collector --sdk-stdio` (see
[Dockerfile](../Dockerfile)). Keep image references digest-pinned
(`@sha256:...`).

## Configuration

| Name | Required | Default | What it does |
|---|---|---|---|
| `host.sourceSystem` | Yes (example) | `terraform_state` | Source system recorded on facts |
| `host.scope.id` / `host.scope.kind` | Yes (example) | `component:terraform-state-primary` / `component` | Host scope for the claim |
| `config.source.mode` | No | `local-file` | Local-file source mode |
| `config.source.input` | Local mode | `testdata/complete.json` | State file to read |
| `config.source.sourceURI` | No | `https://example.invalid/source/terraform-state` | Credential-free source address on facts |
| `config.freshness.previousDigest` | No | Empty | Prior snapshot digest for unchanged detection |
| `config.limits.maxRecordsPerClaim` | No | `5000` | Maximum facts in one claim |
| `config.limits.maxPayloadBytes` | No | `65536` | Maximum bytes per fact payload |
| `config.limits.claimTimeoutSeconds` | No | `300` | Maximum wall-clock seconds per claim |
| `config.discovery.seeds[]` | Exact live states | None | Exact locators for `s3`, `gcs`, `azurerm`, `remote`/`cloud`, or `local` |
| `config.discovery.backend_filters[]` | Live discovery | None | Backend prefix listing or exact filters |
| `config.target_scopes[]` | Live discovery | None | Allow-lists (`allowed_backends`, `allowed_regions`, `allowed_hostnames`) and AWS auth (`credential_mode`, `role_arn`, `external_id`) |

State documents are capped at `33554432` bytes (32 MiB) via
`maxStateBytes`/`maxLiveStateBytes`. Oversized local state files fail closed;
oversized remote backend snapshots degrade to `ResultPartial` with a
`state_too_large` warning.

See [README.md](../README.md#environment-variables) for the complete
environment variable table and [docs/permissions.md](permissions.md) for
least-privilege IAM/RBAC/token policies across all four remote backends.

Local flags mirror config: `--input`, `--source-uri`, `--previous-digest`,
`--max-records`, `--max-payload-bytes`, and `--claim-timeout-seconds`. Zero
selects the default bound; negative values fail.

## Credential-free locators and safety

`ParseLiveConfig` fails closed if any credential key (`token`, `secret`,
`password`, `credentials`, `connection_string`, or matching suffixes) appears
anywhere in config. Canonical locators:
- `s3`: `s3://<bucket>/<key>`
- `gcs`: `gs://<bucket>/<object>`
- `azurerm`: `azurerm://<storage_account_name>/<container_name>/<key>`
- `remote` (alias `cloud`): `tfe://<hostname>/<organization>/<workspace>`

Prefix listings on S3, GCS, and AzureRM skip `.tflock` and `.tfstate.backup`
files, and explicit `.tflock` seeds fail closed. OpenTofu encrypted state
(`unsupported_encrypted_state`) and legacy non-v4 state
(`unsupported_state_version`) emit zero resource facts and degrade to
`ResultPartial` with a `terraform_state_warning`.

Endpoint overrides must be credential-free `http`/`https` base URLs with no
query or fragment; instance-metadata addresses (`169.254.0.0/16`, link-local
IPv6, `metadata.google.internal`, `instance-data`) are refused. Plain `http` is
allowed only on loopback (plus single-label in-cluster names for S3 only).

## Provider schemas and redaction

By default, the collector loads the embedded multi-major provider schema
catalog from `github.com/eshu-hq/eshu-sdk/terraformschema` merged with the
built-in drift allowlist and hard-sensitive table. Attributes marked
`sensitive` or `write_only` (including `_wo`) fail closed. Setting
`ESHU_TERRAFORM_SCHEMA_DIR` loads operator `.json`/`.json.gz` bundles and fails
closed on missing, empty, unreadable, or corrupt directories.

Set `ESHU_TFSTATE_REDACTION_KEY` in production for stable HMAC markers; when
unset, a 32-byte ephemeral CSPRNG key is generated per process.

## Facts emitted

Mirrors `spec.emittedFacts` in [manifest.yaml](../manifest.yaml) (9 kinds,
schema version `1.0.0`, `observed` confidence):

| Fact kind | What you get |
|---|---|
| `terraform_state_snapshot` | State snapshot as a whole, with digest |
| `terraform_state_resource` | One resource recorded in state |
| `terraform_state_output` | One Terraform output recorded in state |
| `terraform_state_module` | One module recorded in state |
| `terraform_state_provider_binding` | Provider bound to a module or resource |
| `terraform_state_tag_observation` | Tags seen on a state resource |
| `terraform_state_warning` | Part of state could not be read or trusted fully |
| `incident_routing.applied_pagerduty_resource` | PagerDuty resource applied by Terraform |
| `incident_routing.applied_alert_route` | Alert route applied by Terraform |

## Operations and scope cursor

Each run bootstraps OpenTelemetry via `eshu-sdk/otel`, records bounded
`eshu_dp_tfstate_*` counters and histograms relayed on `collector.Result.Telemetry`,
emits `tfstate.collect` / `tfstate.read` spans with W3C trace propagation, and
writes canonical JSON logs to `stderr` followed by the closing `collector health:`
JSON line (no credentials or payloads). See [Telemetry reference](reference/telemetry.md)
for the complete metric, span, log, and environment-variable contract.

The host may inject `host_scope_cursor` into claim config (stripped before
decoding; malformed values log `ignored_invalid` and run a full read). A stored
cursor short-circuits as `unchanged` only when `config_fingerprint`,
`digest_version` (`tfstate-cursor-v1`), `full_at` (< 24 h), `(lineage, serial)`,
ETag, and locator hash all match. Remote backends send `If-None-Match` (`304`
returns `unchanged`; `412`/`410` triggers full read). Partial or warning results
emit `{"cursor_value": "terraform-state-unconfirmed"}` (no metadata). Retryable
and terminal failures never emit a cursor. With a valid host cursor present,
`freshness.previousDigest` is not consulted; without one, it applies as before.

## Troubleshooting

- **Partial with `state-missing` warning:** A discovered state object was absent.
- **Repeated retryable claims:** Backend throttling; past retry queue bound of
  8, the collector fails terminal.
- **Fails closed before reading:** Candidate sits outside `target_scopes`
  allow-list.
- **Endpoint override refused:** Must be credential-free base URL without query,
  fragment, or metadata address.

See [Diagrams](diagrams/README.md) for architecture and failure-flow visuals.

## Dependencies

| Dependency | Version or contract | Where pinned |
|---|---|---|
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.6.1-0.20261231031356-9fb3a9305f32` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.4.0` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/otel` | `v0.1.0` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/runtimecontract` | `v0.5.0` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/terraformschema` | `v0.1.0` | [go.mod](../go.mod) |
| Host protocol | `collector-sdk/v1alpha1`, `process` adapter | [manifest.yaml](../manifest.yaml) |
| Eshu core compatibility | `>=0.1.1 <0.2.0` | [manifest.yaml](../manifest.yaml) |
| Producer identity | `dev.eshu.collector.terraform-state`, version `0.3.0` | [manifest.yaml](../manifest.yaml) |

## Release

Run `make ci` before tagging (runs `make lint`, `make test`, and `make race`
with `COVERAGE_FLOOR`; `scripts/run-conformance.sh` can also be run separately
as a standalone conformance check). Tag `v<manifest version>` on protected
`main` to build, sign, and publish with SBOM and provenance attestations.
Use `scripts/pin-digest.sh` to resolve a pushed image's immutable digest when
updating the committed `manifest.yaml`; at deployment time, `collector seed
--image-ref` stamps the deployed copy of `manifest.yaml`.
