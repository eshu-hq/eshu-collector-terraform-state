# eshu-collector-terraform-state

This collector reads Terraform state files and returns redacted
evidence about what Terraform last applied; it stores nothing
itself and never runs Terraform. In Eshu's context graph, that
applied-state evidence bridges source infrastructure-as-code
modules with live cloud resources and the services that run on
them, supporting end-to-end supply-chain and ownership tracing.

```mermaid
flowchart LR
    S[Terraform state: local, S3, GCS, AzureRM, or HCP Terraform/TFE] --> C[This collector]
    C --> H[Eshu host process]
    H --> E[Eshu core]
```

In text: Terraform state (local file, S3, GCS, AzureRM, or HCP
Terraform / TFE) -> this collector -> Eshu host process -> Eshu core.

## When to use it

Use it when Eshu needs evidence of what Terraform applied: the
resources, outputs, modules, provider bindings, and tags recorded
in one or more state snapshots, plus PagerDuty routing resources
found in applied state.

## When not to use it

- Don't use it to run, plan, or apply Terraform. It only reads state.
- Don't use it as a state browser for humans.
  It returns facts to the Eshu host; it has no user interface.
- Don't expect it to show live cloud resources.
  State can be stale; this collector reports what the state
  records, not what the cloud has now.
- Don't feed it state you can't let it read.
  It redacts before emission, but the process still reads the file.

## How Eshu runs it

The host runs one claim per process invocation.
It starts `./collector --sdk-stdio`, writes one
`collector-sdk/v1alpha1` request to stdin, and reads one result
from stdout. The host owns admission and storage; this binary
never commits facts itself.

To install the binary and embedded manifest into a component
directory, run `collector seed --dest DIR --image-ref <ref@sha256:...>`,
which copies the binary and stamps the digest-pinned image
reference into the seeded `manifest.yaml`.

## Documentation

| Page | What you'll find there |
|---|---|
| [Deployment guide](docs/deployment.md) | Quickstart, install, config, facts, scope cursor, troubleshooting, and release |
| [Backend permissions](docs/permissions.md) | Least-privilege IAM, RBAC, and token policies for S3, GCS, AzureRM, and TFE |
| [Telemetry reference](docs/reference/telemetry.md) | `BootstrapCollector`, `eshu_dp_tfstate_*` metrics, spans, W3C propagation, and canonical `stderr` JSON logs |
| [Diagrams](docs/diagrams/README.md) | Architecture, claim sequence, and failure-flow diagrams (all backends) |
| [Contributing](CONTRIBUTING.md) | Local `make ci` checks and redaction/URI test gates |

See also the [central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)
and the [Terraform State Collector overview](https://github.com/eshu-hq/eshu/blob/main/docs/public/services/collector-terraform-state.md).

## Required permissions and least-privilege IAM/RBAC policies

The collector never writes, deletes, or locks Terraform state. Grant strictly
read-only access for each backend you enable:

```mermaid
flowchart LR
    ID["Workload identity / token env"] --> Auth{"Backend"}
    Auth -->|"S3"| S3["s3:ListBucket + GetObject"]
    Auth -->|"GCS"| GCS["storage.objectViewer"]
    Auth -->|"AzureRM"| AZ["Storage Blob Data Reader"]
    Auth -->|"TFE"| TFE["Read-state Team Token"]
    S3 --> Read["Read + redact state"]
    GCS --> Read
    AZ --> Read
    TFE --> Read
```

- **AWS S3**: `s3:ListBucket` + `s3:GetObject` (optional `sts:AssumeRole` /
  `kms:Decrypt`).
- **Google Cloud Storage (`gcs`)**: `roles/storage.objectViewer` via ADC /
  Workload Identity.
- **Azure Blob Storage (`azurerm`)**: `Storage Blob Data Reader` via Entra ID
  Workload Identity / Managed Identity.
- **HCP Terraform / TFE (`remote`/`cloud`)**: Read-only state Team API Token
  via `TF_TOKEN_<HOST>`, `ESHU_TFSTATE_TFE_TOKEN`, or `TFE_TOKEN`.

See [Backend permissions](docs/permissions.md) for copy-paste IAM/RBAC JSON,
YAML, and CLI commands.

## Environment variables

Environment variables read by the collector. Request region comes from
`discovery.backend_filters[].region` / `discovery.seeds[].region`
(validated against `target_scopes[].allowed_regions`, with STS falling
back to `us-east-1` if blank), not the environment.

| Variable | Required | Default | What it does |
|---|---|---|---|
| `AWS_ROLE_ARN` | For AWS IRSA | Unset | Workload role ARN exchanged via STS `AssumeRoleWithWebIdentity` |
| `AWS_WEB_IDENTITY_TOKEN_FILE` | For AWS IRSA | Unset | Projected service-account token path for the IRSA exchange |
| `AWS_ACCESS_KEY_ID` | Without IRSA | Unset | Process-environment access key, with the secret below |
| `AWS_SECRET_ACCESS_KEY` | Without IRSA | Unset | Process-environment secret key |
| `AWS_SESSION_TOKEN` | No | Unset | Session token when the environment triple is temporary |
| `AWS_S3_ENDPOINT` | No | AWS regional endpoints | Trusted S3-compatible base URL override (MinIO or offline mirror) |
| `AWS_STS_ENDPOINT` | No | Regional STS endpoint | Trusted STS endpoint override for both STS exchanges |
| `ESHU_TFSTATE_GCS_ENDPOINT` | No | `https://storage.googleapis.com` | Trusted GCS JSON API v1 base URL override |
| `AZURE_ENVIRONMENT` | No | `public` (`core.windows.net`) | Azure cloud selector (`public`, `usgovernment`, `china`) |
| `ESHU_TFSTATE_AZURE_BLOB_ENDPOINT` | No | `https://{account}.blob.{suffix}` | Trusted Azure Blob REST base URL override |
| `TF_TOKEN_<HOST>` | For `remote`/`cloud` | Unset | Per-host TFE API token (highest precedence; dots -> `_`, hyphens -> `__`) |
| `ESHU_TFSTATE_TFE_TOKEN` | For `remote`/`cloud` | Unset | Global read-only HCP Terraform / TFE API token fallback |
| `TFE_TOKEN` | For `remote`/`cloud` | Unset | Global read-only HCP Terraform / TFE API token fallback |
| `ESHU_TFSTATE_TFE_ENDPOINT` | No | `https://<hostname>` | Trusted HCP Terraform / TFE API base URL override |
| `ESHU_TERRAFORM_SCHEMA_DIR` | No | Embedded multi-major provider schemas | Directory of `terraform providers schema -json` bundles; a set-but-bad directory fails closed |
| `ESHU_TFSTATE_REDACTION_KEY` | Recommended in production | Ephemeral per-process CSPRNG key | Secret HMAC key for stable cross-restart redaction markers |
| `ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` | No | Built-in sensitive key patterns | Comma-separated attribute names that, when non-empty, replace the built-in sensitive key list |
| `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` | No | `default-v1` | Operator version label on the stderr health line |
| `COLLECTOR_IMAGE_REF` | For `collector seed` without `--image-ref` | Unset | Digest-pinned image reference stamped into the seeded manifest |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No | Unset (disabled) | OTLP endpoint for bounded non-fatal span export (read by `eshu-sdk/otel`) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | No | `grpc` | OTLP transport (`grpc` or `http/protobuf`; read by `eshu-sdk/otel`) |
| `OTEL_EXPORTER_OTLP_INSECURE` | No | `false` | Disable TLS on bare `host:port` OTLP endpoints (read by `eshu-sdk/otel`) |
| `TRACEPARENT` | No | Unset | W3C `traceparent` fallback when request `trace_context` is absent (read by `eshu-sdk/otel`) |
| `TRACESTATE` | No | Unset | W3C `tracestate` fallback when request `trace_context` is absent (read by `eshu-sdk/otel`) |

Local flags mirror the config file: `--input`, `--source-uri`,
`--previous-digest`, `--max-records`, `--max-payload-bytes`, and
`--claim-timeout-seconds`. See [Deployment — Configuration](docs/deployment.md#configuration) for the full field
reference.

## Related repos

- [eshu](https://github.com/eshu-hq/eshu), Eshu core
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk), collector and fact-schema contracts
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy), deployment charts and activations
- [Central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md), [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md), [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md), and the [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md)
- Writing a collector: [Collector authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md) and [Wire up a collector](https://github.com/eshu-hq/eshu-sdk/blob/main/docs/guides/wire-up-a-collector.md).

## Development

Run `make ci` to check a change the way CI does. To verify the committed
producer contract fixture and digest pin directly against `manifest.yaml` and
the pinned `factschema/fixturepack` JSON Schemas, run:

```bash
go test -v -count=1 -run TestProducerFixtureConformance ./...
```

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change; it
names the redaction and source-URI tests that must stay green.
The license is MIT; see [LICENSE](LICENSE).
Source files also carry `SPDX-License-Identifier: MIT` headers.
Report security problems privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new); see the [organization security policy](https://github.com/eshu-hq/.github/blob/main/SECURITY.md). Do not open a public issue for a vulnerability.
