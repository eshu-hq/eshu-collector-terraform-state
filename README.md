# eshu-collector-terraform-state

This collector reads Terraform state files and returns redacted
evidence about what Terraform last applied; it stores nothing
itself and never runs Terraform. In Eshu's context graph, that
applied-state evidence bridges source infrastructure-as-code
modules with live cloud resources and the services that run on
them, supporting end-to-end supply-chain and ownership tracing.

```mermaid
flowchart LR
    S[Terraform state: local file or S3 object] --> C[This collector]
    C --> H[Eshu host process]
    H --> E[Eshu core]
```

In text: Terraform state (local file or S3 object) -> this
collector -> Eshu host process -> Eshu core.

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

## Documentation

Start at this repo's [docs index](docs/README.md), or go back to
the [central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)
(including the [Terraform State Collector overview](https://github.com/eshu-hq/eshu/blob/main/docs/public/services/collector-terraform-state.md)).
Shortcuts people use most:

| Page | What you'll find there |
|---|---|
| [Getting started](docs/getting-started/README.md) | Run it once, see facts come back |
| [Configuration](docs/reference/configuration.md) | Every config field, credentials, and the claim budget |
| [Facts](docs/reference/facts.md) | The fact kinds it emits, mirroring the manifest |
| [Diagrams](docs/diagrams/README.md) | Every diagram, with captions and text versions |
| [S3 read-only IAM policy](docs/reference/s3-readonly-iam-policy.md) | The least-privilege policy for live S3 reads |

## Required permissions and least-privilege IAM policy

Live S3 reads need two read permissions: `s3:ListBucket` on the
state bucket (omittable when configuring exact object keys only)
and `s3:GetObject` on the state prefix. The collector never
writes, deletes, or locks state. Cross-account scopes add
`sts:AssumeRole` on the central role; SSE-KMS buckets add
`kms:Decrypt` on the bucket key. See the
[S3 read-only IAM policy](docs/reference/s3-readonly-iam-policy.md)
for copy-paste JSON statements and trust policy examples.

## Environment variables

Every variable the code reads, verified against `os.Getenv` in the
source. Request region comes from `discovery.backend_filters[].region`
/ `discovery.seeds[].region` (validated against
`target_scopes[].allowed_regions`, with STS falling back to `us-east-1`
if blank), not the environment.

| Variable | Required | Default | What it does |
|---|---|---|---|
| `AWS_ROLE_ARN` | For IRSA | Unset | Workload role ARN exchanged via STS `AssumeRoleWithWebIdentity` |
| `AWS_WEB_IDENTITY_TOKEN_FILE` | For IRSA | Unset | Projected service-account token path for the IRSA exchange |
| `AWS_ACCESS_KEY_ID` | Without IRSA | Unset | Process-environment access key, with the secret below |
| `AWS_SECRET_ACCESS_KEY` | Without IRSA | Unset | Process-environment secret key |
| `AWS_SESSION_TOKEN` | No | Unset | Session token when the environment triple is temporary |
| `AWS_S3_ENDPOINT` | No | AWS regional endpoints | Trusted S3-compatible base URL override (MinIO or offline mirror) |
| `AWS_STS_ENDPOINT` | No | Regional STS endpoint | Trusted STS endpoint override for both STS exchanges |
| `ESHU_TERRAFORM_SCHEMA_DIR` | No | Built-in drift allowlist | Directory of `terraform providers schema -json` bundles; a set-but-bad directory fails closed |
| `ESHU_TFSTATE_REDACTION_KEY` | Recommended in production | Ephemeral per-process CSPRNG key | Secret HMAC key for stable cross-restart redaction markers |
| `ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` | No | Built-in sensitive key patterns | Comma-separated attribute names that, when non-empty, replace the built-in sensitive key list (include any built-in names you still want redacted) |
| `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` | No | `default-v1` | Operator version label on the stderr health line |
| `COLLECTOR_IMAGE_REF` | For `collector seed` without `--image-ref` | Unset | Digest-pinned image reference stamped into the seeded manifest |

Local flags mirror the config file: `--input`, `--source-uri`,
`--previous-digest`, `--max-records`, `--max-payload-bytes`, and
`--claim-timeout-seconds`. See
[Configuration](docs/reference/configuration.md) for the full field
reference.

## Related repos

- [eshu](https://github.com/eshu-hq/eshu), Eshu core
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk), collector and fact-schema contracts
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy), deployment charts and activations
- [Central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md), [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md), [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md), and the [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md)
- Writing a collector: [Collector authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md) and [Wire up a collector](https://github.com/eshu-hq/eshu-sdk/blob/main/docs/guides/wire-up-a-collector.md).

## Development

Run `make ci` to check a change the way CI does.

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change; it
names the redaction and source-URI tests that must stay green.
The license is MIT; see [LICENSE](LICENSE).
Source files also carry `SPDX-License-Identifier: MIT` headers.
Report security problems privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new); see the [organization security policy](https://github.com/eshu-hq/.github/blob/main/SECURITY.md). Do not open a public issue for a vulnerability.
