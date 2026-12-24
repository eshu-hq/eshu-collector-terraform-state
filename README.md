# eshu-collector-terraform-state

In a nutshell: this collector reads Terraform state files and
hands Eshu evidence about what Terraform last applied. Eshu can
then answer which resources, modules, and outputs a state
snapshot records. The collector only collects and returns
evidence; it doesn't store anything itself and never runs
Terraform.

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

## Quickstart

```bash
go run ./cmd/collector --input ./testdata/complete.json
```

That reads the checked-in state fixture locally, with no AWS access, and prints the collector result. See [Getting started](docs/getting-started/README.md) for what the output means.

## Environment variables

| Variable | Required | Default | What it does |
|---|---|---|---|
| `AWS_S3_ENDPOINT` | No | AWS regional endpoints | Trusted S3-compatible base URL (MinIO or offline mirror) |
| `AWS_STS_ENDPOINT` | No | AWS regional STS endpoint | Endpoint for STS `AssumeRoleWithWebIdentity` and `AssumeRole` exchanges |
| `ESHU_TERRAFORM_SCHEMA_DIR` | No | Built-in drift allowlist | Directory of `.json` / `.json.gz` `terraform providers schema -json` bundles |
| `ESHU_TFSTATE_REDACTION_KEY` | Recommended in production | Ephemeral per-process CSPRNG key | Secret HMAC key for stable cross-restart redaction markers |
| `ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` | No | `password`, `secret`, `token`, `access_key`, `private_key`, `certificate`, `key_pair` | Comma-separated sensitive attribute names; a non-empty value replaces the built-in list, so include any built-in keys you want to retain |
| `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` | No | `default-v1` | Operator version label reported as `redaction_rule_set_version` |
| `AWS_ROLE_ARN` | For IRSA | Unset | IRSA role ARN, used with `AWS_WEB_IDENTITY_TOKEN_FILE` |
| `AWS_WEB_IDENTITY_TOKEN_FILE` | For IRSA | Unset | Path to the projected web-identity token file |
| `AWS_ACCESS_KEY_ID` | For env credentials | Unset | Ambient access key when not using IRSA |
| `AWS_SECRET_ACCESS_KEY` | For env credentials | Unset | Ambient secret key when not using IRSA |
| `AWS_SESSION_TOKEN` | No | Unset | Ambient session token for the env credential triple |
| `COLLECTOR_IMAGE_REF` | No | Unset | Digest-pinned image reference for the `seed` subcommand |

The full table and the least-privilege IAM policy are in [Configuration](docs/reference/configuration.md#environment-variables) and [Credentials and least privilege](docs/reference/configuration.md#credentials-and-least-privilege).

## How Eshu runs it

The host runs one claim per process invocation.
It starts `./collector --sdk-stdio`, writes one
`collector-sdk/v1alpha1` request to stdin, and reads one result
from stdout. The host owns admission and storage; this binary
never commits facts itself.

## Documentation

Start at the [docs index](docs/README.md). Shortcuts people use most:

| Page | What you'll find there |
|---|---|
| [Getting started](docs/getting-started/README.md) | Run it once, see facts come back |
| [Configuration](docs/reference/configuration.md) | Every config field, credentials, and the claim budget |
| [Facts](docs/reference/facts.md) | The fact kinds it emits, mirroring the manifest |
| [Diagrams](docs/diagrams/README.md) | Every diagram, with captions and text versions |
| [Operate](docs/guides/operate.md) | Day-2 operation |
| [Seed and install](docs/guides/seed-and-install.md) | Install and pin the image |
| [Troubleshoot](docs/guides/troubleshoot.md) | Claim failures and empty results |
| [Release](docs/guides/release.md) | Cutting a new version |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Setup, `make ci`, and opening a PR |

For collector authoring and protocol details, see the canonical Eshu docs: [Collector authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md) and [Community extension authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/community-extension-authoring.md).

## Related repos

- [eshu](https://github.com/eshu-hq/eshu), Eshu core
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk), collector and fact-schema contracts
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy), deployment charts and activations
- [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md), [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md), and the 31-repo [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md).

## Development

Run `make ci` to check a change the way CI does.

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change; it
names the redaction and source-URI tests that must stay green.
There's no `SECURITY.md` and no `LICENSE` file in this repo.
Source files carry `SPDX-License-Identifier: MIT` headers.
