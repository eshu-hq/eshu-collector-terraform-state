# Documentation

Welcome! These docs explain the terraform state collector in friendly terms:
what it does, how to run it, and how to look after it. New here? Start
with [Getting started](getting-started/README.md), then keep
[Concepts](concepts/README.md) nearby while the vocabulary is new.

| Section | What you'll find there |
|---|---|
| [Getting started](getting-started/README.md) | Run it once, see facts come back |
| [Operate](guides/operate.md), [Seed and install](guides/seed-and-install.md), [Troubleshoot](guides/troubleshoot.md), [Release](guides/release.md) | Day-2 step-by-step guides |
| [Concepts](concepts/README.md) | What this is, why it exists, and its boundaries |
| [Configuration](reference/configuration.md) | Every config field, credentials, claim budget |
| [S3 read-only IAM policy](reference/s3-readonly-iam-policy.md) | The least-privilege policy for live S3 reads |
| [GCS read-only IAM policy](reference/gcs-readonly-iam-policy.md) | `roles/storage.objectViewer` for live GCS reads |
| [AzureRM read-only RBAC policy](reference/azurerm-readonly-rbac-policy.md) | `Storage Blob Data Reader` for live AzureRM reads |
| [HCP Terraform / TFE read-only token policy](reference/tfe-readonly-token-policy.md) | Read-only state token setup for `remote`/`cloud` |
| [Facts](reference/facts.md) | The fact kinds it emits, mirroring the manifest |
| [Architecture](architecture/README.md) | Where it sits and how one claim flows |
| [Diagrams](diagrams/README.md) | Every diagram in one place, with text versions |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Setup, `make ci`, and opening a PR |

Writing a collector yourself? Start with [Collector authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md) and [Wire up a collector](https://github.com/eshu-hq/eshu-sdk/blob/main/docs/guides/wire-up-a-collector.md).
