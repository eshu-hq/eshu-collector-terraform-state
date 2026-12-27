# Configuration

Start from [config.example.yaml](../../config.example.yaml) and adjust.
You have two ways to feed it state. With `source.input` set, the
collector reads one local state file. Without it, `discovery` plus
`target_scopes` takes the live remote-backend path across S3 (`s3`),
Google Cloud Storage (`gcs`), Azure Blob Storage (`azurerm`), and HCP
Terraform / Terraform Enterprise (`remote`, with `cloud` accepted as an
input alias and normalized to `remote`). Each candidate must pass the
target-scope allow-list before it is read.

| Name | Required | Default | What it does |
|---|---|---|---|
| `host.sourceSystem` | Yes in the example | `terraform_state` | Source system recorded on facts |
| `host.scope.id` / `host.scope.kind` | Yes in the example | `component:terraform-state-primary` / `component` | Host scope for the claim |
| `process.command` / `process.args` | Yes in the example | `./collector` / `--sdk-stdio` | How the host starts this binary |
| `config.source.mode` | No | `local-file` in the example | Local-file source mode |
| `config.source.input` | For local mode | Flag default `testdata/complete.json` | State file to read |
| `config.source.sourceURI` | No | `https://example.invalid/source/terraform-state` | Credential-free source address recorded on facts |
| `config.freshness.previousDigest` | No | Empty | Prior snapshot digest for unchanged detection |
| `config.limits.maxRecordsPerClaim` | No | `5000` | Maximum facts in one claim |
| `config.limits.maxPayloadBytes` | No | `65536` | Maximum bytes in one fact payload |
| `config.limits.claimTimeoutSeconds` | No | `300` | Maximum wall-clock seconds for one claim |
| `config.discovery.seeds[]` | For exact live states | None | Exact operator locators: `kind` (`s3`, `gcs`, `azurerm`, `remote`/`cloud`, `local`), `bucket`/`key`/`prefix`/`region` (S3/GCS), `storage_account_name` (`storage_account` alias) + `container_name` (`container` alias) + `key` (AzureRM), `hostname`/`organization`/`workspace` (remote/cloud), optional `version_id` |
| `config.discovery.backend_filters[]` | For live discovery | None | Backend listing or exact filters: `backend_kind`, `target_scope_id`, `bucket`, `key`, `prefix`, `region` (S3), `storage_account_name`/`container_name` (AzureRM), `hostname`/`organization`/`workspace` (remote/cloud) |
| `config.target_scopes[]` | For live discovery | None | Allow-lists and AWS auth: `target_scope_id`, `provider`, `allowed_backends` (all backends), `allowed_regions` (S3 only), `allowed_hostnames` (remote/cloud only), `deployment_mode`, `credential_mode` (`local_workload_identity` or `central_assume_role`), `role_arn`, `external_id` |
| `AWS_ROLE_ARN` / `AWS_WEB_IDENTITY_TOKEN_FILE` (env) | For AWS IRSA | Unset | Workload role ARN and projected token path exchanged via STS `AssumeRoleWithWebIdentity` |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` (env) | Without IRSA | Unset | Process-environment AWS credential pair/triple |
| `AWS_S3_ENDPOINT` / `AWS_STS_ENDPOINT` (env) | No | AWS regional endpoints | Trusted S3-compatible / STS base URL overrides |
| `ESHU_TFSTATE_GCS_ENDPOINT` (env) | No | `https://storage.googleapis.com` | Trusted GCS JSON API v1 base URL override |
| `AZURE_ENVIRONMENT` (env) | No | `public` (`core.windows.net`) | Azure cloud selector: `public`, `usgovernment`, or `china` |
| `ESHU_TFSTATE_AZURE_BLOB_ENDPOINT` (env) | No | `https://{account}.blob.{suffix}` | Trusted Azure Blob REST base URL override |
| `TF_TOKEN_<HOST>` / `ESHU_TFSTATE_TFE_TOKEN` / `TFE_TOKEN` (env) | For `remote`/`cloud` | Unset | Read-only HCP Terraform / TFE Bearer API token (per-host first, then global fallbacks; never reads `~/.terraformrc`) |
| `ESHU_TFSTATE_TFE_ENDPOINT` (env) | No | `https://<hostname>` | Trusted HCP Terraform / TFE API base URL override |
| `COLLECTOR_IMAGE_REF` (env, seed only) | For `collector seed` without `--image-ref` | Unset | Digest-pinned image reference stamped into the seeded manifest |
| `ESHU_TERRAFORM_SCHEMA_DIR` (env) | No | Embedded multi-major provider schemas (`terraformschema.Default()`) | Directory of `.json` / `.json.gz` `terraform providers schema -json` bundles; a set-but-bad directory fails closed |
| `ESHU_TFSTATE_REDACTION_KEY` (env) | Recommended in production | Ephemeral per-process CSPRNG key | Secret HMAC key for stable cross-restart redaction markers |
| `ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` (env) | No | Built-in sensitive key patterns | Comma-separated attribute names that, when non-empty, replace the built-in sensitive key list |
| `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` (env) | No | `default-v1` | Operator version label reported as `redaction_rule_set_version` on the stderr health line |

Local flags mirror the file form: `--input`, `--source-uri`,
`--previous-digest`, `--max-records`, `--max-payload-bytes`, and
`--claim-timeout-seconds`. Zero selects the default; negative
values fail.

```bash
go run ./cmd/collector --input ./testdata/complete.json
```

## Credential-free locators and safety

`ParseLiveConfig` fails closed if any credential key (exact names such
as `token`, `secret`, `password`, `credentials`, `connection_string`,
or normalized suffix matches ending in `_token`, `_secret`, `_password`,
`_access_key`, `_secret_key`, `_api_key`, `_private_key`,
`_account_key`, `_sas_key`, `_credentials`, or `_connection_string`)
appears anywhere in config. Canonical credential-free locator formats
match Eshu core:

- `s3`: `s3://<bucket>/<key>`
- `gcs`: `gs://<bucket>/<object>`
- `azurerm`: `azurerm://<storage_account_name>/<container_name>/<key>`
- `remote` (alias `cloud`): `tfe://<hostname>/<organization>/<workspace>` (default hostname `app.terraform.io`)

Prefix listings on S3, GCS, and AzureRM automatically skip `.tflock`
lockfiles and `.tfstate.backup` files without requiring a `.tfstate`
suffix, and explicit `.tflock` seeds fail validation closed. OpenTofu
encrypted state documents (`unsupported_encrypted_state`) and legacy
non-v4 state files (`unsupported_state_version`, such as `version: 3`)
emit zero resource facts and degrade cleanly to `ResultPartial` with a
classified `terraform_state_warning` carrying a per-candidate stable
key and zero ciphertext or metadata leaks.

Endpoint overrides must be credential-free `http` or `https` base URLs
with no query or fragment. Instance-metadata addresses
(`169.254.0.0/16`, link-local IPv6, `metadata.google.internal`,
`instance-data`) are refused, plain `http` is accepted only on loopback
(and, for S3 only, single-label in-cluster names such as
`http://minio:9000`), and error text never echoes locators or tokens.

## Provider schemas and redaction

By default, the collector loads the real embedded multi-major provider
schema catalog from `github.com/eshu-hq/eshu-sdk/terraformschema`
(including AWS v5/v6, Google/Google-Beta, AzureRM, Vault, Snowflake,
Datadog, Okta, and more) merged with the built-in drift allowlist and
hard-sensitive attribute table. State attribute emission stays strictly
drift-allowlist-gated in default embedded mode (while schema coverage
and sensitivity checks consult the bundled catalog), and attributes
marked `sensitive` or `write_only` (including `_wo` paths) fail closed
across all bundled majors. Setting `ESHU_TERRAFORM_SCHEMA_DIR` loads
operator-supplied `.json` / `.json.gz` schema bundles via
`terraformschema.LoadFromDir` and fails closed on missing, empty,
unreadable, or corrupt directories.

Set `ESHU_TFSTATE_REDACTION_KEY` from a Secret in production so
redaction HMAC markers stay stable across restarts. When unset, the
collector generates a 32-byte ephemeral CSPRNG key per process and
reports `"redaction_key_mode":"ephemeral"` on stderr.

## Credentials and least privilege

Grant read-only access only:

- [S3 read-only IAM policy](s3-readonly-iam-policy.md) (`s3:ListBucket` + `s3:GetObject`, optional `sts:AssumeRole` / `kms:Decrypt`)
- [GCS read-only IAM policy](gcs-readonly-iam-policy.md) (`roles/storage.objectViewer` via ADC / Workload Identity)
- [AzureRM read-only RBAC policy](azurerm-readonly-rbac-policy.md) (`Storage Blob Data Reader` via Entra ID Workload Identity / Managed Identity)
- [HCP Terraform / TFE read-only token policy](tfe-readonly-token-policy.md) (read-only state Team API Token via env)

## Claim budget

One claim is bounded by the limits above (defaults: 5,000 records,
65,536 payload bytes per fact, 300 seconds) and a 32 MiB state document
ceiling.

---

Looking for what comes out the other side? See [Facts](facts.md).
Stuck on a value? [Troubleshoot](../guides/troubleshoot.md) covers
the failures people hit most.
