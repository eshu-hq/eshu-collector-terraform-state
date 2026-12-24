# Configuration

Start from [config.example.yaml](../../config.example.yaml) and adjust.
You have two ways to feed it state. With `source.input` set, the
collector reads one local state file. Without it, `discovery` plus
`target_scopes` takes the live S3 path: bucket filters resolve to
exact state objects, and each candidate must pass the target-scope
allow-list before it's read.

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
| `config.discovery.backend_filters[]` | For live S3 | None | Bucket, region, backend kind, and target scope to search |
| `config.target_scopes[]` | For live S3 | None | Allow-list and auth: provider, regions, backends, `deployment_mode`, `credential_mode` (`local_workload_identity` or `central_assume_role`), `role_arn`, `external_id` |
| `AWS_S3_ENDPOINT` (env) | No | Unset uses AWS regional endpoints | Trusted S3-compatible base URL (MinIO or offline mirror) |
| `AWS_STS_ENDPOINT` (env) | No | Unset uses the AWS default | Endpoint for STS `AssumeRoleWithWebIdentity` and `AssumeRole` exchanges |
| `ESHU_TERRAFORM_SCHEMA_DIR` (env) | No | Unset uses built-in drift allowlist | Directory of `.json` / `.json.gz` `terraform providers schema -json` bundles |
| `ESHU_TFSTATE_REDACTION_KEY` (env) | Recommended in production | Ephemeral per-process CSPRNG key | Secret HMAC key for stable cross-restart redaction markers |
| `ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` (env) | No | Built-in sensitive key patterns | Comma-separated extra attribute names to treat as sensitive |
| `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` (env) | No | `default-v1` | Operator version label reported as `redaction_rule_set_version` on the stderr health line |

## Environment variables

| Variable | Required | Default | What it does |
|---|---|---|---|
| `AWS_S3_ENDPOINT` | No | AWS regional endpoints | Trusted S3-compatible base URL (MinIO or offline mirror); see `ResolveS3Endpoint` in `s3endpoint.go` |
| `AWS_STS_ENDPOINT` | No | `https://sts.<region>.amazonaws.com/` | Endpoint for STS `AssumeRoleWithWebIdentity` and `AssumeRole` exchanges; see `resolveSTSEndpoint` in `s3auth.go` |
| `ESHU_TERRAFORM_SCHEMA_DIR` | No | Built-in drift allowlist | Directory of `.json` / `.json.gz` `terraform providers schema -json` bundles |
| `ESHU_TFSTATE_REDACTION_KEY` | Recommended in production | Ephemeral per-process CSPRNG key | Secret HMAC key for stable cross-restart redaction markers |
| `ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` | No | Built-in sensitive key patterns | Comma-separated extra attribute names to treat as sensitive |
| `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` | No | `default-v1` | Operator version label reported as `redaction_rule_set_version` on the stderr health line |
| `AWS_ROLE_ARN` | For IRSA | Unset | IRSA role ARN; must be set with `AWS_WEB_IDENTITY_TOKEN_FILE` |
| `AWS_WEB_IDENTITY_TOKEN_FILE` | For IRSA | Unset | Path to the kubelet-projected web-identity token file |
| `AWS_ACCESS_KEY_ID` | For env credentials | Unset | Ambient access key when not using IRSA |
| `AWS_SECRET_ACCESS_KEY` | For env credentials | Unset | Ambient secret key when not using IRSA |
| `AWS_SESSION_TOKEN` | No | Unset | Ambient session token for the env credential triple |
| `COLLECTOR_IMAGE_REF` | No | Unset | Digest-pinned image reference for the `seed` subcommand (`cmd/collector/seed.go`) |

No other environment variables are read by the collector. Region comes from claim config (`backend_filters` / `target_scopes`), not from `AWS_REGION` or `AWS_DEFAULT_REGION`.

Local flags mirror the file form: `--input`, `--source-uri`,
`--previous-digest`, `--max-records`, `--max-payload-bytes`, and
`--claim-timeout-seconds`. Zero selects the default; negative
values fail.

```bash
go run ./cmd/collector --input ./testdata/complete.json
```

Endpoint overrides need care. They must be credential-free `http`
or `https` base URLs with no query or fragment.
Instance-metadata addresses are refused, plain `http` is accepted
only on loopback (and, for S3 only, single-label in-cluster names
such as `http://minio:9000`), and error text never echoes the
value. There's no credential key anywhere in config.

If `ESHU_TERRAFORM_SCHEMA_DIR` is set, it must point to a readable
directory containing one or more `.json` or `.json.gz` Terraform
provider schema files (`terraform providers schema -json`), which are
merged on top of the built-in drift allowlist. When explicitly set, a
missing, unreadable, empty, or corrupt schema directory fails closed
instead of silently falling back to the built-in allowlist. Hard-sensitive attributes (such as `aws_ecs_task_definition.container_definitions`,
`aws_batch_job_definition.container_properties`, `aws_lambda_function.environment`,
and `aws_ssm_parameter.value`) and any attribute or block marked `"sensitive": true`
in a loaded provider schema bundle remain redacted even when present in an
operator-supplied schema bundle.

Set `ESHU_TFSTATE_REDACTION_KEY` from a Secret in production so redaction
HMAC markers stay stable across collector restarts while preventing offline
dictionary guessing. When unset, the collector generates a 32-byte ephemeral
CSPRNG key per process (never a hard-coded constant) and reports
`"redaction_key_mode":"ephemeral"` on its stderr health line alongside
`"redaction_rule_set_version"`. Optional
`ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS` (comma-separated attribute names)
and `ESHU_TFSTATE_REDACTION_RULE_SET_VERSION` (default `default-v1`) customize
the redaction policy.

## Credentials and least privilege

Live S3 reads start from ambient workload credentials: IRSA web
identity first (the Kubernetes service account identity exchanged
for AWS credentials), then the standard process environment
credential variables. When a target scope specifies
`deployment_mode: central` and `credential_mode: central_assume_role`
with a `role_arn` (and optional `external_id`), the collector chains
a SigV4-signed STS `AssumeRole` exchange on top of those ambient
credentials and caches short-lived session credentials per scope
until expiry. No static secret key exists in config, and source
credentials, role ARNs, and external IDs never enter fact payloads,
source URIs, logs, error messages, or statuses. Source URIs that
embed `user:secret@host` or `password=`, `secret=`, or `token=` query
values are refused.

The collector's only AWS calls, verified against the code, are S3 `GetObject` (plain `GET` of one exact key in `s3http.go`), S3 `ListObjectsV2` (prefix listing in `s3http.go`), STS `AssumeRoleWithWebIdentity` (IRSA exchange in `s3auth.go`), and STS `AssumeRole` (central mode in `s3assumerole.go`). It never writes, deletes, or mutates bucket policy, and it never sends a `VersionId`, so `s3:GetObjectVersion` is not needed. It makes no KMS call; if a state bucket uses SSE-KMS, AWS requires `kms:Decrypt` on that bucket's KMS key for `GetObject` to succeed, so grant that one action on that one key only in that case (see the conditional statement below).

Grant the workload identity only this read-only policy. Replace `<state-bucket>`, `<state-prefix>`, and `<account-id>` with the allow-listed values:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListStatePrefix",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": ["arn:aws:s3:::<state-bucket>"],
      "Condition": {
        "StringLike": {
          "s3:prefix": ["", "<state-prefix>*"]
        }
      }
    },
    {
      "Sid": "ReadStateObjects",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": ["arn:aws:s3:::<state-bucket>/<state-prefix>*"]
    }
  ]
}
```

The `s3:prefix` condition may be omitted if the whole bucket holds only state, but keep the `Resource` scoped to the one bucket either way. This policy grants zero write, delete, versioning, or bucket-policy-mutation actions: no `s3:PutObject`, `s3:DeleteObject`, `s3:PutBucketPolicy`, or any other action is included.

If, and only if, the state bucket is encrypted with SSE-KMS, add this statement scoped to that bucket's key. SSE-S3 (`AES256`) needs no KMS grant:

```json
{
  "Sid": "DecryptStateObjectsWithKMS",
  "Effect": "Allow",
  "Action": ["kms:Decrypt"],
  "Resource": ["arn:aws:kms:<region>:<account-id>:key/<state-bucket-key-id>"],
  "Condition": {
    "StringEquals": {
      "kms:ViaService": "s3.<region>.amazonaws.com"
    }
  }
}
```

### Central assume-role

When a target scope uses `credential_mode: central_assume_role`, the workload identity also needs permission to assume each target role. Grant only `sts:AssumeRole` on the exact target role ARNs, with the `sts:ExternalId` condition whenever the scope sets `external_id`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeTargetStateRoles",
      "Effect": "Allow",
      "Action": ["sts:AssumeRole"],
      "Resource": ["arn:aws:iam::<target-account-id>:role/<target-role-name>"],
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<external-id-from-target-scope>"
        }
      }
    }
  ]
}
```

Omit the `Condition` block only for scopes that set no `external_id`. The target role itself needs the read-only S3 policy above in its own account. The IRSA exchange (`sts:AssumeRoleWithWebIdentity`) is authorised by the workload role's trust policy in EKS, not by an identity policy statement, so it needs no entry here.

## Claim budget

One claim is bounded by the limits above (defaults: 5,000 records,
65,536 payload bytes per fact, 300 seconds) and a retry queue
bound of 8, past which the collector fails terminal instead of
queuing forever.

---

Looking for what comes out the other side? See [Facts](facts.md).
Stuck on a value? [Troubleshoot](../guides/troubleshoot.md) covers
the failures people hit most.
