# Read-only backend permissions

This collector never writes, deletes, or locks Terraform state. Grant strictly
read-only access for each backend you enable.

## AWS S3 (`s3`)

The collector issues `ListObjectsV2` (prefix listing) and `GetObject` (state
fetch). It never calls `HeadObject`, sends a version selector, or modifies
buckets. Do not attach an `s3:prefix` condition to `s3:ListBucket` if using
bucket-root filters (`key` empty). Exact-key seeds (`discovery.seeds`) need
only `s3:GetObject`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListStatePrefix",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-terraform-state"
    },
    {
      "Sid": "GetStateObjects",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::example-terraform-state/env/*"
    }
  ]
}
```

### Cross-account `sts:AssumeRole`

For `deployment_mode: central` with `credential_mode: central_assume_role`,
attach to the workload identity (IRSA role or env triple):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeCentralStateRole",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::123456789012:role/TerraformStateReader",
      "Condition": {
        "StringEquals": { "sts:ExternalId": "example-external-id" }
      }
    }
  ]
}
```

The central role trusts the workload role ARN with the same `sts:ExternalId`
and carries the base S3 read statements above. Drop `Condition` when no
`external_id` is configured.

### SSE-KMS buckets

Add `kms:Decrypt` on the bucket's CMK ARN (the collector makes no direct KMS
API calls; S3 decrypts server-side on `GetObject`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DecryptStateObjects",
      "Effect": "Allow",
      "Action": "kms:Decrypt",
      "Resource": "arn:aws:kms:us-east-1:123456789012:key/11112222-3333-4444-5555-666677778888"
    }
  ]
}
```

Never grant `s3:PutObject`, `s3:DeleteObject`, `s3:*`, `kms:Encrypt`, or
DynamoDB lock-table access.

## Google Cloud Storage (`gcs`)

Uses GCS JSON API v1 (`objects.list` and `objects.get` with
`devstorage.read_only` scope) via Application Default Credentials / Workload
Identity. Skips `.tflock` and `.tfstate.backup` during prefix listings.

```bash
gcloud storage buckets add-iam-policy-binding gs://example-terraform-state \
  --member="serviceAccount:eshu-tfstate-reader@example-project.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer"
```

Minimal custom role permissions (when using exact seeds only,
`storage.objects.list` may be omitted):

```yaml
title: EshuTfstateReader
includedPermissions:
  - storage.objects.get
  - storage.objects.list
```

For CMEK buckets, ensure the Cloud Storage service agent retains
`roles/cloudkms.cryptoKeyDecrypter` on the bucket key. Optional override:
`ESHU_TFSTATE_GCS_ENDPOINT` (`https://` or loopback `http://`).

Never grant `roles/storage.objectAdmin`, `roles/storage.admin`, write/delete,
or `storage.buckets.setIamPolicy`.

## Azure Blob Storage (`azurerm`)

Uses Azure Blob REST API (`x-ms-version: 2023-11-03`) via Entra ID Workload
Identity / Managed Identity (`https://storage.azure.com/.default`). No SAS
token, account key, or connection string is accepted. Skips `.tflock` and
`.tfstate.backup`.

Assign built-in **Storage Blob Data Reader**
(`2a2b9908-6ea1-4ae2-8e65-a410df84e7d1`) at the state container:

```bash
az role assignment create \
  --assignee-object-id "<workload-identity-principal-id>" \
  --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Data Reader" \
  --scope "/subscriptions/<sub-id>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<storage-account>/blobServices/default/containers/<container>"
```

Minimal custom role JSON:

```json
{
  "Name": "Eshu Terraform State Reader",
  "Actions": [],
  "DataActions": [
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
  ],
  "AssignableScopes": [
    "/subscriptions/<sub-id>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<storage-account>/blobServices/default/containers/<container>"
  ]
}
```

Select sovereign clouds via `AZURE_ENVIRONMENT` (`public`, `usgovernment`,
`china`). Optional override: `ESHU_TFSTATE_AZURE_BLOB_ENDPOINT`. Never grant
Contributor, Owner, `listKeys`, SAS generation, or write/lease/delete actions.

## HCP Terraform / TFE (`remote` / `cloud`)

Uses JSON:API v2 `GET` endpoints only:
1. `GET /api/v2/organizations/{org}/workspaces`
2. `GET /api/v2/organizations/{org}/workspaces/{workspace}`
3. `GET /api/v2/workspaces/{workspace_id}/current-state-version` (or
   `/api/v2/state-versions/{id}` when `version_id` is pinned)
4. `GET` on `attributes.hosted-state-download-url` (`Authorization` stripped on
   cross-host redirect; JSON:API redirects refused)

Create a dedicated read-only **Team API Token** with:
- Workspace permission: **Read state only** (State Versions: **Read**;
  Variables, Runs, Lock/Unlock: **None / Disabled**).
- Organization permissions: list workspaces in the target organization only.

Supply tokens via environment variables only (never `~/.terraformrc`):
1. `TF_TOKEN_<HOST>` (dots → `_`, hyphens → `__`; checked first)
2. `ESHU_TFSTATE_TFE_TOKEN`
3. `TFE_TOKEN`

Pin allowed hostnames with `target_scopes[].allowed_hostnames` (default
`app.terraform.io`). Optional override: `ESHU_TFSTATE_TFE_ENDPOINT`. Never grant
run, variable, state-write, lock/unlock, or org-admin permissions.
