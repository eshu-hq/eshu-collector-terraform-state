# GCS read-only IAM policy

This collector makes two read-only calls against the GCS JSON API v1:
prefix listings (`GET /storage/v1/b/{bucket}/o?prefix=...`) and exact
object fetches (`GET /storage/v1/b/{bucket}/o/{object}?alt=media`, with
optional `generation`). It requests the read-only OAuth2 scope
`https://www.googleapis.com/auth/devstorage.read_only` via Application
Default Credentials (Workload Identity Federation on GKE/Kubernetes or
attached service account) and never writes, deletes, or locks state
objects. `.tflock` and `.tfstate.backup` objects are skipped during
prefix listings, and explicit `.tflock` seeds are refused.

## Least-privilege role: `roles/storage.objectViewer`

Bind `roles/storage.objectViewer` at the state bucket (never project-wide
unless every bucket in the project holds approved Terraform state):

```bash
gcloud storage buckets add-iam-policy-binding gs://example-terraform-state \
  --member="serviceAccount:eshu-tfstate-reader@example-project.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer"
```

`roles/storage.objectViewer` grants `storage.objects.get` and
`storage.objects.list` on objects inside the bucket. When you configure
exact seeds only (`discovery.seeds`) and never run prefix listings, a
custom role containing only `storage.objects.get` is sufficient.

## CMEK buckets (Cloud KMS)

When a GCS state bucket uses a Customer-Managed Encryption Key (CMEK),
GCS decrypts objects server-side using the bucket's Cloud Storage service
agent, so the collector makes no direct Cloud KMS API calls. Ensure the
GCS service agent retains `roles/cloudkms.cryptoKeyDecrypter` on the
bucket key.

## Endpoint override

Set `ESHU_TFSTATE_GCS_ENDPOINT` only for private mirrors or local tests.
It must be an `https://` base URL (or loopback `http://` for local
tests) with no embedded credentials, query, or fragment; metadata
addresses (`169.254.169.254`, `metadata.google.internal`) are refused.

## Never required

Never grant `roles/storage.objectAdmin`, `roles/storage.admin`,
`storage.objects.create`, `storage.objects.delete`,
`storage.objects.update`, or `storage.buckets.setIamPolicy`.
