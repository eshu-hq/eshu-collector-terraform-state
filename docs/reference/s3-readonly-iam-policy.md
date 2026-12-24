# S3 read-only IAM policy

This collector makes exactly two S3 calls, both reads: prefix listings
(`ListObjectsV2`, via `ListKeys` in `s3http.go`) and exact-key fetches
(`GetObject`, via `getObjectWithScope` in `s3http.go`). It never calls
`HeadObject`, never sends a version selector (the configured `version_id`
only feeds the identity hash, never the wire), and never writes, deletes,
or changes ACLs, tags, or bucket policy. Grant it reads and nothing else.

## Base policy: list plus get, scoped to your state prefix

Replace `example-terraform-state` and `env/` with the bucket and prefix
named in your `discovery.backend_filters` / `discovery.seeds` (buckets
and keys live there, not in `target_scopes`: `TargetScope` only carries
`allowed_regions` and `allowed_backends`). A bucket-only
`discovery.backend_filters` entry (empty `key`) performs a bucket-root
`ListObjectsV2` with no `prefix` query parameter, so do not attach an
`s3:prefix` condition to `s3:ListBucket`: it would deny that listing
with `403 AccessDenied`. Deployments that use only exact keys
(`discovery.seeds` or keyed `discovery.backend_filters[].key`) never
call `ListObjectsV2` and can omit `s3:ListBucket` entirely.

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

Check each block parses before attaching it: copy the block into
`policy.json` and run
`python3 -c "import json,sys; json.load(open(sys.argv[1]))" policy.json`.

## Cross-account scopes: `sts:AssumeRole` on the central role only

When a target scope sets `deployment_mode: central` with
`credential_mode: central_assume_role` and a `role_arn`, the collector
chains a SigV4-signed STS `AssumeRole` call (`assumeRoleLocked` in
`s3assumerole.go`) on top of its ambient workload credentials, then signs
the same two S3 reads with the short-lived session. Attach this statement
to the workload identity (the IRSA role or environment triple), not to
the central role:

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
        "StringEquals": {
          "sts:ExternalId": "example-external-id"
        }
      }
    }
  ]
}
```

Drop the `Condition` block when the scope sets no `external_id`. The
central role itself needs the base list/get statements above on its
state buckets. AWS enforces confused-deputy protection through
`sts:ExternalId` on the central role's trust policy
(`AssumeRolePolicyDocument`), which must also trust the workload role
ARN, for example:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustWorkloadRoleWithExternalId",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:role/WorkloadRole"},
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "example-external-id"
        }
      }
    }
  ]
}
```

Replace the `Principal` ARN with the workload role from `AWS_ROLE_ARN`
(or the environment credential owner) and keep the `sts:ExternalId`
value identical to the `external_id` in the scope. The IRSA exchange
(`AssumeRoleWithWebIdentity` in `s3auth.go`) needs no IAM statement:
it is granted by the workload role's trust policy in EKS, not by an
identity permission.

## SSE-KMS buckets: `kms:Decrypt` on the bucket key only

The collector makes no KMS API calls itself. When a state bucket uses
SSE-KMS, S3 decrypts server-side on each `GetObject`, and that
decryption checks the caller's key permission. Add this statement
alongside the base policy, naming the bucket's CMK:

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

SSE-S3 buckets need nothing extra.

## Never required

State mutation is never needed, so never grant it: no `s3:PutObject`,
`s3:DeleteObject`, `s3:PutObjectAcl`, `s3:PutBucketPolicy`,
`s3:PutBucketTagging`, or any `s3:*` wildcard. No `kms:Encrypt`,
`kms:GenerateDataKey`, or `kms:*`. No DynamoDB action: the collector
reads no lock table. Request region comes from
`discovery.backend_filters[].region` / `discovery.seeds[].region`
(validated against `target_scopes[].allowed_regions`, with STS falling
back to `us-east-1` if blank), not from an AWS region variable, so
there is no region-scoping statement to write here either.
