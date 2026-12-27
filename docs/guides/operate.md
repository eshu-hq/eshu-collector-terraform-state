# Operate

## How it gets run

The host runs one claim per process invocation. It starts
`./collector --sdk-stdio`, writes one `collector-sdk/v1alpha1`
request to stdin, and reads one result from stdout. The host owns
admission, identity, storage, and recovery. This binary never
commits facts itself and holds no endpoint, queue, or datastore
handle to submit anything to.

```bash
go run ./cmd/collector --sdk-stdio < request.json > result.json
```

Installing it first? See [Seed and install](seed-and-install.md).

## What to watch

Each run writes one `collector health:` JSON line to stderr with
liveness, last success time and digest, failure count and reason,
retry depth, and the effective limits. Health text carries no
credentials or payloads. The manifest declares the metric prefix
`eshu_dp_tfstate_`; the stderr health line is the operator signal
proven by the code here.

## Scope cursor (unchanged detection)

The host may inject `host_scope_cursor` into the claim config. The
collector strips it before any other config decoding, so a malformed or
oversized cursor is ignored (stderr `ignored_invalid`, never terminal)
and the claim reads in full.

A stored cursor short-circuits a claim only when all of these hold:
the `config_fingerprint` (SHA-256 of the non-secret claim config, minus
`freshness` and `external_id`, plus the scope ID) and `digest_version`
(`tfstate-cursor-v1`) match, `full_at` is under 24 hours old, and the
observed `(lineage, serial)`, object ETag, and locator hash equal the
stored values. On S3, GCS, AzureRM, and HCP Terraform/TFE the stored ETag
is also sent as `If-None-Match`; a `304` returns `unchanged` with no
download or parse, and a `412` or `410` falls back to a full read and
emit. An unchanged claim re-emits the stored cursor, including the
original `full_at`, so the 24-hour full reconcile still fires.

A complete, warning-free full emit advances the cursor. Partial results,
complete results carrying warnings, and claims that observe no state emit
an unconfirmed sentinel advance
(`"cursor": {"cursor_value": "terraform-state-unconfirmed"}`, with `hold`
omitted and `etag`, `serial`, `watermark_at`, and `metadata` cleared) so
core Eshu clears prior validators and forces an unconditional full read on
the next claim instead of short-circuiting against a stale clean cursor
while the active generation is degraded. Retryable and terminal results
never carry a cursor. With a valid host cursor present,
`freshness.previousDigest` is not consulted; without one it behaves as
before. Each claim logs one `scope_cursor` line on stderr with a closed
`cursor_decision`.

## Dependencies

| Dependency | Version or contract | Where it's pinned |
|---|---|---|
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.3.0` | `go.mod` |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.2.0` | `go.mod` |
| Host protocol | `collector-sdk/v1alpha1`, `process` adapter | [manifest.yaml](../../manifest.yaml) |
| Eshu core compatibility | `>=0.1.1 <0.2.0` | [manifest.yaml](../../manifest.yaml) |
| Producer identity | `dev.eshu.collector.terraform-state`, version `0.3.0` | [manifest.yaml](../../manifest.yaml) |

There are no `replace` directives; a clean clone resolves both SDK
modules through the Go module proxy. Producer grants are issued by
Eshu core, not this repo. [grant.example.json](../../grant.example.json)
is the request shape: 9 entries, one per emitted kind at schema
`1.0.0`, scope `terraform_state`.
