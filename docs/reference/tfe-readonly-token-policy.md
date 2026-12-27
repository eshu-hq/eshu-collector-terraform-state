# HCP Terraform / TFE read-only token policy

This collector reads state snapshots from HCP Terraform and Terraform
Enterprise (`backend_kind: remote` or alias `cloud`) over JSON:API v2
(`Accept: application/vnd.api+json`) using read-only `GET` endpoints:

1. `GET /api/v2/organizations/{org}/workspaces` (when listing workspaces)
2. `GET /api/v2/organizations/{org}/workspaces/{workspace}` (resolve workspace ID)
3. `GET /api/v2/workspaces/{workspace_id}/current-state-version` (or
   `/api/v2/state-versions/{id}` when pinned via `version_id`)
4. `GET` against `attributes.hosted-state-download-url`

Redirects on JSON:API calls are refused. State download allows at most
one validated redirect hop and always strips the `Authorization` header
on redirect; `Authorization` is only sent when the download host
matches the TFE API host.

## Least-privilege token scope

Create a dedicated read-only **Team API Token** (preferred) scoped to
the target workspaces or projects with:

- Workspace permission: **Read state only** (or Custom -> State Versions:
  **Read**, Variables: **None**, Runs: **None**, Lock/Unlock: **Disabled**)
- Organization permissions: none beyond listing workspaces in the
  configured organization

Avoid User API Tokens and Organization Owner tokens.

## Environment variables (never `~/.terraformrc`)

Tokens are read strictly from process environment variables in this
precedence order and never from `~/.terraformrc` or config files:

1. `TF_TOKEN_<HOST>` where dots become `_` and hyphens become `__`
   (for example `TF_TOKEN_app_terraform_io` or
   `TF_TOKEN_tfe_my__corp_example`) — checked first so multi-host setups
   never send a global token to a host with its own token
2. `ESHU_TFSTATE_TFE_TOKEN`
3. `TFE_TOKEN`

Pin allowed TFE hostnames on each target scope with
`target_scopes[].allowed_hostnames` (default hostname when omitted is
`app.terraform.io`). Optional `ESHU_TFSTATE_TFE_ENDPOINT` supports
trusted HTTPS mirrors or loopback HTTP in local tests.

## Never required

Never grant plan/apply runs, variable read/write, state version write,
workspace lock/unlock, or organization-admin permissions.
