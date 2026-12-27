# AzureRM read-only RBAC policy

This collector makes two read-only calls against the Azure Blob Storage
REST API (`x-ms-version: 2023-11-03`): container prefix listings
(`GET /{container}?restype=container&comp=list&prefix=...`) and exact
blob reads (`GET /{container}/{blob}`, with optional `versionid`). It
authenticates via Entra ID Workload Identity / Managed Identity through
`azidentity.NewDefaultAzureCredential` for the scope
`https://storage.azure.com/.default`. No SAS token, account key, or
connection string is accepted in configuration. `.tflock` and
`.tfstate.backup` objects are skipped during prefix listings, and
explicit `.tflock` seeds are refused.

## Least-privilege role: `Storage Blob Data Reader`

Assign the built-in `Storage Blob Data Reader` role
(`2a2b9908-6ea1-4ae2-8e65-a410df84e7d1`) scoped strictly to the state
container (or storage account):

```bash
az role assignment create \
  --assignee-object-id "<workload-identity-principal-id>" \
  --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Data Reader" \
  --scope "/subscriptions/<sub-id>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<storage-account>/blobServices/default/containers/<container>"
```

`Storage Blob Data Reader` grants `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read`
without granting write, lease, or account-key read permissions.

## Sovereign clouds and endpoint override

Set `AZURE_ENVIRONMENT` to select the Azure Storage DNS suffix:

| `AZURE_ENVIRONMENT` | Storage endpoint suffix |
|---|---|
| `public` (default / unset) | `core.windows.net` |
| `usgovernment` | `core.usgovcloudapi.net` |
| `china` | `core.chinacloudapi.cn` |

For Azurite or private test mirrors, set
`ESHU_TFSTATE_AZURE_BLOB_ENDPOINT` to an `https://` base URL (or
loopback `http://` in local tests) with no embedded credentials, query,
or fragment; metadata addresses are refused.

## Never required

Never grant `Storage Blob Data Contributor`, `Storage Blob Data Owner`,
`Storage Account Key Operator Service Role`, `listKeys`, SAS generation,
or blob lease/write/delete actions.
