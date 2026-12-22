# Cloudflare read-only inventory

## Connect an account

1. Run the [hardened OpenBao setup](../security/OPENBAO_HARDENING.md) for the API and worker. Use a workspace owner or admin account. Check that the provider list reports Cloudflare ready.
2. Create a custom [user token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) or [account token](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/). Choose only the target account and the zones you want to inventory. Use read-only permissions from the table below. Account tokens require service support.
3. Open **Cloud Accounts → Connect cloud account → Cloudflare**. Enter a display name, the 32-character hexadecimal account ID, the matching token type and the scoped token. Select **Review connection → Connect account**. Repeat for each account.
4. Check **Sync Runs** for the first discovery. Select the account’s resource count to see permissions and the inventory breakdown. **Filter in Inventory** opens the matching records.

All provider requests use GET under `https://api.cloudflare.com/client/v4`. User authentication checks [user token status](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/). Account authentication checks [account token status](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/). Both require an active token within its validity window and matching account identity. Token verification reports status and validity. It cannot certify the absence of other grants. Provision read-only tokens exclusively.

## Service matrix

This matrix covers inventory only. Cloudflare security assessments are disabled. Five [zone controls](../security/CLOUDFLARE_ASSESSMENTS.md) have synthetic transport coverage. Live inventory acceptance and a separately approved security credential remain outstanding. Do not add privileges to an inventory token. See the [security capability matrix](../security/PROVIDER_CAPABILITIES.md).

The account lookup is mandatory. Each additional permission enables the corresponding service. Paths beginning with `…/` are relative to `/accounts/{account_id}/`. The service links point to the official v4 request and response schemas.

| Service | Permission | Endpoint and pagination | Stored identifiers |
| --- | --- | --- | --- |
| [Account](https://developers.cloudflare.com/api/resources/accounts/methods/get/) | Account Settings Read | `/accounts/{account_id}`, single result | Verified account ID, name, type |
| [Zones](https://developers.cloudflare.com/api/resources/zones/methods/list/) | Zone Read | `/zones?account.id=…`, page and per_page | Zone ID, domain, status |
| [DNS](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/) | DNS Read and Zone Read | `/zones/{zone_id}/dns_records`, offset pages | Parent zone ID, record ID, name, type and flags |
| [Workers](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/list/) | Workers Metadata Read-Only | `…/workers/scripts`, list | Script ID, usage model and handlers |
| [Pages](https://developers.cloudflare.com/api/resources/pages/subresources/projects/methods/list/) | Pages Metadata Read | `…/pages/projects`, pages of up to 10 | Project ID or name, domains, latest stage |
| [R2](https://developers.cloudflare.com/api/resources/r2/subresources/buckets/methods/list/) | Workers R2 Storage Metadata Read | `…/r2/buckets`, cursor | Bucket name, location, storage class |
| [D1](https://developers.cloudflare.com/api/resources/d1/subresources/database/methods/list/) | D1 Metadata Read | `…/d1/database`, page and total_count | UUID, name, jurisdiction, file size |
| [KV](https://developers.cloudflare.com/api/resources/kv/subresources/namespaces/methods/list/) | Workers KV Storage Metadata Read | `…/storage/kv/namespaces`, page and total_count | Namespace ID, title, jurisdiction |
| [Tunnels](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/list/) | Cloudflare Tunnel Read | `…/cfd_tunnel?is_deleted=false`, pages | Tunnel ID, name, configuration source, status |
| [Queues](https://developers.cloudflare.com/api/resources/queues/methods/list/) | Queues Metadata Read | `…/queues`, pages | Queue ID, name, producer and consumer counts |

## Scope and limitations

Account identity appears on the account record. Resource counts include the nine inventory services. R2 uses the default jurisdiction. Tunnel inventory covers cloudflared connectors. Zones represent domains visible to the token. A token with a narrower zone selection can change the visible inventory. Keep scope consistent during rotation. A successful empty list describes the token’s visible scope.

CloudPilot discards DNS content, deployment configuration, connection details and unrecognized fields. It never calls Worker source, KV value, R2 object, D1 query, tunnel credentials or queue message endpoints. Services without an explicit health signal show **Unknown**. Credentials stay in OpenBao. Stable IDs include the upstream account and service identity.

## Operations and troubleshooting

- **Hardened OpenBao needed**. Check TLS trust, unseal status and the service-specific AppRoles. The mock store blocks Cloudflare.
- **Invalid credentials**. Check token type, account ID, validity dates and account access. Use scoped bearer tokens only.
- **Partial sync**. Check the service status on the account. Grant the relevant read permission or verify plan availability. Failed scopes retain previous inventory. Validate access and run **Sync** after correcting permissions.
- **Rate limited**. The client paces production requests, honors Retry-After and retries transient failures. Other applications can consume the same quota. [Cloudflare rate limits](https://developers.cloudflare.com/fundamentals/api/reference/limits/)
- **Rotate**. Select **Reconnect**, choose the replacement token type and enter a token for the same account. Verify the new sync, then revoke the old token in Cloudflare.
- **Disconnect**. Confirm the trash action to purge the local OpenBao credential and workspace inventory for that connection. Revoke the upstream token in Cloudflare if it is no longer needed. CloudPilot has read-only provider access.
