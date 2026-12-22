# Cloudflare assessments

**Fixtures only, 15 December 2026.** The [zone adapter](../../packages/providers-cloudflare/src/security.ts) is injected in Vitest. The production registry has no Cloudflare assessment registration. The API rejects attempts to run or schedule one. No live account has been verified for this release.

## Inventory review

The [inventory matrix](../providers/CLOUDFLARE.md) lists the nine existing read scopes. User and account tokens follow distinct verification paths. Account details must match the configured ID. Namespaced external IDs and workspace predicates separate tenants. Reconnection is restricted to the same account and increments its credential revision. The sync worker checks revision and claim before publishing. A failed scope retains its previous resources. Successful discovery can reconcile missing IDs only within the scopes it covers.

The shared client fixes the HTTPS origin, disables redirects and bounds decoded bodies. Ordinary requests have a 4 MiB cap. It rejects contradictory page counters, repeated IDs, cursor loops and exhausted pagination. HTTP errors use normalized messages. Metadata projections discard DNS values and unrelated fields. Production inventory uses pacing, bounded retries and [Cloudflare rate limit guidance](https://developers.cloudflare.com/fundamentals/api/reference/limits/). A successful list can still reflect narrower token visibility. Check old and proposed scope before rotation. Default R2 jurisdiction and cloudflared tunnel coverage remain limited. A fixture cannot establish real plan availability or account completeness.

## Security reads modeled by the transport

The base is `https://api.cloudflare.com/client/v4`. All requests are GET. The token verification routes are alternatives. The permission choices below are read-only choices for a future separate, scoped security credential. Never extend an inventory token to satisfy these checks.

| Documented operation | Permission or identity | Response and boundary |
| --- | --- | --- |
| [User token verification](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/) or [account token verification](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/) | Verify the presented token under its owner type | One object from `/user/tokens/verify` or `/accounts/{id}/tokens/verify`. Require ID, active status and valid dates when present. This does not prove grants. |
| [Account details](https://developers.cloudflare.com/api/resources/accounts/methods/get/) | Account Settings Read for the approved account | One object from `/accounts/{id}`. Match ID and require a name. |
| [List zones](https://developers.cloudflare.com/api/resources/zones/methods/list/) | Zone Read, listed as Zone Zone Read in the API | `/zones?account.id=…` returns an array with page metadata. Require page, total pages, total count and matching account on each zone. Check selected zones are active and unpaused. |
| [Zone setting](https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/) | Zone Settings Read for approved zones | One object from `/zones/{zone}/settings/{id}` with matching ID and typed value. Only the four IDs in the [catalog](PROVIDER_RULE_CATALOG.md) are allowed. |
| [DNSSEC details](https://developers.cloudflare.com/api/resources/dns/subresources/dnssec/methods/get/) | DNS Read for approved zones | One object from `/zones/{zone}/dnssec`. Project only status. Discard keys, digests and other fields. DNS Read may grant wider visibility than this operation. Review that exposure first. |

The verification and account routes check identity without assuming a product entitlement. The [minimum TLS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/), [HTTPS redirect](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/) and [HSTS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/http-strict-transport-security/) zone options cover Free through Enterprise, subject to zone and certificate prerequisites. Per-hostname TLS settings and Pages can differ. [Strict origin pull](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/ssl-only-origin-pull/) requires Enterprise. [DNSSEC](https://developers.cloudflare.com/registrar/) is available without a paid upgrade, but registrar and delegation state matter. No enabled status is inferred from a plan. A subscription error is a coverage gap.

## Collection limits and acceptance

- The synthetic binding contains a workspace, local account, upstream account, token type, credential revision and one to four unique zone IDs. Every scoped inventory ID must match. Zone discovery allows four pages of 50 and 200 visible zones at most.
- The adapter serializes HTTP attempts with at least 25 ms between starts. It caps the run at 28 transport calls, two attempts per request, 1.2 seconds per request signal, 1.2 seconds maximum retry wait and 64 KiB per settings or DNSSEC body. The worker imposes a four-second total collection deadline. These fixture limits do not establish a safe live throughput.
- Denial, subscription limitations, unsupported settings, malformed responses, throttling and unavailability produce separate issue reasons. Missing values and uncertain DNSSEC status leave partial coverage. Full denial fails the run. Identity, expiry, scope or pagination failure stops collection. Incomplete runs cannot clear previous findings.
- No Worker source, DNS record contents, private keys, storage objects, customer records, active scans or writes are part of these assessments. Firewall, WAF, storage exposure, credential expiry findings and logging integrations remain unimplemented. All guidance is advisory.

Before any live work, obtain written authorization naming the exact account, zone allowlist, reads, quotas, operator, time window and stop conditions. Verify inventory independently. Require a separate least-privilege credential design, approved runtime isolation, review of [evidence provenance](ASSESSMENT_PROVENANCE.md) and a new acceptance run before enabling assessment dispatch. Do not enable remediation or purchase products.
