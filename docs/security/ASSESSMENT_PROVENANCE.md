# Assessment provenance

Each run records the provider, execution mode, catalog version, credential revision and stable account scope. The scope is a SHA-256 digest of workspace ID, local account ID, provider, mode and upstream account ID. The digest identifies a scope. Membership and provider authorization are checked separately. The API exposes provider, mode and catalog version without the digest, upstream ID or credential revision.

| Source | Execution | Score |
| --- | --- | --- |
| mock / simulated | Registered worker, manual or scheduled | Eligible only for the selected mock account after validation |
| cloudflare / fixture | Manual test invocation with an explicit registry and synthetic transport | Never current |
| cloudflare / live | Reserved schema with simulated false. Dispatch disabled | Unavailable |
| Other providers | Unsupported | Unavailable |

Migration [0006](../../packages/db/drizzle/0006_assessment_provenance.sql) adds one nullable JSONB column on security_runs. It preserves old records. Only legacy mock runs can use the pre-provenance path. A new run pins its source before collection. The worker validates it at claim and publication, checks inventory membership, confirms each returned asset and enforces credential and policy revisions. Only workspace, account and run IDs travel in the queue. A replaced claim cannot publish.

Separate strict schemas validate Mock Cloud configuration and Cloudflare zone evidence. A report cannot relabel a fixture as live by changing its mode or simulated flag. Every new control and finding carries its provenance in the existing normalized check. Credential rotation invalidates an in-flight claim and current score. The fingerprint retains workspace, account, resource, rule and version. Cloudflare also binds mode and scope digest. A rotation for the same scope preserves finding identity. A failure after verified resolution reopens the same finding with a new episode.

Overview scoring compares every control to the latest run, inventory and current catalog. Missing, mismatched, partial, expired or superseded runs cannot publish a current score. Historical controls retain their own evidence and evaluation times. Per-field issues explain gaps. No failed or partial collection can close an existing finding. The [dashboard](../../apps/web/src/components/Security.tsx) labels simulation and fixture status, preserves provider filtering and hides unavailable assessment actions. See the [catalog](PROVIDER_RULE_CATALOG.md) and [collection limits](CLOUDFLARE_ASSESSMENTS.md).
