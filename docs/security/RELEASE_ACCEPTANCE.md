# Phase 6.2 operator acceptance

**Status on 15 December 2026** — This is an operator plan. No hosted inspection, original vault recovery, live cloud call, deployment or rollback is approved by this document. Use [the evidence report](../testing/PHASE_6_2_REPORT.md) and [checklist](../PHASE_6_2_CHECKLIST.md) for decisions.

## Decision record

Record the release owner, ticket, intended commit and tree, PR URL and head SHA, CI attempts, environment and exact target, authorized actions, operator, maintenance window, RPO, RTO, fallback criteria, approvers and protected evidence location. Keep credentials, private keys, application rows and backup media out of the repository. A change to the reviewed source or authorized scope requires another decision.

**Development** requires complete source and staged-file review, clean credential checks, frozen dependencies, uncached regression tests, six guarded browser flows, migration safeguards, preserved provider behavior and both PR jobs green for the reviewed SHA. A local pass alone leaves this gate open.

**Production** also requires incident closure, verified database and original vault restores, approved migrations, runtime role readiness, accepted live provider scope and explicit deployment and rollback approvals. A merge never grants any of these permissions.

## Database owner review

The [original incident](../testing/PHASE_6_REPORT.md#hosted-migration-incident) and [owner checklist](HOSTED_INCIDENT_REVIEW.md) remain in force. The last recorded hosted inspection found 0000–0004, including the unauthorized 0002–0004 changes to 38 tables. 0005 was pending then. 0006 has no hosted authorization. The current hosted state is unknown. The following reference values come from local SQL bytes and the [source journal](../../packages/db/drizzle/meta/_journal.json). They are **not hosted observations**. The timestamps are Drizzle migration identifiers, independent of execution time.

| File prefix | Journal created_at | SHA-256 of reviewed SQL |
| --- | ---: | --- |
| 0000 | 1796886499100 | d798ce04db58047f30d7e3c8c0f111d6b54815074068bb86446733cbbcaab2b9 |
| 0001 | 1797071595673 | 4e04531273e9974ff483b9a963579a90acb23500c9a669b6afc14e196371bef5 |
| 0002 | 1797178843646 | 4b6e54b03efe52f190967e5e231d7b81a36fd6536b8561bda79ce8fc2056aa2c |
| 0003 | 1797191396063 | 329ba9d525b88a6a145d00cdd4a4e893834f9b5d417929101d9461f458b75d39 |
| 0004 | 1797225580429 | c8533b39be42f18dfed1b09cede9fd736d2c03684f1e47ff68912efafbeabce9 |
| 0005 | 1797229626188 | 93812c53d271b169c3eb4aa22562b17430f0f20ed9d1a56cfa03cc2403224900 |
| 0006 | 1797251845324 | 2917b49c1bd32cc302ec131641924fc6b25798fce51bb1839223d100882ff4c8 |

1. Obtain written read-only approval for the exact Supabase project, region, direct endpoint, database, role, time window and permitted metadata. Verify the TLS trust chain and cluster identity independently. Use a restricted inspection role. Stop on any mismatch, denied check or missing journal.
2. In a read-only session inspect only approved metadata. The following is a template for the authorized owner. Run identity first and compare before continuing. If a required function is unavailable, stop and resolve the identity evidence with the owner.

```sql
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT current_database(), current_user, current_setting('transaction_read_only'),
       pg_catalog.pg_is_in_recovery(), system_identifier::text
FROM pg_catalog.pg_control_system();
-- Pause for an independent identity match.
SELECT id, hash, created_at FROM drizzle.__drizzle_migrations ORDER BY id;
SELECT table_name, column_name, data_type, is_nullable, column_default
FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1, ordinal_position;
SELECT c.relname, pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r','p') ORDER BY 1;
SELECT tablename, policyname, roles, cmd FROM pg_policies WHERE schemaname = 'public';
SELECT table_name, grantee, privilege_type FROM information_schema.table_privileges
WHERE table_schema = 'public' ORDER BY 1,2,3;
ROLLBACK;
```

3. Compare hashes and ordering against a reviewed prefix. Compare table and column types, defaults, nullability, constraints, indexes, triggers, ownership and policy predicates with the matching Drizzle snapshot and a restored pre-change copy. Include effective schema and table grants, inherited roles, default privileges, PUBLIC, anonymous, authenticated and service roles, security definer functions and bypass-RLS roles. Information schema visibility is role-dependent. An empty result is insufficient evidence of denial.
4. Correlate statement, connection, audit, application and deployment logs around 14 December 2026, 06:21:19–06:21:30 UTC, including time on both sides. Preserve a redacted timeline of locks, principals, transactions, errors, subsequent writes and application versions. Examine possible exposure, service outages, missing constraints and dependent writes. Verify invariants and authorized aggregate counts on a clone. Avoid exporting application records.
5. Check compatibility with the last deployed build and the proposed API and workers. Account, resource, operation and workspace identifiers must still satisfy composite references. Do not start a worker against missing security tables or a missing provenance column.

## Protected backup and restore gate

- Confirm actual [Supabase backup and PITR coverage](https://supabase.com/docs/guides/platform/backups), retention, coverage gaps, earliest and latest recoverable points, database objects and separate storage objects. Identify a pre-incident point and a fresh pre-deployment point. Require written source, destination and backup-scope approval. Choose the approved provider recovery path or a compatible [logical backup](https://www.postgresql.org/docs/17/app-pgdump.html) plus separately protected role and external dependencies.
- Document completion status, UTC start and finish, size, protected object reference, immutable retention, encryption, separate key custody and access logs. Verify a protected checksum and an independent decrypt/read check for exported artifacts. Inspect the archive manifest. Record provider integrity evidence for managed backups. No dump belongs in Git.
- Independently approve an empty isolated recovery destination. Verify its distinct project and cluster, remove outbound provider and queue access and disable side-effecting jobs. Use the approved managed restore or reviewed [pg_restore](https://www.postgresql.org/docs/17/app-pgrestore.html) procedure with error-stop behavior. Reject unexpected owners, extensions, executable functions and restore errors. Never restore onto the source.
- Compare journal prefix, schema, grants, RLS, references and authorized snapshot-consistent counts for workspaces, accounts, resources and dependent operations. Reconcile writes after the selected recovery point separately. Validate login, tenant isolation, read-only application connectivity, inventory and compatible worker startup on isolated queues. Record measured RPO and RTO and require owner sign-off. A synthetic rehearsal cannot establish hosted recoverability.

## Pending migration plan

[0005](../../packages/db/drizzle/0005_security_foundation.sql) creates eight RLS-enabled tables, ten explicit indexes and foreign keys involving workspaces, cloud accounts, resources and operations. There are no browser policies in the migration. [0006](../../packages/db/drizzle/0006_assessment_provenance.sql) adds one nullable JSONB column without a default or backfill. PostgreSQL [ALTER TABLE locking](https://www.postgresql.org/docs/17/sql-altertable.html) includes SHARE ROW EXCLUSIVE on referenced tables for foreign keys and normally ACCESS EXCLUSIVE for adding a column. Empty new tables reduce data work, but concurrent transactions can still delay writes.

1. Before approval, rehearse on separately approved staging with representative table sizes, data distribution, PostgreSQL version, grants, connection limits, outstanding jobs and write load. Baseline latency, lock wait, WAL, storage and recovery time. Measure DDL duration, blocked writers, indexes, before/after counts and worker recovery. Repeat under realistic contention. Size the maintenance window from measured worst case plus recovery margin. Until then, duration and outage risk remain unquantified for production.
2. The change ticket must name the verified cluster ID, database, user, direct host and port, immutable revision, exact pending digest set, protected backup reference, restore evidence, maintenance window, operator, rollback lead and separate approvals. Quiesce application writers, pause consumers and drain outstanding claims. Check active transactions, locks, free space and alarms.
3. Use [migration safeguards](MIGRATION_SAFEGUARDS.md) in a clean operator environment with direct PostgreSQL and verify-full TLS. No transaction pooler, ambient URLs, test markers or generic dotenv. Verify the complete journal prefix and pending files offline and with the read-only checks above. The CLI applies **all** pending migrations in the checkout. Never use it for an inspection or to apply an unapproved subset. Stop if the observed prefix or pending set differs.
4. Only after explicit execution approval may the operator use the guarded hosted target and exact confirmation described in the safeguards. Capture redacted output and exit status. The CLI uses a five-second lock timeout and 60-second statement timeout. Stop on failure, timeout, connection loss, unverified commit status or degraded health. Preserve evidence and recheck state read-only before deciding whether to retry.
5. Verify seven matching journal entries and check the following metadata in the approved read-only session. Compare the table set with the expected eight security tables, RLS flags, grants, indexes, foreign keys and retained record counts. Validate compatible API health and a tenant-scoped application smoke test before gradually resuming workers.

```sql
BEGIN READ ONLY;
SELECT id, hash, created_at FROM drizzle.__drizzle_migrations ORDER BY id;
SELECT tablename, rowsecurity FROM pg_tables
WHERE schemaname = 'public' AND left(tablename, 9) = 'security_' ORDER BY 1;
SELECT data_type, is_nullable, column_default FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'security_runs' AND column_name = 'provenance';
ROLLBACK;
```

**Failure and rollback** — Keep queues paused. Gather journal, logs and object state without guessing whether DDL committed. Prefer an approved compatible application rollback that leaves additive schema intact. Test older parsers with Cloudflare severity overrides on the clone. A forward correction, restore into another environment, reconciliation of subsequent writes and cutover require separate approvals. Never drop tables, delete migration history or overwrite production to clear a failure.

## Original OpenBao gate

Review [hardening](OPENBAO_HARDENING.md) and [recovery readiness](OPENBAO_RELEASE_READINESS.md). Confirm original project and node identity, Raft peers, image digest, volume mounted at `/openbao/file`, original CA and certificate mounts, TLS hostname, chain, validity period, initialization, seal and leader status under a separate inspection approval. Stop on missing storage or unexpected identity. Do not bootstrap, replace keys or issue a role to establish identity.

Require a protected original [Raft snapshot](https://openbao.org/docs/commands/operator/raft/), completion record, integrity manifest, separate decryption and share custody, and explicit authorization for a fenced recovery destination. Verify TLS, isolated restore, controlled unseal, leadership, persistence and an approved non-sensitive sentinel. Reconcile database credential references and revision counts without reading provider values. Account for restored superseded credentials and plan owner-authorized rotation. The previous disposable restore with synthetic keys is independent of this gate.

The original operations role was missing at last review. Before any separately approved provisioning, compare the [operations policy](../../infra/openbao/policies/operations-policy.hcl) and effective [AppRole](https://openbao.org/docs/auth/approle/) grants with the following exact requirements.

| Policy path | Capability |
| --- | --- |
| `secret/data/management/*` | read |
| `auth/token/lookup-self` | read |
| `auth/token/renew-self` | update |

Use only `cloudpilot-operations` plus the reviewed default policy, with one-hour token TTL and 24-hour maximum. Separate delivery and rotation of the role and secret IDs belongs to the operations process only. Deny inventory data, management writes, deletes, metadata, listing and administrative access. Verify actual combined [policy permissions](https://openbao.org/docs/concepts/policies/), including inherited policies. Prove API management issuance and purge without read-back, inventory read without writes, operations access to the management sentinel only and denial of role swaps and root runtime tokens on the clone. Security, monitoring and billing receive no vault role.

## Cloudflare live acceptance record

No live identity is authorized. Record the account and zone allowlist, owner and token type, credential reference and revision, time window, approved GETs, request budget, redacted evidence destination and stop contact. Never request token values in chat. Use existing approved credentials only. Stop on any mismatch, unapproved privilege or out-of-scope resource. Treat an unavailable permission as incomplete coverage. Do not change products or permissions.

### Inventory checklist

- [ ] Confirm hardened storage and scope, [user](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/) or [account](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/) token validity and dates. Match [account details](https://developers.cloudflare.com/api/resources/accounts/methods/get/) under Account Settings Read. Check [zone listing](https://developers.cloudflare.com/api/resources/zones/methods/list/) with Zone Read and the authorized account filter. Reconcile active zone IDs with the approved list.
- [ ] Compare the [nine inventory services](../providers/CLOUDFLARE.md) with owner-supplied counts. Check zone and DNS metadata, Worker script metadata, Pages projects, default-jurisdiction R2 buckets, D1 databases, KV namespaces, cloudflared tunnels and queues. Exclude source, record values from evidence, storage contents, messages, keys and customer data.
- [ ] Verify every offset page and cursor chain against counts. Pause on duplicates, missing pages, unexpected jurisdiction, throttling or incomplete visibility. Compare two authorized observations by stable account and service IDs. A restricted token can return a smaller successful list.
- [ ] Use isolated fixtures for permission denial, narrowing on rotation, partial scopes and retry limits. Verify failed scopes preserve prior resources and stale attempts cannot publish. Avoid live reconciliation writes. Review sanitized logs, queue payloads, UI and reports for credential exposure. Record each service independently.

### Security checklist

The runtime remains disabled. Before testing real evidence, require inventory acceptance and a separately authorized read-only collection path with its own credential and zone scope. No inventory token upgrade is permitted. The [settings endpoint](https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/) needs Zone Settings Read for the selected credential. [DNSSEC details](https://developers.cloudflare.com/api/resources/dns/subresources/dnssec/methods/get/) need DNS Read. These are individual GETs. Require the exact setting ID and typed value, or the DNSSEC status field. Consult the [fixture boundaries](CLOUDFLARE_ASSESSMENTS.md) and [versioned evaluation criteria](PROVIDER_RULE_CATALOG.md).

| Control | Official scope and acceptance evidence | Live result |
| --- | --- | --- |
| CF-TLS | [Minimum TLS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/) is available on all four plans. Compare the zone default to 1.2 and document per-hostname and Pages exceptions. | Pending |
| CF-SSL | Compare the exact mode to [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/) or Enterprise [strict origin pull](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/ssl-only-origin-pull/). Confirm origin prerequisites separately. | Pending |
| CF-HTTPS | [Always Use HTTPS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/) supports all four plans. Compare the switch with the approved dashboard observation. Exclude separate redirect rules. | Pending |
| CF-HSTS | [HSTS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/http-strict-transport-security/) supports all four plans. Verify enabled and positive max_age in strict_transport_security. | Pending |
| CF-DNSSEC | [DNSSEC](https://developers.cloudflare.com/registrar/) is free for Cloudflare customers. Review delegation and registrar constraints. Compare active or disabled status. Transitional states are unknown. | Pending |

- [ ] Compare normalized evidence with the owner's observation at the same time. Confirm eligibility under the encryption policy, provider, mode, account, resource, catalog, rule and credential versions. Keep fixture records out of live scoring.
- [ ] Replay missing, denied, plan-restricted, malformed, rotated and partial cases in fixtures. Require distinct reasons, preserved evidence and no current score. Confirm stable fingerprints, deduplication, resolution only on a complete verified pass and recurrence after resolution.
- [ ] Recheck after scope or revision changes. Keep the feature gate closed until every approved read has evidence and reviewers approve enabling it. No security weakening, probe, DNS change, TLS change, WAF edit, activation or remediation is authorized.
