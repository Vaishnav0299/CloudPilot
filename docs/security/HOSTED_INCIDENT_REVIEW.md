# Hosted database owner review

Status on 15 December 2026 is **open**. This is a checklist for a separately approved review. No hosted inspection, deployment or recovery was performed in Phase 6.1.

## Evidence and scope

Preserve the [original incident record](../testing/PHASE_6_REPORT.md#hosted-migration-incident). After the disposable setup failed, the shell continued and the migrator selected a hosted connection from the checkout. The previously recorded statement window was 11:51:19–11:51:30 IST on 14 December 2026 (06:21:19–06:21:30 UTC). Commit timestamps were unavailable.

| Journal | Last known effect |
| --- | --- |
| 0000–0001 | Previously authorized base and inventory |
| 0002 | Unauthorized operations schema, 11 tables |
| 0003 | Unauthorized billing schema, 18 tables |
| 0004 | Unauthorized monitoring schema, nine tables |
| 0005 | Security foundation pending at last check |
| Later revisions | No hosted deployment approved |

The prior inspection found RLS enabled on the 38 additional tables. The current schema, effective grants, integrity of earlier records and recovery points remain unverified. Possible impacts include new API-visible objects, owner or service-role access, lock contention, incompatible workers, new writes in dependent tables and additional storage.

## Owner decisions

- [ ] Identify project, region, database, maintenance window, operator and incident owner. Authorize an exact read-only scope and time window. Record the ticket and evidence retention requirements.
- [ ] Retain database statement, connection, role, audit, deployment and application logs around the window. Correlate source, transaction, locks, changes and subsequent traffic. Store redacted evidence outside the repository.
- [ ] Compare journal hashes, timestamps, constraints, indexes, triggers and object owners with the originally deployed SQL and a separately restored pre-change copy. Check counts and invariants without exporting customer rows.
- [ ] Check schema usage, default privileges, public, anonymous, authenticated and service grants, views, functions, RLS policy commands and bypass roles. Verify tenant isolation on an authorized clone.
- [ ] Confirm [backup and PITR coverage](https://supabase.com/docs/guides/platform/backups) for this specific project, retention, earliest and latest recoverable instants, recovery granularity, encryption, log gaps and custodians. Establish RPO and RTO. Request independent permission for a separate recovery target. A local fixture restore provides no hosted recovery evidence.
- [ ] Rehearse previous and proposed builds on approved copies. Check account connections, sign-in, operations, billing, monitoring, queued work and compatibility with missing security tables.
- [ ] Decide whether to retain reviewed additive schema, apply an approved forward correction or recover to an isolated pre-change point and reconcile subsequent writes. Evaluate potential lost writes, external objects and matching vault revisions before a cutover. Never remove journal rows or drop tables to simulate rollback.
- [ ] Obtain written database owner, application owner and security approval for the selected plan, target, downtime, fallback, verification and incident closure. Approval for an inspection does not authorize a migration, recovery or cutover.
