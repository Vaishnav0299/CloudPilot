# Phase 6.1 release stabilization and Cloudflare security

**15 December 2026 · Local verification passed. Hosted release blocked.** The [release checklist](../PHASE_6_1_CHECKLIST.md) separates completed local work from outstanding owner decisions. No live Cloudflare account or hosted database was accessed during Phase 6.1. No Phase 7 work was started.

## Git and CI

| Revision | Verification |
| --- | --- |
| Local main at intake | `80a19e1085194bf91e9d6ff79e291145298e24e4` |
| Starting HEAD on review/phase-6-acceptance | `efd4493f67588450bdfd637958d0973aa77b6280` with a clean tree. Reviewed 30 files, 701 insertions and 229 deletions against local main. Diff whitespace check passed. |
| [PR #2](https://github.com/Vaishnav0299/CloudPilot/pull/2) | Already merged into main when checked. Both jobs succeeded on the exact acceptance head in [run 49286143662](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286143662). [Verify](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286143662/job/151641202725) and [Playwright](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286143662/job/151642056829) |
| Observed remote merge | `0957411a0541e50e86e198865cab1eff157d6d27` with zero changed files compared with the acceptance head. [Run 49286178256](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286178256) passed [verify](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286178256/job/151641324092) and [Playwright](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286178256/job/151642168107). |
| Ending HEAD on review/phase-6-1-stabilization | `efd4493f67588450bdfd637958d0973aa77b6280`. New changes are local and uncommitted. No PR was created, merged or pushed by this task. CI for the new diff remains pending. |

## Migration safeguards and incident

The migration CLI requires an explicit mode. Local and test execution require matching shell URLs. A separate hosted file, an exact target confirmation, verified TLS and an independently known cluster ID are required for a future hosted run. Automation markers reject remote targets. The CLI verifies local Docker identity, project, health and port, then starts one read-only PostgreSQL session. It checks the database, user, cluster, primary status and ordered journal prefix before allowing writes on that same session. Drizzle generation is offline. The CI service now supplies test-specific credentials, marker and container ID. See [safeguards](../security/MIGRATION_SAFEGUARDS.md).

[0006_assessment_provenance.sql](../../packages/db/drizzle/0006_assessment_provenance.sql) adds nullable JSONB to security_runs so source and catalog survive queue delays and restarts. Earlier migrations and existing rows are preserved. The disposable upgrade and repeat check reached seven journal entries. After Docker Desktop restarted, the temporary in-memory data directory was empty. A guarded fresh migration and repeat check also reached seven. Before Playwright the CLI verified all seven entries again. PostgreSQL 17 reported 58 public tables, eight security tables with RLS and zero security table policies in the disposable database.

Nine migration safeguard tests cover explicit selection, inherited environment, conflicting URLs, missing markers, rejected automated hosted access, simulated Compose failure, incorrect Docker and database identities, tunnel mismatch, journal drift and CLI redaction. The CLI subprocess rejected a synthetic remote URL with exit 1. A separate negative run against the isolated Docker stack supplied a wrong marker and received exit 1 with the static redacted error. The journal remained at seven. No actual remote connection or tunnel was used for those tests.

The [original unauthorized migration incident](PHASE_6_REPORT.md#hosted-migration-incident) remains open. The last recorded hosted state includes 0002, 0003 and 0004 applied without approval, affecting 38 additional tables. 0005 was unapplied at that check. 0006 has no hosted authorization. This work did not inspect or alter hosted state. The [owner checklist](../security/HOSTED_INCIDENT_REVIEW.md) requires evidence for logs, grants, RLS, backups, PITR, application compatibility and recovery. The hosted recovery point is unknown.

## OpenBao

Under authorization for disposable roles and an isolated synthetic restore, TLS, API, inventory and operations role separation, denied writes, management purge and restart persistence passed on temporary infrastructure. A 44,382-byte synthetic Raft snapshot was copied to a separate project with matching disposable test keys. The copies had identical SHA-256 hashes. The changed marker reverted to its pre-snapshot value after restore and controlled unseal. This exercise proves only the synthetic recovery path.

Docker Desktop was restarted to resume verification. Previously configured services auto-started. No original role, policy, key, volume, seal state or backup was administered. The original operations AppRole was missing at the last review. Its current status, the original vault's unseal state and recoverability remain unverified. Follow [recovery readiness](../security/OPENBAO_RELEASE_READINESS.md) before any separate approved original-system work.

## Provider, worker and console

- The existing [inventory adapter](../providers/CLOUDFLARE.md) stays read-only. The shared client bounds payload size, rejects incomplete pagination, checks identity and avoids raw provider messages. The 11 inventory tests and existing sync tests passed. Visible scope can narrow on rotation. Live scope, plan behavior and reconciliation need a separately approved account.
- [Provenance](../security/ASSESSMENT_PROVENANCE.md) distinguishes mock simulation, Cloudflare fixture and a reserved live schema. The security worker registers only Mock Cloud in normal execution. It receives identifiers, checks the workspace, account, catalog, policy, credential revision, asset set and claim before publication. Incomplete discovery cannot clear earlier findings.
- [Cloudflare assessment fixtures](../security/CLOUDFLARE_ASSESSMENTS.md) inject a synthetic GET-only transport with zone binding and bounded work. Future read-only scope would require token verification, Account Settings Read, Zone Read, [Zone Settings Read](https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/) and [DNS Read](https://developers.cloudflare.com/api/resources/dns/subresources/dnssec/methods/get/) on approved resources. No token was requested, reused or expanded.
- The [versioned catalog](../security/PROVIDER_RULE_CATALOG.md) keeps all 18 simulated rules and adds five fixture-only controls for minimum TLS, strict SSL mode, HTTPS redirects, HSTS and DNSSEC. Severity overrides are restricted to these five IDs. Guidance remains advisory. No active scan, infrastructure change or credential revocation is available.
- Provider filtering, origin labels, catalog versions, policy controls, partial and stale coverage, permission reasons and credential boundaries are visible in the existing console. Cloudflare cannot start or schedule an assessment. Firewall, storage, logging, credential findings, real Cloudflare execution and all other live security providers remain incomplete.

## Verification

Local Windows environment used Node.js 24.12.0, pnpm 10.0.0, Turbo 2.11.14 and Vitest 3.2.7. CI uses Node.js 22. The final command was `pnpm exec turbo run lint check-types build test --concurrency=2 --force --continue --output-logs=errors-only`. All **36 of 36 tasks passed**, zero cached, in **2m7.316s**. The API and worker scripts each cap Vitest at two workers. Earlier runs caught a lint issue, a mock resource type mismatch and an invalid tenant test setup. The corrected full run passed.

| Package | Test files | Passed |
| --- | ---: | ---: |
| API | 5 | 19 |
| Web | 1 | 3 |
| Worker | 6 | 60 |
| Database | 2 | 10 |
| Provider core | 2 | 4 |
| Cloudflare | 2 | 20 |
| Mock Cloud | 4 | 29 |
| Secrets | 1 | 7 |
| Shared | 2 | 9 |
| **Total** | **25** | **161** |

The previous 142-test suite was retained with the old migration expectations updated for the stricter CLI. The net 19 additions comprise eight more migration cases, nine Cloudflare fixture cases, one worker integration case and one API case. Worker integration exercises a different workspace, full denial, missing fields, pending DNSSEC, recovery, recurrence and mid-run rotation. The API test checks disabled routes. The existing history test now verifies score suppression for mixed origins.

### Guarded browser results

**6 passed, zero skipped, zero retries in 1.8 minutes.** Playwright ran with one worker against the temporary console on 15185 and API on 13053. The harness verified the database system ID and journal, supplied role-specific environments to compiled service copies isolated from the root dotenv file, started five workers and checked the API marker through the web proxy before test writes. PostgreSQL used 15446, Redis 16393 and disposable TLS OpenBao 18216. No original service was an application test target.

| Workflow | Result |
| --- | --- |
| Account onboarding, sync, reconnect, access control, theme and mobile | Passed |
| Cloudflare onboarding, partial sync and filtering with intercepted responses | Passed |
| FinOps overview, filters and advisory alerts | Passed |
| Simulated management, approvals and interrupted operation recovery | Passed |
| Monitoring, alert recovery and approved uptime fixture | Passed |
| Security overview, provider selection, findings, history, compliance, credentials, policy and recovery | Passed |

[Mock overview](screenshots/phase61-overview.png) shows 28/100 and 94% coverage. [Cloudflare disabled](screenshots/phase61-cloudflare-disabled.png) uses intercepted account and overview responses to verify the disabled action and absent score. [History](screenshots/phase61-history.png) shows preserved evidence after the intentional collection failure. These are synthetic browser fixtures. The screenshots were checked against the original captures.

Read-only inspection of the disposable database found six workspaces and three simulated security runs. Mixed produced 13 passes, 19 failures, one unknown and one unevaluated result. Compliant produced 33 passes and one unevaluated result, a 100/100 score and 19 resolved findings. The intentional failure left no current score. All 68 control results matched their own run provenance. All 19 findings were simulated. The four disposable containers, three test networks, temporary credentials, synthetic snapshot copies, temporary service directories and five generated monitoring files were removed after verification. No Docker volume was deleted.

## Review inventory

31 tracked files changed and 15 files were added. Paths below are relative to the repository or the named directory. The whitespace check and CI YAML parse passed. All 133 relative Markdown links in the changed documents resolved to files. Comparing the 0005 and 0006 schema snapshots confirmed that the nullable provenance column was the only schema difference. The original Phase 6 report, package manifest and pnpm lockfile are unchanged.

| Area | Modified | Added |
| --- | --- | --- |
| Root and CI | `.env.example`, `.github/workflows/ci.yml`, `README.md` | — |
| apps/api/src | `routes/security.ts`, `security.test.ts` | — |
| apps/web | `src/components/Security.tsx`, `e2e/security.spec.ts` | — |
| apps/worker/src | `security.ts`, `security-processor.ts`, `security-processor.test.ts` | — |
| packages/db | `drizzle.config.ts`, `drizzle/meta/_journal.json`, `src/migrate.ts`, `src/migration-target.ts`, `src/migration-target.test.ts`, `src/schema.ts`, `src/security.ts` | `drizzle/0006_assessment_provenance.sql`, `drizzle/meta/0006_snapshot.json` |
| packages/provider-core/src | `registry.ts`, `security.ts` | — |
| packages/providers-cloudflare/src | `adapter.ts`, `client.ts`, `index.ts` | `security.ts`, `security.test.ts` |
| Other packages | `packages/providers-mock/src/security.ts`, `packages/shared/src/security.ts` | — |
| docs | `ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `SETUP.md`, `providers/CLOUDFLARE.md` | `PHASE_6_1_CHECKLIST.md` |
| docs/security | `ARCHITECTURE.md`, `PROVIDER_CAPABILITIES.md`, `RULE_ENGINE.md` | `ASSESSMENT_PROVENANCE.md`, `CLOUDFLARE_ASSESSMENTS.md`, `HOSTED_INCIDENT_REVIEW.md`, `MIGRATION_SAFEGUARDS.md`, `OPENBAO_RELEASE_READINESS.md`, `PROVIDER_RULE_CATALOG.md` |
| docs/testing | — | `PHASE_6_1_REPORT.md`, `screenshots/phase61-overview.png`, `screenshots/phase61-history.png`, `screenshots/phase61-cloudflare-disabled.png` |

## Rollback and next milestone

1. Pause new assessments and drain or isolate the queue. Preserve runs, normalized evidence, logs and database and vault recovery points. Review any policies with Cloudflare-specific overrides for compatibility with the older policy parser.
2. On an approved compatible installation, redeploy the last reviewed application tree at efd4493 with matching workers. Keep the new migration safeguards in deployment tooling. Do not run the older migrator. Leave the nullable column in place and preserve the journal. Rehearse compatibility on a clone before cutover.
3. The hosted installation lacks verified security migrations. Keep security disabled there. Any schema rollback, restore, credential change or cutover requires its own owner-approved plan. Do not delete rows or restore the synthetic snapshot to an original vault.

The next milestone is Phase 6.1 release review and owner-led recovery verification. Run both CI jobs for the new review revision, close the hosted incident and original vault recovery gaps, then seek precise authorization for Cloudflare inventory acceptance. Live security enablement needs a separate decision. Phase 7 remains deferred.
