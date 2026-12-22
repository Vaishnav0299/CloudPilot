# Phase 6.2 release readiness

**17 December 2026 · Production remains blocked.** Use the [release checklist](../PHASE_6_2_CHECKLIST.md), [capability matrix](../security/PROVIDER_CAPABILITIES.md) and [operator acceptance plan](../security/RELEASE_ACCEPTANCE.md) together. This report covers development evidence only.

## Source and scope

| Reference | Evidence |
| --- | --- |
| Starting review branch | `review/phase-6-1-stabilization` at `efd4493f67588450bdfd637958d0973aa77b6280`, 31 modified and 15 new files, nothing staged |
| Accepted Phase 6 | [PR #2](https://github.com/Vaishnav0299/CloudPilot/pull/2) at that SHA passed [verification](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286143662/job/151641202725) and [Playwright](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286143662/job/151642056829) |
| Canonical main and remote HEAD | `0957411a0541e50e86e198865cab1eff157d6d27` passed [verification](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286178256/job/151641324092) and [Playwright](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286178256/job/151642168107) |
| Reconciliation | Both revisions have tree `7cb56ad3434dbcb719617fc2525d6e6c5cb7aca0`. Fast-forwarded the review branch to the accepted merge. Preserved all local changes. Rechecked the canonical repository on 17 December. |
| Review submission | [PR #3](https://github.com/Vaishnav0299/CloudPilot/pull/3) targets main. Source commit [`aff6d42397e030897b1ab0fdbee015993820217a`](https://github.com/Vaishnav0299/CloudPilot/commit/aff6d42397e030897b1ab0fdbee015993820217a), tree `f496d6b1116f20aaa4fe659cbde716b46f1ee6c5`. Published only the authorized review branch. |

The [Phase 6.1 file inventory](PHASE_6_1_REPORT.md#review-inventory) lists the original 46 files. This review adds `.gitattributes`, [the checklist](../PHASE_6_2_CHECKLIST.md), [the operator plan](../security/RELEASE_ACCEPTANCE.md) and this report. Total scope is **31 modified and 19 new files**. The README, implementation plan, setup, prior checklist and provider matrix also include the release gates. The package manifests, pnpm lockfile, first six SQL migrations and [original incident record](PHASE_6_REPORT.md#hosted-migration-incident) are unchanged.

- Reviewed target selection, explicit confirmation, Docker and cluster identity, session pinning, read-only preflight, journal order and digest rejection. Pinned SQL to LF to keep Drizzle hashes stable on Windows. The only new schema field in 0006 is nullable JSONB provenance on security runs.
- Reviewed provider registration, account and zone validation, credential revision, policy and catalog checks, claim ownership, partial discovery, recurring findings and stale score suppression. The normal worker registers only Mock Cloud for assessment. Dashboard labels distinguish simulated, fixture and unavailable evidence.
- Reviewed the fixture transport and browser screenshots. The five controls cover minimum TLS, SSL mode, HTTPS redirects, HSTS and DNSSEC. The [provider checklist](../security/RELEASE_ACCEPTANCE.md#cloudflare-live-acceptance-record) links the official endpoints, permissions and plan constraints. There were no live provider requests.
- The staged whitespace check and 175 relative file links passed for the implementation. Checked all 50 staged paths for unexpected files, environment values, private keys, token formats, database exports, runtime artifacts and screenshot metadata. Only a comment changed in `.env.example`. The CI file contains disposable loopback test settings. No runtime credentials were identified.

## Pull request CI on 17 December

[Run 49969764234](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49969764234) succeeded. Both job checkouts identified GitHub's temporary PR merge commit `08a60218e4ba5383201c2ded11c5496eaa545e22`, combining the source commit above with `0957411a0541e50e86e198865cab1eff157d6d27`. The PR remains open.

| Job | Evidence |
| --- | --- |
| [Lint, Typecheck, Build, and Test](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49969764234/job/154024844175) | Success. Dependency install, lint, typecheck, production build and all 161 tests in 25 files passed. |
| [Playwright End-to-End Smoke](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49969764234/job/154025387942) | Success. Disposable TLS and runtime role checks, seven PostgreSQL migration entries and six guarded browser workflows passed in 1.5 minutes. |

These results cover the exact implementation commit. This evidence update changes only documentation. Consult the [current PR checks](https://github.com/Vaishnav0299/CloudPilot/pull/3/checks) for the latest head and repeat verification after every push.

## Local verification

Windows, Node.js 24.12.0, pnpm 10.0.0, Turborepo 2.11.14 and Vitest 3.2.7. CI uses Node.js 22. All SQL-backed local integration tests used disposable PostgreSQL or embedded databases. Hosted connection settings were excluded.

| Command on 15 December | Exit | Evidence |
| --- | ---: | --- |
| `pnpm install --frozen-lockfile` | 0 | 10 workspace projects, repeated before final run |
| `pnpm exec turbo run lint check-types build --concurrency=1 --force --output-logs=errors-only` | 0 | 27/27 uncached, 1m41.807s |
| `pnpm --filter @cloudpilot/db exec vitest run src/migration-target.test.ts` | 0 | 9/9 migration safeguard tests |
| `pnpm --filter @cloudpilot/providers-cloudflare test` | 0 | 20/20 including 11 inventory and 9 security tests |
| `pnpm exec turbo run lint check-types build test --concurrency=1 --force --output-logs=errors-only` | 0 | **36/36 uncached, 3m2.862s, 161/161 tests in 25 files** |
| `node build/phase62/infra/openbao/scripts/bootstrap.mjs` | 0 | Fresh disposable project only |
| `node build/phase62/infra/openbao/scripts/verify-hardening.mjs` | 0 | TLS, separate API, inventory and operations roles, denied worker writes, purge, root rejection and restart persistence |

The full test count comprises API 19, web 3, worker 60, database 10, provider core 4, Cloudflare 20, Mock Cloud 29, secrets 7 and shared 9. The targeted counts overlap the full run. No assertions or tests were removed.

**Earlier attempts.** A temporary schema export experiment before SQL authorization failed during the worker suite after 29 successful tasks. Five worker tests failed, four passed and 51 were skipped because composite unique indexes were generated after foreign keys. Correcting the ordering produced 36 passing tasks in 4m35.626s. Removed that experiment and restored the original SQL test setup before the final run above. An isolation check also stopped at an unexpected anonymous volume. Inspection confirmed the disposable image mounted it only at `/openbao/logs`. Verification resumed with that exact volume and the five expected isolated binds.

## Migration rehearsal

Only new test databases were authorized. The following commands used independently verified local Docker identities, loopback bindings, test labels, matching database and direct URLs, and temporary storage.

| Command | Exit | Result |
| --- | ---: | --- |
| `pnpm --filter @cloudpilot/db db:migrate --target=test` | 0 each | Fresh migration and repeat verification on 15 December. Repeated both on 17 December after restart and confirming zero tables in the disposable cluster. Seven journal entries each time. |
| `node packages/db/build/phase62-prefix/dist/migrate.js --target=test` | 0 | Separate disposable PostgreSQL 17.12, detached copy using the exact 0000–0004 SQL and journal prefix |
| `node packages/db/dist/migrate.js --target=test` | 0 each | Upgraded the seeded prefix through 0006 and verified again without pending changes |

On the isolated upgrade fixture, counts and aggregate row hashes per table remained unchanged for **100 workspaces, 1,000 disconnected mock accounts and 25,000 resources**. Public tables increased from 50 to 58 and journal entries from five to seven. Confirmed eight security tables with RLS, 21 validated security foreign keys and nullable provenance with no default. Database size rose from 18,429,619 to 18,871,987 bytes (+442,368). One idle tmpfs upgrade measured **1,090 ms** including CLI startup and checks. This sample cannot predict hosted lock waits or downtime. No representative owner workload was available. A staging rehearsal with realistic contention and a recovery margin is still required.

## Guarded browser verification on 17 December

The earlier saved result predated the SQL-backed candidate. Docker Desktop was offline on resumption. Starting it also auto-started previously configured services. No original vault was unsealed or administered. Rechecked project labels, test identifier, loopback ports, tmpfs mounts and isolated vault binds before resuming. `node build/phase62/infra/openbao/scripts/unseal.mjs` exited 0 using only the test vault and its own keys.

`node build/phase62/browser.mjs` exited **0**. The temporary launcher started the compiled API, inventory, operations, billing, monitoring and security workers and Vite with isolated environments. It checked the primary cluster ID, database, role, read-only session, seven journal entries, 58 tables, eight security RLS flags, empty workspace set and test markers at the API and proxy. The disposable stack used loopback PostgreSQL 15456, Redis 16403, TLS OpenBao 18226, API 13063 and web 15195.

The launcher ran `node node_modules/@playwright/test/cli.js test --workers=1 --reporter=line` in `apps/web` with management, FinOps, monitoring and security test flags enabled. **6 passed in 2.6 minutes, 0 failed, 0 skipped, 0 retries.**

| Workflow | Result |
| --- | --- |
| Onboarding, worker sync, mock revocation, reconnect, access control, theme and mobile | Passed |
| Intercepted Cloudflare onboarding, capability summary, partial sync, filtering and reconnect | Passed |
| Mock payer, FinOps overview, filters and advisory alerts | Passed |
| Simulated management, approval, verification and interruption recovery | Passed |
| Monitoring, alert recovery and approved uptime fixture | Passed |
| Security posture, disabled Cloudflare action, findings, identity, controls, policy, history and recovery | Passed |

Post-run checks found six disposable workspaces and three mock assessments. All 34 mixed and 34 compliant results matched their own run provenance. All 19 findings were resolved. The intentional failed assessment had no control rows. All eight security tables had RLS and zero policies. The mock revocation and failed collection are expected negative scenarios.

The `build/phase62` paths refer to ephemeral local verification copies, excluded from Git. After verification, removed the four test containers, three test networks, temporary service copies, test keys and five monitoring files created during the test window. No Docker volumes were deleted. The [CI workflow](../../.github/workflows/ci.yml) defines the maintained clean-runner setup. The [setup instructions](../SETUP.md) describe local safeguards.

## Release decisions

- **Development** — Source review, staged checks, local regression, migration safeguards and both implementation CI jobs passed. Require current head checks and independent review before merge. Publication authorization excludes merge and deployment.
- **Hosted incident remains open.** The earlier unauthorized execution of 0002–0004 affected 38 additional tables. At last inspection 0005 was pending. 0006 has no hosted approval. No hosted connection was made during this phase. Current journal, grants, exposure, data impact, backups, PITR and recoverability remain unverified. Follow the [owner review](../security/HOSTED_INCIDENT_REVIEW.md) with separately authorized, database-specific read-only access. Preserve evidence and avoid automatic rollback.
- **Recovery** — The [prior isolated Raft restore](PHASE_6_1_REPORT.md#openbao) used a 44,382-byte synthetic snapshot with matching checksums and verified sentinel recovery. Original vault recovery, credential references and the previously missing operations AppRole remain unverified. No original role, policy, key or volume change was authorized. Verify a protected hosted backup and independent restoration, then the original vault recovery path. Provisioning requires separate approval.
- **Cloudflare** — Inventory is fixture-tested and read-only. Live inventory needs a specific account and approved scope. Security is fixture-only, with a separate zone and credential acceptance gate. The normal runtime cannot request these assessments. Unsupported providers, real management, intrusive scanning and autonomous remediation remain disabled.
- **Production blocked.** Require incident sign-off, recovery evidence, representative staging, explicit approvals for hosted migrations, original vault readiness, live acceptance and deployment and rollback authorization. If release checks fail, keep workers paused, inspect state read-only and rehearse application rollback on a clone. Preserve the additive schema and migration journal. Follow the [rollback plan](../security/RELEASE_ACCEPTANCE.md#pending-migration-plan).

The next milestone is independent review and owner-led recovery verification, then scoped Cloudflare read-only acceptance. Phase 7 is deferred.
