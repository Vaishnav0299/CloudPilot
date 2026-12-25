# CloudPilot Phase 7.7: Source Delivery, Temporary Credentials, Resource Policies and State Retirement

Date: 25 December 2026
Branch: `feat/phase-7-1-iac-foundation`. Phase 7.7 is uncommitted and unpushed, on top of `92d877f`. Phase 7.2–7.6 is on `main` as `8a83f9b`
Production readiness: **NOT READY FOR PRODUCTION**

Apply and destroy remain disabled. No hosted database, cloud account or production system was touched. The worker still registers only the simulated executor.

## 1. Summary

| Area | Status | Strongest evidence |
| --- | --- | --- |
| Reproducible read-only plan | **VERIFIED LIVE, without a container** | Real Terraform, PostgreSQL 17, saved state, uploaded source, temporary credentials; same digest twice |
| Source delivery | **VERIFIED** | Archive attacks, tampering and immutability tests |
| Token signing | **VERIFIED LIVE** | Real OpenBao 2.1.1, using the policy file in this repository |
| Exchange of tokens for cloud sessions | **SIMULATED ONLY** | A fake AWS service that verifies the signature. No cloud was called |
| Resource-aware policies | **VERIFIED LIVE** | Real AWS provider plans, made offline; OPA and TypeScript agree on 43 cases |
| State retirement | **VERIFIED** | PostgreSQL 17 |
| Plans in real containers | **VERIFIED ON GITHUB, for 7.2–7.6** | 3 of 4 container tests passed on `8a83f9b`; see section 9 |
| Container isolation | **NOT VERIFIED** | The isolation test stopped on a mistake in the test. Fixed, but not yet run in a container |
| GitHub workflow | **FAILING on `main`** | 2 of 5 jobs. The fixes are local; 7.7 has no GitHub run |

## 2. State retirement

Disconnecting an account no longer fails when it has saved state, and never deletes that state.

| Stage | What happens |
| --- | --- |
| Active | Plans can run |
| Detached | Credentials are deleted from the vault and the account is unusable. Encrypted state is kept |
| Purge pending | An authorized person asked for deletion. Nothing is deleted yet |
| Purge approved | A second authorized person agreed. The worker waits for the retention period |
| Purged | Encrypted versions are deleted. The record and audit entries remain |

| Required safeguard | How it works |
| --- | --- |
| Authorized people only | Owners, and admins that an owner names. The admin role alone is not enough |
| Explicit confirmation | The exact `<account name>/<stack name>` |
| No purge during activity | Refused while a plan is active, the state is locked, or a plan awaits a decision. Checked on request, approval and deletion |
| Record of who, why and what | Requester, approver, reasons, state serials and key IDs |
| Idempotent and retryable | Deletion, record and audit commit together. An interrupted purge changed nothing and succeeded when repeated |
| Separate completion audit | `state.purge_requested`, `purge_authorized`, `purge_blocked`, `purge_completed` |
| Backups, replicas and keys | The record states until when backups may hold the data. A key is reported as removable only after that |
| Record outlives the state | The record refers only to the workspace, so it survives deletion of the account and stack |

- **Retention:** owners set the periods. The defaults are 30 days before deletion and 35 days for backups. A legal hold stops every purge and every key removal.
- **After a purge,** plans are refused until state is imported again, so existing resources are never shown as new.
- **Reconnecting** an account cancels its open purge requests.

**Your review is needed on two choices:** a purge always needs two people, so a workspace with one owner must first authorize an admin. And every undecided plan blocks a purge, including drift checks.

CloudPilot cannot delete copies in database backups or replicas. The backup period must match their real lifetime.

## 3. Source delivery

- An upload must match the digest its sender states. It becomes a new version that a database trigger protects from changes.
- A plan is tied to one version and digest when it is requested. The digest is checked again before the run.
- The archive is read in memory and refused if it has links, devices, unsafe paths, duplicate names, state files, provider folders, or too much data.
- Files are written read-only to a folder for that run, which is removed afterwards.
- The code must include a provider lock file, because providers are never resolved during a plan.

## 4. Temporary credentials

- The worker signs a five-minute token that names the workspace, account, stack and the read-only phase. The key stays in OpenBao. On a real vault, the worker's own access was refused when it tried to export, rotate or delete the key, or read account credentials.
- AWS returns a 15-minute session, limited to read-only even if the role allows more. Google access uses a read-only scope. **On Azure, only the assigned role limits access.**
- Queue messages hold no credentials. Issuing and refusing access is audited without values.
- **Cloudflare and DigitalOcean plans are refused,** because only long-lived tokens are available for them here.

## 5. Resource-aware policies

The worker now inspects the planned configuration of each created or updated resource. Only findings are stored, never values.

| Rule | Blocks |
| --- | --- |
| `IAC-POL-002`, `IAC-POL-003` | Public exposure and missing encryption, now found in the real configuration |
| `IAC-POL-007` (new) | Configuration that is missing, not supported, or known only after apply |
| `IAC-POL-008` (new) | Restricted settings, such as administrator rights |

On real AWS provider plans, public databases, open firewall rules, public buckets and unencrypted disks were blocked. So was every value left undecided. The database password in the plan was not copied.

This is strict on purpose. A resource type that has not been added to the inspector is blocked, and so is an EC2 instance that does not switch off its public IP address explicitly. Resources that do not change are not inspected.

## 6. The milestone plan

One automated test runs the whole path with real Terraform 1.9.8:

| Check | Result |
| --- | --- |
| Reproducible | Two runs gave the same changes and the same digest |
| Read-only | The saved state kept its serial, and the lock was released |
| Verified source | Both runs used the uploaded digest; the folder was gone afterwards |
| Temporary credentials | Each run had its own session, which reached only the `plan` step |
| Confidential | Neither secret was in any database table or command argument |

**This is not yet the full milestone.** Docker commands were translated to local processes, so this plan was not isolated, and the cloud session came from a fake service. The runner alone, without source delivery or credentials, has planned in real containers on GitHub.

## 7. Docker on this machine

Inspected without starting anything:

- The active context is `desktop-linux`, and Docker Desktop is stopped.
- This project's compose files use `restart: unless-stopped`, so starting Docker could also start existing containers.
- Containers, volumes and networks cannot be listed while Docker is stopped.

Docker was therefore left off. The disposable GitHub runner is the safer place for the isolation test.

## 8. Test results

All results below are from the final Phase 7.7 code, including the fixes in section 9.

**Full suite, all 9 workspaces, no cached results: 384 passed, 0 failed, 53 conditional tests skipped.**

| Workspace | Passed |
| --- | --- |
| `api` | 28 |
| `db` | 33 |
| `provider-core` | 160 |
| `providers-cloudflare` | 20 |
| `providers-mock` | 29 |
| `secrets` | 10 |
| `shared` | 14 |
| `web` | 7 |
| `worker` | 83 |

Build, type-check and lint: clean in all 9 workspaces.

**Conditional and live tests,** which the full suite skips. Do not add these to the total above:

| Test | Result |
| --- | --- |
| Live OPA parity (43 cases in each engine) | **86 passed** |
| OPA policy tests | **7 passed** |
| Migration chain on PostgreSQL 17.12 | **3 passed** |
| Runner with real Terraform, as local processes | **3 passed** |
| Whole pipeline with real Terraform, on PostgreSQL 17.12 | **1 passed** |
| Token signing with a real OpenBao 2.1.1 | **2 passed** |
| Egress proxy | **5 passed** |
| Browser test in Chrome, with an in-process worker | **1 passed** |
| Container isolation | **NOT RUN**, needs Docker |

**Repeats on PostgreSQL 17.12:** `db` 36, `worker` 86 and `api` 28 passed, 0 failed. These include the migration, pipeline and vault tests above; the rest repeat tests from the full suite.

**Earlier runs in this phase that failed,** all from time limits while many suites ran together:

- A migration command test allowed its child process 8 seconds. It takes 1.6 seconds alone.
- Creating or dropping a test database exceeded the default 10 seconds.

Both limits were raised. No assertion was weakened.

## 9. GitHub results

An earlier version of this report said that no GitHub run existed for Phase 7.2–7.7. **That was wrong for 7.2–7.6.** Pull request 5 was merged on 24 December, and its run (51642719562) and the run on `main` (51642852499) gave the same results:

| Job | Result |
| --- | --- |
| Lint, type-check, build and test | Passed |
| OPA policy tests and parity | Passed |
| Browser test | Passed |
| Database suites on PostgreSQL 17 | **Failed.** The worker and API steps did not run |
| Runner in real containers | **Failed,** 1 of 4 tests. The egress step did not run |

**Both failures were mistakes in the tests, not in the product code:**

| Failure | Cause | Fix |
| --- | --- | --- |
| Container test | It called `/bin/id`, but the image has `/usr/bin/id`. The runner reported the failed check as a failed plan, which hid the reason | It reads the user from `/proc` instead, and shows the real reason when a check fails |
| Database suite | All 21 tests passed. Cleanup then forced the database closed while sessions were still ending, and each one raised an error | Cleanup no longer uses `FORCE`. PostgreSQL waits for the sessions, and refuses if a test left one open |

The container test is also stricter now. It checks that all capabilities are gone, that new privileges are blocked, and that each refused write fails because the file system is read-only.

**How the fixes were checked**

- **Database: reproduced and fixed.** With sessions made to close slowly, the old cleanup gave the same error 8 times and failed the run. With the new cleanup, `db`, `worker` and `api` passed under the same conditions.
- **Container: cause confirmed, fix not run in a container.** The path was checked in the pinned image's own files. The new test was run only against simulated container answers.

The workflow in this working tree also runs the pipeline in real containers and token signing with a real vault. It passes `actionlint`, but those steps have never run on GitHub.

## 10. Repository state

- `92d877f` contains Phase 7.2–7.6 and was merged to `main` as `8a83f9b`. Neither was created or pushed as part of this work.
- Migration `0008` is therefore published and was not changed. New tables are in `0009`, which was generated with drizzle-kit. The trigger that protects source versions was added by hand.

## 11. Open items

**Before the real executor can be connected**

1. **NOT VERIFIED:** container isolation and controlled egress have not passed on GitHub.
2. **NOT VERIFIED:** no real cloud has accepted a token. This needs a disposable cloud account.
3. **NOT IMPLEMENTED:** the worker process does not create the credential broker, choose allowed hosts per stack, or clean up source folders after a crash. The functions exist and are tested.
4. **NOT IMPLEMENTED:** the console has no screens for source uploads, retention, plan identities or purges. They are available only through the API.

**Known limits**

- Source versions are never deleted, and there is no limit on how many a stack can have.
- AWS read-only access can still read data such as bucket contents. Roles should be narrower.
- Deleting our copy of a credential does not cancel it at the cloud provider.
- An account that is disconnected with saved state also keeps its discovered inventory.
- The limits of the egress proxy, the 200-entry plan limit and the shared keyring from [Phase 7.6](PHASE_7_6_REPORT.md) still apply.

**Carried over:** recovery of the original OpenBao instance, the missing `operations` AppRole, the hosted database incident (`0002`–`0004`), and cloud adapters without live transport.

## 12. Next steps

1. Review the diff and the two choices in section 2.
2. `main` stays red until the two test fixes are pushed. When you decide to push, use that GitHub run as the isolation evidence.
3. Test the token exchange with a disposable cloud account.
4. Connect the real runner only after both succeed.
