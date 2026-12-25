# CloudPilot Phase 7.6: IaC State Lifecycle, Migration Integrity and Secure Runner

Date: 24 December 2026
Branch: `feat/phase-7-1-iac-foundation`. Phase 7.2–7.6 was later committed as `92d877f`
Corrected on 25 December 2026: section 7 now says which code each result belongs to. [Phase 7.7](PHASE_7_7_REPORT.md) replaces the rule for disconnecting accounts and closes items 1, 3 and 4 of section 8
Production readiness: **NOT READY FOR PRODUCTION**

Apply and destroy remain disabled. No hosted database, cloud account or production system was touched.

## 1. Summary

| Area | Status | Strongest evidence |
| --- | --- | --- |
| Migration chain and `0008` | **VERIFIED LIVE** | PostgreSQL 17.12: fresh install, upgrade with data, interrupted migration |
| Encrypted state lifecycle | **VERIFIED LIVE** | PostgreSQL 17.12, with worker processes killed mid-plan and mid-transaction |
| State backend health | **VERIFIED** | All four statuses tested on PostgreSQL 17; `operational` shown in Chrome |
| Plan correctness | **VERIFIED LIVE, without a container** | Production runner code driving Terraform 1.9.8 and a real provider |
| Credential delivery | **VERIFIED, without a container** | Real process execution with a dummy token; no cloud account used |
| Egress proxy | **VERIFIED LIVE, without a container network** | Real sockets and one real internet host |
| Container isolation | **NOT VERIFIED** | Plans ran in real containers on GitHub, but the isolation test failed on a mistake in the test |
| GitHub workflow | **FAILING** | 2 of 5 jobs; see [Phase 7.7, section 9](PHASE_7_7_REPORT.md) |
| Source code delivery to the runner | **NOT IMPLEMENTED** | See section 8 |

The worker still registers only the simulated executor. The real executor exists and is tested, but is deliberately not connected.

## 2. Migration integrity

The old `0008` used `ON DELETE SET NULL` on a three-column foreign key. PostgreSQL then cleared `workspace_id` and `stack_id` as well, so deleting a plan run with saved state failed with a not-null error.

**Retention rule:** a plan run is the evidence for the state it saved, so it cannot be deleted while a saved version refers to it.

| Action | Result |
| --- | --- |
| Delete a plan run with no state versions | Allowed |
| Delete a plan run with one or several versions | Refused (`23503`); every version stays intact |
| Disconnect a cloud account that has saved state | Refused (409); state and credentials are kept |
| Delete a stack, account or workspace directly in the database | Allowed, and **removes its state history** |

**Found and fixed in this review:** disconnecting a cloud account silently deleted its stacks and all their state history.

**Decision needed:** no supported way to retire state exists yet, so an account cannot be disconnected once any of its stacks has saved state. The simulator saves an empty first version, so one successful plan is enough. The options are an explicit, audited purge or an archive that outlives the account. The console does not delete stacks or workspaces. The last row applies only to direct database access.

`0008` was regenerated with drizzle-kit, with an authentic snapshot. It has never been committed. It differs from the previous draft in the foreign key and one new table, `iac_state_keys`. Any development database that already has the old draft must be recreated. `0000`–`0007` are unchanged from HEAD.

On PostgreSQL 17.12:

- A fresh install and an upgrade from `0007` with existing rows give identical columns, constraints, indexes and row-level security flags. The existing rows are unchanged, and a rerun does nothing.
- When `0008` fails part way, the database stays at `0007` with its rows intact, and the corrected migration then applies.

The rehearsal used Drizzle's migrator directly. The `db:migrate` command identifies its target through Docker, so that command was not run here.

## 3. State lifecycle

- The worker locks the stack, reads and decrypts its state, runs the plan, and saves any new state **in the same transaction** as the plan result.
- A plan is refused, never run against empty state, when state is unconfigured, missing, unreadable or on an unsupported backend.
- A write must match the workspace, account and stack, keep the same lineage and advance the serial.
- State can be imported with an operator command, described in [SETUP](../SETUP.md).

| Scenario | Result | Evidence |
| --- | --- | --- |
| Worker process killed during a plan | No partial state; the restarted worker finishes with exactly one version | Live |
| Worker process killed inside the saving transaction | Same | Live |
| Eight concurrent writers for one serial | One succeeds, seven are refused | PostgreSQL 17 test |
| Replaced worker, or a cancelled plan, returns state | Ignored | PostgreSQL 17 test |
| Older serial, reused serial, other lineage, invalid state | Plan fails; saved state is unchanged | PostgreSQL 17 test |
| Key rotation, then removal of the old key | State still readable | PostgreSQL 17 test |
| Wrong key under an existing key ID | Detected | PostgreSQL 17 test |

**Health:** the API cannot decrypt state, so it reports what the worker last proved.

| Status | Meaning |
| --- | --- |
| `not_configured` | No worker has registered an active key |
| `unavailable` | A key is configured, but no worker has confirmed it within 90 seconds |
| `degraded` | A worker is reporting, but a key fails, some state has no usable key, or a recorded version is missing |
| `operational` | Keys were recently proven to decrypt, and no problem is known |

## 4. Runner

- **State** goes through standard input into the container's in-memory folder. It never appears in arguments or on the host's disk.
- **Credentials** reach only the `plan` step, by variable name. Each provider has a fixed list of allowed variables, AWS must include a session token, and values are removed from output. They are refused unless egress is restricted.
- **Plan results** come from Terraform's JSON output. A replacement counts as a deletion. An unknown action, or more than 200 entries, fails the run instead of returning a partial plan.
- **Egress** goes through [a small proxy](../../infra/iac-egress-proxy/proxy.mjs) that allows only listed hosts on port 443 and refuses private addresses. The container network must be internal, or the runner does not start.

Isolation settings are unchanged: non-root, read-only root, no capabilities, no new privileges, read-only mounts, and memory, CPU and process limits.

## 5. Plan correctness with real Terraform

The production runner and executor ran Terraform 1.9.8 with `hashicorp/local` 2.5.3. Docker commands were translated to local processes, so this proves the plans, **not** the isolation.

| Resource | With saved state | Without state |
| --- | --- | --- |
| Exists, unchanged | no-op | create |
| Content changed | delete and create | create |
| Setting changed | update | create |
| In state, removed from code | delete | not shown |
| In state, deleted outside Terraform | create | create |
| New | create | create |

A stack with no saved state now gets a warning in its log that existing resources are shown as new until state is imported.

## 6. Security acceptance

One live run combined PostgreSQL 17, encrypted state, the worker, the production runner and real Terraform.

| Check | Result |
| --- | --- |
| Tenant isolation | A job pointed at another tenant's stack failed with `JOB_MISMATCH`. Copied ciphertext cannot be decrypted in another stack |
| State confidentiality | The marker secret was in none of the 67 tables and none of the database server's files |
| Credential isolation | The token reached only `plan`, and was in no argument, table or server file |
| Audit | Plan requests, results, policy blocks, and state reads and writes were recorded |
| Cancellation and recovery | A plan cancelled in flight released its lock, and the next plan succeeded |

## 7. Test results

| Run | Code | Passed | Failed |
| --- | --- | --- | --- |
| Full suite, all 9 workspaces | **Before** the account-disconnect fix | 280 | 0 |
| API suite and browser test only | After the fix | 24, and 1 | 0 |
| Full suite, repeated on 25 December | Final code (`92d877f`) | 280 | **1** |

The one failure was a worker test whose setup passed its 10-second limit while all suites ran together. The same file then passed 5 of 5 twice on its own. An earlier version of this report gave 281 as one total; no single full run on the final code had that result.

Build, type-check and lint were clean in all 9 workspaces. The main run skips 33 conditional tests, which were run separately:

| Conditional suite | Result |
| --- | --- |
| Live OPA cases (26), with OPA 1.23.3 | **26 passed** |
| Migration chain (3), on PostgreSQL 17.12 | **3 passed** |
| Real Terraform (3), as local processes | **3 passed** |
| Real container (1) | **NOT RUN** locally, failed on GitHub |

Other runs:

- `db`, `worker` and `api` on PostgreSQL 17.12: 21, 80 and 24 passed. Apart from the 3 migration tests, these repeat tests in the main total.
- `opa test`: 7 passed. Egress proxy: 5 passed.
- Browser test in Chrome with an in-process worker loop: passes. Without the worker it fails, with the plan still `queued`. Redis and the real worker service were not part of this test.

**CI:** new jobs cover PostgreSQL 17, the runner in real containers, and controlled egress. The browser job now gives the worker a state key. They first ran on GitHub on 24 December, when this phase was merged to `main` as `8a83f9b`. The browser job passed. The PostgreSQL and container jobs **failed because of mistakes in the tests**; [Phase 7.7, section 9](PHASE_7_7_REPORT.md) has the causes and fixes.

## 8. Open items

**Before the real executor can be connected**

1. **NOT IMPLEMENTED:** nothing delivers a stack's source code to the runner's read-only workspace.
2. **NOT VERIFIED:** the container isolation test has not passed yet.
3. **NOT IMPLEMENTED:** nothing issues the short-lived cloud credentials that the runner now accepts.
4. **OPEN:** policies `IAC-POL-002` (public exposure) and `IAC-POL-003` (encryption) see only a resource's address, type and reason. Real plans would not trigger them for a public bucket or an open firewall rule.

**Known limits**

- One proxy enforces one host list. Runs that need different hosts need separate proxies and networks. The proxy does not inspect TLS, so it cannot stop a tunnel to an allowed CDN host being used for another site on that CDN.
- Plans with more than 200 entries, including unchanged resources, are refused.
- The audit entry for a state import does not name the operator.
- All IaC workers must use the same keyring, because key status is shared.

**Carried over from earlier phases**

- Recovery of the original OpenBao instance and the missing `operations` AppRole.
- The Phase 6.x hosted database incident (`0002`–`0004`).
- Cloud adapters have no live transport.

## 9. Next steps

1. Run the container test on a machine with Docker.
2. Decide how state is retired, so that accounts can be disconnected again.
3. Review the diff. When a push is approved, use the GitHub run as the CI evidence.
4. Build source delivery and attribute-aware policies before starting controlled apply.
