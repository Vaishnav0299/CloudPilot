# CloudPilot Phase 7.5 — Live Infrastructure Validation & Read-Only Multi-Cloud Integration Report

Date: 22 December 2026 (corrected 24 December 2026, see sections 12 and 13)  
Branch: `feat/phase-7-1-iac-foundation` (HEAD `65df53a`, uncommitted Phase 7.2–7.5 changes)  
Production readiness decision: **NOT READY (BLOCKED on live infrastructure & Phase 6.x recovery)**

> **Superseded in part.** The [Phase 7.6 report](PHASE_7_6_REPORT.md) closes the open items on the `0008` foreign key, worker state encryption, state health, state and credential delivery, and the egress proxy.

Status legend: **PASS** (actually executed & verified) · **FAIL** (executed & failed) · **BLOCKED** (unable to execute due to missing prerequisite) · **NOT IMPLEMENTED** · **NOT APPLICABLE**.

## 1. Preflight Environment Results

| Check | Status | Actual Evidence |
| --- | --- | --- |
| Node.js | **PASS** | `v24.12.0` |
| Docker Desktop daemon | **BLOCKED** | `//./pipe/dockerDesktopLinuxEngine` not found (daemon stopped on host) |
| PostgreSQL 17 | **BLOCKED** | Host has `postgresql-x64-18` running; left untouched and **not** substituted for PG 17 |
| `opa` / `conftest` CLI | **NOT INSTALLED** | Not on `PATH`. A checksum-verified OPA 1.23.3 binary was used from a temporary folder (section 13) |
| `terraform` / `tofu` CLI | **NOT INSTALLED** | Not on `PATH`. A checksum-verified Terraform 1.9.8 binary was used from a temporary folder (section 13). OpenTofu was not run |
| Playwright Chromium binaries | **BLOCKED** | `%LOCALAPPDATA%\ms-playwright` is `False` (and Docker stack offline). Installed Google Chrome was used instead (section 13) |
| Cloud test credentials (AWS/Azure/GCP/CF) | **BLOCKED** | Only `AWS_CA_BUNDLE` present; zero keys, tokens, or test accounts |
| Verified `CLOUDPILOT_IAC_VERIFIED_IMAGES` | **BLOCKED** | Not configured; zero placeholder digests in source |
| Phase 6.x hosted DB / OpenBao recovery | **BLOCKED** | Remains open per Phase 6.2 & Phase 7.4 reports |

## 2. Actual Commands & Tool Versions

- `node -v` → `v24.12.0`
- `docker version --format '{{.Server.Version}}'` (host) → daemon stopped (`dockerDesktopLinuxEngine` not found)
- `Get-Service '*postgres*','*docker*'` → `postgresql-x64-18` Running (no PG 17)
- Full 9-workspace regression loop (`tsc`, `eslint --max-warnings 0`, `vitest run`): exit `0` (**35 files, 238 passed, 0 failed**; 26 live OPA cases are skipped without a server and pass when one is running)

## 3. PostgreSQL 17 Migration Evidence

| Check | Status | Notes |
| --- | --- | --- |
| Live disposable PG 17 (`0000`–`0008`) | **BLOCKED** | Docker Desktop stopped; no approved PG 17 CI runner attached |
| PGlite SQL execution (`0000`–`0008`) | **PASS** | Executed across `packages/db`, `apps/worker`, and `apps/api` test suites (66 tables, composite FKs, CHECKs) |
| Drizzle snapshot chain (`s6→s7→s8`) | **PASS** | Authentic `drizzle-kit@0.31.11` snapshots, LF-only SQL |
| Hosted production migration | **NOT APPLICABLE** | Explicitly forbidden in Phase 7.5; not attempted |

## 4. OPA Policy Test Evidence

| Check | Status | Notes |
| --- | --- | --- |
| Local `opa run --server` against `infra/opa/iac_plan.rego` | **PASS** | OPA 1.23.3 on loopback: 26/26 decisions identical to TypeScript |
| Deployed OPA sidecar | **BLOCKED** | No sidecar is deployed, and the worker still uses the built-in evaluator |
| TypeScript evaluator (`IAC-POL-001`..`IAC-POL-006`) | **PASS** | Unit-verified in `packages/provider-core/src/iac-runtime.test.ts` |
| Rego parity with the TypeScript evaluator | **PASS** | 26 shared cases, including custom restricted types and cost limits (section 13) |
| Rego unit tests (`infra/opa/iac_plan_test.rego`) | **PASS** | `opa test infra/opa`: 7/7 on OPA 1.23.3 |
| Failure handling (`ECONNREFUSED`, HTTP 500, malformed JSON, non-HTTPS/loopback) | **PASS** | Verified with injected transport fixtures; fails closed |
| Approval blocking on failing or missing policy evaluation | **PASS** | API returns `409` and the denied audit record is persisted (`apps/api/src/iac.test.ts`). The original claim was incorrect; see section 12 |

## 5. Docker Plan-Only Runner Evidence

| Check | Status | Notes |
| --- | --- | --- |
| Live container smoke test | **BLOCKED** | Docker Desktop stopped; no verified operator SHA256 digests supplied |
| Verified digest loader & floating-tag rejection | **PASS** | `loadVerifiedDigestsFromEnv` rejects malformed JSON, unknown engines, non-semver, floating tags |
| Hardened argv & security flag validation | **PASS** | Non-root `65532:65532`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, memory/cpu/pids/timeout limits, `--network none`, zero `docker.sock`, shell metacharacter & `apply`/`destroy` rejection |
| Offline `init`, then `plan`, in one container | **PASS** (unit) | Order, flags, failure handling and cleanup verified with a fake Docker; see section 13 |
| Restricted egress | **PASS** (unit) | Refused unless the network is internal and a proxy is configured. No proxy is provided |
| Cleanup (`docker rm -f`) | **PASS** | Unit-verified via injected `ContainerExecFn` in `iac-runtime.test.ts` |

## 6. AWS / Azure / GCP Read-Only Adapter Status

Implemented in [multicloud-readonly.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/provider-core/src/multicloud-readonly.ts) and tested in [multicloud-readonly.test.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/provider-core/src/multicloud-readonly.test.ts). Adapters conform to `CloudProviderAdapter`, declare `mutationsSupported: false`, `readOnlyVerified: false`, `requiresSecureSecretStore: true`, and are **not** auto-registered in production registries.

| Provider | Contract & Fixture Tests | Live Read-Only Integration | Notes |
| --- | --- | --- | --- |
| AWS (`AwsReadOnlyAdapter`) | **PASS** | **BLOCKED** | 12-digit `accountId` + STS `roleArn` match, root ARN denied, boundary enforcement, retries, redaction; no live AWS creds |
| Azure (`AzureReadOnlyAdapter`) | **PASS** | **BLOCKED** | UUID `tenantId`/`subscriptionId`/`clientId`, opaque `openbao://` ref, `/subscriptions/<id>/` resource boundary; no live Azure creds |
| GCP (`GcpReadOnlyAdapter`) | **PASS** | **BLOCKED** | `projectId` + Workload Identity provider (no raw JSON keys), project boundary, sanitized errors; no live GCP creds |

## 7. Playwright E2E Screenshots & Results

| Check | Status | Notes |
| --- | --- | --- |
| `apps/web/e2e/iac.spec.ts` ESLint | **PASS** | `--max-warnings 0` exit `0` |
| `iac.spec.ts` in Chrome, in-memory stack | **PASS** | Real API, console and plan processor on PGlite. Redis, OpenBao and PostgreSQL 17 were not used |
| `iac.spec.ts` on the full stack | **BLOCKED** | Needs Docker or a CI run |
| React Testing Library UI verification (all 6 screens, RBAC, badges) | **PASS** | `apps/web/src/iac.test.tsx` (4/4 passed) |

## 8. Regression Test Totals (Fresh Full Run Across All 9 Workspaces)

Every workspace passed `tsc`, `eslint --max-warnings 0`, and `vitest run`:

| Workspace | Files | Passed | Failed |
| --- | ---: | ---: | ---: |
| `packages/shared` | 3 | **14** | 0 |
| `packages/secrets` | 1 | **9** | 0 |
| `packages/provider-core` | 6 | **58** | 0 |
| `packages/providers-mock` | 4 | **29** | 0 |
| `packages/providers-cloudflare` | 2 | **20** | 0 |
| `packages/db` | 4 | **12** | 0 |
| `apps/worker` | 7 | **66** | 0 |
| `apps/api` | 6 | **23** | 0 |
| `apps/web` | 2 | **7** | 0 |
| **Total** | **35** | **238** | **0** |

`packages/provider-core` also has 26 live OPA cases. They are skipped in this run because they need a server; with OPA 1.23.3 running, all 26 pass.

## 9. Security Findings

- **PASS:** Zero secrets/credentials in repo, queue payloads, API responses, or logs.
- **PASS:** Zero placeholder image digests in `VERIFIED_IAC_IMAGE_DIGESTS`.
- **PASS:** Zero shell interpolation, host networking, or Docker socket mounts in runner args.
- **PASS:** Cross-tenant isolation verified across API (`404`), encrypted state AAD, and AWS/Azure/GCP resource boundaries.
- **PASS:** `POST /runs/:runId/apply` remains fail-closed `403`; `destroy` and auto-remediation disabled.
- **FIXED:** Policy-blocked approvals left no audit record, and plans without a policy evaluation could be approved (section 12).
- **OPEN:** Original OpenBao recovery and missing `operations` AppRole remain unverified.
- **OPEN:** Phase 6.x hosted database incident (`0002`–`0004`) remains open.

## 10. Blockers & Remediation Steps

1. **Start Docker Desktop** (or run on a Linux CI runner with Docker) to unblock disposable PG 17 rehearsal (`0000`–`0008`), live OPA sidecar container, and live Docker plan-only runner smoke test.
2. **Run the new `opa-policy` CI job.** It repeats the local OPA checks with a pinned, checksum-verified binary.
3. **Supply verified official `terraform`/`opentofu` release digests** via `CLOUDPILOT_IAC_VERIFIED_IMAGES` before pulling container images.
4. **Run `apps/web/e2e/iac.spec.ts` on the full disposable stack** (PostgreSQL 17, Redis, OpenBao and the IaC worker), in CI or with Docker running.
5. **Authorize scoped read-only sandbox credentials** for AWS/Azure/GCP before registering those adapters or attempting live verification.
6. **Close Phase 6.x hosted DB incident & OpenBao recovery gates** under separate operator approval.

### Live-validation blockers LV-1 to LV-3

Code changes are in place for all three. None is verified live. Details and evidence are in section 13.

| ID | Code status | Still blocked |
| --- | --- | --- |
| LV-1 Cloud adapter identity | **PASS** (fixtures) | No live transport exists, and no sandbox credentials are available |
| LV-2 Docker runner initialization and network | **PASS** (unit tests, plus the same Terraform flags on Windows) | No container has been started. State delivery, credential delivery and an egress proxy are **NOT IMPLEMENTED** |
| LV-3 IaC worker and browser tests in CI | **PASS** (local Chrome, in-memory stack) | The CI workflow has not run on GitHub |

## 11. Production Readiness Decision

**NOT READY FOR PRODUCTION.** Code-level architecture, contracts, encryption, TypeScript policy evaluation, UI components, and all **238** unit/integration/fixture/RTL tests are **PASS**, and Rego parity is verified on a local OPA server. Live infrastructure acceptance (PG 17, deployed OPA sidecar, Docker runner, full-stack browser tests, and multi-cloud live reads) remains **BLOCKED**. Keep `apply`, `destroy`, auto-remediation, and hosted migrations disabled.

## 12. Corrections After Review (24 December 2026)

A review of the uncommitted Phase 7.2–7.5 changes found three policy defects. All three are corrected in the working tree. Nothing has been committed or pushed, and no hosted migration or infrastructure change was made.

| Defect | Correction | Regression evidence |
| --- | --- | --- |
| The audit record for a policy-blocked approval was rolled back, because the `409` was thrown inside the transaction that wrote it | `recordIacApproval` now owns its transaction and raises the `409` only after the denial is committed | Old code: `409`, but 0 audit records (test fails). Corrected code: `409` and one `iac.approval.policy_blocked` record with outcome `denied` |
| A plan with no policy evaluation could be approved and was listed as passed | Approval now returns `409` and records `iac.approval.policy_missing`. The approvals list returns `policyEvaluated: false` and `policyPassed: false`, and the console shows "Not evaluated" with Approve disabled. Rejection is still allowed | Old code: approval returned `200` (test fails). Restoring the old list default alone also fails the test. Failed, missing and passed evaluations are all covered |
| Rego `IAC-POL-006` could never fire, because an empty string is truthy in Rego | The rule now requires a string reason that is not blank after trimming | OPA 1.23.3: 3 of 5 tests fail on the old rule, and all 5 pass on the corrected rule |

**Effect on existing plans:** plans that succeeded before policy evaluations were recorded (Phase 7.2) can no longer be approved. Run a new plan to get an evaluation.

**Earlier reports:** this section supersedes the "`409` + denied audit log" statement in the Phase 7.3 report and the "1:1 parity" statement for `IAC-POL-006` in the Phase 7.4 report.

The custom restricted-type and cost-limit mismatch noted here earlier is resolved in section 13.

## 13. Parity, Live-Validation Blockers and Migration Review (24 December 2026)

Nothing has been committed or pushed. No hosted migration, infrastructure change or cloud call was made. OPA and Terraform were official binaries, checked against their published SHA-256 values and run from a temporary folder. Neither was installed.

### Audit transaction boundary

- `recordIacApproval` now refuses a caller's transaction, both in its type and at runtime, so an outer rollback cannot erase a denial.
- No request-level transaction wraps the route. The API test reads the denial back after the error handler has returned `409`.

### Policy parity

- Rego now honours `restrictedResourceTypes` and `maxProductionCostDeltaUsd`, with the same defaults as TypeScript. The `IAC-POL-001` reason text also differed and now matches.
- Both engines run the same 26 cases from `infra/opa/iac_parity_cases.json`. Before the fix, 8 cases failed in `opa test` and 9 differed in the full comparison. Now none do.
- The new `opa-policy` CI job runs `opa check --strict`, `opa test` and the full comparison on OPA 1.23.3, pinned by SHA-256.

### LV-1: cloud adapter identity

- Every transport call now receives the validated, read-only identity: AWS role and external ID, Azure tenant, client and vault reference, or GCP workload identity provider and service account.
- The four new tests fail on the old adapters. They cover retries, two accounts sharing one adapter, and invalid identities never reaching the transport.

### LV-2: Docker runner

- One hardened container runs an idle process, and `init` and `plan` run inside it through `docker exec`. This lets them share the `noexec` tmpfs without a shell or a writable host mount.
- `init` is offline. Providers come from a read-only mirror at `/var/lib/cloudpilot/iac-providers/<engine>`, and must match the committed lock file.
- The state file and lock are on the tmpfs, because the workspace is read-only.
- Restricted egress previously accepted a host allowlist without enforcing it. It now needs a Docker network marked internal and a proxy that enforces the allowlist.
- Terraform 1.9.8, with network access blocked, completed the same `init` and `plan` without changing the workspace. It refused a missing lock file and a stack with its own backend. This ran on Windows, so it does not prove the container, `noexec` or non-root behaviour.

**Operator requirements:** the mirror must use the unpacked provider layout, because plugins cannot run from the `noexec` tmpfs. Stacks must commit a lock file that includes Linux checksums, and must not declare a backend.

**NOT IMPLEMENTED, required before the runner is connected to a worker:**

- Delivery of the current state. Without it, every plan is made against an empty state and shows all resources as new.
- Delivery of credentials. The runner now refuses them instead of silently ignoring them.
- The egress proxy itself.

### LV-3: CI worker and browser tests

- CI now starts the IaC worker and sets `TEST_IAC=true`. The spec can no longer be skipped when `CI` is set.
- The spec now runs two plans through the worker and checks the policy and approval screens. Without a worker it fails, with the plan still `queued`.
- **Product bug found and fixed:** the sidebar had no IaC group, so none of the six IaC screens could be reached in the running console. A unit test now covers this.

### Migration and diff review

| Check | Result |
| --- | --- |
| `0000`–`0007` SQL | Unchanged from HEAD, and each has only ever been committed once |
| Journal order, snapshots and schema | Consistent; generating from the current schema produces no new migration |
| `0008` foreign key from `iac_state_versions` to `iac_plan_runs` | **OPEN.** `ON DELETE SET NULL` also clears `workspace_id` and `stack_id`, which cannot be null. Deleting a plan run that has a saved state version therefore fails. Deleting its stack, account or workspace works. No current code deletes plan runs. Decide before `0008` is applied anywhere |
| IaC worker state encryption | **OPEN.** `apps/worker/src/iac.ts` passes no encryption key, so the running worker saves no state versions |
| `/iac/health` state backend | **OPEN.** `healthy: true` is hard-coded, so it is not evidence of a working state backend |
