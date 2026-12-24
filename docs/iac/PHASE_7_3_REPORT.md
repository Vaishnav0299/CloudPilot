# CloudPilot Phase 7.3 — IaC Runtime Integration & Operational Readiness Report

Status: **Implemented and locally verified (unit/integration/UI). Live container, PostgreSQL 17, OPA sidecar, and Playwright browser runs remain blocked on Docker Desktop and missing host binaries.** No hosted database migration, live provisioning, `apply`, or `destroy` was performed.

## 1. Architecture Changes

- **Placeholder digests removed & concrete Docker runtime adapter added** ([iac-runner.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/provider-core/src/iac-runner.ts)):
  - Removed all placeholder SHA-256 digests (`VERIFIED_IAC_IMAGE_DIGESTS` is now empty; operators must supply verified official release digests via `repo@sha256:<64 hex>`).
  - Implemented `DockerPlanOnlyRunner` using direct argv arrays (`buildDockerRunArgs`, zero shell interpolation), non-root `65532:65532`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--memory`, `--cpus`, `--pids-limit`, `--network none` or named restricted network, read-only workspace mount, ephemeral tmpfs, zero Docker socket exposure, and `docker rm -f` cleanup on cancellation/timeout.
- **Durable PostgreSQL encrypted state backend** ([iac-state-store.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/db/src/iac-state-store.ts)):
  - Full `PostgresEncryptedStateBackend` implementing `EncryptedStateBackend` over `iac_state_versions`, `iac_state_metadata`, and `audit_logs`.
  - AES-256-GCM envelope encryption with tenant/account/stack/serial/schemaVersion AAD, key rotation (`reencryptVersion`), distributed locks, stale-lock recovery, and full state access audit trail (`written`, `read`, `key_rotated`, `lock_acquired`, `lock_released`, `lock_recovered`).
- **Real Rego v1 policy bundle** ([iac_plan.rego](file:///c:/Users/vaish/Desktop/CloudPilot/infra/opa/iac_plan.rego)):
  - Implements `IAC-POL-001` through `IAC-POL-006` (destructive changes, public exposure, encryption disabled, restricted resource types, production cost threshold skipped when pricing unavailable, production change reason).
  - Paired with fail-closed `evaluateWithOpaHttp`.
- **Operational API extensions** ([iac.ts](file:///c:/Users/vaish/Desktop/CloudPilot/apps/api/src/routes/iac.ts)):
  - Added `GET /overview`, `GET /health`, `PATCH /stacks/:stackId`, `GET /drift`, `GET /policies`, `GET /approvals`, and `GET /audit` (`audit_log:read`).
  - `POST /runs/:runId/apply` remains fail-closed `403`.
- **Complete IaC Console UI** ([IaC.tsx](file:///c:/Users/vaish/Desktop/CloudPilot/apps/web/src/components/IaC.tsx), wired into [ConsoleShell.tsx](file:///c:/Users/vaish/Desktop/CloudPilot/apps/web/src/components/ConsoleShell.tsx) & [App.tsx](file:///c:/Users/vaish/Desktop/CloudPilot/apps/web/src/App.tsx)):
  - Added **IaC** nav group with all 6 screens: **IaC Overview**, **IaC Stacks**, **Plan Execution**, **Drift Management**, **IaC Policies**, and **IaC Approvals**.
  - Enforces RBAC client-side (matching API RBAC), shows explicit `Plan-only mode` and `Apply disabled` badges, displays destructive-change warnings, sanitized logs, state version metadata only (never ciphertext/raw state), and disables approval when policy blocks.

## 2. Database Migration & Snapshot Verification

- Verified intact chain `0000`–`0008` (`s6→s7→s8`, 66 tables, 9 journal entries, all SQL LF-only).
- **No new migration was required in Phase 7.3** (`0007` and `0008` already supply all IaC runtime, state version, drift, policy, and approval tables).
- **PostgreSQL 17 container rehearsal:** **BLOCKED** — Docker Desktop daemon is offline (`//./pipe/docker_engine` not found). Host has PostgreSQL **18** installed (not PG17), so PG17 rehearsal was **not** claimed or simulated. All migration SQL is exercised on PGlite via `createTestDatabase()`.

## 3. Infrastructure Blockers (Not Claimed as Live-Tested)

- Docker Desktop daemon unreachable → live `DockerPlanOnlyRunner` container execution, disposable PostgreSQL 17 rehearsal, and Playwright full-stack browser screenshots could not be executed in this environment.
- `opa`, `terraform`, and `tofu` binaries are not installed locally → live OPA sidecar and live provider plan execution were not run.
- Verified official `terraform`/`opentofu` release digests must be supplied by the operator before enabling container pulls.

## 4. Security Verification

- Zero placeholder digests left in source.
- Zero Docker socket exposure, zero shell execution, zero host networking in runner args.
- Zero raw state JSON, ciphertext, IVs, or auth tags returned from API or displayed in UI.
- Blocking policy evaluations still prevent `approved` decisions (`409` + denied audit log).
- `POST /runs/:runId/apply` remains fail-closed `403`.
- Cross-tenant reads fail closed (`404` API, AAD/scope errors in state store).

## 5. Production Readiness & Phase 7.4 Recommendations

- **Production readiness:** **Not ready** (requires live Docker/PG17 rehearsal, official verified image digests, live OPA sidecar verification, Playwright screenshots on a live stack, and closure of the open Phase 6.x hosted DB incident).
- **Recommended Phase 7.4 scope:**
  1. Start Docker Desktop and run disposable PostgreSQL 17 upgrade rehearsal (`0000`–`0006` → `0008`).
  2. Supply verified official Terraform/OpenTofu release digests and execute a live read-only plan container smoke test.
  3. Start `opa run --server --addr 127.0.0.1:8181 infra/opa/iac_plan.rego` and run live OPA integration tests.
  4. Capture Playwright E2E screenshots for all 6 IaC Console views.
  5. Evaluate gated `apply` design only after Phase 7.3 live acceptance and Phase 6.x incident closure.
