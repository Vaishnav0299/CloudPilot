# CloudPilot Phase 7.2 — Secure IaC Runtime & State Management Report

Status: **Implemented locally with documented infrastructure blockers.** No hosted database migration, live container execution, live `terraform`/`tofu`/`opa` invocation, or Phase 7.3 work was performed.

## 1. Pre-Implementation Checks & Blockers

- **Drizzle Kit version:** `0.31.11` (verified offline in `packages/db/node_modules`).
- **Docker daemon:** **Unavailable / blocked** (`//./pipe/docker_engine` not found). Live disposable PostgreSQL 17 upgrade rehearsal and live container runner execution could **not** be executed here.
- **Host binaries:** `terraform`, `tofu`, `opa`, and `conftest` are **not installed** in this environment.
- **Hosted Phase 6.x incident:** Remains **open** (`0002`–`0004` unauthorized hosted execution; `0005`–`0008` unapproved for hosted DB).

## 2. Database Migration & Snapshot Verification

- **`0007_snapshot.json` generated authentically** via `drizzle-kit@0.31.11` against `0000`–`0006` snapshots (`prevId` matches `0006_snapshot.json` ID `1b5f0b2f-5c2c-443d-816a-545732bdc18d`). SQL diff confirmed all 5 `iac_*` tables, columns, defaults, FKs, indexes, and RLS flags match `0007_iac_foundation.sql` (which also keeps 7 extra DB `CHECK` constraints enforcing plan-only mode).
- **`0008_iac_runtime_state.sql` + `0008_snapshot.json`** generated directly via `drizzle-kit@0.31.11` (66 tables total):
  - `iac_state_versions` (RLS enabled, composite FKs, unique `(workspace_id, stack_id, serial)`)
  - `iac_drift_reports` (RLS enabled, composite FK, unique `(workspace_id, run_id)`)
  - `iac_policy_evaluations` (RLS enabled, composite FK, unique `(workspace_id, run_id)`)
- Migrations `0000`–`0007` were left intact.
- **PG17 container rehearsal:** **Blocked** (Docker daemon unreachable). Verified on **PGlite** only via `createTestDatabase()` across all worker and API integration tests.

## 3. Architecture & Security Implementation

- **OpenBao `iac-plan` secret references** (`packages/secrets/src/ref.ts`, `openbao.ts`): Added `iac-plan` namespace (`openbao://secret/iac-plan/<ws>/accounts/<acc>`), `iacPlanRef`, `assertIacPlanSecretRef`, and `cloudpilot-iac-plan` expected policy binding without loosening existing `workspaces`/`management` rules.
- **Isolated plan-only container runner** (`packages/provider-core/src/iac-runner.ts`): `buildIsolatedPlanSpec` / `validateIsolatedPlanSpec` enforcing pinned `@sha256:` image digests, non-root `65532:65532`, read-only rootfs, `capDrop: ['ALL']`, `noNewPrivileges`, `networkMode: 'none' | 'restricted_egress'`, `dockerSocketMounted: false`, mount path checks, resource/time limits, and strict plan-only command allowlist. `UnavailableContainerRunner` fails closed (`RUNTIME_UNAVAILABLE`).
- **Encrypted versioned state backend** (`packages/provider-core/src/iac-state.ts`): Zero-dependency **AES-256-GCM** envelope encryption with tenant/account/stack/serial/schemaVersion AAD binding, SHA-256 ciphertext/plaintext integrity checks, key rotation (`keyId`), versioned serial uniqueness, locking, stale-lock recovery, and `InMemoryEncryptedStateBackend`. API exposes metadata only — never `ciphertext`, `iv`, `authTag`, or raw state JSON.
- **Drift detection** (`packages/provider-core/src/iac-drift.ts`): Classifies `in_sync`, `drifted`, `missing`, `unmanaged` with sanitized addresses, severities, `audit_logs`, and `in_app` notifications (`autoRemediated: false`).
- **Policy-as-code** (`packages/provider-core/src/iac-policy.ts`): Evaluates `IAC-POL-001` (destructive changes), `IAC-POL-002` (public exposure), `IAC-POL-003` (encryption disabled), `IAC-POL-004` (restricted types), and `IAC-POL-005` (cost delta — explicitly skipped when no reliable data exists). Includes fail-closed `evaluateWithOpaHttp` adapter for external OPA/Rego sidecars. Blocking policy failures prevent `approved` decisions in `recordIacApproval` (`409` + denied audit log).

## 4. API Additions (Backward Compatible)

- `GET /api/workspaces/:workspaceId/iac/stacks/:stackId/state-versions` (`iac:read`) — metadata only
- `GET /api/workspaces/:workspaceId/iac/stacks/:stackId/drift` (`iac:read`) — sanitized drift summaries
- `GET /api/workspaces/:workspaceId/iac/runs/:runId/policy` (`iac:read`) — policy evaluation & violations
- `POST /api/workspaces/:workspaceId/iac/runs/:runId/approvals` (`iac:approve`) — blocks approval on failing policy checks
- `POST /api/workspaces/:workspaceId/iac/runs/:runId/apply` — remains fail-closed `403`

## 5. Known Limitations & Blockers

- **Docker / PostgreSQL 17 rehearsal** pending running Docker daemon.
- **Live `terraform` / `opentofu` container execution** pending Docker daemon and verified official image digests (current pinned digests in `PINNED_IAC_IMAGES` must be replaced with verified release digests before production container pulls).
- **Live OPA/Rego sidecar** not running locally (`builtin-rego-compat` evaluator is active by default).
- **Console UI** views for IaC stacks/plans/drift/policies not added yet.
- **Hosted DB** remains blocked on Phase 6.x incident closure and explicit migration approvals.

## 6. Production Readiness & Phase 7.3 Recommendations

- **Production readiness:** **Not ready** (local development & architecture foundation only).
- **Phase 7.3 recommendations:**
  1. Run disposable PostgreSQL 17 upgrade rehearsal (`0000`–`0006` → `0007` → `0008`) once Docker is available.
  2. Replace placeholder image digests in `PINNED_IAC_IMAGES` with verified official `terraform`/`opentofu` digests and wire a concrete Docker/containerd driver implementing `PlanOnlyContainerRunner`.
  3. Deploy a dedicated OPA/Rego sidecar behind loopback/HTTPS and verify `evaluateWithOpaHttp`.
  4. Add minimal Console UI (Stacks, Plans, Redacted Logs, Drift, Policy Violations, Approvals).
  5. Keep `apply` / `destroy` behind explicit Phase 7.3+ acceptance gates with independent approval, fresh login, staging rehearsal, and rollback strategy.
