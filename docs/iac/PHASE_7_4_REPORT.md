# CloudPilot Phase 7.4 — Live Infrastructure Validation & Controlled Apply Readiness Report

Date: 22 December 2026  
Decision: **NOT READY FOR PRODUCTION** — live infrastructure validation stages are blocked by host prerequisites and missing cloud provider adapters/credentials. No live `apply`, `destroy`, or hosted DB migration was performed.

## Stage 1 — Environment Readiness (Live Check)

| Dependency | Status | Evidence |
| --- | --- | --- |
| Docker Desktop daemon | **BLOCKED (stopped)** | `//./pipe/dockerDesktopLinuxEngine` not found on host |
| PostgreSQL 17 | **NOT INSTALLED** | Host runs `postgresql-x64-18` (left untouched; not substituted for PG 17) |
| `terraform` / `tofu` CLI | **NOT INSTALLED** | Not present on `PATH` |
| `opa` / `conftest` CLI | **NOT INSTALLED** | Not present on `PATH` |
| Cloud test credentials | **NOT CONFIGURED** | Only `AWS_CA_BUNDLE` exists; no AWS/Azure/GCP/Cloudflare keys or test accounts |
| CloudPilot AWS/Azure/GCP adapters | **NOT IMPLEMENTED** | Remain planned/disabled in `packages/provider-core/src/registry.ts` |
| Playwright CLI | **INSTALLED** | `apps/web/node_modules/@playwright/test/cli.js` present |

## Stage 2 — Real Container Runner

- Added `loadVerifiedDigestsFromEnv()` in [iac-runner.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/provider-core/src/iac-runner.ts) to load operator-supplied `CLOUDPILOT_IAC_VERIFIED_IMAGES` JSON (strict engine allowlist, strict semver, strict `@sha256:<64 hex>` digest; rejects floating tags and malformed JSON).
- Confirmed zero placeholder digests remain in source.
- Live container smoke test: **BLOCKED** (Docker Desktop stopped; no verified release digests configured).
- Simulated/unit verified: non-root `65532:65532`, read-only rootfs, `capDrop: ['ALL']`, `noNewPrivileges`, network isolation, resource limits, forbidden args/shell metacharacters, zero Docker socket mount, and `docker rm -f` cleanup on abort.

## Stage 3 — PostgreSQL 17 Migration Rehearsal

- Chain `0000`–`0008` (66 tables, 9 journal entries, LF-only SQL, snapshots chained `s6→s7→s8`).
- Disposable **PG 17** rehearsal: **BLOCKED** (Docker Desktop stopped; host PG 18 not substituted).
- **PGlite verified:** All 9 SQL migrations execute cleanly in `createTestDatabase()`, enforcing composite FKs, unique indexes, CHECK constraints, and state concurrency tests.
- No hosted production database was accessed or modified.

## Stage 4 — OPA Integration

- Added `IAC-POL-006` (production update missing explicit reason) to `evaluateIacPolicy` in [iac-policy.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/provider-core/src/iac-policy.ts) for **1:1 parity** with [iac_plan.rego](file:///c:/Users/vaish/Desktop/CloudPilot/infra/opa/iac_plan.rego).
- **Fixture/unit verified:** All 6 policies (`IAC-POL-001`..`IAC-POL-006`), `evaluateWithOpaHttp` loopback/HTTPS guard, HTTP 500, unreachable server (`ECONNREFUSED`), malformed response rejection, and approval blocking (`409`).
- **Live OPA sidecar:** **BLOCKED** (`opa` binary not installed; Docker Desktop stopped).

## Stage 5 — State Backend Reliability

- **PGlite verified** in [iac-state-store.test.ts](file:///c:/Users/vaish/Desktop/CloudPilot/packages/db/src/iac-state-store.test.ts):
  - AES-256-GCM encryption at rest (plaintext marker absent from stored ciphertext).
  - Cross-tenant access rejection and AAD binding.
  - Concurrent lock race (`Promise.all`: strictly 1 of 2 contenders acquires lock).
  - Stale-lock recovery after timeout.
  - Duplicate serial rejection (no corruption of prior serial).
  - Key rotation (`k1 → k2`) preserving plaintext checksum and audit trail.
  - Simulated worker restart (fresh `PostgresEncryptedStateBackend` reads persisted rotated state).
  - API verified never to expose `ciphertext`, `iv`, `authTag`, or raw state JSON.

## Stage 6 — Cloud Provider Integration (AWS / Azure / GCP)

- **BLOCKED / NOT IMPLEMENTED:** AWS, Azure, and GCP adapters remain planned/disabled in `ProviderRegistry`, and no authorized test accounts or credentials are configured in this environment. No cloud API requests were attempted.

## Stage 7 — Console E2E (Playwright)

- Added guarded Playwright spec [iac.spec.ts](file:///c:/Users/vaish/Desktop/CloudPilot/apps/web/e2e/iac.spec.ts) covering all 6 IaC screens (`IaC Overview`, `IaC Stacks`, `Plan Execution`, `Drift Management`, `IaC Policies`, `IaC Approvals`), plan-only/apply-disabled badges, screenshot hooks (`PHASE7_EVIDENCE`), and mobile viewport (`390×844`).
- **ESLint verified** (`--max-warnings 0`).
- **Live browser execution / screenshots:** **BLOCKED** (Docker Desktop stopped; live stack unavailable). All 6 screens remain unit/RTL-verified in `apps/web/src/iac.test.tsx`.

## Stage 8 — Controlled Apply Architecture Proposal

- Produced [CONTROLLED_APPLY_ARCHITECTURE.md](file:///c:/Users/vaish/Desktop/CloudPilot/docs/iac/CONTROLLED_APPLY_ARCHITECTURE.md) defining separate `iac:apply` permission, ≤15 min fresh auth, digest-bound approval, policy re-evaluation, plan expiration TTL, state serial/lineage precondition, concurrency locks, isolated apply container with saved plan file, non-transactional rollback/recovery procedures, immutable audit events, and entry gates.
- Live `apply` and `destroy` remain **NOT IMPLEMENTED / DISABLED** (`POST /runs/:runId/apply` → `403`).

## Stage 9 — Test Evidence Summary

### Fresh Phase 7.4 Runs (Simulated / PGlite / Fixture)

- `packages/provider-core`: `tsc` OK, `eslint --max-warnings 0` OK, **4 files / 16/16 passed**
- `packages/db`: `tsc` OK, `eslint --max-warnings 0` OK, **3 files / 11/11 passed**
- `apps/web/e2e/iac.spec.ts`: `eslint --max-warnings 0` OK
- `git diff --check`: exit `0`

### Prior Session Baseline (Unchanged Packages)

- `packages/shared`: **14/14 passed**
- `packages/secrets`: **9/9 passed**
- `packages/providers-mock`: **29/29 passed**
- `packages/providers-cloudflare`: **20/20 passed**
- `apps/web`: **6/6 passed**
- `apps/api`: **20/20 passed**
- `apps/worker`: **66/66 passed**
- **Combined Vitest total: 191/191 passed.**

### Live Infrastructure Verification

- Docker container runner smoke test: **NOT RUN (blocked)**
- Disposable PostgreSQL 17 migration rehearsal: **NOT RUN (blocked)**
- Live OPA sidecar evaluation: **NOT RUN (blocked)**
- Live AWS/Azure/GCP read-only integration: **NOT RUN (blocked / adapters unimplemented)**
- Live Playwright E2E screenshots: **NOT RUN (blocked)**

## Security Findings & Remaining Production Blockers

1. **Docker Desktop offline** — blocks PG 17 rehearsal, live container runner smoke test, live OPA container, and Playwright E2E screenshots.
2. **No verified official Terraform/OpenTofu image digests configured** in `CLOUDPILOT_IAC_VERIFIED_IMAGES`.
3. **AWS/Azure/GCP inventory adapters are not yet implemented** (only Mock Cloud and fixture-tested Cloudflare exist).
4. **Open Phase 6.x hosted DB incident** (`0002`–`0004` unauthorized hosted execution) and unapproved migrations `0005`–`0008`.
5. **Original OpenBao recovery & missing `operations` AppRole** remain open from Phase 6.2.

## Production Readiness Decision & Recommended Phase 7.5 Scope

- **Decision:** **NOT READY FOR PRODUCTION.** Keep `apply`, `destroy`, and hosted migrations disabled.
- **Recommended Phase 7.5 scope (after review & acceptance):**
  1. Start Docker Desktop on a dev/CI runner and execute the live PG 17 rehearsal (`0000`–`0008`), live OPA sidecar suite, and Playwright IaC E2E with screenshots.
  2. Supply verified official `terraform`/`opentofu` release digests and run the real read-only container runner smoke test.
  3. Close Phase 6.x hosted DB incident and original OpenBao recovery gates.
  4. Implement Phase 2.4+ read-only AWS/Azure/GCP adapters before attempting live multi-cloud IaC verification.
  5. Keep controlled `apply` implementation gated behind Phase 7.5+ review of `CONTROLLED_APPLY_ARCHITECTURE.md`.
