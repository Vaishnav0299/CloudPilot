# Phase 7.1 — IaC Foundation & Architecture

Status: **Plan-only simulated foundation.** No live Terraform/OpenTofu subprocesses, no provisioning, no `apply`, no `destroy`, and no hosted database migration are enabled in Phase 7.1.

## Architecture Overview

CloudPilot reuses its existing workspace/account isolation, RBAC, `managementTransaction` serialization, BullMQ ID-only queues, `audit_logs`, recursive secret redaction, and OpenBao policy model.

```mermaid
flowchart LR
  Client["Console / API Client"] -->|Cookie + RBAC| Api["apps/api (/api/workspaces/:workspaceId/iac)"]
  Api -->|managementTransaction| Pg[("PostgreSQL (5 RLS-enabled iac_* tables)")]
  Api -->|audit_logs| Pg
  Worker["apps/worker (iac.ts · plan-only)"] -->|Poll queued / stale recovery| Pg
  Worker -->|ID-only iac-plans queue| Redis[("Redis + BullMQ")]
  Worker -->|IacExecutorRegistry| Sim["MockIacExecutor (terraform / opentofu)"]
  Worker -->|Sanitized logs + plan summary + lock release| Pg
  Future["Phase 7.2+ Live Executor (disabled)"] -.->|Read-only AppRole| Bao[("OpenBao secret/data/iac-plan/*")]
```

## Reusable Abstractions Reused

- **Auth & RBAC:** Better Auth sessions, `requireAuth`, `requireWorkspacePermission` in `apps/api/src/middleware/auth-rbac.ts`, and `packages/shared/src/rbac.ts`.
- **Serialization & Audit:** `managementTransaction` (`packages/db/src/operations.ts`) and `audit_logs`.
- **Redaction:** `redactString` and `sanitizeMetadata` (`packages/shared/src/redact.ts`), extended by `redactIacMessage` (`packages/shared/src/iac.ts`) for AWS key and TF/Cloudflare env-assignment patterns.
- **Queue Pattern:** Dedicated BullMQ queue (`iac-plans`) with strict ID-only payload (`iacPlanJobSchema`), matching `cloud-sync`, `resource-operations`, and `security-assessment`.
- **Secrets Pattern:** Opaque URI references (`buildSecretRef`, `buildIacStateRef`) and least-privilege OpenBao policy draft (`infra/openbao/policies/iac-plan-policy.hcl`).

## Provider-Independent Execution Interfaces

Defined in `packages/provider-core/src/iac.ts`:

- `IacExecutor`: `{ engine: 'terraform' | 'opentofu', simulated, capabilities(), plan(ctx) }`.
- `IacExecutorRegistry`: refuses to register any executor unless `readOnlyPlanOnly === true`.
- `IacPlanContext`: carries tenant IDs, opaque `stateRef`, opaque `credentialRef`, `credentialVersion`, allowlisted non-secret `variables`, and `AbortSignal` for cancellation/timeout.
- `summarizePlanChanges()` / `buildPlanDigest()`: computes deterministic SHA-256 over normalized, allowlisted resource changes (`address`, `type`, `provider`, `action`, optional `reason`) — omitting raw `before`/`after` attribute maps that can leak secrets.
- `sanitizeIacLogs()`: enforces bounded log counts (`200`), message lengths (`1000`), and credential redaction before persistence.

## Organization / Account / Workspace Isolation

Every IaC table uses composite foreign keys binding records to `(workspace_id, account_id, id)` or `(workspace_id, stack_id, id)`:

- Cross-workspace stack lookups return `404`.
- `iacStacks` creation verifies the referenced `cloud_account` belongs to the caller's workspace.
- Queue jobs are validated against the persisted `iac_plan_runs` row (`workspaceId`, `accountId`, `stackId`, `engine`, `credentialVersion`, `mode === 'plan'`). Mismatches fail closed with `JOB_MISMATCH`.
- `iac_active_stack` partial unique index prevents concurrent `queued`/`running` plans on the same stack.

## Secure State Management

- Database metadata (`iac_state_metadata`) stores only opaque `state_ref`, `lineage`, `serial`, `schema_version`, `checksum_sha256`, and lock columns (`locked_by_run_id`, `locked_at`). Raw Terraform/OpenTofu state JSON is **never** stored in PostgreSQL metadata or returned by API routes.
- State references follow `iacstate://<backend>/workspaces/<workspaceId>/accounts/<accountId>/stacks/<stackId>`, validated by `buildIacStateRef`, `parseIacStateRef`, and `assertIacStateRef`. Path traversal and cross-tenant references are rejected.
- Per-stack locks are acquired atomically before plan execution and released on completion, cancellation, failure, or stale-claim recovery.

## Execution Lifecycle & Cancellation

1. `POST /api/workspaces/:workspaceId/iac/stacks/:stackId/plans` validates `mode: 'plan'`, checks account connection and `credentialVersion`, rejects secret-like variable keys, persists a `queued` run, and writes an audit entry.
2. `scanIacPlans` recovers stale `running` claims after 60s (up to 3 attempts; honours pending cancellation) and republishes `queued` jobs by `jobId: run.id`.
3. `executeIacPlan` verifies scope/tenant/credential version, locks state, runs the executor with timeout + `cancelRequestedAt` polling driving `AbortSignal`, sanitizes logs, stores summary + digest, updates state metadata on success, releases lock, and writes `audit_logs`.
4. `POST /runs/:runId/cancel` cancels queued runs immediately (releasing locks) or signals in-flight runs via `cancelRequestedAt`.

## Approval & Authorization Boundaries

| Role | `iac:read` | `iac:plan` | `iac:manage` | `iac:approve` |
| --- | :---: | :---: | :---: | :---: |
| `owner` | Yes | Yes | Yes | Yes |
| `admin` | Yes | Yes | Yes | Yes |
| `operator` | Yes | Yes | No | No |
| `viewer` | Yes | No | No | No |

- `autoApply` and `allowDestroy` are locked to `false` by Zod schemas (`z.literal(false)`) **and** PostgreSQL `CHECK` constraints.
- `iac_plan_runs.mode` is locked to `'plan'` by Zod and a PostgreSQL `CHECK` constraint.
- `POST /runs/:runId/approvals` records a boundary review bound to exact `planDigest`, rejecting self-approval (`requestedBy === actor`). Recording approval does **not** trigger execution.
- `POST /runs/:runId/apply` always fails closed with `403 FORBIDDEN` and logs a `denied` audit event.

## OpenBao Secret Boundary

- `apps/worker/src/iac.ts` refuses to start if `OPENBAO_TOKEN`, `OPENBAO_ROLE_ID`, `OPENBAO_SECRET_ID`, or `OPENBAO_UNSEAL_KEYS` are present during Phase 7.1 simulation.
- `infra/openbao/policies/iac-plan-policy.hcl` defines the draft read-only policy for Phase 7.2 (`secret/data/iac-plan/*` read only; no access to inventory `workspaces/*` or `management/*` secrets). Provisioning requires separate approval after original OpenBao recovery verification.

## Database Migration `0007_iac_foundation.sql`

- Purely additive migration creating 5 RLS-enabled tables: `iac_stacks`, `iac_state_metadata`, `iac_plan_runs`, `iac_execution_logs`, `iac_approvals`.
- Leaves migrations `0000`–`0006` untouched and pins LF line endings via `.gitattributes`.
- **Hosted deployment remains blocked** until the open Phase 6.x hosted database incident (`0002`–`0004`), backup/PITR verification, `0005`–`0006` approvals, and staging rehearsal are completed.

## Known Limitations

- Simulated `MockIacExecutor` only; no real `terraform`/`tofu` binary execution or sandboxed container runner yet.
- No remote backend adapter (S3/GCS/Azure/PG encrypted state body storage) yet; only metadata, checksums, and locking are implemented.
- No UI views added in Phase 7.1; API and worker contracts are ready for console integration.
- No policy-as-code (OPA/Rego/Checkov) scan stage before approval yet.

## Recommended Phase 7.2 Tasks

1. Extend `parseSecretRef` in `packages/secrets/src/ref.ts` for `iac-plan` scoped OpenBao paths after hardened role approval.
2. Implement isolated, non-root, egress-restricted container runner for pinned `terraform` / `opentofu` binaries with read-only plan flags (`-lock=true`, no `-auto-approve`, resource/time/memory limits).
3. Implement encrypted remote state storage adapter (envelope-encrypted via OpenBao Transit or approved object storage) with drift snapshot diffing.
4. Add policy-as-code checks (e.g. deny public ingress, wildcard IAM, unencrypted storage) feeding into `iac_approvals`.
5. Add minimal console UI (Stacks list, Plan run viewer with redacted logs, Destructive-change warning badges, Approval review screen).
6. Keep `apply` / `destroy` behind a separate Phase 7.3+ gate requiring independent approval, fresh login, staging rehearsal, and rollback strategy.
