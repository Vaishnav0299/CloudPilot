# Controlled Apply Architecture Proposal (Phase 7.5+ Design Only)

Status: **Proposal only. Live `apply` and `destroy` remain DISABLED in Phase 7.4.**

## 1. Design Principles

- Never execute `apply` from a floating plan or unapproved diff.
- Require independent separation of duties between plan requester, approver, and apply trigger.
- Fail closed on any stale digest, expired plan, failing policy, mismatched state serial, or missing fresh login.
- Preserve complete immutable audit history before, during, and after execution.

## 2. Authorization & Step-Up Authentication

- Introduce dedicated `iac:apply` permission separate from `iac:plan`, `iac:manage`, and `iac:approve`.
- Require **owner** (or explicitly delegated apply role) with **fresh session authentication** (≤15 minutes since password/MFA verification) before queuing an apply run.
- Enforce **independent approver**: `approval.actor !== plan.requestedBy` and `approval.actor !== apply.requestedBy` for staging and production environments.

## 3. Preconditions Verified Transactionally at Queue AND Execution Time

1. **Digest-bound approval:** `approval.decision === 'approved'`, `approval.planDigest === plan.planDigest`, and `approval.expiresAt > now()`.
2. **Plan expiration TTL:** Plan must be newer than the environment TTL (e.g., 60 minutes for production, 24 hours for development).
3. **Policy re-evaluation:** Re-run the active OPA/Rego policy bundle immediately before execution (in case rules tightened after approval). Any blocking violation aborts with `POLICY_BLOCKED`.
4. **State serial & lineage precondition:** Verify `iac_state_metadata.lineage === plan.stateLineage` AND `iac_state_metadata.serial === plan.stateSerial`. Any concurrent drift or out-of-band update rejects execution with `STATE_CONFLICT`.
5. **Credential revision match:** Verify `cloud_accounts.credentialVersion === plan.credentialVersion`.
6. **Concurrency & idempotency:** Acquire exclusive `iac_state_metadata` distributed lock + unique `Idempotency-Key` + partial unique index allowing only one active run per stack.

## 4. Isolated Execution Boundary

- Dedicated OpenBao AppRole (`cloudpilot-iac-apply`) with short-lived, account-scoped credentials — strictly separate from `cloudpilot-iac-plan`, `cloudpilot-worker`, and `cloudpilot-operations`.
- Execute only the **saved, checksum-verified plan artifact** (never re-run unreviewed HCL or pass `-auto-approve` without a bound plan file).
- Hardened container: verified official `@sha256:` digest, non-root `65532:65532`, read-only rootfs, `capDrop: ['ALL']`, `noNewPrivileges`, resource/time limits, egress restricted to approved provider API endpoints, no host Docker socket.
- Persist encrypted post-apply state envelope (AES-256-GCM with tenant AAD) and increment serial atomically.

## 5. Rollback Limitations & Recovery Procedures

Cloud APIs are **not transactional**: an interrupted or partially failed apply can leave mixed state (some resources created/modified, others failed).

- **Automatic rollback is NOT safe or promised.** Instead:
  1. Keep the stack state lock held on ambiguous/partial outcomes (`state: 'unknown'`) until reconciled.
  2. Persist every state checkpoint written during apply into `iac_state_versions`.
  3. Capture sanitized error logs and affected resource addresses (never raw secrets).
  4. Operator inspects actual upstream state via read-only refresh/plan, compares against the prior encrypted state version, and executes either a forward fix plan or an explicitly approved compensating rollback plan.
  5. Record recovery completion and manual lock release in `audit_logs`.

## 6. Immutable Audit Trail

Record every transition in `audit_logs`:
- `iac.apply.requested` (actor, fresh-auth age, planId, planDigest, idempotencyKey)
- `iac.apply.precondition_failed` (reason code)
- `iac.apply.policy_reevaluated` (bundle version, passed/blocked)
- `iac.apply.started` / `succeeded` / `failed` / `unknown` / `cancelled`
- `iac.state.written` (new serial, keyId, ciphertextSha256)
- `iac.apply.lock_released` / `iac.apply.reconciled`

## 7. Entry Gates Required Before Implementing Controlled Apply

1. Closure of the open Phase 6.x hosted database incident (`0002`–`0004`) and approved migrations through `0008`.
2. Verified disposable PostgreSQL 17 upgrade rehearsal and backup/PITR restoration evidence.
3. Live verified container runner smoke test with official pinned Terraform/OpenTofu digests.
4. Live OPA/Rego sidecar verification and policy governance sign-off.
5. Staging dry-run rehearsal with simulated partial apply failure, state lock recovery, and operator sign-off.
