import { randomUUID } from 'node:crypto';
import { and, desc, eq, inArray, isNull, or } from 'drizzle-orm';
import {
  AppError,
  assertIacStateRef,
  buildIacStateRef,
  redactIacMessage,
  sanitizeMetadata,
  type IacApprovalDecisionInput,
  type IacPlanRequestInput,
  type IacStackCreateInput,
} from '@cloudpilot/shared';
import {
  auditLogs,
  cloudAccounts,
  iacApprovals,
  iacDriftReports,
  iacExecutionLogs,
  iacPlanRuns,
  iacPolicyEvaluations,
  iacSources,
  iacStacks,
  iacStateMetadata,
  notificationChannels,
} from './schema.js';
import type { Database } from './client.js';
import { managementTransaction, type Transaction } from './operations.js';

export type IacStackRow = typeof iacStacks.$inferSelect;
export type IacPlanRunRow = typeof iacPlanRuns.$inferSelect;

export const iacStackKey = (workspaceId: string, stackId: string) =>
  and(eq(iacStacks.workspaceId, workspaceId), eq(iacStacks.id, stackId));

export const iacRunKey = (workspaceId: string, runId: string) =>
  and(eq(iacPlanRuns.workspaceId, workspaceId), eq(iacPlanRuns.id, runId));

function fail(message: string, statusCode = 409, code: AppError['code'] = 'CONFLICT'): never {
  throw new AppError({ code, statusCode, message });
}

export async function recordIacAudit(
  tx: Transaction,
  input: {
    workspaceId: string;
    actorUserId: string | null;
    actorRole: string | null;
    action: string;
    targetType:
      | 'iac_stack' | 'iac_plan_run' | 'iac_approval' | 'iac_source' | 'iac_state_retirement'
      | 'cloud_account' | 'workspace';
    targetId: string;
    outcome: 'success' | 'denied' | 'failure';
    metadata?: Record<string, unknown>;
  },
) {
  await tx.insert(auditLogs).values({
    id: randomUUID(),
    workspaceId: input.workspaceId,
    actorUserId: input.actorUserId,
    actorRole: input.actorRole,
    action: 'iac.' + input.action,
    targetType: input.targetType,
    targetId: input.targetId,
    outcome: input.outcome,
    metadata: sanitizeMetadata(input.metadata ?? {}),
  });
}

export async function createIacStack(
  tx: Transaction,
  workspaceId: string,
  input: IacStackCreateInput,
  actorUserId: string,
  actorRole: string,
): Promise<IacStackRow> {
  const [account] = await tx
    .select({ id: cloudAccounts.id, workspaceId: cloudAccounts.workspaceId })
    .from(cloudAccounts)
    .where(and(eq(cloudAccounts.workspaceId, workspaceId), eq(cloudAccounts.id, input.accountId)));
  if (!account) fail('Cloud account unavailable in this workspace', 404, 'NOT_FOUND');

  const [existing] = await tx
    .select({ id: iacStacks.id })
    .from(iacStacks)
    .where(and(eq(iacStacks.workspaceId, workspaceId), eq(iacStacks.name, input.name)));
  if (existing) fail('An IaC stack with this name already exists in the workspace', 409, 'CONFLICT');

  const id = randomUUID();
  const stateRef = buildIacStateRef({
    backend: input.stateBackend,
    workspaceId,
    accountId: input.accountId,
    stackId: id,
  });

  const [stack] = await tx
    .insert(iacStacks)
    .values({
      id,
      workspaceId,
      accountId: input.accountId,
      name: input.name,
      description: input.description ?? null,
      engine: input.engine,
      engineVersion: input.engineVersion,
      workingDir: input.workingDir,
      environment: input.environment,
      stateBackend: input.stateBackend,
      stateRef,
      autoApply: false,
      allowDestroy: false,
      createdBy: actorUserId,
    })
    .returning();
  if (!stack) fail('Failed to create IaC stack', 500, 'INTERNAL_ERROR');

  await tx.insert(iacStateMetadata).values({
    workspaceId,
    accountId: input.accountId,
    stackId: id,
    stateRef,
  });

  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: 'stack.created',
    targetType: 'iac_stack',
    targetId: id,
    outcome: 'success',
    metadata: {
      accountId: input.accountId,
      engine: input.engine,
      engineVersion: input.engineVersion,
      environment: input.environment,
      stateBackend: input.stateBackend,
      autoApply: false,
      allowDestroy: false,
    },
  });

  return stack;
}

export async function requestIacPlan(
  tx: Transaction,
  workspaceId: string,
  stackId: string,
  input: IacPlanRequestInput,
  actorUserId: string,
  actorRole: string,
  correlationId: string,
): Promise<IacPlanRunRow> {
  const [stack] = await tx.select().from(iacStacks).where(iacStackKey(workspaceId, stackId)).for('update');
  if (!stack) fail('IaC stack unavailable', 404, 'NOT_FOUND');
  assertIacStateRef(stack);

  const [account] = await tx
    .select({
      id: cloudAccounts.id,
      status: cloudAccounts.status,
      credentialVersion: cloudAccounts.credentialVersion,
    })
    .from(cloudAccounts)
    .where(and(eq(cloudAccounts.workspaceId, workspaceId), eq(cloudAccounts.id, stack.accountId)));
  if (!account || account.status !== 'connected') {
    fail('Connected cloud account required before running a plan', 409, 'CONFLICT');
  }

  const [active] = await tx
    .select({ id: iacPlanRuns.id })
    .from(iacPlanRuns)
    .where(
      and(
        eq(iacPlanRuns.workspaceId, workspaceId),
        eq(iacPlanRuns.stackId, stackId),
        inArray(iacPlanRuns.state, ['queued', 'running']),
      ),
    );
  if (active) fail('Another plan run is already active for this stack', 409, 'CONFLICT');

  const [source] = await tx
    .select({ id: iacSources.id, sha256: iacSources.sha256 })
    .from(iacSources)
    .where(
      and(
        eq(iacSources.workspaceId, workspaceId),
        eq(iacSources.stackId, stackId),
        ...(input.sourceId ? [eq(iacSources.id, input.sourceId)] : []),
      ),
    )
    .orderBy(desc(iacSources.version))
    .limit(1);
  if (input.sourceId && !source) fail('Source version unavailable for this stack', 404, 'NOT_FOUND');

  const id = randomUUID();
  const [run] = await tx
    .insert(iacPlanRuns)
    .values({
      id,
      workspaceId,
      accountId: stack.accountId,
      stackId,
      engine: stack.engine,
      engineVersion: stack.engineVersion,
      mode: 'plan',
      trigger: input.trigger,
      state: 'queued',
      credentialVersion: account.credentialVersion,
      variables: input.variables,
      sourceId: source?.id ?? null,
      sourceSha256: source?.sha256 ?? null,
      requestedBy: actorUserId,
      correlationId,
    })
    .returning();
  if (!run) fail('Failed to queue IaC plan run', 500, 'INTERNAL_ERROR');

  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: 'plan.requested',
    targetType: 'iac_plan_run',
    targetId: id,
    outcome: 'success',
    metadata: {
      stackId,
      accountId: stack.accountId,
      engine: stack.engine,
      mode: 'plan',
      trigger: input.trigger,
      credentialVersion: account.credentialVersion,
      sourceSha256: source?.sha256 ?? null,
      correlationId,
    },
  });

  return run;
}

export async function acquireIacStateLock(
  tx: Transaction,
  workspaceId: string,
  stackId: string,
  runId: string,
  now = new Date(),
): Promise<boolean> {
  const updated = await tx
    .update(iacStateMetadata)
    .set({ lockedByRunId: runId, lockedAt: now, updatedAt: now })
    .where(
      and(
        eq(iacStateMetadata.workspaceId, workspaceId),
        eq(iacStateMetadata.stackId, stackId),
        or(isNull(iacStateMetadata.lockedByRunId), eq(iacStateMetadata.lockedByRunId, runId)),
      ),
    )
    .returning({ stackId: iacStateMetadata.stackId });
  return updated.length === 1;
}

export async function releaseIacStateLock(
  tx: Transaction,
  workspaceId: string,
  stackId: string,
  runId: string,
): Promise<void> {
  await tx
    .update(iacStateMetadata)
    .set({
      lockedByRunId: null,
      lockedAt: null,
      updatedAt: new Date(),
    })
    .where(
      and(
        eq(iacStateMetadata.workspaceId, workspaceId),
        eq(iacStateMetadata.stackId, stackId),
        eq(iacStateMetadata.lockedByRunId, runId),
      ),
    );
}

export async function cancelIacPlan(
  tx: Transaction,
  workspaceId: string,
  runId: string,
  actorUserId: string,
  actorRole: string,
  now = new Date(),
): Promise<IacPlanRunRow> {
  const [run] = await tx.select().from(iacPlanRuns).where(iacRunKey(workspaceId, runId)).for('update');
  if (!run) fail('IaC plan run unavailable', 404, 'NOT_FOUND');

  if (run.state === 'succeeded' || run.state === 'failed' || run.state === 'cancelled') {
    fail('Completed plan runs cannot be cancelled', 409, 'CONFLICT');
  }

  let updated: IacPlanRunRow | undefined;
  if (run.state === 'queued') {
    [updated] = await tx
      .update(iacPlanRuns)
      .set({
        state: 'cancelled',
        errorCode: 'CANCELLED',
        cancelRequestedAt: now,
        finishedAt: now,
        claim: null,
      })
      .where(iacRunKey(workspaceId, runId))
      .returning();
    await releaseIacStateLock(tx, workspaceId, run.stackId, run.id);
    await tx
      .insert(iacExecutionLogs)
      .values({
        workspaceId,
        accountId: run.accountId,
        stackId: run.stackId,
        runId: run.id,
        seq: 1,
        level: 'warn',
        stage: 'cancel',
        message: redactIacMessage('Queued plan run cancelled before worker execution'),
      })
      .onConflictDoNothing();
  } else {
    [updated] = await tx
      .update(iacPlanRuns)
      .set({ cancelRequestedAt: now })
      .where(iacRunKey(workspaceId, runId))
      .returning();
  }

  if (!updated) fail('Failed to cancel IaC plan run', 500, 'INTERNAL_ERROR');

  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: run.state === 'queued' ? 'plan.cancelled' : 'plan.cancel_requested',
    targetType: 'iac_plan_run',
    targetId: run.id,
    outcome: 'success',
    metadata: { stackId: run.stackId, previousState: run.state },
  });

  return updated;
}

type IacApprovalRow = typeof iacApprovals.$inferSelect;

/**
 * Records an approval decision, failing closed unless the plan has a passing policy evaluation.
 * Owns its transaction so a policy denial commits its audit record before the 409 is raised;
 * throwing inside the transaction would roll that record back. For the same reason it refuses to
 * run inside a caller's transaction, both in its type and at runtime.
 */
export async function recordIacApproval(
  db: Database & { rollback?: never },
  workspaceId: string,
  runId: string,
  input: IacApprovalDecisionInput,
  actorUserId: string,
  actorRole: string,
  now = new Date(),
): Promise<IacApprovalRow> {
  if ('rollback' in db) {
    throw new Error('recordIacApproval must own its transaction so that denials stay audited');
  }
  const result = await managementTransaction(db, workspaceId, (tx) =>
    decideIacApproval(tx, workspaceId, runId, input, actorUserId, actorRole, now),
  );
  if ('denied' in result) fail(result.denied, 409, 'CONFLICT');
  return result.approval;
}

async function decideIacApproval(
  tx: Transaction,
  workspaceId: string,
  runId: string,
  input: IacApprovalDecisionInput,
  actorUserId: string,
  actorRole: string,
  now: Date,
): Promise<{ approval: IacApprovalRow } | { denied: string }> {
  const [run] = await tx.select().from(iacPlanRuns).where(iacRunKey(workspaceId, runId)).for('update');
  if (!run) fail('IaC plan run unavailable', 404, 'NOT_FOUND');
  if (run.state !== 'succeeded' || !run.planDigest) {
    fail('Only succeeded plans with a verified digest can be reviewed', 409, 'CONFLICT');
  }
  if (run.planDigest !== input.planDigest) {
    fail('Approval fingerprint does not match the recorded plan digest', 409, 'CONFLICT');
  }
  if (input.decision === 'approved' && run.requestedBy === actorUserId) {
    fail('Independent approver required: requester cannot approve their own plan', 403, 'FORBIDDEN');
  }
  if (input.decision === 'approved') {
    const [policyEval] = await tx
      .select()
      .from(iacPolicyEvaluations)
      .where(and(eq(iacPolicyEvaluations.workspaceId, workspaceId), eq(iacPolicyEvaluations.runId, run.id)));
    if (!policyEval?.passed) {
      await recordIacAudit(tx, {
        workspaceId,
        actorUserId,
        actorRole,
        action: policyEval ? 'approval.policy_blocked' : 'approval.policy_missing',
        targetType: 'iac_approval',
        targetId: run.id,
        outcome: 'denied',
        metadata: {
          stackId: run.stackId,
          blockingCount: policyEval?.blockingCount ?? null,
          planDigest: run.planDigest,
        },
      });
      return {
        denied: policyEval
          ? 'Approval blocked by failing policy-as-code checks'
          : 'Approval blocked: plan has no policy evaluation; run a new plan',
      };
    }
  }

  const expiresAt = new Date(now.getTime() + input.expiresInHours * 3_600_000);
  const [approval] = await tx
    .insert(iacApprovals)
    .values({
      id: randomUUID(),
      workspaceId,
      accountId: run.accountId,
      stackId: run.stackId,
      runId: run.id,
      planDigest: run.planDigest,
      decision: input.decision,
      reason: redactIacMessage(input.reason),
      actor: actorUserId,
      expiresAt,
    })
    .onConflictDoUpdate({
      target: [iacApprovals.workspaceId, iacApprovals.runId],
      set: {
        decision: input.decision,
        reason: redactIacMessage(input.reason),
        actor: actorUserId,
        expiresAt,
        createdAt: now,
      },
    })
    .returning();

  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: `approval.${input.decision}`,
    targetType: 'iac_approval',
    targetId: run.id,
    outcome: input.decision === 'rejected' ? 'denied' : 'success',
    metadata: {
      stackId: run.stackId,
      planDigest: run.planDigest,
      hasDestructiveChanges: run.hasDestructiveChanges,
      note: 'Boundary decision recorded; execution apply remains disabled in Phase 7.1',
    },
  });

  if (!approval) fail('Failed to record IaC approval', 500, 'INTERNAL_ERROR');
  return { approval };
}

export async function recordIacDrift(
  tx: Transaction,
  input: {
    workspaceId: string;
    accountId: string;
    stackId: string;
    runId: string;
    status: string;
    severity: string;
    modifiedCount: number;
    missingCount: number;
    unmanagedCount: number;
    planDigest: string;
    summary: Record<string, unknown>;
  },
) {
  await tx
    .insert(iacDriftReports)
    .values({
      id: randomUUID(),
      ...input,
    })
    .onConflictDoNothing();

  if (input.status !== 'in_sync') {
    await tx
      .insert(notificationChannels)
      .values({
        id: 'iac-' + input.workspaceId,
        workspaceId: input.workspaceId,
        kind: 'in_app',
        enabled: true,
      })
      .onConflictDoNothing();
  }

  await recordIacAudit(tx, {
    workspaceId: input.workspaceId,
    actorUserId: null,
    actorRole: 'iac-worker',
    action: input.status === 'in_sync' ? 'drift.in_sync' : 'drift.detected',
    targetType: 'iac_plan_run',
    targetId: input.runId,
    outcome: 'success',
    metadata: {
      stackId: input.stackId,
      status: input.status,
      severity: input.severity,
      modifiedCount: input.modifiedCount,
      missingCount: input.missingCount,
      unmanagedCount: input.unmanagedCount,
      autoRemediated: false,
    },
  });
}

export async function recordIacPolicyEvaluation(
  tx: Transaction,
  input: {
    workspaceId: string;
    accountId: string;
    stackId: string;
    runId: string;
    engine: string;
    passed: boolean;
    blockingCount: number;
    warningCount: number;
    skippedRules: string[];
    violations: Array<Record<string, unknown>>;
  },
) {
  await tx
    .insert(iacPolicyEvaluations)
    .values({
      id: randomUUID(),
      ...input,
    })
    .onConflictDoNothing();

  await recordIacAudit(tx, {
    workspaceId: input.workspaceId,
    actorUserId: null,
    actorRole: 'iac-worker',
    action: input.passed ? 'policy.passed' : 'policy.blocked',
    targetType: 'iac_plan_run',
    targetId: input.runId,
    outcome: input.passed ? 'success' : 'denied',
    metadata: {
      stackId: input.stackId,
      engine: input.engine,
      blockingCount: input.blockingCount,
      warningCount: input.warningCount,
    },
  });
}
