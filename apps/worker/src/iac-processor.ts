import { randomUUID } from 'node:crypto';
import {
  acquireIacStateLock,
  and,
  asc,
  cloudAccounts,
  eq,
  iacExecutionLogs,
  iacPlanRuns,
  iacRunKey,
  iacStackKey,
  iacStacks,
  lt,
  managementTransaction,
  recordIacAudit,
  releaseIacStateLock,
  type Database,
  type IacPlanRunRow,
  type Transaction,
} from '@cloudpilot/db';
import {
  sanitizeIacLogs,
  type IacExecutorRegistry,
  type IacPlanResult,
} from '@cloudpilot/provider-core';
import {
  assertIacStateRef,
  iacPlanJobSchema,
  redactIacMessage,
  type IacLogEntry,
  type IacPlanJobPayload,
} from '@cloudpilot/shared';

export const IAC_PLAN_QUEUE_NAME = 'iac-plans';
const MAX_ATTEMPTS = 3;
const STALE_CLAIM_MS = 60_000;

async function failRun(
  tx: Transaction,
  run: IacPlanRunRow,
  errorCode: string,
  message: string,
  now = new Date(),
  logs: IacLogEntry[] = [],
) {
  await tx
    .update(iacPlanRuns)
    .set({
      state: 'failed',
      errorCode,
      claim: null,
      finishedAt: now,
    })
    .where(iacRunKey(run.workspaceId, run.id));

  await releaseIacStateLock(tx, run.workspaceId, run.stackId, run.id);

  const combined = sanitizeIacLogs([
    ...logs,
    {
      seq: logs.length + 1,
      level: 'error',
      stage: 'plan',
      message: redactIacMessage(message),
      timestamp: now.toISOString(),
    },
  ]);
  if (combined.length) {
    await tx
      .insert(iacExecutionLogs)
      .values(
        combined.map((entry) => ({
          workspaceId: run.workspaceId,
          accountId: run.accountId,
          stackId: run.stackId,
          runId: run.id,
          seq: entry.seq,
          level: entry.level,
          stage: entry.stage,
          message: entry.message,
        })),
      )
      .onConflictDoNothing();
  }

  await recordIacAudit(tx, {
    workspaceId: run.workspaceId,
    actorUserId: null,
    actorRole: 'iac-worker',
    action: 'plan.failed',
    targetType: 'iac_plan_run',
    targetId: run.id,
    outcome: 'failure',
    metadata: { stackId: run.stackId, errorCode },
  });
}

export async function scanIacPlans(
  db: Database,
  publish: (job: IacPlanJobPayload) => Promise<void>,
  now = new Date(),
): Promise<void> {
  const deadline = new Date(now.getTime() - STALE_CLAIM_MS);

  // Recover abandoned running claims and release locks when retry budget is exhausted.
  const stale = await db
    .select()
    .from(iacPlanRuns)
    .where(and(eq(iacPlanRuns.state, 'running'), lt(iacPlanRuns.heartbeat, deadline)))
    .limit(50);

  for (const r of stale) {
    await managementTransaction(db, r.workspaceId, async (tx) => {
      const [current] = await tx
        .select()
        .from(iacPlanRuns)
        .where(iacRunKey(r.workspaceId, r.id))
        .for('update');
      if (
        !current ||
        current.state !== 'running' ||
        current.claim !== r.claim ||
        current.heartbeat >= deadline
      ) {
        return;
      }
      if (current.cancelRequestedAt) {
        await tx
          .update(iacPlanRuns)
          .set({ state: 'cancelled', errorCode: 'CANCELLED', claim: null, finishedAt: now })
          .where(iacRunKey(current.workspaceId, current.id));
        await releaseIacStateLock(tx, current.workspaceId, current.stackId, current.id);
        await recordIacAudit(tx, {
          workspaceId: current.workspaceId,
          actorUserId: null,
          actorRole: 'iac-worker',
          action: 'plan.cancelled',
          targetType: 'iac_plan_run',
          targetId: current.id,
          outcome: 'success',
          metadata: { stackId: current.stackId, reason: 'stale_claim_cancelled' },
        });
        return;
      }
      if (current.attempts >= MAX_ATTEMPTS) {
        await failRun(tx, current, 'INTERRUPTED', 'Plan interrupted after maximum retries', now);
        return;
      }
      await releaseIacStateLock(tx, current.workspaceId, current.stackId, current.id);
      await tx
        .update(iacPlanRuns)
        .set({ state: 'queued', claim: null, heartbeat: now })
        .where(iacRunKey(current.workspaceId, current.id));
    });
  }

  const queued = await db
    .select()
    .from(iacPlanRuns)
    .where(eq(iacPlanRuns.state, 'queued'))
    .orderBy(asc(iacPlanRuns.createdAt))
    .limit(50);

  for (const r of queued) {
    const payload = iacPlanJobSchema.parse({
      runId: r.id,
      workspaceId: r.workspaceId,
      accountId: r.accountId,
      stackId: r.stackId,
      credentialVersion: r.credentialVersion,
      engine: r.engine,
      mode: 'plan',
      correlationId: r.correlationId,
    });
    await publish(payload);
  }
}

export async function executeIacPlan(
  db: Database,
  rawJob: unknown,
  registry: IacExecutorRegistry,
  options: { timeoutMs?: number; cancelPollMs?: number } = {},
): Promise<void> {
  const job = iacPlanJobSchema.parse(rawJob);
  const timeoutMs = options.timeoutMs ?? 30_000;
  const cancelPollMs = options.cancelPollMs ?? 100;
  const claim = randomUUID();

  const claimed = await managementTransaction(db, job.workspaceId, async (tx) => {
    const [run] = await tx
      .select()
      .from(iacPlanRuns)
      .where(iacRunKey(job.workspaceId, job.runId))
      .for('update');
    if (!run || run.state !== 'queued') return undefined;

    // Cross-tenant/account/stack/engine job tampering guard.
    if (
      run.accountId !== job.accountId ||
      run.stackId !== job.stackId ||
      run.engine !== job.engine ||
      run.credentialVersion !== job.credentialVersion ||
      run.mode !== 'plan'
    ) {
      await failRun(tx, run, 'JOB_MISMATCH', 'Queued job metadata does not match recorded run');
      return undefined;
    }

    if (run.cancelRequestedAt) {
      const now = new Date();
      await tx
        .update(iacPlanRuns)
        .set({ state: 'cancelled', errorCode: 'CANCELLED', claim: null, finishedAt: now })
        .where(iacRunKey(run.workspaceId, run.id));
      await releaseIacStateLock(tx, run.workspaceId, run.stackId, run.id);
      return undefined;
    }

    const [stack] = await tx.select().from(iacStacks).where(iacStackKey(run.workspaceId, run.stackId));
    if (!stack || stack.accountId !== run.accountId) {
      await failRun(tx, run, 'STACK_UNAVAILABLE', 'IaC stack unavailable or scope mismatch');
      return undefined;
    }
    try {
      assertIacStateRef(stack);
    } catch {
      await failRun(tx, run, 'INVALID_STATE_REF', 'IaC state reference failed tenant binding check');
      return undefined;
    }

    const [account] = await tx
      .select({
        providerId: cloudAccounts.providerId,
        status: cloudAccounts.status,
        credentialVersion: cloudAccounts.credentialVersion,
        secretRef: cloudAccounts.secretRef,
      })
      .from(cloudAccounts)
      .where(and(eq(cloudAccounts.workspaceId, run.workspaceId), eq(cloudAccounts.id, run.accountId)));
    if (!account || account.status !== 'connected') {
      await failRun(tx, run, 'ACCOUNT_UNAVAILABLE', 'Cloud account is not connected');
      return undefined;
    }
    if (account.credentialVersion !== run.credentialVersion) {
      await failRun(tx, run, 'CREDENTIAL_ROTATED', 'Cloud account credentials changed before plan ran');
      return undefined;
    }

    const executor = registry.get(run.engine);
    if (!executor || !executor.capabilities().readOnlyPlanOnly) {
      await failRun(tx, run, 'EXECUTOR_UNAVAILABLE', 'No approved plan-only executor for this engine');
      return undefined;
    }

    const locked = await acquireIacStateLock(tx, run.workspaceId, run.stackId, run.id);
    if (!locked) {
      await failRun(tx, run, 'STATE_LOCKED', 'Stack state is currently locked by another run');
      return undefined;
    }

    const now = new Date();
    await tx
      .update(iacPlanRuns)
      .set({
        state: 'running',
        claim,
        attempts: run.attempts + 1,
        heartbeat: now,
        startedAt: run.startedAt ?? now,
      })
      .where(iacRunKey(run.workspaceId, run.id));

    return { run, stack, account, executor };
  });

  if (!claimed) return;

  const { run, stack, account, executor } = claimed;
  const controller = new AbortController();
  let timedOut = false;

  const timeoutTimer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const pollTimer = setInterval(() => {
    if (controller.signal.aborted) return;
    void db
      .select({ cancelRequestedAt: iacPlanRuns.cancelRequestedAt })
      .from(iacPlanRuns)
      .where(iacRunKey(run.workspaceId, run.id))
      .then(([row]) => {
        if (row?.cancelRequestedAt) controller.abort();
      })
      .catch(() => {});
  }, cancelPollMs);

  let result: IacPlanResult;
  const execStart = Date.now();
  try {
    result = await executor.plan({
      workspaceId: run.workspaceId,
      accountId: run.accountId,
      stackId: run.stackId,
      runId: run.id,
      providerId: account.providerId,
      engine: run.engine,
      engineVersion: run.engineVersion,
      workingDir: stack.workingDir,
      stateRef: stack.stateRef,
      credentialVersion: run.credentialVersion,
      credentialRef: account.secretRef,
      variables: run.variables,
      signal: controller.signal,
    });
  } catch (error) {
    result = {
      status: timedOut ? 'failed' : controller.signal.aborted ? 'cancelled' : 'failed',
      logs: [
        {
          seq: 1,
          level: 'error',
          stage: 'plan',
          message: timedOut
            ? 'Plan execution timed out'
            : redactIacMessage(error instanceof Error ? error.message : 'Plan execution error'),
          timestamp: new Date().toISOString(),
        },
      ],
      errorCode: timedOut ? 'TIMEOUT' : controller.signal.aborted ? 'CANCELLED' : 'EXECUTION_ERROR',
      durationMs: Date.now() - execStart,
    };
  } finally {
    clearTimeout(timeoutTimer);
    clearInterval(pollTimer);
  }

  await managementTransaction(db, run.workspaceId, async (tx) => {
    const [current] = await tx
      .select()
      .from(iacPlanRuns)
      .where(iacRunKey(run.workspaceId, run.id))
      .for('update');
    // Stale claim fence: ignore late completion if another worker reclaimed or finalized the run.
    if (!current || current.state !== 'running' || current.claim !== claim) return;

    const now = new Date();
    const safeLogs = sanitizeIacLogs(result.logs);
    const finalStatus =
      timedOut ? 'failed' : current.cancelRequestedAt ? 'cancelled' : result.status;
    const errorCode = timedOut
      ? 'TIMEOUT'
      : finalStatus === 'cancelled'
        ? 'CANCELLED'
        : result.errorCode ?? null;

    if (safeLogs.length) {
      await tx
        .insert(iacExecutionLogs)
        .values(
          safeLogs.map((entry) => ({
            workspaceId: run.workspaceId,
            accountId: run.accountId,
            stackId: run.stackId,
            runId: run.id,
            seq: entry.seq,
            level: entry.level,
            stage: entry.stage,
            message: entry.message,
          })),
        )
        .onConflictDoNothing();
    }

    await tx
      .update(iacPlanRuns)
      .set({
        state: finalStatus,
        summary: finalStatus === 'succeeded' ? result.summary ?? null : null,
        planDigest: finalStatus === 'succeeded' ? result.summary?.digest ?? null : null,
        hasDestructiveChanges:
          finalStatus === 'succeeded' ? Boolean(result.summary?.hasDestructiveChanges) : false,
        errorCode,
        durationMs: result.durationMs,
        claim: null,
        finishedAt: now,
      })
      .where(iacRunKey(run.workspaceId, run.id));

    await releaseIacStateLock(
      tx,
      run.workspaceId,
      run.stackId,
      run.id,
      finalStatus === 'succeeded'
        ? {
            lineage: result.stateLineage,
            serial: result.stateSerial,
            checksumSha256: result.stateChecksum,
          }
        : undefined,
    );

    await recordIacAudit(tx, {
      workspaceId: run.workspaceId,
      actorUserId: null,
      actorRole: 'iac-worker',
      action: `plan.${finalStatus}`,
      targetType: 'iac_plan_run',
      targetId: run.id,
      outcome: finalStatus === 'failed' ? 'failure' : 'success',
      metadata: {
        stackId: run.stackId,
        engine: run.engine,
        mode: 'plan',
        errorCode,
        durationMs: result.durationMs,
        hasDestructiveChanges:
          finalStatus === 'succeeded' ? Boolean(result.summary?.hasDestructiveChanges) : false,
        planDigest: finalStatus === 'succeeded' ? result.summary?.digest ?? null : null,
      },
    });
  });
}
