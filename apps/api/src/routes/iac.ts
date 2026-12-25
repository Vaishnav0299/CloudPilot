import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { z } from 'zod';
import {
  and,
  asc,
  auditLogs,
  cancelIacPlan,
  createIacStack,
  decideIacStatePurge,
  desc,
  eq,
  iacApprovals,
  iacDriftReports,
  iacExecutionLogs,
  iacPlanRuns,
  iacPolicyEvaluations,
  iacRunKey,
  iacStackKey,
  iacStacks,
  iacStateMetadata,
  iacStateRetirements,
  iacStateVersions,
  listIacSources,
  managementTransaction,
  readIacPlanIdentity,
  readIacRetentionPolicy,
  readIacStateHealth,
  recordIacApproval,
  recordIacAudit,
  requestIacPlan,
  requestIacStatePurge,
  saveIacPlanIdentity,
  saveIacRetentionPolicy,
  saveIacSource,
  sql,
} from '@cloudpilot/db';
import {
  IAC_SOURCE_LIMITS,
  IacSourceError,
  assertStackSource,
  readSourceArchive,
  sourceDigest,
} from '@cloudpilot/provider-core';
import {
  AppError,
  IAC_ENGINES,
  IAC_ENVIRONMENTS,
  iacApprovalDecisionSchema,
  iacPlanFilterSchema,
  iacPlanIdentitySchema,
  iacPlanRequestSchema,
  iacPurgeDecisionSchema,
  iacPurgeRequestSchema,
  iacRetentionPolicySchema,
  iacStackCreateSchema,
  iacWorkingDirSchema,
} from '@cloudpilot/shared';
import type { AppDeps, AppEnv } from '../context.js';
import { requireAuth, requireWorkspacePermission } from '../middleware/auth-rbac.js';

type Ctx = Context<AppEnv>;
const ws = (c: Ctx) => c.get('workspace').workspaceId;
const actor = (c: Ctx) => c.get('authUser').id;
const role = (c: Ctx) => c.get('workspace').role;

function parseInput<S extends z.ZodTypeAny>(schema: S, value: unknown): z.output<S> {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      statusCode: 400,
      message: result.error.issues[0]?.message ?? 'Invalid IaC request payload',
    });
  }
  return result.data;
}

async function readBody<S extends z.ZodTypeAny>(c: Ctx, schema: S): Promise<z.output<S>> {
  return parseInput(schema, await c.req.json().catch(() => null));
}

export function createIacRouter(deps: AppDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const { db } = deps;

  router.use('*', requireAuth(deps));

  router.get('/engines', requireWorkspacePermission(deps, 'iac:read'), (c) => {
    return c.json({
      mode: 'plan_only',
      applyEnabled: false,
      destroyEnabled: false,
      engines: IAC_ENGINES.map((engine) => ({
        engine,
        readOnlyPlanOnly: true,
        simulated: true,
        supportsCancellation: true,
        supportsStateLocking: true,
      })),
    });
  });

  router.get('/overview', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const workspaceId = ws(c);
    const stacks = await db.select().from(iacStacks).where(eq(iacStacks.workspaceId, workspaceId));
    const runs = await db
      .select()
      .from(iacPlanRuns)
      .where(eq(iacPlanRuns.workspaceId, workspaceId))
      .orderBy(desc(iacPlanRuns.createdAt))
      .limit(200);
    const drifts = await db
      .select()
      .from(iacDriftReports)
      .where(eq(iacDriftReports.workspaceId, workspaceId))
      .orderBy(desc(iacDriftReports.detectedAt))
      .limit(200);
    const approvals = await db
      .select()
      .from(iacApprovals)
      .where(eq(iacApprovals.workspaceId, workspaceId));
    const locks = await db
      .select()
      .from(iacStateMetadata)
      .where(eq(iacStateMetadata.workspaceId, workspaceId));

    const latestDriftByStack = new Map<string, string>();
    for (const d of drifts) {
      if (!latestDriftByStack.has(d.stackId)) latestDriftByStack.set(d.stackId, d.status);
    }
    const decidedRuns = new Set(approvals.map((a) => a.runId));

    return c.json({
      mode: 'plan_only',
      applyEnabled: false,
      destroyEnabled: false,
      totalStacks: stacks.length,
      succeededPlans: runs.filter((r) => r.state === 'succeeded').length,
      failedPlans: runs.filter((r) => r.state === 'failed').length,
      cancelledPlans: runs.filter((r) => r.state === 'cancelled').length,
      activePlans: runs.filter((r) => r.state === 'queued' || r.state === 'running').length,
      driftedStacks: Array.from(latestDriftByStack.values()).filter((s) => s !== 'in_sync').length,
      pendingApprovals: runs.filter((r) => r.state === 'succeeded' && !decidedRuns.has(r.id)).length,
      activeLocks: locks.filter((l) => Boolean(l.lockedByRunId)).length,
      recentRuns: runs.slice(0, 10),
    });
  });

  router.get('/health', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const workspaceId = ws(c);
    const now = Date.now();
    const locks = await db
      .select({
        stackId: iacStateMetadata.stackId,
        lockedByRunId: iacStateMetadata.lockedByRunId,
        lockedAt: iacStateMetadata.lockedAt,
      })
      .from(iacStateMetadata)
      .where(eq(iacStateMetadata.workspaceId, workspaceId));
    const runs = await db
      .select({ state: iacPlanRuns.state, heartbeat: iacPlanRuns.heartbeat })
      .from(iacPlanRuns)
      .where(eq(iacPlanRuns.workspaceId, workspaceId));

    const activeLocks = locks.filter((l) => Boolean(l.lockedByRunId));
    const staleLocks = activeLocks.filter(
      (l) => l.lockedAt && now - l.lockedAt.getTime() > 60_000,
    );

    return c.json({
      runner: {
        mode: 'simulated_plan_only',
        containerRuntimeAvailable: false,
        reason: 'Live container runtime not enabled in this deployment',
      },
      stateBackend: {
        ...(await readIacStateHealth(db, workspaceId)),
        storage: 'postgresql_aes256_gcm',
      },
      opa: {
        available: false,
        mode: 'builtin-rego-compat',
        reason: 'External OPA sidecar not configured; using built-in fail-closed rules',
      },
      queue: {
        queued: runs.filter((r) => r.state === 'queued').length,
        running: runs.filter((r) => r.state === 'running').length,
        staleRuns: runs.filter(
          (r) => r.state === 'running' && now - r.heartbeat.getTime() > 60_000,
        ).length,
      },
      locks: {
        active: activeLocks.length,
        stale: staleLocks.length,
      },
    });
  });

  const iacStackUpdateSchema = z
    .object({
      name: z.string().trim().min(2).max(80).regex(/^[a-zA-Z0-9][a-zA-Z0-9 _-]*$/).optional(),
      description: z.string().trim().max(500).nullable().optional(),
      environment: z.enum(IAC_ENVIRONMENTS).optional(),
      workingDir: iacWorkingDirSchema.optional(),
    })
    .strict();

  router.patch('/stacks/:stackId', requireWorkspacePermission(deps, 'iac:manage'), async (c) => {
    const stackId = c.req.param('stackId') ?? '';
    const input = await readBody(c, iacStackUpdateSchema);
    const updated = await managementTransaction(db, ws(c), async (tx) => {
      const [existing] = await tx
        .select()
        .from(iacStacks)
        .where(iacStackKey(ws(c), stackId))
        .for('update');
      if (!existing) {
        throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
      }
      const [saved] = await tx
        .update(iacStacks)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(input.description !== undefined ? { description: input.description } : {}),
          ...(input.environment !== undefined ? { environment: input.environment } : {}),
          ...(input.workingDir !== undefined ? { workingDir: input.workingDir } : {}),
          updatedAt: new Date(),
        })
        .where(iacStackKey(ws(c), stackId))
        .returning();
      await recordIacAudit(tx, {
        workspaceId: ws(c),
        actorUserId: actor(c),
        actorRole: role(c),
        action: 'stack.updated',
        targetType: 'iac_stack',
        targetId: stackId,
        outcome: 'success',
        metadata: { fields: Object.keys(input) },
      });
      return saved;
    });
    return c.json({ stack: updated });
  });

  router.get('/drift', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const items = await db
      .select()
      .from(iacDriftReports)
      .where(eq(iacDriftReports.workspaceId, ws(c)))
      .orderBy(desc(iacDriftReports.detectedAt))
      .limit(100);
    return c.json({ items });
  });

  router.get('/policies', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const items = await db
      .select()
      .from(iacPolicyEvaluations)
      .where(eq(iacPolicyEvaluations.workspaceId, ws(c)))
      .orderBy(desc(iacPolicyEvaluations.evaluatedAt))
      .limit(100);
    return c.json({ items });
  });

  router.get('/approvals', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const workspaceId = ws(c);
    const history = await db
      .select()
      .from(iacApprovals)
      .where(eq(iacApprovals.workspaceId, workspaceId))
      .orderBy(desc(iacApprovals.createdAt))
      .limit(100);
    const runs = await db
      .select()
      .from(iacPlanRuns)
      .where(and(eq(iacPlanRuns.workspaceId, workspaceId), eq(iacPlanRuns.state, 'succeeded')))
      .orderBy(desc(iacPlanRuns.createdAt))
      .limit(100);
    const evals = await db
      .select()
      .from(iacPolicyEvaluations)
      .where(eq(iacPolicyEvaluations.workspaceId, workspaceId));

    const decided = new Set(history.map((h) => h.runId));
    const evalByRun = new Map(evals.map((e) => [e.runId, e]));
    const pending = runs
      .filter((r) => !decided.has(r.id) && r.planDigest)
      .map((r) => ({
        runId: r.id,
        stackId: r.stackId,
        engine: r.engine,
        planDigest: r.planDigest!,
        hasDestructiveChanges: r.hasDestructiveChanges,
        requestedBy: r.requestedBy,
        policyEvaluated: evalByRun.has(r.id),
        policyPassed: evalByRun.get(r.id)?.passed ?? false,
        blockingCount: evalByRun.get(r.id)?.blockingCount ?? 0,
        createdAt: r.createdAt,
      }));
    return c.json({ pending, history });
  });

  router.get('/audit', requireWorkspacePermission(deps, 'audit_log:read'), async (c) => {
    const items = await db
      .select()
      .from(auditLogs)
      .where(and(eq(auditLogs.workspaceId, ws(c)), sql`${auditLogs.action} like 'iac.%'`))
      .orderBy(desc(auditLogs.createdAt))
      .limit(100);
    return c.json({ items });
  });

  router.get('/stacks', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const items = await db
      .select({
        id: iacStacks.id,
        workspaceId: iacStacks.workspaceId,
        accountId: iacStacks.accountId,
        name: iacStacks.name,
        description: iacStacks.description,
        engine: iacStacks.engine,
        engineVersion: iacStacks.engineVersion,
        workingDir: iacStacks.workingDir,
        environment: iacStacks.environment,
        stateBackend: iacStacks.stateBackend,
        stateRef: iacStacks.stateRef,
        autoApply: iacStacks.autoApply,
        allowDestroy: iacStacks.allowDestroy,
        createdAt: iacStacks.createdAt,
        updatedAt: iacStacks.updatedAt,
      })
      .from(iacStacks)
      .where(eq(iacStacks.workspaceId, ws(c)))
      .orderBy(asc(iacStacks.createdAt))
      .limit(100);
    return c.json({ items });
  });

  router.post('/stacks', requireWorkspacePermission(deps, 'iac:manage'), async (c) => {
    const input = await readBody(c, iacStackCreateSchema);
    const stack = await managementTransaction(db, ws(c), (tx) =>
      createIacStack(tx, ws(c), input, actor(c), role(c)),
    );
    return c.json({ stack }, 201);
  });

  router.get('/stacks/:stackId', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const stackId = c.req.param('stackId') ?? '';
    const [stack] = await db.select().from(iacStacks).where(iacStackKey(ws(c), stackId));
    if (!stack) {
      throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
    }
    const [state] = await db
      .select({
        stateRef: iacStateMetadata.stateRef,
        lineage: iacStateMetadata.lineage,
        serial: iacStateMetadata.serial,
        schemaVersion: iacStateMetadata.schemaVersion,
        checksumSha256: iacStateMetadata.checksumSha256,
        lockedByRunId: iacStateMetadata.lockedByRunId,
        lockedAt: iacStateMetadata.lockedAt,
        updatedAt: iacStateMetadata.updatedAt,
      })
      .from(iacStateMetadata)
      .where(and(eq(iacStateMetadata.workspaceId, ws(c)), eq(iacStateMetadata.stackId, stackId)));
    return c.json({ stack, state: state ?? null });
  });

  // Expose state version metadata only — never ciphertext, IVs, auth tags, or raw state JSON.
  router.get('/stacks/:stackId/state-versions', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const stackId = c.req.param('stackId') ?? '';
    const [stack] = await db.select({ id: iacStacks.id }).from(iacStacks).where(iacStackKey(ws(c), stackId));
    if (!stack) {
      throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
    }
    const items = await db
      .select({
        id: iacStateVersions.id,
        serial: iacStateVersions.serial,
        lineage: iacStateVersions.lineage,
        schemaVersion: iacStateVersions.schemaVersion,
        keyId: iacStateVersions.keyId,
        plaintextSha256: iacStateVersions.plaintextSha256,
        ciphertextSha256: iacStateVersions.ciphertextSha256,
        runId: iacStateVersions.runId,
        createdAt: iacStateVersions.createdAt,
      })
      .from(iacStateVersions)
      .where(and(eq(iacStateVersions.workspaceId, ws(c)), eq(iacStateVersions.stackId, stackId)))
      .orderBy(desc(iacStateVersions.serial))
      .limit(50);
    return c.json({ items });
  });

  router.get('/stacks/:stackId/sources', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const stackId = c.req.param('stackId') ?? '';
    const [stack] = await db.select({ id: iacStacks.id }).from(iacStacks).where(iacStackKey(ws(c), stackId));
    if (!stack) {
      throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
    }
    return c.json({ items: await listIacSources(db, ws(c), stackId) });
  });

  // The body is the .tar.gz itself. The sender states its digest, so a damaged upload is refused.
  router.post(
    '/stacks/:stackId/sources',
    requireWorkspacePermission(deps, 'iac:manage'),
    bodyLimit({
      maxSize: IAC_SOURCE_LIMITS.archiveBytes,
      onError: () => {
        throw new AppError({ code: 'VALIDATION_ERROR', statusCode: 413, message: 'Source archive is too large' });
      },
    }),
    async (c) => {
      const stackId = c.req.param('stackId') ?? '';
      const [stack] = await db
        .select({ workingDir: iacStacks.workingDir })
        .from(iacStacks)
        .where(iacStackKey(ws(c), stackId));
      if (!stack) {
        throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
      }
      const archive = Buffer.from(await c.req.arrayBuffer());
      const sha256 = sourceDigest(archive);
      if (c.req.header('X-Content-SHA256')?.toLowerCase() !== sha256) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          statusCode: 400,
          message: 'X-Content-SHA256 must be the SHA-256 digest of the uploaded archive',
        });
      }
      let fileCount: number;
      try {
        const files = readSourceArchive(archive);
        assertStackSource(files, stack.workingDir);
        fileCount = files.length;
      } catch (error) {
        if (!(error instanceof IacSourceError)) throw error;
        throw new AppError({ code: 'VALIDATION_ERROR', statusCode: 400, message: error.message });
      }
      const { source, created } = await managementTransaction(db, ws(c), (tx) =>
        saveIacSource(tx, ws(c), stackId, { archive, sha256, fileCount }, actor(c), role(c)),
      );
      return c.json({ source }, created ? 201 : 200);
    },
  );

  router.get('/accounts/:accountId/identity', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    return c.json({ identity: await readIacPlanIdentity(db, ws(c), c.req.param('accountId') ?? '') });
  });

  router.put('/accounts/:accountId/identity', requireWorkspacePermission(deps, 'cloud_account:onboard'), async (c) => {
    const identity = await readBody(c, iacPlanIdentitySchema);
    await managementTransaction(db, ws(c), (tx) =>
      saveIacPlanIdentity(tx, ws(c), c.req.param('accountId') ?? '', identity, actor(c), role(c)),
    );
    return c.json({ identity });
  });

  router.get('/retention', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    return c.json({ policy: await readIacRetentionPolicy(db, ws(c)) });
  });

  router.put('/retention', requireWorkspacePermission(deps, 'iac:retention'), async (c) => {
    const input = await readBody(c, iacRetentionPolicySchema);
    const policy = await managementTransaction(db, ws(c), (tx) =>
      saveIacRetentionPolicy(tx, ws(c), input, actor(c), role(c)),
    );
    return c.json({ policy });
  });

  router.get('/retirements', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const items = await db
      .select()
      .from(iacStateRetirements)
      .where(eq(iacStateRetirements.workspaceId, ws(c)))
      .orderBy(desc(iacStateRetirements.requestedAt))
      .limit(100);
    return c.json({ items });
  });

  router.post('/stacks/:stackId/state/purge', requireWorkspacePermission(deps, 'iac:purge'), async (c) => {
    const input = await readBody(c, iacPurgeRequestSchema);
    const retirement = await managementTransaction(db, ws(c), (tx) =>
      requestIacStatePurge(tx, ws(c), c.req.param('stackId') ?? '', input, actor(c), role(c)),
    );
    return c.json({ retirement }, 202);
  });

  router.post('/retirements/:retirementId/decision', requireWorkspacePermission(deps, 'iac:purge'), async (c) => {
    const input = await readBody(c, iacPurgeDecisionSchema);
    const retirement = await managementTransaction(db, ws(c), (tx) =>
      decideIacStatePurge(tx, ws(c), c.req.param('retirementId') ?? '', input, actor(c), role(c)),
    );
    return c.json({ retirement });
  });

  router.get('/stacks/:stackId/drift', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const stackId = c.req.param('stackId') ?? '';
    const [stack] = await db.select({ id: iacStacks.id }).from(iacStacks).where(iacStackKey(ws(c), stackId));
    if (!stack) {
      throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
    }
    const items = await db
      .select()
      .from(iacDriftReports)
      .where(and(eq(iacDriftReports.workspaceId, ws(c)), eq(iacDriftReports.stackId, stackId)))
      .orderBy(desc(iacDriftReports.detectedAt))
      .limit(50);
    return c.json({ items });
  });

  router.get('/runs/:runId/policy', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const runId = c.req.param('runId') ?? '';
    const [run] = await db.select({ id: iacPlanRuns.id }).from(iacPlanRuns).where(iacRunKey(ws(c), runId));
    if (!run) {
      throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC plan run unavailable' });
    }
    const [evaluation] = await db
      .select()
      .from(iacPolicyEvaluations)
      .where(and(eq(iacPolicyEvaluations.workspaceId, ws(c)), eq(iacPolicyEvaluations.runId, runId)));
    return c.json({ evaluation: evaluation ?? null });
  });

  router.post('/stacks/:stackId/plans', requireWorkspacePermission(deps, 'iac:plan'), async (c) => {
    const stackId = c.req.param('stackId') ?? '';
    const input = await readBody(c, iacPlanRequestSchema);
    const run = await managementTransaction(db, ws(c), (tx) =>
      requestIacPlan(tx, ws(c), stackId, input, actor(c), role(c), c.get('correlationId')),
    );
    return c.json({ run }, 202);
  });

  router.get('/runs', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const filter = parseInput(iacPlanFilterSchema, c.req.query());
    const conditions = [eq(iacPlanRuns.workspaceId, ws(c))];
    if (filter.stackId) conditions.push(eq(iacPlanRuns.stackId, filter.stackId));
    if (filter.state) conditions.push(eq(iacPlanRuns.state, filter.state));
    const items = await db
      .select()
      .from(iacPlanRuns)
      .where(and(...conditions))
      .orderBy(desc(iacPlanRuns.createdAt))
      .limit(filter.size)
      .offset((filter.page - 1) * filter.size);
    return c.json({ items, page: filter.page, size: filter.size });
  });

  router.get('/runs/:runId', requireWorkspacePermission(deps, 'iac:read'), async (c) => {
    const runId = c.req.param('runId') ?? '';
    const [run] = await db.select().from(iacPlanRuns).where(iacRunKey(ws(c), runId));
    if (!run) {
      throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC plan run unavailable' });
    }
    const logs = await db
      .select({
        seq: iacExecutionLogs.seq,
        level: iacExecutionLogs.level,
        stage: iacExecutionLogs.stage,
        message: iacExecutionLogs.message,
        createdAt: iacExecutionLogs.createdAt,
      })
      .from(iacExecutionLogs)
      .where(and(eq(iacExecutionLogs.workspaceId, ws(c)), eq(iacExecutionLogs.runId, runId)))
      .orderBy(asc(iacExecutionLogs.seq));
    const [approval] = await db
      .select()
      .from(iacApprovals)
      .where(and(eq(iacApprovals.workspaceId, ws(c)), eq(iacApprovals.runId, runId)));
    return c.json({ run, logs, approval: approval ?? null });
  });

  router.post('/runs/:runId/cancel', requireWorkspacePermission(deps, 'iac:plan'), async (c) => {
    const runId = c.req.param('runId') ?? '';
    const run = await managementTransaction(db, ws(c), (tx) =>
      cancelIacPlan(tx, ws(c), runId, actor(c), role(c)),
    );
    return c.json({ run });
  });

  router.post('/runs/:runId/approvals', requireWorkspacePermission(deps, 'iac:approve'), async (c) => {
    const runId = c.req.param('runId') ?? '';
    const input = await readBody(c, iacApprovalDecisionSchema);
    const approval = await recordIacApproval(db, ws(c), runId, input, actor(c), role(c));
    return c.json({ approval, applyEnabled: false });
  });

  // Explicit fail-closed guard: apply and destroy execution are forbidden in Phase 7.1.
  router.post('/runs/:runId/apply', requireWorkspacePermission(deps, 'iac:approve'), async (c) => {
    const runId = c.req.param('runId') ?? '';
    await managementTransaction(db, ws(c), (tx) =>
      recordIacAudit(tx, {
        workspaceId: ws(c),
        actorUserId: actor(c),
        actorRole: role(c),
        action: 'apply.blocked',
        targetType: 'iac_plan_run',
        targetId: runId,
        outcome: 'denied',
        metadata: { reason: 'Phase 7.1 is strictly plan-only; provisioning is disabled' },
      }),
    );
    throw new AppError({
      code: 'FORBIDDEN',
      statusCode: 403,
      message: 'IaC apply and destructive operations are disabled in Phase 7.1 (plan-only mode)',
    });
  });

  return router;
}
