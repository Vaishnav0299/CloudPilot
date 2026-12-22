import { Hono, type Context } from 'hono';
import { z } from 'zod';
import {
  and,
  asc,
  cancelIacPlan,
  createIacStack,
  desc,
  eq,
  iacApprovals,
  iacExecutionLogs,
  iacPlanRuns,
  iacRunKey,
  iacStackKey,
  iacStacks,
  iacStateMetadata,
  managementTransaction,
  recordIacApproval,
  recordIacAudit,
  requestIacPlan,
} from '@cloudpilot/db';
import {
  AppError,
  IAC_ENGINES,
  iacApprovalDecisionSchema,
  iacPlanFilterSchema,
  iacPlanRequestSchema,
  iacStackCreateSchema,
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
    const approval = await managementTransaction(db, ws(c), (tx) =>
      recordIacApproval(tx, ws(c), runId, input, actor(c), role(c)),
    );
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
