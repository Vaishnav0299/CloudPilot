import { randomUUID } from 'node:crypto';
import { Hono, type Context } from 'hono';
import { z } from 'zod';
import {
  and,
  asc,
  desc,
  eq,
  inArray,
  sql,
  cloudAccounts as accounts,
  cloudResources as resources,
  securityControls as controls,
  securityRuns as runs,
  securitySources as sources,
  securityPolicies as policies,
  securityFindings as findings,
  securityExceptions as exceptions,
  securityEvents as events,
  securityAccount,
  securityInventory,
  runProvenance,
  inventoryComplete,
  securityFinding,
  securityEvent,
  requestSecurity,
  managementTransaction,
  currentPolicy,
  acknowledgeInApp,
  accountCredentialRefs as grants,
  resourceOperations as ops,
  auditLogs,
  type Transaction,
} from '@cloudpilot/db';
import { coversSecurityScope, reject, remediation, securityRules } from '@cloudpilot/provider-core';
import {
  mockOrigin,
  cloudflareFixtureOrigin,
  type SecurityCheck,
  type SecurityProvenance,
  type ControlState,
  type Severity,
  assessmentRequest,
  scheduleRequest,
  securityFilter,
  posture,
  framework,
  securityPolicy,
  exceptionRequest,
  findingReview,
  redactString,
  hasPermission,
} from '@cloudpilot/shared';
import type { AppDeps, AppEnv } from '../context.js';
import { requireAuth, requireWorkspacePermission } from '../middleware/auth-rbac.js';
import { recordAuditLog } from '../audit.js';

type Ctx = Context<AppEnv>;
const ws = (c: Ctx) => c.get('workspace').workspaceId;
const actor = (c: Ctx) => c.get('authUser').id;
const id = (c: Ctx) => c.req.param('id') ?? '';
const empty = z.object({}).strict();
const query = z
  .object({
    accountId: z.string().min(1).max(128),
    page: securityFilter.shape.page,
    size: securityFilter.shape.size,
  })
  .strict();
function parse<S extends z.ZodTypeAny>(schema: S, value: unknown): z.output<S> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) return reject('Invalid security parameters', 400);
  return parsed.data;
}
async function body<S extends z.ZodTypeAny>(c: Ctx, schema: S): Promise<z.output<S>> {
  return parse(schema, await c.req.json().catch(() => null));
}
async function audit(tx: Transaction, c: Ctx, action: string, targetId: string) {
  await recordAuditLog(tx, {
    workspaceId: ws(c),
    actorUserId: actor(c),
    actorRole: c.get('workspace').role,
    action: 'security.' + action,
    targetType: 'security',
    targetId,
    outcome: 'success',
  });
}
function publicCheck(check: SecurityCheck) {
  const { provenance, ...safe } = check;
  return { ...safe, origin: provenance?.origin ?? mockOrigin };
}
function sameSource(expected: SecurityProvenance, observed: SecurityProvenance | undefined | null) {
  return (
    !!observed &&
    expected.scopeId === observed.scopeId &&
    observed.credentialVersion === expected.credentialVersion &&
    expected.origin.mode === observed.origin.mode &&
    expected.origin.providerId === observed.origin.providerId &&
    expected.origin.catalogVersion === observed.origin.catalogVersion
  );
}
const safeName = (n: string | null) => (n ? redactString(n).slice(0, 100) : null);
export function createSecurityRouter(deps: AppDeps) {
  const router = new Hono<AppEnv>(),
    db = deps.db;
  const write = <T>(c: Ctx, fn: (tx: Transaction) => Promise<T>) => managementTransaction(db, ws(c), fn);
  const assess = requireWorkspacePermission(deps, 'security:assess'),
    review = requireWorkspacePermission(deps, 'security:review'),
    manage = requireWorkspacePermission(deps, 'security:manage');
  router.use('*', requireAuth(deps), requireWorkspacePermission(deps, 'security:read'));
  router.use('*', async (c, next) => {
    const origin = c.req.header('origin');
    if (
      c.req.method !== 'GET' &&
      (c.req.header('content-type')?.split(';')[0]?.trim() !== 'application/json' ||
        (origin && !deps.config.webOrigins.includes(origin)))
    )
      return reject('Untrusted request', 403);
    c.header('Cache-Control', 'no-store');
    await next();
  });
  const supported = () =>
    deps.registry.has('mock') && deps.registry.get('mock').security?.capabilities.simulated === true;
  async function account(c: Ctx, accountId: string) {
    const [a] = await db
      .select({
        id: accounts.id,
        provider: accounts.providerId,
        status: accounts.status,
        version: accounts.credentialVersion,
        external: accounts.externalAccountId,
        lastSyncedAt: accounts.lastSyncedAt,
        lastSyncStatus: accounts.lastSyncStatus,
        lastErrorCode: accounts.lastErrorCode,
      })
      .from(accounts)
      .where(securityAccount(ws(c), accountId));
    if (!a) return reject('Account unavailable', 404);
    return a;
  }
  async function finding(tx: Transaction | typeof db, c: Ctx, fid = id(c)) {
    const [f] = await tx
      .select()
      .from(findings)
      .where(securityFinding(ws(c), fid));
    if (!f) return reject('Finding unavailable', 404);
    return f;
  }
  router.get('/capabilities', async (c) => {
    const { page, size } = parse(query.omit({ accountId: true }), c.req.query());
    const rows = await db
      .select({
        id: accounts.id,
        provider: accounts.providerId,
        name: accounts.displayName,
        status: accounts.status,
        hours: sources.hours,
        nextAt: sources.nextAt,
        scenario: sources.scenario,
      })
      .from(accounts)
      .leftJoin(
        sources,
        and(eq(sources.workspaceId, accounts.workspaceId), eq(sources.accountId, accounts.id)),
      )
      .where(eq(accounts.workspaceId, ws(c)))
      .orderBy(asc(accounts.id))
      .limit(size)
      .offset((page - 1) * size);
    return c.json({
      items: rows.map((a) => ({
        ...a,
        name: safeName(a.name),
        supported: supported() && a.provider === 'mock',
        simulated: a.provider === 'mock',
        assessmentSupport:
          a.provider === 'mock' ? 'simulated' : a.provider === 'cloudflare' ? 'fixture_only' : 'unsupported',
        catalogVersion:
          a.provider === 'mock'
            ? mockOrigin.catalogVersion
            : a.provider === 'cloudflare'
              ? cloudflareFixtureOrigin.catalogVersion
              : null,
      })),
      framework,
      rules: securityRules,
      capabilities: supported() ? deps.registry.get('mock').security?.capabilities : null,
    });
  });
  router.get('/overview', async (c) => {
    const { accountId } = parse(query, c.req.query()),
      a = await account(c, accountId);
    const policy = await currentPolicy(db, ws(c));
    const [latest] = await db
      .select()
      .from(runs)
      .where(and(eq(runs.workspaceId, ws(c)), eq(runs.accountId, accountId)))
      .orderBy(desc(runs.createdAt))
      .limit(1);
    const results = latest
      ? await db
          .select({ check: controls.check, resourceId: controls.resourceId, kind: controls.kind })
          .from(controls)
          .where(
            and(
              eq(controls.workspaceId, ws(c)),
              eq(controls.accountId, accountId),
              eq(controls.runId, latest.id),
            ),
          )
          .limit(2000)
      : [];
    const expected = runProvenance(ws(c), accountId, a.external, a.version, mockOrigin);
    // Older runs predate provenance and could only be generated by Mock Cloud.
    const consistent =
      a.provider === 'mock' &&
      supported() &&
      (latest?.provenance == null || sameSource(expected, latest.provenance)) &&
      results.every(
        ({ check }) =>
          check.simulated === true &&
          (latest?.provenance == null ? !check.provenance : sameSource(expected, check.provenance)),
      );
    const stale =
      !!latest &&
      (!consistent ||
        latest.policyVersion !== policy.version ||
        latest.revision !== a.version ||
        a.status !== 'connected' ||
        Date.now() - +latest.createdAt > 86400000 ||
        (latest.state === 'succeeded' &&
          (!inventoryComplete(a) ||
            !coversSecurityScope(await securityInventory(db, ws(c), accountId), results))));
    const notifications = await db
      .select({
        id: events.id,
        event: events.event,
        createdAt: events.createdAt,
        readAt: events.readAt,
        findingId: events.findingId,
        ruleId: findings.ruleId,
        severity: findings.severity,
        resource: resources.name,
      })
      .from(events)
      .leftJoin(
        findings,
        and(
          eq(events.workspaceId, findings.workspaceId),
          eq(events.accountId, findings.accountId),
          eq(events.findingId, findings.id),
        ),
      )
      .leftJoin(
        resources,
        and(
          eq(resources.workspaceId, findings.workspaceId),
          eq(resources.cloudAccountId, findings.accountId),
          eq(resources.id, findings.resourceId),
        ),
      )
      .where(and(eq(events.workspaceId, ws(c)), eq(events.accountId, accountId), eq(events.notify, true)))
      .orderBy(desc(events.createdAt))
      .limit(100);
    return c.json({
      simulated: a.provider === 'mock',
      supported: a.provider === 'mock' && supported(),
      latest: latest
        ? {
            id: latest.id,
            origin: latest.provenance?.origin ?? (a.provider === 'mock' ? mockOrigin : null),
            createdAt: latest.createdAt,
            state: latest.state,
            reason: latest.reason,
            identities: latest.identities,
            finishedAt: latest.finishedAt,
            scenario: latest.scenario,
            policyVersion: latest.policyVersion,
          }
        : null,
      stale,
      policy,
      notifications: notifications.map((n) => ({
        ...n,
        resource: safeName(n.resource),
        title: securityRules.find((rule) => rule.id === n.ruleId)?.title ?? null,
      })),
      summary: posture(
        results.map((x) => x.check),
        !stale && latest?.state === 'succeeded',
      ),
    });
  });
  router.get('/credentials', async (c) => {
    const { accountId } = parse(query, c.req.query());
    const [a] = await db
      .select({
        accountId: accounts.id,
        provider: accounts.providerId,
        status: accounts.status,
        linked: sql<boolean>`${accounts.secretRef} ~ '^openbao://[a-zA-Z0-9_-]+/workspaces/' and split_part(${accounts.secretRef},'/workspaces/',2) = ${accounts.workspaceId} || '/accounts/' || ${accounts.id}`,
        createdAt: accounts.createdAt,
        revision: accounts.credentialVersion,
        grantEnabled: grants.enabled,
        grantVersion: grants.inventoryVersion,
        grantExpiry: grants.expiresAt,
      })
      .from(accounts)
      .leftJoin(grants, and(eq(grants.workspaceId, accounts.workspaceId), eq(grants.accountId, accounts.id)))
      .where(securityAccount(ws(c), accountId));
    if (!a) return reject('Account unavailable', 404);
    const dates = await db
      .select({ action: auditLogs.action, at: sql<string>`max(${auditLogs.createdAt})` })
      .from(auditLogs)
      .where(
        and(
          eq(auditLogs.workspaceId, ws(c)),
          eq(auditLogs.targetType, 'cloud_account'),
          eq(auditLogs.targetId, accountId),
          eq(auditLogs.outcome, 'success'),
          inArray(auditLogs.action, [
            'cloud_account.validated',
            'cloud_account.reconnected',
            'cloud_account.onboarded',
          ]),
        ),
      )
      .groupBy(auditLogs.action);
    const rotation = dates.find((x) => x.action === 'cloud_account.reconnected')?.at ?? null;
    return c.json({
      accountId,
      provider: a.provider,
      type: 'Inventory API token',
      scope: 'inventory',
      reference: a.status === 'disconnected' ? 'disconnected' : a.linked ? 'linked' : 'unverified',
      connectedAt: a.createdAt,
      createdAt: null,
      lastRotation: rotation,
      lastValidation:
        dates
          .map((x) => x.at)
          .sort()
          .at(-1) ?? null,
      revocation: 'unknown',
      expiresAt: null,
      management: a.grantExpiry
        ? {
            enabled: a.grantEnabled && a.grantVersion === a.revision && a.grantExpiry > new Date(),
            expiresAt: a.grantExpiry,
          }
        : null,
    });
  });
  router.get('/assessments', async (c) => {
    const { accountId, page, size } = parse(query, c.req.query());
    const a = await account(c, accountId);
    const items = await db
      .select()
      .from(runs)
      .where(and(eq(runs.workspaceId, ws(c)), eq(runs.accountId, accountId)))
      .orderBy(desc(runs.createdAt))
      .limit(size)
      .offset((page - 1) * size);
    return c.json({
      items: items.map(
        ({
          id,
          createdAt,
          trigger,
          scenario,
          state,
          finishedAt,
          reason,
          attempts,
          policyVersion,
          provenance,
        }) => ({
          origin: provenance?.origin ?? (a.provider === 'mock' ? mockOrigin : null),
          id,
          createdAt,
          trigger,
          scenario,
          state,
          finishedAt,
          reason,
          attempts,
          policyVersion,
          simulated: provenance?.origin.mode !== 'live',
        }),
      ),
    });
  });
  router.post('/assessments', assess, async (c) => {
    const data = await body(c, assessmentRequest);
    if (!supported()) return reject('Security assessment unavailable', 400);
    return c.json(
      await write(c, async (tx) => {
        const runId = await requestSecurity(tx, ws(c), data.accountId, data.scenario, 'manual');
        await audit(tx, c, 'assessment_requested', runId);
        return { runId, simulated: true };
      }),
      202,
    );
  });
  router.post('/schedule', manage, async (c) => {
    const { accountId, hours, scenario } = await body(c, scheduleRequest);
    const a = await account(c, accountId);
    if (!supported() || a.provider !== 'mock' || (hours && a.status !== 'connected'))
      return reject('Unsupported account', 400);
    await write(c, async (tx) => {
      const data = { hours, scenario, nextAt: hours ? new Date(Date.now() + hours * 3600000) : null };
      await tx
        .insert(sources)
        .values({ workspaceId: ws(c), accountId, ...data })
        .onConflictDoUpdate({ target: [sources.workspaceId, sources.accountId], set: data });
      await audit(tx, c, 'schedule', accountId);
    });
    return c.json({ ok: true });
  });
  router.get('/policies', async (c) => c.json(await currentPolicy(db, ws(c))));
  router.post('/policies', manage, async (c) => {
    const input = await body(
      c,
      z.object({ version: z.number().int().positive(), policy: securityPolicy }).strict(),
    );
    return c.json(
      await write(c, async (tx) => {
        const current = await currentPolicy(tx, ws(c));
        if (current.version !== input.version) return reject('Policy changed. Refresh and review again.');
        if (!current.createdAt)
          await tx.insert(policies).values({ workspaceId: ws(c), version: 1, policy: current.policy });
        const version = current.version + 1;
        await tx
          .insert(policies)
          .values({ workspaceId: ws(c), version, policy: input.policy, actor: actor(c) });
        await audit(tx, c, 'policy_updated', String(version));
        return { version };
      }),
    );
  });
  router.get('/controls', async (c) => {
    const { accountId, runId, size, page } = parse(query.extend({ runId: z.string().uuid() }), c.req.query());
    const scope = and(
      eq(controls.workspaceId, ws(c)),
      eq(controls.accountId, accountId),
      eq(controls.runId, runId),
    );
    const outcomes = await db
      .select({
        state: sql<ControlState>`${controls.check}->>'state'`,
        severity: sql<Severity>`${controls.check}->>'severity'`,
      })
      .from(controls)
      .where(scope)
      .limit(2000);
    const items = await db
      .select({
        check: controls.check,
        resourceId: controls.resourceId,
        name: resources.name,
        kind: controls.kind,
        evaluatedAt: controls.evaluatedAt,
        fingerprint: controls.fingerprint,
      })
      .from(controls)
      .leftJoin(
        resources,
        and(
          eq(resources.workspaceId, controls.workspaceId),
          eq(resources.cloudAccountId, controls.accountId),
          eq(resources.id, controls.resourceId),
        ),
      )
      .where(scope)
      .orderBy(asc(controls.ruleId), asc(controls.fingerprint))
      .limit(size)
      .offset((page - 1) * size);
    return c.json({
      framework,
      // A historical run can describe its own coverage, never the current posture.
      summary: posture(outcomes, false),
      items: items.map((i) => ({ ...i, check: publicCheck(i.check), name: safeName(i.name) })),
      manualReview: ['Ownership and access review', 'Backup restoration evidence'],
    });
  });
  router.get('/findings', async (c) => {
    const f = parse(securityFilter, c.req.query());
    const items = await db
      .select({
        finding: findings,
        resource: resources.name,
        account: accounts.displayName,
        provider: accounts.providerId,
      })
      .from(findings)
      .innerJoin(
        accounts,
        and(eq(accounts.workspaceId, findings.workspaceId), eq(accounts.id, findings.accountId)),
      )
      .leftJoin(
        resources,
        and(
          eq(resources.workspaceId, findings.workspaceId),
          eq(resources.cloudAccountId, findings.accountId),
          eq(resources.id, findings.resourceId),
        ),
      )
      .where(
        and(
          eq(findings.workspaceId, ws(c)),
          f.accountId ? eq(findings.accountId, f.accountId) : undefined,
          f.provider ? eq(accounts.providerId, f.provider) : undefined,
          f.kind ? eq(findings.kind, f.kind) : undefined,
          f.status ? eq(findings.status, f.status) : undefined,
          f.severity ? eq(findings.severity, f.severity) : undefined,
        ),
      )
      .orderBy(desc(findings.lastDetected), asc(findings.id))
      .limit(f.size)
      .offset((f.page - 1) * f.size);
    return c.json({
      items: items.map((x) => ({
        ...x.finding,
        check: publicCheck(x.finding.check),
        provider: x.provider,
        account: safeName(x.account),
        resource: safeName(x.resource),
        simulated: x.finding.check.simulated,
      })),
    });
  });
  router.get('/findings/:id', async (c) => {
    const f = await finding(db, c);
    const history = await db
      .select()
      .from(events)
      .where(
        and(eq(events.workspaceId, ws(c)), eq(events.accountId, f.accountId), eq(events.findingId, f.id)),
      )
      .orderBy(desc(events.createdAt))
      .limit(100);
    return c.json({ finding: { ...f, check: publicCheck(f.check) }, history, simulated: f.check.simulated });
  });
  router.get('/findings/:id/remediation', async (c) => {
    const f = await finding(db, c);
    const a = await account(c, f.accountId);
    const [resource] = f.resourceId
      ? await db
          .select({
            id: resources.id,
            kind: resources.kind,
            status: resources.status,
            providerId: resources.providerId,
            deleted: resources.deletedAt,
          })
          .from(resources)
          .where(
            and(
              eq(resources.workspaceId, ws(c)),
              eq(resources.cloudAccountId, f.accountId),
              eq(resources.id, f.resourceId),
            ),
          )
      : [];
    const definition = deps.registry.get('mock').management?.definitions.find((d) => d.id === 'snapshot');
    const supported = !!(
      a.provider === 'mock' &&
      a.status === 'connected' &&
      resource?.providerId === 'mock' &&
      !resource.deleted &&
      f.status !== 'resolved' &&
      definition?.supports({ ...resource, name: '', externalId: '', region: '', tags: {}, metadata: {} })
    );
    return c.json(remediation(f, supported));
  });
  router.post('/findings/:id/operation', manage, async (c) => {
    const { operationId } = await body(c, z.object({ operationId: z.string().uuid() }).strict());
    await write(c, async (tx) => {
      const f = await finding(tx, c);
      if (f.ruleId !== 'BACKUP' || !f.resourceId || f.status === 'resolved')
        return reject('Manual guidance only', 400);
      const [op] = await tx
        .select({ id: ops.id })
        .from(ops)
        .where(
          and(
            eq(ops.workspaceId, ws(c)),
            eq(ops.accountId, f.accountId),
            eq(ops.resourceId, f.resourceId),
            eq(ops.provider, 'mock'),
            eq(ops.action, 'snapshot'),
            eq(ops.id, operationId),
            eq(ops.status, 'succeeded'),
          ),
        );
      if (!op) return reject('Verified operation unavailable', 404);
      await tx
        .update(findings)
        .set({ operationId })
        .where(securityFinding(ws(c), f.id));
      await audit(tx, c, 'operation_linked', f.id);
    });
    return c.json({ ok: true });
  });
  async function transition(c: Ctx, ack: boolean) {
    const input = ack ? null : await body(c, findingReview);
    if (ack) await body(c, empty);
    if (input?.status === 'false_positive' && !hasPermission(c.get('workspace').role, 'security:manage'))
      return reject('Admin review required', 403);
    await write(c, async (tx) => {
      const f = await finding(tx, c);
      if (f.status === 'resolved' || f.status === 'accepted' || (ack && f.status !== 'open'))
        return reject('Review is unavailable in this state');
      const status = input?.status ?? 'acknowledged';
      await tx
        .update(findings)
        .set({ status })
        .where(securityFinding(ws(c), f.id));
      await securityEvent(tx, {
        workspaceId: ws(c),
        accountId: f.accountId,
        findingId: f.id,
        actor: actor(c),
        event: status,
        reason: input?.reason,
      });
    });
    return c.json({ ok: true });
  }
  router.post('/findings/:id/acknowledge', review, (c) => transition(c, true));
  router.post('/findings/:id/review', review, (c) => transition(c, false));
  router.get('/exceptions', async (c) => {
    const { accountId, page, size } = parse(query, c.req.query());
    await account(c, accountId);
    const items = await db
      .select()
      .from(exceptions)
      .where(and(eq(exceptions.workspaceId, ws(c)), eq(exceptions.accountId, accountId)))
      .orderBy(desc(exceptions.createdAt))
      .limit(size)
      .offset((page - 1) * size);
    return c.json({ items });
  });
  router.post('/exceptions', review, async (c) => {
    const input = await body(c, exceptionRequest);
    return c.json(
      await write(c, async (tx) => {
        const f = await finding(tx, c, input.findingId);
        if (['resolved', 'accepted', 'false_positive'].includes(f.status))
          return reject('Finding is not eligible');
        const x = {
          id: randomUUID(),
          workspaceId: ws(c),
          accountId: f.accountId,
          findingId: f.id,
          episode: f.episode,
          requester: actor(c),
          reason: input.reason,
          expiresAt: new Date(Date.now() + input.days * 86400000),
        };
        const rows = await tx.insert(exceptions).values(x).onConflictDoNothing().returning();
        if (!rows.length) return reject('Exception already requested');
        await tx
          .update(findings)
          .set({ status: 'review' })
          .where(securityFinding(ws(c), f.id));
        await securityEvent(tx, {
          workspaceId: ws(c),
          accountId: f.accountId,
          findingId: f.id,
          actor: actor(c),
          event: 'exception_requested',
          reason: x.reason,
        });
        return { id: x.id };
      }),
      201,
    );
  });
  router.post('/exceptions/:id/decision', manage, async (c) => {
    const { approve } = await body(c, z.object({ approve: z.boolean() }).strict());
    await write(c, async (tx) => {
      const where = and(eq(exceptions.workspaceId, ws(c)), eq(exceptions.id, id(c)));
      const [x] = await tx.select().from(exceptions).where(where);
      if (!x) return reject('Exception unavailable', 404);
      if (x.requester === actor(c)) return reject('Independent approval required', 403);
      const f = await finding(tx, c, x.findingId);
      if (
        x.status !== 'pending' ||
        x.expiresAt <= new Date() ||
        f.episode !== x.episode ||
        f.status !== 'review'
      )
        return reject('Exception no longer eligible');
      await tx
        .update(exceptions)
        .set({ approver: actor(c), status: approve ? 'approved' : 'rejected' })
        .where(where);
      await tx
        .update(findings)
        .set({ status: approve ? 'accepted' : 'review' })
        .where(securityFinding(ws(c), f.id));
      await securityEvent(tx, {
        workspaceId: ws(c),
        accountId: f.accountId,
        findingId: f.id,
        actor: actor(c),
        event: approve ? 'accepted' : 'rejected',
        reason: x.reason,
      });
    });
    return c.json({ ok: true });
  });
  router.post('/notifications/:id/read', review, async (c) => {
    await body(c, empty);
    await write(c, async (tx) => {
      if (!(await acknowledgeInApp(tx, ws(c), id(c), 'security')))
        return reject('Notification unavailable', 404);
      await audit(tx, c, 'notification_read', id(c));
    });
    return c.json({ ok: true });
  });
  return router;
}
