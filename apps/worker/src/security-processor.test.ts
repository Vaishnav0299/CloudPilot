import { randomUUID } from 'node:crypto';
import { beforeAll, afterAll, describe, it, expect, vi } from 'vitest';
import { createTestDatabase } from '@cloudpilot/db/testing';
import {
  eq,
  securityRuns as runs,
  securityFindings as findings,
  securitySources as sources,
  securityEvents as events,
  securityExceptions as exceptions,
  securityControls as controls,
  workspaces,
  cloudAccounts,
  cloudResources,
  managementTransaction,
  expireSecurity,
  requestSecurity,
  type Database,
} from '@cloudpilot/db';
import { MockCloudProvider } from '@cloudpilot/providers-mock';
import { ProviderRegistry } from '@cloudpilot/provider-core';
import { cloudflareFixtureAdapter, CloudflareProviderAdapter } from '@cloudpilot/providers-cloudflare';
import { cloudflareFixtureOrigin } from '@cloudpilot/shared';
import type { AssessmentJob, SecurityScenario } from '@cloudpilot/shared';
import { assessSecurity, scanSecurity } from './security-processor.js';

const mock = new MockCloudProvider(),
  adapter = mock.security;
describe('security assessment processor', () => {
  let db: Database, close: () => Promise<void>;
  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
  }, 60000);
  afterAll(async () => close());
  async function fixture() {
    const workspaceId = randomUUID(),
      accountId = randomUUID(),
      resourceId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'Test', slug: workspaceId });
    await db.insert(cloudAccounts).values({
      workspaceId,
      id: accountId,
      externalAccountId: 'account',
      providerId: 'mock',
      displayName: 'Sandbox',
      lastSyncStatus: 'succeeded',
      lastSyncedAt: new Date(),
      secretRef: 'never-export-secret',
      capabilities: await mock.detectCapabilities(),
    });
    await db.insert(cloudResources).values({
      workspaceId,
      id: resourceId,
      cloudAccountId: accountId,
      externalId: 'vm',
      providerId: 'mock',
      name: 'VM',
      kind: 'compute_instance',
      region: 'local',
      status: 'active',
    });
    let now = Date.now();
    const enqueue = async (s: SecurityScenario = 'mixed') => ({
      workspaceId,
      accountId,
      runId: await managementTransaction(db, workspaceId, (tx) =>
        requestSecurity(tx, workspaceId, accountId, s, 'manual', new Date((now += 6000))),
      ),
    });
    const run = async (s: SecurityScenario = 'mixed') => {
      const job = await enqueue(s);
      await assessSecurity(db, job, adapter);
      return read(job);
    };
    const issues = () => db.select().from(findings).where(eq(findings.workspaceId, workspaceId));
    const feed = () => db.select().from(events).where(eq(events.workspaceId, workspaceId));
    return { enqueue, run, issues, feed, workspaceId, accountId, resourceId };
  }
  const read = async (job: AssessmentJob) => (await db.select().from(runs).where(eq(runs.id, job.runId)))[0]!;
  it('dispatches bound zone fixtures and preserves previous evidence through denial, uncertainty and rotation', async () => {
    const a = await fixture(),
      { workspaceId, accountId, resourceId } = a;
    const externalAccountId = 'a'.repeat(32),
      zone = 'b'.repeat(32);
    await db
      .update(cloudAccounts)
      .set({ providerId: 'cloudflare', externalAccountId })
      .where(eq(cloudAccounts.id, accountId));
    await db
      .update(cloudResources)
      .set({
        providerId: 'cloudflare',
        kind: 'dns_zone',
        externalId: 'cf:' + externalAccountId + ':zone:' + zone,
      })
      .where(eq(cloudResources.id, resourceId));
    let now = Date.now(),
      mode = 'weak',
      requests = 0;
    const enqueue = async () => ({
      workspaceId,
      accountId,
      runId: await managementTransaction(db, workspaceId, (tx) =>
        requestSecurity(
          tx,
          workspaceId,
          accountId,
          'mixed',
          'manual',
          new Date((now += 6000)),
          cloudflareFixtureOrigin,
        ),
      ),
    });
    const registry = new ProviderRegistry();
    const fixtureSecurity = cloudflareFixtureAdapter(
      {
        workspaceId,
        accountId,
        externalAccountId,
        credentialVersion: 1,
        tokenType: 'account',
        zones: [zone],
      },
      async (url) => {
        requests++;
        const id = new URL(url).pathname.split('/').at(-1)!;
        const ok = (result: unknown, result_info?: unknown) =>
          Response.json({ success: true, result, result_info });
        if (id === 'verify') return ok({ id: 'test', status: 'active' });
        if (id === externalAccountId) return ok({ id, name: 'Synthetic' });
        if (id === 'zones')
          return ok(
            [{ id: zone, status: 'active', name: 'example.test', account: { id: externalAccountId } }],
            { page: 1, total_pages: 1, total_count: 1 },
          );
        if (mode === 'deny')
          return Response.json(
            { success: false, errors: [{ code: 1, message: 'private-data' }] },
            { status: 403 },
          );
        if (id === 'dnssec') {
          if (mode === 'rotate')
            await db
              .update(cloudAccounts)
              .set({ credentialVersion: 2 })
              .where(eq(cloudAccounts.id, accountId));
          return ok({ status: mode === 'pending' ? 'pending' : 'active' });
        }
        const fields: Record<string, unknown> = {
          min_tls_version: '1.3',
          ssl: mode === 'missing' ? null : 'strict',
          always_use_https: mode === 'weak' ? 'off' : 'on',
          security_header: { strict_transport_security: { enabled: true, max_age: 100 } },
        };
        return ok({ id, value: fields[id] });
      },
    );
    registry.register(new CloudflareProviderAdapter({ fixtureSecurity }));
    const run = async (next: string) => {
      mode = next;
      const job = await enqueue();
      await assessSecurity(db, job, registry);
      return read(job);
    };
    const job = await enqueue();
    expect(Object.keys(job).sort()).toEqual(['accountId', 'runId', 'workspaceId']);
    const other = await fixture();
    await assessSecurity(db, { ...job, workspaceId: other.workspaceId }, registry);
    expect(await other.issues()).toHaveLength(0);
    expect(requests).toBe(0);
    await assessSecurity(db, job, registry);
    expect(await read(job)).toMatchObject({
      state: 'succeeded',
      provenance: { origin: cloudflareFixtureOrigin },
    });
    const before = await a.issues();
    expect(before).toHaveLength(1);
    expect(before[0]).toMatchObject({
      ruleId: 'CF-HTTPS',
      status: 'open',
      episode: 1,
      check: { simulated: true, provenance: { origin: cloudflareFixtureOrigin } },
    });
    expect((await run('deny')).reason).toBe('permission_denied');
    expect((await run('missing')).state).toBe('partial');
    expect((await run('pending')).state).toBe('partial');
    expect(await a.issues()).toEqual(before);
    await run('good');
    expect((await a.issues())[0]?.status).toBe('resolved');
    await run('weak');
    expect(await a.issues()).toMatchObject([
      { id: before[0]!.id, status: 'open', episode: 2, fingerprint: before[0]!.fingerprint },
    ]);
    const saved = await a.issues();
    const rotated = await run('rotate');
    expect(rotated.reason).toBe('scope_changed');
    expect(await db.select().from(controls).where(eq(controls.runId, rotated.id))).toHaveLength(0);
    expect(await a.issues()).toEqual(saved);
    expect(JSON.stringify([await a.feed(), saved, rotated])).not.toMatch(
      /never-export-secret|synthetic-cloudpilot|private-data/,
    );
  }, 15000);
  it('deduplicates queued requests and redeliveries; scopes jobs by workspace and account', async () => {
    const a = await fixture(),
      b = await fixture(),
      job = await a.enqueue();
    expect(await a.enqueue()).toEqual(job);
    const assess = vi.fn(adapter.assess);
    await assessSecurity(db, { ...job, workspaceId: b.workspaceId }, { ...adapter, assess });
    await assessSecurity(db, { ...job, accountId: b.accountId }, { ...adapter, assess });
    expect(assess).not.toHaveBeenCalled();
    await assessSecurity(db, job, { ...adapter, assess });
    await assessSecurity(db, job, { ...adapter, assess });
    expect(assess).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(assess.mock.calls)).not.toContain('never-export-secret');
    expect(await b.issues()).toHaveLength(0);
    expect(await read(job)).toMatchObject({ state: 'succeeded', attempts: 1 });
  });
  it('preserves open findings through missing, partial, denied and failed runs', async () => {
    const a = await fixture();
    await a.run();
    const before = await a.issues();
    expect(before.length).toBeGreaterThan(0);
    expect((await a.run('missing')).state).toBe('succeeded');
    const job = await a.enqueue('partial');
    await assessSecurity(db, job, {
      ...adapter,
      assess: async (q, s) => {
        const report = await adapter.assess(q, s);
        report.assets[1]!.discovery = 'partial';
        return report;
      },
    });
    expect((await read(job)).state).toBe('partial');
    for (const scenario of ['failure', 'denied'] as const)
      expect((await a.run(scenario)).state).toBe('failed');
    const preserved = await a.issues();
    expect(preserved.filter((f) => f.status === 'open')).toHaveLength(before.length);
    for (const f of preserved)
      expect(f.evaluatedAt).toEqual(before.find((original) => original.id === f.id)?.evaluatedAt);
    expect((await a.feed()).filter((e) => e.event === 'assessment_failed')).toHaveLength(2);
  });
  it('resolves only after verified passes and reopens one episode per recurrence', async () => {
    const a = await fixture();
    await a.run();
    const before = await a.issues(),
      notifications = await a.feed();
    expect(notifications.some((e) => e.notify && e.event === 'credential_expiration')).toBe(true);
    await a.run();
    expect(await a.feed()).toHaveLength(notifications.length);
    expect(await a.issues()).toHaveLength(before.length);
    await a.run('compliant');
    expect((await a.issues()).every((f) => f.status === 'resolved')).toBe(true);
    await a.run();
    await a.run();
    expect((await a.issues()).every((f) => f.episode === 2 && f.status === 'open')).toBe(true);
    expect((await a.feed()).filter((e) => e.event === 'recurred' && e.notify)).toHaveLength(before.length);
  });
  it('expires accepted risk into review once and retains original evidence', async () => {
    const a = await fixture();
    await a.run();
    const f = (await a.issues())[0]!;
    await db.update(findings).set({ status: 'accepted' }).where(eq(findings.id, f.id));
    await db.insert(exceptions).values({
      id: randomUUID(),
      workspaceId: a.workspaceId,
      accountId: a.accountId,
      findingId: f.id,
      episode: 1,
      reason: 'temporary_migration',
      requester: 'one',
      approver: 'two',
      expiresAt: new Date(0),
      status: 'approved',
    });
    await expireSecurity(db);
    await expireSecurity(db);
    expect((await a.issues()).find((x) => x.id === f.id)).toMatchObject({ status: 'review', check: f.check });
    expect((await a.feed()).filter((e) => e.event === 'exception_expired')).toHaveLength(1);
  });
  it('blocks missing and partial inventory syncs before calling the adapter', async () => {
    const a = await fixture();
    const assess = vi.fn(adapter.assess);
    for (const change of [
      { lastSyncedAt: null },
      { lastSyncedAt: new Date(), lastErrorCode: 'PARTIAL_SYNC' },
      { lastSyncStatus: 'failed' as const, lastErrorCode: null },
    ]) {
      await db.update(cloudAccounts).set(change).where(eq(cloudAccounts.id, a.accountId));
      const job = await a.enqueue('compliant');
      await assessSecurity(db, job, { ...adapter, assess });
      expect(await read(job)).toMatchObject({ state: 'failed', reason: 'scope_unavailable' });
    }
    expect(assess).not.toHaveBeenCalled();
    expect(await a.issues()).toHaveLength(0);
  });
  it('keeps findings when the inventory becomes partial before publication', async () => {
    const a = await fixture();
    await a.run();
    const before = await a.issues();
    const job = await a.enqueue('compliant');
    await assessSecurity(db, job, {
      ...adapter,
      assess: async (q, signal) => {
        await db
          .update(cloudAccounts)
          .set({ lastErrorCode: 'PARTIAL_SYNC' })
          .where(eq(cloudAccounts.id, a.accountId));
        return adapter.assess(q, signal);
      },
    });
    expect(await read(job)).toMatchObject({ state: 'failed', reason: 'scope_changed' });
    expect(await a.issues()).toEqual(before);
    expect(await db.select().from(controls).where(eq(controls.runId, job.runId))).toHaveLength(0);
  });
  it('rejects unknown response fields without storing raw error details', async () => {
    const a = await fixture(),
      job = await a.enqueue();
    const assess = vi.fn(async (...args: Parameters<typeof adapter.assess>) => ({
      ...(await adapter.assess(...args)),
      secret: 'sensitive-response',
    }));
    await assessSecurity(db, job, { ...adapter, assess });
    expect(assess).toHaveBeenCalledTimes(3);
    expect((await read(job)).state).toBe('failed');
    expect(JSON.stringify([await read(job), await a.feed()])).not.toContain('sensitive-response');
    expect(await db.select().from(controls).where(eq(controls.runId, job.runId))).toHaveLength(0);
  });
  it('fences a stale claim and rejects a credential rotation during assessment', async () => {
    const a = await fixture(),
      job = await a.enqueue();
    await assessSecurity(db, job, {
      ...adapter,
      assess: async (q, s) => {
        await db.update(cloudAccounts).set({ credentialVersion: 2 }).where(eq(cloudAccounts.id, a.accountId));
        return adapter.assess(q, s);
      },
    });
    expect((await read(job)).reason).toBe('scope_changed');
    const next = await a.enqueue();
    await assessSecurity(db, next, {
      ...adapter,
      assess: async (q, s) => {
        await db
          .update(runs)
          .set({ claim: 'replaced', heartbeat: new Date(0) })
          .where(eq(runs.id, next.runId));
        return adapter.assess(q, s);
      },
    });
    expect(await a.issues()).toHaveLength(0);
    const queue: AssessmentJob[] = [];
    await scanSecurity(db, async (payload) => {
      queue.push(payload);
    });
    expect(queue).toContainEqual(next);
    await assessSecurity(db, next, adapter);
    expect(await read(next)).toMatchObject({ state: 'succeeded', attempts: 2 });
  });
  it('keeps a scheduled fixture and deadline independent from manual requests', async () => {
    const a = await fixture();
    const nextAt = new Date(Date.now() + 3600000);
    await db.insert(sources).values({
      workspaceId: a.workspaceId,
      accountId: a.accountId,
      hours: 1,
      scenario: 'denied',
      nextAt,
    });
    await a.run('compliant');
    const source = async () =>
      (await db.select().from(sources).where(eq(sources.accountId, a.accountId)))[0]!;
    expect(await source()).toMatchObject({ nextAt, scenario: 'denied' });
    const due = new Date(+nextAt + 1);
    const jobs: AssessmentJob[] = [];
    await scanSecurity(
      db,
      async (job) => {
        if (job.workspaceId === a.workspaceId) jobs.push(job);
      },
      due,
    );
    expect(jobs).toHaveLength(1);
    expect(await read(jobs[0]!)).toMatchObject({ trigger: 'scheduled', scenario: 'denied' });
    expect((await source()).nextAt).toEqual(new Date(+due + 3600000));
    await assessSecurity(db, jobs[0]!, adapter);
    await db.update(sources).set({ hours: 0, nextAt: null }).where(eq(sources.accountId, a.accountId));
  });
  it('limits timeouts and expired claims, then schedules one ID-only job', async () => {
    const a = await fixture(),
      job = await a.enqueue();
    await assessSecurity(db, job, { ...adapter, assess: () => new Promise(() => {}) }, 4);
    expect((await read(job)).state).toBe('failed');
    const next = await a.enqueue();
    await db
      .update(runs)
      .set({ state: 'running', claim: 'lost', heartbeat: new Date(0), attempts: 3 })
      .where(eq(runs.id, next.runId));
    await scanSecurity(db, async () => {});
    expect((await read(next)).reason).toBe('interrupted');
    await db
      .update(sources)
      .set({ hours: 1, nextAt: new Date(0), lastRequest: null })
      .where(eq(sources.accountId, a.accountId));
    const jobs: AssessmentJob[] = [];
    await scanSecurity(db, async (payload) => {
      jobs.push(payload);
    });
    expect(jobs).toEqual([{ workspaceId: a.workspaceId, accountId: a.accountId, runId: expect.any(String) }]);
    expect((await read(jobs[0]!)).trigger).toBe('scheduled');
  });
});
