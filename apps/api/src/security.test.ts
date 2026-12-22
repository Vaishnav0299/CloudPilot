import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  securityRuns,
  securityFindings,
  securityEvents,
  securityControls,
  securitySources,
  securityPolicies,
  eq,
  securityRulesTable,
  resourceOperations,
  cloudAccounts,
  cloudResources,
  memberships,
  type Database,
} from '@cloudpilot/db';
import { createTestDatabase } from '@cloudpilot/db/testing';
import { cloudflareFixtureOrigin, defaultSecurityPolicy } from '@cloudpilot/shared';
import { ProviderRegistry, evaluateControl, securityRules } from '@cloudpilot/provider-core';
import { MockCloudProvider } from '@cloudpilot/providers-mock';
import { InMemorySecretStore } from '@cloudpilot/secrets';
import { createApp } from './app.js';
import { createAuth } from './auth.js';
import { loadApiConfig } from './config.js';

describe('security scope', () => {
  let db: Database, close: () => Promise<void>, app: ReturnType<typeof createApp>;
  let ws: string, other: string, owner: string, viewer: string, operator: string;
  const cloudAccountId = randomUUID(),
    resourceId = randomUUID();
  function call(path: string, data?: unknown, cookie = owner, origin?: string) {
    return app.request('/api/' + path, {
      method: data === undefined ? 'GET' : 'POST',
      body: JSON.stringify(data),
      headers: { Cookie: cookie, 'Content-Type': 'application/json', ...(origin ? { Origin: origin } : {}) },
    });
  }
  async function signup(name: string) {
    const response = await call(
      'auth/sign-up/email',
      { name, email: name + '@example.test', password: 'LocalTestPassword!' },
      '',
    );
    const cookie = response.headers
      .getSetCookie()
      .map((c) => c.split(';')[0])
      .join('; ');
    const { user } = (await response.json()) as { user: { id: string } };
    return { cookie, id: user.id };
  }
  const root = (workspace = ws) => 'workspaces/' + workspace + '/security/';
  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
    const config = loadApiConfig({ NODE_ENV: 'test' });
    const registry = new ProviderRegistry();
    registry.register(new MockCloudProvider());
    const auth = createAuth({
      db,
      secret: config.BETTER_AUTH_SECRET,
      baseUrl: config.BETTER_AUTH_URL,
      trustedOrigins: config.webOrigins,
    });
    app = createApp({
      config,
      db,
      auth,
      registry,
      secretStore: new InMemorySecretStore(),
      syncQueue: {
        enqueueSync: async (p) => p.syncRunId,
        healthCheck: async () => ({ healthy: true }),
        close: async () => {},
      },
    });
    owner = (await signup('owner')).cookie;
    const create = async (name: string) =>
      ((await (await call('workspaces', { name, slug: name })).json()) as { id: string }).id;
    ws = await create('security');
    other = await create('other');
    for (const role of ['viewer', 'operator']) {
      const member = await signup(role);
      await db.insert(memberships).values({ workspaceId: ws, id: randomUUID(), userId: member.id, role });
      if (role === 'viewer') viewer = member.cookie;
      else operator = member.cookie;
    }

    await db.insert(cloudAccounts).values({
      id: cloudAccountId,
      workspaceId: ws,
      providerId: 'mock',
      displayName: 'Demo',
      externalAccountId: 'test-private-account',
      secretRef: 'test-private-ref',
      capabilities: await new MockCloudProvider().detectCapabilities(),
    });
    await db.insert(cloudResources).values({
      id: resourceId,
      workspaceId: ws,
      providerId: 'mock',
      cloudAccountId,
      externalId: 'test-private-resource',
      kind: 'compute_instance',
      name: 'Test VM',
      region: 'local',
      status: 'active',
    });
  }, 60000);

  afterAll(async () => close());
  const path = (url: string, workspace = ws) => root(workspace) + url;
  it('requires authentication, tenant membership and role-specific permissions', async () => {
    expect((await call(path('capabilities'), undefined, '')).status).toBe(401);
    expect((await call(path('capabilities'), undefined, viewer)).status).toBe(200);
    expect((await call(path('capabilities', other), undefined, viewer)).status).toBe(403);
    expect((await call(path('assessments'), { accountId: cloudAccountId }, viewer)).status).toBe(403);
    expect((await call(path('policies'), {}, operator)).status).toBe(403);
    expect((await call(path('schedule'), { accountId: cloudAccountId, hours: 24 }, operator)).status).toBe(
      403,
    );
    expect((await call(path('assessments', other), { accountId: cloudAccountId })).status).toBe(404);
    expect(
      (await call(path('assessments'), { accountId: cloudAccountId }, owner, 'https://untrusted.example'))
        .status,
    ).toBe(403);
    expect((await call(path('findings?size=101'))).status).toBe(400);
    expect(
      (await call(path('assessments'), { accountId: cloudAccountId, credentials: 'secret' })).status,
    ).toBe(400);
  });
  it('returns reference metadata only and validates both account keys', async () => {
    const suffix = 'credentials?accountId=' + cloudAccountId;
    const response = await call(path(suffix));
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const body = await response.text();
    expect(body).toContain('unverified');
    expect(body).not.toMatch(/test-private|secretRef|credentialVersion|openbao:/);
    expect((await call(path(suffix, other))).status).toBe(404);
  });
  it('keeps policy revisions immutable and rejects arbitrary policy fields', async () => {
    const input = { version: 1, policy: defaultSecurityPolicy };
    expect(
      (await call(path('policies'), { ...input, policy: { ...input.policy, code: 'ignored' } })).status,
    ).toBe(400);
    expect((await call(path('policies'), input)).status).toBe(200);
    expect((await call(path('policies'), input)).status).toBe(409);
    expect((await call(path('schedule'), { accountId: cloudAccountId, hours: 24 })).status).toBe(200);
  });
  it('requires a second authorized reviewer even for an owner request', async () => {
    const runId = randomUUID(),
      findingId = randomUUID(),
      accountId = cloudAccountId;
    const rule = securityRules.find((r) => r.id === 'MFA')!;
    const check = evaluateControl(
      rule,
      { kind: 'identity', id: 'identity', discovery: 'complete', fields: { mfa: false } },
      defaultSecurityPolicy,
    );
    await db.insert(securitySources).values({ workspaceId: ws, accountId }).onConflictDoNothing();
    await db
      .insert(securityPolicies)
      .values({ workspaceId: ws, policy: defaultSecurityPolicy, version: 1 })
      .onConflictDoNothing();
    await db.insert(securityRuns).values({
      id: runId,
      workspaceId: ws,
      accountId,
      trigger: 'manual',
      state: 'succeeded',
      scenario: 'mixed',
      policyVersion: 1,
      revision: 1,
    });
    await db
      .insert(securityRulesTable)
      .values({ id: rule.id, title: rule.title, version: 1, control: rule.control })
      .onConflictDoNothing();
    await db.insert(securityFindings).values({
      workspaceId: ws,
      accountId,
      runId,
      id: findingId,
      kind: 'identity',
      fingerprint: randomUUID(),
      check,
      ruleId: rule.id,
      ruleVersion: 1,
      severity: 'high',
      lastDetected: new Date(),
      evaluatedAt: new Date(),
    });
    const res = await call(path('exceptions'), { findingId, days: 1, reason: 'temporary_migration' });
    expect(res.status).toBe(201);
    const decision = 'exceptions/' + ((await res.json()) as { id: string }).id + '/decision';
    expect((await call(path(decision), { approve: true })).status).toBe(403);
  });
  it('deduplicates manual runs and enforces review, independent approval and strict operation matching', async () => {
    const payload = { accountId: cloudAccountId };
    const first = await call(path('assessments'), payload, operator);
    expect(first.status).toBe(202);
    const { runId } = (await first.json()) as { runId: string };
    expect(await (await call(path('assessments'), payload, operator)).json()).toEqual({
      runId,
      simulated: true,
    });
    expect((await db.select().from(securityRuns)).filter((x) => x.state === 'queued')).toHaveLength(1);
    const rule = securityRules.find((r) => r.id === 'BACKUP')!;
    const check = evaluateControl(
      rule,
      { kind: 'compute_instance', id: resourceId, discovery: 'complete', fields: { backedUp: false } },
      defaultSecurityPolicy,
    );
    const findingId = randomUUID(),
      notice = randomUUID();
    await db
      .insert(securityRulesTable)
      .values({ id: rule.id, title: rule.title, version: rule.version, control: rule.control })
      .onConflictDoNothing();
    const scope = { workspaceId: ws, accountId: cloudAccountId, runId };
    await db.insert(securityFindings).values({
      ...scope,
      id: findingId,
      resourceId,
      kind: 'compute_instance',
      fingerprint: randomUUID(),
      check,
      ruleId: rule.id,
      ruleVersion: 1,
      severity: 'high',
      lastDetected: new Date(),
      evaluatedAt: new Date(),
    });
    await db
      .insert(securityEvents)
      .values({ ...scope, id: notice, notify: true, findingId, event: 'detected', dedup: randomUUID() });
    const f = 'findings/' + findingId;
    expect((await call(path(f, other))).status).toBe(404);
    expect((await call(path(f + '/acknowledge'), {}, viewer)).status).toBe(403);
    expect((await call(path(f + '/acknowledge'), {}, operator)).status).toBe(200);
    const classify = { status: 'false_positive', reason: 'fixture_mismatch' };
    expect((await call(path(f + '/review'), classify, operator)).status).toBe(403);
    expect((await call(path(f + '/review'), classify)).status).toBe(200);
    expect((await call(path(f + '/review'), { ...classify, status: 'resolved' })).status).toBe(400);
    expect((await call(path(f + '/review'), { status: 'review', reason: 'investigating' })).status).toBe(200);
    const created = await call(
      path('exceptions'),
      { findingId, days: 10, reason: 'temporary_migration' },
      operator,
    );
    expect(created.status).toBe(201);
    const decision = 'exceptions/' + ((await created.json()) as { id: string }).id + '/decision';
    expect((await call(path(decision), { approve: true }, operator)).status).toBe(403);
    expect((await call(path(decision, other), { approve: true })).status).toBe(404);
    expect((await call(path(decision), { approve: true })).status).toBe(200);
    expect((await db.select().from(securityFindings)).find((x) => x.id === findingId)?.status).toBe(
      'accepted',
    );
    expect(await (await call(path(f + '/remediation'))).json()).toMatchObject({
      advisoryOnly: true,
      action: 'snapshot',
    });
    expect((await call(path(f + '/operation'), { operationId: randomUUID() })).status).toBe(404);
    expect(await db.select().from(resourceOperations)).toHaveLength(0);
    expect((await call(path('notifications/' + notice + '/read', other), {})).status).toBe(404);
    expect((await call(path('notifications/' + notice + '/read'), {}, operator)).status).toBe(200);
    expect((await call(path('notifications/' + notice + '/read'), {})).status).toBe(404);
    expect(await (await call(path('findings'))).text()).not.toMatch(/test-private|secretRef|openbao:/);
  });
  it('exposes fixture-only availability without issuing assessments or schedules on a Cloudflare account', async () => {
    const accountId = randomUUID();
    await db.insert(cloudAccounts).values({
      workspaceId: ws,
      id: accountId,
      providerId: 'cloudflare',
      externalAccountId: 'a'.repeat(32),
      displayName: 'Test zone',
      secretRef: 'hidden',
      capabilities: await new MockCloudProvider().detectCapabilities(),
    });
    expect(await (await call(path('capabilities'))).json()).toMatchObject({
      items: expect.arrayContaining([
        expect.objectContaining({
          id: accountId,
          supported: false,
          assessmentSupport: 'fixture_only',
          catalogVersion: 1,
        }),
      ]),
    });
    expect((await call(path('assessments'), { accountId })).status).toBe(400);
    expect((await call(path('schedule'), { accountId, hours: 24 })).status).toBe(400);
    expect(await (await call(path('overview?accountId=' + accountId))).json()).toMatchObject({
      supported: false,
      latest: null,
      summary: { score: null },
    });
    expect(await db.select().from(securityRuns).where(eq(securityRuns.accountId, accountId))).toHaveLength(0);
  });
  it('withholds the current score after scope drift but retains tenant-scoped historical coverage', async () => {
    const accountId = randomUUID();
    const resource = randomUUID();
    const scope = { workspaceId: other, accountId };
    const runId = randomUUID();
    const apiPath = (part: string) => path(part + '?accountId=' + accountId, other);
    const overview = async () => (await call(apiPath('overview'))).json();
    await db.insert(cloudAccounts).values({
      workspaceId: other,
      id: accountId,
      providerId: 'mock',
      displayName: 'History',
      externalAccountId: 'fixture-history',
      secretRef: 'hidden',
      lastSyncStatus: 'succeeded',
      lastSyncedAt: new Date(),
      capabilities: await new MockCloudProvider().detectCapabilities(),
    });
    await db.insert(cloudResources).values({
      workspaceId: other,
      cloudAccountId: accountId,
      providerId: 'mock',
      id: resource,
      externalId: 'vm-history',
      kind: 'compute_instance',
      name: 'History VM',
      region: 'local',
      status: 'active',
    });
    await db.insert(securitySources).values(scope);
    await db
      .insert(securityPolicies)
      .values({ workspaceId: other, version: 1, policy: defaultSecurityPolicy });
    await db.insert(securityRuns).values({
      ...scope,
      id: runId,
      trigger: 'manual',
      state: 'succeeded',
      scenario: 'compliant',
      policyVersion: 1,
      revision: 1,
      finishedAt: new Date(),
    });
    await db
      .insert(securityRulesTable)
      .values(securityRules.map(({ id, title, control, version }) => ({ id, title, control, version })))
      .onConflictDoNothing();
    const assets = [
      { id: resource, kind: 'compute_instance' as const, externalId: 'vm-history' },
      { id: 'identity', kind: 'identity' as const, externalId: 'identity' },
    ];
    const report = await new MockCloudProvider().security.assess(
      {
        ...scope,
        assets,
        scenario: 'compliant',
      },
      new AbortController().signal,
    );
    const rows = report.assets.flatMap((asset) =>
      securityRules
        .filter((rule) => rule.kinds.includes(asset.kind))
        .map((rule) => ({
          ...scope,
          runId,
          resourceId: asset.kind === 'identity' ? null : asset.id,
          kind: asset.kind,
          ruleId: rule.id,
          ruleVersion: rule.version,
          fingerprint: randomUUID(),
          evaluatedAt: new Date(),
          check: evaluateControl(rule, asset, defaultSecurityPolicy),
        })),
    );
    await db.insert(securityControls).values(rows);
    expect(await overview()).toMatchObject({ stale: false, summary: { score: 100 } });
    const first = rows[0]!;
    await db
      .update(securityControls)
      .set({
        check: {
          ...first.check,
          provenance: { origin: cloudflareFixtureOrigin, scopeId: '0'.repeat(64), credentialVersion: 1 },
        },
      })
      .where(eq(securityControls.fingerprint, first.fingerprint));
    expect(await overview()).toMatchObject({ stale: true, summary: { score: null } });
    await db
      .update(securityControls)
      .set({ check: first.check })
      .where(eq(securityControls.fingerprint, first.fingerprint));
    expect(await overview()).toMatchObject({ stale: false, summary: { score: 100 } });
    await db
      .update(cloudAccounts)
      .set({ lastErrorCode: 'PARTIAL_SYNC' })
      .where(eq(cloudAccounts.id, accountId));
    expect(await overview()).toMatchObject({ stale: true, summary: { score: null } });
    await db.update(cloudAccounts).set({ lastErrorCode: null }).where(eq(cloudAccounts.id, accountId));
    await db.update(cloudResources).set({ kind: 'database' }).where(eq(cloudResources.id, resource));
    expect(await overview()).toMatchObject({ stale: true, summary: { score: null } });
    const query = 'controls?accountId=' + accountId + '&runId=' + runId + '&size=1';
    const history = await (await call(path(query, other))).json();
    expect(history).toMatchObject({ summary: { coverage: 100, evaluated: rows.length, score: null } });
    expect((history as { items: unknown[] }).items).toHaveLength(1);
    expect(await (await call(path(query))).json()).toMatchObject({
      items: [],
      summary: { applicable: 0, coverage: null },
    });
    expect(await (await call(path(query.replace(accountId, cloudAccountId), other))).json()).toMatchObject({
      items: [],
      summary: { applicable: 0 },
    });
  });
});
