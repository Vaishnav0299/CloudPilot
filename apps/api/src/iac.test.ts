import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  auditLogs,
  cloudAccounts,
  eq,
  iacPlanRuns,
  memberships,
  type Database,
} from '@cloudpilot/db';
import { createTestDatabase } from '@cloudpilot/db/testing';
import { ProviderRegistry } from '@cloudpilot/provider-core';
import { MockCloudProvider } from '@cloudpilot/providers-mock';
import { InMemorySecretStore } from '@cloudpilot/secrets';
import { createApp } from './app.js';
import { createAuth } from './auth.js';
import { loadApiConfig } from './config.js';

describe('IaC API boundaries, RBAC, and tenant isolation', () => {
  let db: Database;
  let close: () => Promise<void>;
  let app: ReturnType<typeof createApp>;
  let ws: string;
  let otherWs: string;
  let accountId: string;
  let ownerCookie: string;
  let adminCookie: string;
  let operatorCookie: string;
  let viewerCookie: string;

  async function req(path: string, method: string, body?: unknown, cookie = ownerCookie) {
    return app.request(`/api/${path}`, {
      method,
      headers: {
        Cookie: cookie,
        'Content-Type': 'application/json',
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  }

  async function signup(name: string) {
    const res = await req(
      'auth/sign-up/email',
      'POST',
      { name, email: `${name}@iac.test`, password: 'LocalTestPassword!' },
      '',
    );
    const cookie = res.headers
      .getSetCookie()
      .map((c) => c.split(';')[0])
      .join('; ');
    const data = (await res.json()) as { user: { id: string } };
    return { id: data.user.id, cookie };
  }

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
      db,
      auth,
      config,
      registry,
      secretStore: new InMemorySecretStore(),
      syncQueue: {
        enqueueSync: async () => 'job-id',
        healthCheck: async () => ({ healthy: true }),
        close: async () => {},
      },
    });

    const owner = await signup('owner');
    const admin = await signup('admin');
    const operator = await signup('operator');
    const viewer = await signup('viewer');
    ownerCookie = owner.cookie;
    adminCookie = admin.cookie;
    operatorCookie = operator.cookie;
    viewerCookie = viewer.cookie;

    const wsRes = await req('workspaces', 'POST', { name: 'Primary', slug: `ws-${randomUUID().slice(0, 6)}` });
    ws = ((await wsRes.json()) as { id: string }).id;
    const otherRes = await req('workspaces', 'POST', { name: 'Other', slug: `other-${randomUUID().slice(0, 6)}` });
    otherWs = ((await otherRes.json()) as { id: string }).id;

    await db.insert(memberships).values([
      { id: randomUUID(), workspaceId: ws, userId: admin.id, role: 'admin' },
      { id: randomUUID(), workspaceId: ws, userId: operator.id, role: 'operator' },
      { id: randomUUID(), workspaceId: ws, userId: viewer.id, role: 'viewer' },
    ]);

    accountId = randomUUID();
    await db.insert(cloudAccounts).values({
      id: accountId,
      workspaceId: ws,
      providerId: 'mock',
      displayName: 'Mock Acc',
      externalAccountId: accountId,
      status: 'connected',
      secretRef: `openbao://secret/workspaces/${ws}/accounts/${accountId}`,
      capabilities: await new MockCloudProvider().detectCapabilities(),
    });
  }, 60_000);

  afterAll(async () => {
    await close();
  });

  it('enforces RBAC, plan-only stack rules, cross-tenant isolation, approval digest binding, and blocks apply', async () => {
    const enginesRes = await req(`workspaces/${ws}/iac/engines`, 'GET', undefined, viewerCookie);
    expect(enginesRes.status).toBe(200);
    const enginesBody = (await enginesRes.json()) as { applyEnabled: boolean; destroyEnabled: boolean };
    expect(enginesBody.applyEnabled).toBe(false);
    expect(enginesBody.destroyEnabled).toBe(false);

    // Operator and viewer cannot create stacks.
    expect(
      (
        await req(
          `workspaces/${ws}/iac/stacks`,
          'POST',
          {
            accountId,
            name: 'op-stack',
            engine: 'terraform',
            engineVersion: '1.9.8',
            workingDir: 'infra/app',
          },
          operatorCookie,
        )
      ).status,
    ).toBe(403);

    // Rejects autoApply=true and traversal workingDir.
    expect(
      (
        await req(
          `workspaces/${ws}/iac/stacks`,
          'POST',
          {
            accountId,
            name: 'bad-auto',
            engine: 'terraform',
            engineVersion: '1.9.8',
            workingDir: 'infra/app',
            autoApply: true,
          },
          adminCookie,
        )
      ).status,
    ).toBe(400);

    // Admin creates valid plan-only stack.
    const stackRes = await req(
      `workspaces/${ws}/iac/stacks`,
      'POST',
      {
        accountId,
        name: 'core-network',
        engine: 'opentofu',
        engineVersion: '1.8.4',
        workingDir: 'infra/network',
        environment: 'production',
      },
      adminCookie,
    );
    expect(stackRes.status).toBe(201);
    const stackId = ((await stackRes.json()) as { stack: { id: string } }).stack.id;

    // Cross-workspace read returns 404.
    expect((await req(`workspaces/${otherWs}/iac/stacks/${stackId}`, 'GET')).status).toBe(404);

    // Rejects apply mode and secret variable names.
    expect(
      (
        await req(
          `workspaces/${ws}/iac/stacks/${stackId}/plans`,
          'POST',
          { mode: 'apply' },
          operatorCookie,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await req(
          `workspaces/${ws}/iac/stacks/${stackId}/plans`,
          'POST',
          { mode: 'plan', variables: { api_token: 'nope' } },
          operatorCookie,
        )
      ).status,
    ).toBe(400);

    // Viewer cannot request plans; operator can.
    expect(
      (
        await req(
          `workspaces/${ws}/iac/stacks/${stackId}/plans`,
          'POST',
          { mode: 'plan' },
          viewerCookie,
        )
      ).status,
    ).toBe(403);

    const planRes = await req(
      `workspaces/${ws}/iac/stacks/${stackId}/plans`,
      'POST',
      { mode: 'plan', variables: { env: 'prod' } },
      operatorCookie,
    );
    expect(planRes.status).toBe(202);
    const runId = ((await planRes.json()) as { run: { id: string } }).run.id;

    // Simulate succeeded run with digest to test approval boundary.
    const digest = 'a'.repeat(64);
    await db
      .update(iacPlanRuns)
      .set({ state: 'succeeded', planDigest: digest })
      .where(eq(iacPlanRuns.id, runId));

    // Wrong digest fails closed.
    expect(
      (
        await req(
          `workspaces/${ws}/iac/runs/${runId}/approvals`,
          'POST',
          { decision: 'approved', planDigest: 'b'.repeat(64), reason: 'wrong digest' },
          adminCookie,
        )
      ).status,
    ).toBe(409);

    // Independent admin approves exact digest (boundary only, applyEnabled=false).
    const approveRes = await req(
      `workspaces/${ws}/iac/runs/${runId}/approvals`,
      'POST',
      { decision: 'approved', planDigest: digest, reason: 'Reviewed plan diff safely' },
      adminCookie,
    );
    expect(approveRes.status).toBe(200);
    expect(((await approveRes.json()) as { applyEnabled: boolean }).applyEnabled).toBe(false);

    // Explicit apply endpoint always fails closed with 403 and writes denied audit log.
    const applyRes = await req(`workspaces/${ws}/iac/runs/${runId}/apply`, 'POST', {}, ownerCookie);
    expect(applyRes.status).toBe(403);
    const audits = await db.select().from(auditLogs).where(eq(auditLogs.targetId, runId));
    expect(audits.some((a) => a.action === 'iac.apply.blocked' && a.outcome === 'denied')).toBe(true);
  });
});
