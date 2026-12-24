import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PostgresEncryptedStateBackend,
  auditLogs,
  cloudAccounts,
  eq,
  iacApprovals,
  iacPlanRuns,
  iacPolicyEvaluations,
  iacStateVersions,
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
  const secretStore = new InMemorySecretStore();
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
      secretStore,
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

  it('refuses to disconnect an account that has saved state, and keeps its credentials', async () => {
    const created = await req('workspaces', 'POST', { name: 'Retention', slug: `ret-${randomUUID().slice(0, 6)}` });
    const own = ((await created.json()) as { id: string }).id;
    const connect = async () => {
      const res = await req(`workspaces/${own}/cloud-accounts`, 'POST', {
        providerId: 'mock',
        displayName: 'Retention',
        credentials: { environment: 'sandbox', scenario: 'healthy', apiToken: `iac-${randomUUID()}` },
      });
      expect(res.status).toBe(201);
      const [row] = await db.select().from(cloudAccounts).where(eq(cloudAccounts.displayName, 'Retention'));
      await db.update(cloudAccounts).set({ status: 'connected' }).where(eq(cloudAccounts.id, row!.id));
      const stackRes = await req(`workspaces/${own}/iac/stacks`, 'POST', {
        accountId: row!.id,
        name: `retention-${row!.id.slice(0, 6)}`,
        engine: 'opentofu',
        engineVersion: '1.8.4',
        workingDir: 'stacks/a',
      });
      expect(stackRes.status).toBe(201);
      return { id: row!.id, stackId: ((await stackRes.json()) as { stack: { id: string } }).stack.id };
    };
    const disconnect = (id: string) => req(`workspaces/${own}/cloud-accounts/${id}`, 'DELETE');

    // A stack without saved state does not block it.
    expect((await disconnect((await connect()).id)).status).toBe(200);

    const account = await connect();
    const store = new PostgresEncryptedStateBackend(db, 'k1', { k1: randomBytes(32) });
    const scope = { workspaceId: own, accountId: account.id, stackId: account.stackId };
    await store.putVersion(scope, { plaintextState: '{}', lineage: 'l', serial: 1 });
    const res = await disconnect(account.id);
    expect(res.status).toBe(409);
    expect(await res.text()).toContain('IaC state history');
    expect(await store.listVersions(scope)).toHaveLength(1);
    const [kept] = await db.select().from(cloudAccounts).where(eq(cloudAccounts.id, account.id));
    expect(await secretStore.getSecret(kept!.secretRef)).toBeTruthy();
  });

  async function seedEvaluation(runId: string, stackId: string, passed: boolean) {
    await db.insert(iacPolicyEvaluations).values({
      id: randomUUID(),
      workspaceId: ws,
      accountId,
      stackId,
      runId,
      engine: 'builtin-rego-compat',
      passed,
      blockingCount: passed ? 0 : 1,
      warningCount: 0,
      skippedRules: [],
      violations: passed ? [] : [{ ruleId: 'IAC-POL-001', blocking: true, reason: 'delete detected' }],
    });
  }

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
    await seedEvaluation(runId, stackId, true);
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

    // State versions endpoint must never expose ciphertext, IV, or authTag.
    await db.insert(iacStateVersions).values({
      id: randomUUID(),
      workspaceId: ws,
      accountId,
      stackId,
      runId,
      serial: 1,
      lineage: 'lin-api',
      schemaVersion: 1,
      keyId: 'k1',
      iv: 'secret-iv',
      authTag: 'secret-tag',
      ciphertext: 'secret-ciphertext',
      aadHash: 'a'.repeat(64),
      plaintextSha256: 'b'.repeat(64),
      ciphertextSha256: 'c'.repeat(64),
    });
    const svRes = await req(`workspaces/${ws}/iac/stacks/${stackId}/state-versions`, 'GET', undefined, viewerCookie);
    expect(svRes.status).toBe(200);
    const svBody = JSON.stringify(await svRes.json());
    expect(svBody).not.toContain('secret-ciphertext');
    expect(svBody).not.toContain('secret-iv');
    expect(svBody).not.toContain('secret-tag');

    // Cross-workspace drift read returns 404.
    expect((await req(`workspaces/${otherWs}/iac/stacks/${stackId}/drift`, 'GET')).status).toBe(404);

    // Blocking policy evaluation prevents approval.
    const blockedPlanRes = await req(
      `workspaces/${ws}/iac/stacks/${stackId}/plans`,
      'POST',
      { mode: 'plan' },
      operatorCookie,
    );
    const blockedRunId = ((await blockedPlanRes.json()) as { run: { id: string } }).run.id;
    const blockedDigest = 'd'.repeat(64);
    await db
      .update(iacPlanRuns)
      .set({ state: 'succeeded', planDigest: blockedDigest })
      .where(eq(iacPlanRuns.id, blockedRunId));
    await seedEvaluation(blockedRunId, stackId, false);
    const polRes = await req(`workspaces/${ws}/iac/runs/${blockedRunId}/policy`, 'GET', undefined, viewerCookie);
    expect(polRes.status).toBe(200);
    expect(((await polRes.json()) as { evaluation: { passed: boolean } }).evaluation.passed).toBe(false);
    const blockedApprove = await req(
      `workspaces/${ws}/iac/runs/${blockedRunId}/approvals`,
      'POST',
      { decision: 'approved', planDigest: blockedDigest, reason: 'Attempt override' },
      adminCookie,
    );
    expect(blockedApprove.status).toBe(409);

    // Phase 7.3 overview, health, metadata patch, approvals, drift, policies, audit.
    const ovRes = await req(`workspaces/${ws}/iac/overview`, 'GET', undefined, viewerCookie);
    expect(ovRes.status).toBe(200);
    expect(((await ovRes.json()) as { totalStacks: number; applyEnabled: boolean }).totalStacks).toBe(1);

    const healthRes = await req(`workspaces/${ws}/iac/health`, 'GET', undefined, viewerCookie);
    expect(healthRes.status).toBe(200);
    // No worker has reported a key in this test, so the backend must not look healthy.
    expect(((await healthRes.json()) as { stateBackend: unknown }).stateBackend).toMatchObject({
      status: 'not_configured',
      configured: false,
      available: false,
      operational: false,
    });

    const patchRes = await req(
      `workspaces/${ws}/iac/stacks/${stackId}`,
      'PATCH',
      { description: 'Updated network stack', environment: 'staging' },
      adminCookie,
    );
    expect(patchRes.status).toBe(200);
    expect(((await patchRes.json()) as { stack: { description: string } }).stack.description).toBe(
      'Updated network stack',
    );

    expect((await req(`workspaces/${ws}/iac/drift`, 'GET', undefined, viewerCookie)).status).toBe(200);
    expect((await req(`workspaces/${ws}/iac/policies`, 'GET', undefined, viewerCookie)).status).toBe(200);
    expect((await req(`workspaces/${ws}/iac/approvals`, 'GET', undefined, viewerCookie)).status).toBe(200);
    // Viewer cannot read audit logs; owner can.
    expect((await req(`workspaces/${ws}/iac/audit`, 'GET', undefined, viewerCookie)).status).toBe(403);
    expect((await req(`workspaces/${ws}/iac/audit`, 'GET', undefined, ownerCookie)).status).toBe(200);
  });

  describe('policy gate on plan approvals', () => {
    const digest = 'e'.repeat(64);
    let stackId: string;

    beforeAll(async () => {
      const res = await req(
        `workspaces/${ws}/iac/stacks`,
        'POST',
        {
          accountId,
          name: 'policy-gate',
          engine: 'opentofu',
          engineVersion: '1.8.4',
          workingDir: 'infra/policy-gate',
          environment: 'production',
        },
        adminCookie,
      );
      expect(res.status).toBe(201);
      stackId = ((await res.json()) as { stack: { id: string } }).stack.id;
    });

    async function succeededPlan(evaluation: 'missing' | 'failed' | 'passed'): Promise<string> {
      const res = await req(
        `workspaces/${ws}/iac/stacks/${stackId}/plans`,
        'POST',
        { mode: 'plan' },
        operatorCookie,
      );
      expect(res.status).toBe(202);
      const id = ((await res.json()) as { run: { id: string } }).run.id;
      await db
        .update(iacPlanRuns)
        .set({ state: 'succeeded', planDigest: digest })
        .where(eq(iacPlanRuns.id, id));
      if (evaluation !== 'missing') await seedEvaluation(id, stackId, evaluation === 'passed');
      return id;
    }

    const decide = (id: string, decision: 'approved' | 'rejected') =>
      req(
        `workspaces/${ws}/iac/runs/${id}/approvals`,
        'POST',
        { decision, planDigest: digest, reason: 'Policy gate review' },
        adminCookie,
      );

    const approvalAudits = async (id: string) =>
      (await db.select().from(auditLogs).where(eq(auditLogs.targetId, id))).filter((a) =>
        a.action.startsWith('iac.approval.'),
      );

    const approvalRows = (id: string) =>
      db.select().from(iacApprovals).where(eq(iacApprovals.runId, id));

    async function pendingItem(id: string) {
      const res = await req(`workspaces/${ws}/iac/approvals`, 'GET', undefined, viewerCookie);
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        pending: Array<{ runId: string; policyEvaluated: boolean; policyPassed: boolean }>;
      };
      return body.pending.find((p) => p.runId === id);
    }

    it('returns 409 for a failed evaluation and persists the denial audit record', async () => {
      const id = await succeededPlan('failed');
      expect((await decide(id, 'approved')).status).toBe(409);

      const audits = await approvalAudits(id);
      expect(audits).toHaveLength(1);
      expect(audits[0]).toMatchObject({
        action: 'iac.approval.policy_blocked',
        outcome: 'denied',
        workspaceId: ws,
      });
      expect(await approvalRows(id)).toHaveLength(0);
      expect(await pendingItem(id)).toMatchObject({ policyPassed: false, policyEvaluated: true });
    });

    it('returns 409 for a missing evaluation, never lists it as passed, and still allows rejection', async () => {
      const id = await succeededPlan('missing');
      expect((await decide(id, 'approved')).status).toBe(409);

      const audits = await approvalAudits(id);
      expect(audits).toHaveLength(1);
      expect(audits[0]).toMatchObject({
        action: 'iac.approval.policy_missing',
        outcome: 'denied',
        workspaceId: ws,
      });
      expect(await approvalRows(id)).toHaveLength(0);
      expect(await pendingItem(id)).toMatchObject({ policyPassed: false, policyEvaluated: false });

      expect((await decide(id, 'rejected')).status).toBe(200);
      expect(await approvalRows(id)).toMatchObject([{ decision: 'rejected' }]);
    });

    it('approves a plan whose evaluation passed', async () => {
      const id = await succeededPlan('passed');
      expect(await pendingItem(id)).toMatchObject({ policyPassed: true });

      expect((await decide(id, 'approved')).status).toBe(200);

      expect(await approvalAudits(id)).toMatchObject([
        { action: 'iac.approval.approved', outcome: 'success' },
      ]);
      expect(await approvalRows(id)).toMatchObject([{ decision: 'approved' }]);
    });
  });
});
