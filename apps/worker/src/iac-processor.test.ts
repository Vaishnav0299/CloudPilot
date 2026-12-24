import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  and,
  auditLogs,
  cancelIacPlan,
  cloudAccounts,
  createIacStack,
  eq,
  iacExecutionLogs,
  iacDriftReports,
  iacPlanRuns,
  iacPolicyEvaluations,
  iacStateMetadata,
  PostgresEncryptedStateBackend,
  managementTransaction,
  requestIacPlan,
  workspaces,
  user,
  type Database,
} from '@cloudpilot/db';
import { createTestDatabase } from '@cloudpilot/db/testing';
import { IacExecutorRegistry } from '@cloudpilot/provider-core';
import { MockCloudProvider, MockIacExecutor } from '@cloudpilot/providers-mock';
import { iacPlanJobSchema, type IacPlanJobPayload } from '@cloudpilot/shared';
import { executeIacPlan, scanIacPlans } from './iac-processor.js';

describe('IaC plan-only worker processor', () => {
  let db: Database;
  let close: () => Promise<void>;
  let stateStore: PostgresEncryptedStateBackend;
  const mockCloud = new MockCloudProvider();
  const registry = new IacExecutorRegistry();
  registry.register(new MockIacExecutor('terraform'));
  registry.register(new MockIacExecutor('opentofu'));

  const testUserId = 'iac-test-user';
  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
    stateStore = new PostgresEncryptedStateBackend(db, 'k1', { k1: randomBytes(32) });
    await db
      .insert(user)
      .values({ id: testUserId, name: 'IaC Tester', email: 'iac-tester@example.test' });
  }, 60_000);

  afterAll(async () => {
    await close();
  });

  async function seed(engine: 'terraform' | 'opentofu' = 'terraform') {
    const workspaceId = randomUUID();
    const accountId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'IaC WS', slug: workspaceId });
    await db.insert(cloudAccounts).values({
      id: accountId,
      workspaceId,
      providerId: 'mock',
      displayName: 'Mock',
      externalAccountId: accountId,
      status: 'connected',
      secretRef: `openbao://secret/workspaces/${workspaceId}/accounts/${accountId}`,
      capabilities: await mockCloud.detectCapabilities(),
    });
    const stack = await managementTransaction(db, workspaceId, (tx) =>
      createIacStack(
        tx,
        workspaceId,
        {
          accountId,
          name: `stack-${engine}-${accountId.slice(0, 6)}`,
          engine,
          engineVersion: engine === 'terraform' ? '1.9.8' : '1.8.4',
          workingDir: 'stacks/core',
          environment: 'staging',
          stateBackend: 'pg_encrypted',
          autoApply: false,
          allowDestroy: false,
        },
        testUserId,
        'admin',
      ),
    );
    return { workspaceId, accountId, stack };
  }

  function makeJob(run: {
    id: string;
    workspaceId: string;
    accountId: string;
    stackId: string;
    credentialVersion: number;
    engine: 'terraform' | 'opentofu';
    correlationId: string;
  }): IacPlanJobPayload {
    return iacPlanJobSchema.parse({
      runId: run.id,
      workspaceId: run.workspaceId,
      accountId: run.accountId,
      stackId: run.stackId,
      credentialVersion: run.credentialVersion,
      engine: run.engine,
      mode: 'plan',
      correlationId: run.correlationId,
    });
  }

  it('executes terraform and opentofu plan-only runs, updates state metadata, and releases locks', async () => {
    for (const engine of ['terraform', 'opentofu'] as const) {
      const { workspaceId, stack } = await seed(engine);
      const run = await managementTransaction(db, workspaceId, (tx) =>
        requestIacPlan(
          tx,
          workspaceId,
          stack.id,
          { trigger: 'manual', mode: 'plan', variables: { scenario: 'destructive_warning' } },
          testUserId,
          'operator',
          `corr-${runId()}`,
        ),
      );
      const job = makeJob(run);
      await executeIacPlan(db, job, registry, { stateStore });
      // Duplicate delivery must be ignored cleanly.
      await executeIacPlan(db, job, registry, { stateStore });

      const [saved] = await db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, run.id));
      expect(saved?.state).toBe('succeeded');
      expect(saved?.hasDestructiveChanges).toBe(true);
      expect(saved?.planDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(saved?.summary?.destroy).toBe(1);

      const [state] = await db
        .select()
        .from(iacStateMetadata)
        .where(eq(iacStateMetadata.stackId, stack.id));
      expect(state?.lockedByRunId).toBeNull();
      expect(state?.serial).toBe(1);
      expect(state?.checksumSha256).toMatch(/^[a-f0-9]{64}$/);

      const audits = await db.select().from(auditLogs).where(eq(auditLogs.targetId, run.id));
      expect(audits.some((a) => a.action === 'iac.plan.succeeded')).toBe(true);
    }
  });

  it('redacts leaked secrets in execution logs on failure and warning scenarios', async () => {
    const { workspaceId, stack } = await seed('terraform');
    const run = await managementTransaction(db, workspaceId, (tx) =>
      requestIacPlan(
        tx,
        workspaceId,
        stack.id,
        { trigger: 'manual', mode: 'plan', variables: { scenario: 'secret_leak_attempt' } },
        testUserId,
        'operator',
        'corr-leak',
      ),
    );
    await executeIacPlan(db, makeJob(run), registry, { stateStore });

    const logs = await db
      .select()
      .from(iacExecutionLogs)
      .where(eq(iacExecutionLogs.runId, run.id));
    expect(logs.length).toBeGreaterThan(0);
    const joined = logs.map((l) => l.message).join(' ');
    expect(joined).not.toContain('supersecretvalue123');
    expect(joined).not.toContain('abc123def456');
  });

  it('cancels in-flight plans cleanly and releases the stack state lock', async () => {
    const { workspaceId, stack } = await seed('opentofu');
    const run = await managementTransaction(db, workspaceId, (tx) =>
      requestIacPlan(
        tx,
        workspaceId,
        stack.id,
        { trigger: 'manual', mode: 'plan', variables: { scenario: 'slow_cancel' } },
        testUserId,
        'operator',
        'corr-cancel',
      ),
    );

    const execution = executeIacPlan(db, makeJob(run), registry, {
      stateStore,
      cancelPollMs: 30,
      timeoutMs: 5000,
    });
    await new Promise((r) => setTimeout(r, 120));
    await managementTransaction(db, workspaceId, (tx) =>
      cancelIacPlan(tx, workspaceId, run.id, testUserId, 'operator'),
    );
    await execution;

    const [saved] = await db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, run.id));
    expect(saved?.state).toBe('cancelled');
    const [state] = await db
      .select()
      .from(iacStateMetadata)
      .where(eq(iacStateMetadata.stackId, stack.id));
    expect(state?.lockedByRunId).toBeNull();
  });

  it('rejects cross-tenant tampered job payloads and credential version mismatches', async () => {
    const { workspaceId, stack } = await seed('terraform');
    const other = await seed('terraform');
    const run = await managementTransaction(db, workspaceId, (tx) =>
      requestIacPlan(
        tx,
        workspaceId,
        stack.id,
        { trigger: 'manual', mode: 'plan', variables: {} },
        testUserId,
        'operator',
        'corr-tamper',
      ),
    );

    await executeIacPlan(db, { ...makeJob(run), accountId: other.accountId }, registry, { stateStore });
    const [failed] = await db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, run.id));
    expect(failed?.state).toBe('failed');
    expect(failed?.errorCode).toBe('JOB_MISMATCH');

    const run2 = await managementTransaction(db, workspaceId, (tx) =>
      requestIacPlan(
        tx,
        workspaceId,
        stack.id,
        { trigger: 'manual', mode: 'plan', variables: {} },
        testUserId,
        'operator',
        'corr-rot',
      ),
    );
    await db
      .update(cloudAccounts)
      .set({ credentialVersion: 2 })
      .where(and(eq(cloudAccounts.workspaceId, workspaceId), eq(cloudAccounts.id, stack.accountId)));
    await executeIacPlan(db, makeJob(run2), registry, { stateStore });
    const [rotated] = await db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, run2.id));
    expect(rotated?.state).toBe('failed');
    expect(rotated?.errorCode).toBe('CREDENTIAL_ROTATED');
  });

  it('recovers stale running claims and dispatches ID-only queued jobs via scanIacPlans', async () => {
    const { workspaceId, stack } = await seed('terraform');
    const run = await managementTransaction(db, workspaceId, (tx) =>
      requestIacPlan(
        tx,
        workspaceId,
        stack.id,
        { trigger: 'drift_check', mode: 'plan', variables: {} },
        testUserId,
        'operator',
        'corr-scan',
      ),
    );
    await db
      .update(iacPlanRuns)
      .set({
        state: 'running',
        claim: 'dead-worker',
        attempts: 1,
        heartbeat: new Date(Date.now() - 120_000),
      })
      .where(eq(iacPlanRuns.id, run.id));

    const published: IacPlanJobPayload[] = [];
    await scanIacPlans(db, async (job) => {
      published.push(job);
    });
    expect(published.some((j) => j.runId === run.id && j.mode === 'plan')).toBe(true);
      expect(Object.keys(published[0]!).sort()).toEqual([
        'accountId',
        'correlationId',
        'credentialVersion',
        'engine',
        'mode',
        'runId',
        'stackId',
        'workspaceId',
      ]);
  });

  it('persists policy evaluation, drift report, and encrypted state version on succeeded drift checks', async () => {
    const { workspaceId, accountId, stack } = await seed('terraform');
    const run = await managementTransaction(db, workspaceId, (tx) =>
      requestIacPlan(
        tx,
        workspaceId,
        stack.id,
        { trigger: 'drift_check', mode: 'plan', variables: { scenario: 'destructive_warning' } },
        testUserId,
        'operator',
        'corr-phase72',
      ),
    );
    await executeIacPlan(db, makeJob(run), registry, { stateStore });

    const [policyEval] = await db
      .select()
      .from(iacPolicyEvaluations)
      .where(eq(iacPolicyEvaluations.runId, run.id));
    expect(policyEval?.passed).toBe(false);
    expect(policyEval?.blockingCount).toBe(1);

    const [drift] = await db
      .select()
      .from(iacDriftReports)
      .where(eq(iacDriftReports.runId, run.id));
    expect(drift?.status).toBe('missing');
    expect(drift?.severity).toBe('high');

    const scope = { workspaceId, accountId, stackId: stack.id };
    expect(JSON.parse(await stateStore.getVersion(scope, 1))).toMatchObject({
      version: 4,
      serial: 1,
      resources: [],
    });
  });
});

function runId() {
  return randomUUID().slice(0, 8);
}
