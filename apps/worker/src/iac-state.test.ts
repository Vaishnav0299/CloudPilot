import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  PostgresEncryptedStateBackend,
  STATE_HEALTH_MAX_AGE_MS,
  auditLogs,
  cloudAccounts,
  createIacStack,
  eq,
  iacPlanRuns,
  iacPolicyEvaluations,
  iacStateKeys,
  iacStateMetadata,
  iacStateVersions,
  managementTransaction,
  readIacStateHealth,
  requestIacPlan,
  sql,
  user,
  workspaces,
  type Database,
} from '@cloudpilot/db';
import { createTestDatabase } from '@cloudpilot/db/testing';
import {
  IacExecutorRegistry,
  summarizePlanChanges,
  type IacPlanContext,
  type IacPlanResult,
} from '@cloudpilot/provider-core';
import { MockCloudProvider } from '@cloudpilot/providers-mock';
import { iacPlanJobSchema } from '@cloudpilot/shared';
import { executeIacPlan, scanIacPlans } from './iac-processor.js';
import { createStateStore, importState, maintainState } from './iac-state.js';

const SECRET = 'state-secret-value-7f3a';
const LINEAGE = 'lineage-a';
const stateDoc = (serial: number, extra: Record<string, unknown> = {}) =>
  JSON.stringify({
    version: 4,
    serial,
    lineage: LINEAGE,
    outputs: { password: { value: SECRET, sensitive: true } },
    resources: [],
    ...extra,
  });

describe('IaC state lifecycle', () => {
  let db: Database;
  let close: () => Promise<void>;
  const k1 = randomBytes(32);

  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
    await db.insert(user).values({ id: 'state-user', name: 'State', email: 'state@example.test' });
  }, 60_000);
  afterAll(async () => {
    await close();
  });

  const storeWith = (active: string, keys: Record<string, Buffer>) =>
    new PostgresEncryptedStateBackend(db, active, keys);

  async function seed() {
    const workspaceId = randomUUID();
    const accountId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'State', slug: workspaceId });
    await db.insert(cloudAccounts).values({
      id: accountId,
      workspaceId,
      providerId: 'mock',
      displayName: 'Mock',
      externalAccountId: accountId,
      status: 'connected',
      secretRef: `openbao://secret/workspaces/${workspaceId}/accounts/${accountId}`,
      capabilities: await new MockCloudProvider().detectCapabilities(),
    });
    const stack = await managementTransaction(db, workspaceId, (tx) =>
      createIacStack(
        tx,
        workspaceId,
        {
          accountId,
          name: 'state-stack',
          engine: 'terraform',
          engineVersion: '1.9.8',
          workingDir: 'stacks/a',
          environment: 'staging',
          stateBackend: 'pg_encrypted',
          autoApply: false,
          allowDestroy: false,
        },
        'state-user',
        'admin',
      ),
    );
    return { workspaceId, accountId, stackId: stack.id };
  }
  type Scope = Awaited<ReturnType<typeof seed>>;

  /** Queues a plan and returns how to run it. The executor is a spy, so tests can see what it was given. */
  async function plan(scope: Scope, produce: (ctx: IacPlanContext) => Partial<IacPlanResult> | Promise<Partial<IacPlanResult>> = () => ({})) {
    const run = await managementTransaction(db, scope.workspaceId, (tx) =>
      requestIacPlan(
        tx,
        scope.workspaceId,
        scope.stackId,
        { trigger: 'manual', mode: 'plan', variables: {} },
        'state-user',
        'operator',
        'corr',
      ),
    );
    const execute = vi.fn(async (ctx: IacPlanContext): Promise<IacPlanResult> => ({
      status: 'succeeded',
      summary: summarizePlanChanges([]),
      logs: [],
      durationMs: 1,
      ...(await produce(ctx)),
    }));
    const registry = new IacExecutorRegistry();
    registry.register({
      engine: 'terraform',
      simulated: true,
      capabilities: () => ({
        engine: 'terraform',
        supportedProviders: ['mock'],
        readOnlyPlanOnly: true,
        simulated: true,
        supportsCancellation: true,
        supportsStateLocking: true,
      }),
      plan: execute,
    });
    const job = iacPlanJobSchema.parse({
      runId: run.id,
      ...scope,
      credentialVersion: run.credentialVersion,
      engine: run.engine,
      mode: 'plan',
      correlationId: run.correlationId,
    });
    return {
      id: run.id,
      execute,
      start: (stateStore?: PostgresEncryptedStateBackend, options = {}) =>
        executeIacPlan(db, job, registry, { stateStore, ...options }),
      row: async () => (await db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, run.id)))[0]!,
    };
  }
  const versions = (scope: Scope) =>
    db
      .select()
      .from(iacStateVersions)
      .where(eq(iacStateVersions.stackId, scope.stackId))
      .orderBy(iacStateVersions.serial);
  const metadata = async (scope: Scope) =>
    (await db.select().from(iacStateMetadata).where(eq(iacStateMetadata.stackId, scope.stackId)))[0]!;

  it('saves state encrypted, gives it back to the next plan, and keeps one version while it is unchanged', async () => {
    const scope = await seed();
    const first = await plan(scope, () => ({ newState: stateDoc(3) }));
    await first.start(storeWith('k1', { k1 }));
    expect(first.execute.mock.calls[0]![0].currentState).toBeNull();
    expect(await versions(scope)).toMatchObject([{ serial: 3, lineage: LINEAGE, runId: first.id, keyId: 'k1' }]);
    expect(await metadata(scope)).toMatchObject({ serial: 3, lineage: LINEAGE, lockedByRunId: null });

    // A restarted worker (new store instance) reads exactly what was saved.
    const second = await plan(scope, (ctx) => ({ newState: ctx.currentState!.content }));
    await second.start(storeWith('k1', { k1 }));
    expect(second.execute.mock.calls[0]![0].currentState).toEqual({
      content: stateDoc(3),
      serial: 3,
      lineage: LINEAGE,
    });
    expect((await second.row()).state).toBe('succeeded');
    expect(await versions(scope)).toHaveLength(1);

    // Nothing stored for this workspace contains the secret.
    for (const table of [iacStateVersions, iacStateMetadata, iacPlanRuns, auditLogs]) {
      const rows = await db.select().from(table).where(eq(table.workspaceId, scope.workspaceId));
      expect(rows.length).toBeGreaterThan(0);
      expect(JSON.stringify(rows)).not.toContain(SECRET);
    }
  });

  it('refuses to plan when the state is unconfigured, unreadable, or missing', async () => {
    const scope = await seed();
    const unconfigured = await plan(scope);
    await unconfigured.start(undefined);
    expect(await unconfigured.row()).toMatchObject({ state: 'failed', errorCode: 'STATE_BACKEND_UNCONFIGURED' });

    await (await plan(scope, () => ({ newState: stateDoc(1) }))).start(storeWith('k1', { k1 }));

    const wrongKey = await plan(scope);
    await wrongKey.start(storeWith('k1', { k1: randomBytes(32) }));
    expect(await wrongKey.row()).toMatchObject({ state: 'failed', errorCode: 'STATE_UNREADABLE' });

    await db.delete(iacStateVersions).where(eq(iacStateVersions.stackId, scope.stackId));
    const missing = await plan(scope);
    await missing.start(storeWith('k1', { k1 }));
    expect(await missing.row()).toMatchObject({ state: 'failed', errorCode: 'STATE_MISSING' });

    for (const run of [unconfigured, wrongKey, missing]) expect(run.execute).not.toHaveBeenCalled();
    expect((await metadata(scope)).lockedByRunId).toBeNull();
  });

  it.each([
    ['an older serial', stateDoc(4), 'STATE_CONFLICT'],
    ['the same serial with different content', stateDoc(5, { outputs: {} }), 'STATE_CONFLICT'],
    ['another lineage', stateDoc(6, { lineage: 'lineage-b' }), 'STATE_CONFLICT'],
    ['invalid JSON', `{"broken": "${SECRET}`, 'STATE_INVALID'],
    ['an unsupported version', stateDoc(6, { version: 3 }), 'STATE_INVALID'],
  ])('fails the plan and keeps the saved state when it returns %s', async (_name, newState, errorCode) => {
    const scope = await seed();
    const store = storeWith('k1', { k1 });
    await (await plan(scope, () => ({ newState: stateDoc(5) }))).start(store);
    const bad = await plan(scope, () => ({ newState }));
    await bad.start(store);
    expect(await bad.row()).toMatchObject({ state: 'failed', errorCode, planDigest: null });
    expect(await versions(scope)).toMatchObject([{ serial: 5 }]);
    expect(await metadata(scope)).toMatchObject({ serial: 5, lockedByRunId: null });
  });

  it('rolls back an interrupted write completely and saves exactly once after recovery', async () => {
    const scope = await seed();
    const store = storeWith('k1', { k1 });
    const run = await plan(scope, () => ({ newState: stateDoc(1) }));

    // Fail the transaction after the state insert, as a crash or lost connection would.
    await db.execute(sql.raw(`create function fail_policy() returns trigger language plpgsql as $$ begin raise exception 'interrupted'; end $$`));
    await db.execute(sql.raw('create trigger interrupt before insert on iac_policy_evaluations for each row execute function fail_policy()'));
    try {
      await expect(run.start(store)).rejects.toThrow();
    } finally {
      await db.execute(sql.raw('drop trigger interrupt on iac_policy_evaluations'));
      await db.execute(sql.raw('drop function fail_policy()'));
    }
    expect(await versions(scope)).toHaveLength(0);
    expect(await metadata(scope)).toMatchObject({ serial: 0, lineage: null, lockedByRunId: run.id });
    expect((await run.row()).state).toBe('running');

    // Once the claim is stale, another worker requeues and completes the same run.
    await scanIacPlans(db, async () => {}, new Date(Date.now() + 120_000));
    expect((await run.row()).state).toBe('queued');
    await run.start(storeWith('k1', { k1 }));
    expect((await run.row()).state).toBe('succeeded');
    expect(await versions(scope)).toHaveLength(1);
    expect(
      await db.select().from(iacPolicyEvaluations).where(eq(iacPolicyEvaluations.runId, run.id)),
    ).toHaveLength(1);
  });

  it('ignores state from a worker whose claim was taken over, and never saves state for a cancelled plan', async () => {
    const scope = await seed();
    const store = storeWith('k1', { k1 });
    const replaced = await plan(scope, async () => {
      await db.update(iacPlanRuns).set({ claim: 'new-worker' }).where(eq(iacPlanRuns.stackId, scope.stackId));
      return { newState: stateDoc(1) };
    });
    await replaced.start(store);
    expect(await versions(scope)).toHaveLength(0);
    expect((await replaced.row()).state).toBe('running');

    const other = await seed();
    const cancelled = await plan(other, async () => {
      await db
        .update(iacPlanRuns)
        .set({ cancelRequestedAt: new Date() })
        .where(eq(iacPlanRuns.stackId, other.stackId));
      return { newState: stateDoc(1) };
    });
    await cancelled.start(store);
    expect((await cancelled.row()).state).toBe('cancelled');
    expect(await versions(other)).toHaveLength(0);
  });

  it('keeps the heartbeat fresh during a long plan', async () => {
    const scope = await seed();
    const before = new Date(Date.now() - 50_000);
    let during: Date | undefined;
    const run = await plan(scope, async () => {
      await db.update(iacPlanRuns).set({ heartbeat: before }).where(eq(iacPlanRuns.stackId, scope.stackId));
      await vi.waitFor(async () => {
        during = (await run.row()).heartbeat;
        expect(during.getTime()).toBeGreaterThan(before.getTime());
      });
      return {};
    });
    await run.start(storeWith('k1', { k1 }), { heartbeatMs: 20 });
    expect(during).toBeDefined();
  });

  it('does not read state across tenants', async () => {
    const owner = await seed();
    const other = await seed();
    const store = storeWith('k1', { k1 });
    await (await plan(owner, () => ({ newState: stateDoc(1) }))).start(store);
    for (const scope of [
      { ...owner, workspaceId: other.workspaceId },
      { ...owner, accountId: other.accountId },
    ]) {
      await expect(db.transaction((tx) => store.readCurrent(tx, scope, 'run'))).rejects.toMatchObject({
        code: 'STATE_MISSING',
      });
    }
    // Moving another tenant's ciphertext into this stack does not make it readable.
    const [stolen] = await versions(owner);
    await db.insert(iacStateVersions).values({ ...stolen!, ...other, id: randomUUID(), runId: null });
    await db
      .update(iacStateMetadata)
      .set({ serial: 1, lineage: LINEAGE })
      .where(eq(iacStateMetadata.stackId, other.stackId));
    await expect(db.transaction((tx) => store.readCurrent(tx, other, 'run'))).rejects.toMatchObject({
      code: 'STATE_UNREADABLE',
    });
  });

  it('reports not configured, operational, degraded, and unavailable from evidence, through key rotation', async () => {
    await db.delete(iacStateVersions);
    await db.delete(iacStateKeys);
    const scope = await seed();
    const health = (now?: Date) => readIacStateHealth(db, scope.workspaceId, now);
    const k2 = randomBytes(32);

    await maintainState(db, undefined);
    expect(await health()).toMatchObject({ status: 'not_configured', configured: false, operational: false });

    // Configured and reporting.
    await maintainState(db, storeWith('k1', { k1 }));
    expect(await health()).toMatchObject({ status: 'operational', reasons: [] });
    await (await plan(scope, () => ({ newState: stateDoc(1) }))).start(storeWith('k1', { k1 }));

    // Configured, but nobody has reported recently.
    const later = new Date(Date.now() + STATE_HEALTH_MAX_AGE_MS + 1_000);
    expect(await health(later)).toMatchObject({
      status: 'unavailable',
      configured: true,
      available: false,
      reasons: ['WORKER_NOT_REPORTING'],
    });

    // The same key id with different bytes.
    await maintainState(db, storeWith('k1', { k1: randomBytes(32) }));
    expect(await health()).toMatchObject({ status: 'degraded', reasons: ['KEY_VERIFICATION_FAILED'] });

    // The new key arrives without the old one: state exists that nobody can read.
    await db.update(iacStateKeys).set({ checkedAt: new Date(0) });
    await maintainState(db, storeWith('k2', { k2 }));
    expect(await health()).toMatchObject({ status: 'degraded', reasons: ['STATE_KEY_UNAVAILABLE'] });

    // Proper rotation: both keys present, versions move to k2, then k1 can be dropped.
    await maintainState(db, storeWith('k2', { k1, k2 }));
    expect(await versions(scope)).toMatchObject([{ serial: 1, keyId: 'k2' }]);
    await db.update(iacStateKeys).set({ checkedAt: new Date(0) });
    await maintainState(db, storeWith('k2', { k2 }));
    expect(await health()).toMatchObject({ status: 'operational', reasons: [] });
    expect(JSON.parse(await storeWith('k2', { k2 }).getVersion(scope, 1))).toMatchObject({ serial: 1 });

    // The record says there is state, but the version is gone.
    await db.delete(iacStateVersions).where(eq(iacStateVersions.stackId, scope.stackId));
    expect(await health()).toMatchObject({ status: 'degraded', reasons: ['STATE_VERSION_MISSING'] });
  });

  it('imports existing state once, for the right stack only, and gives it to the next plan', async () => {
    const scope = await seed();
    const other = await seed();
    const store = storeWith('k1', { k1 });
    await expect(
      importState(store, { ...scope, workspaceId: other.workspaceId }, stateDoc(42)),
    ).rejects.toMatchObject({ code: 'STATE_MISSING' });

    await importState(store, scope, stateDoc(42));
    for (const stale of [stateDoc(42), stateDoc(7), stateDoc(43, { lineage: 'lineage-b' })]) {
      await expect(importState(store, scope, stale)).rejects.toMatchObject({ code: 'STATE_CONFLICT' });
    }
    const run = await plan(scope);
    await run.start(store);
    expect(run.execute.mock.calls[0]![0].currentState).toMatchObject({ serial: 42, content: stateDoc(42) });
    expect(await versions(other)).toHaveLength(0);
  });

  it('loads a keyring file and rejects malformed ones without echoing key material', () => {
    const dir = mkdtempSync(join(tmpdir(), 'iac-keyring-'));
    const file = join(dir, 'keyring.json');
    try {
      expect(createStateStore(db, '')).toBeUndefined();
      writeFileSync(file, JSON.stringify({ active: 'k1', keys: { k1: k1.toString('base64') } }));
      expect(createStateStore(db, file)).toBeInstanceOf(PostgresEncryptedStateBackend);
      for (const bad of [
        `{"active":"k1","keys":{"k1":"${SECRET}"}}`,
        JSON.stringify({ active: 'k2', keys: { k1: k1.toString('base64') } }),
        `{"active":"${SECRET}`,
      ]) {
        writeFileSync(file, bad);
        const error = (() => {
          try {
            createStateStore(db, file);
          } catch (e) {
            return String(e);
          }
        })();
        expect(error).toContain('keyring');
        expect(error).not.toContain(SECRET);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
