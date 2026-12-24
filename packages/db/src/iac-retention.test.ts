import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  cloudAccounts,
  eq,
  iacPlanRuns,
  iacStacks,
  iacStateVersions,
  workspaces,
  type Database,
} from './index.js';
import { createTestDatabase } from './testing.js';

// Policy: a plan run is the audit evidence for the state it saved, so it cannot be deleted on its own.
describe('IaC plan run retention', () => {
  let db: Database;
  let close: () => Promise<void>;

  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
  }, 60_000);
  afterAll(async () => {
    await close();
  });

  async function seed(stateVersions: number) {
    const workspaceId = randomUUID();
    const accountId = randomUUID();
    const stackId = randomUUID();
    const runId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'Retention', slug: workspaceId });
    await db.insert(cloudAccounts).values({
      id: accountId,
      workspaceId,
      providerId: 'mock',
      displayName: 'Mock',
      externalAccountId: accountId,
      status: 'connected',
      secretRef: `openbao://secret/workspaces/${workspaceId}/accounts/${accountId}`,
      capabilities: {
        resources: true,
        billing: false,
        metrics: false,
        regions: true,
        pagination: true,
        readOnlyVerified: true,
        mutationsSupported: false,
        supportedResourceKinds: ['compute_instance'],
      },
    });
    await db.insert(iacStacks).values({
      id: stackId,
      workspaceId,
      accountId,
      name: 'retention',
      engine: 'opentofu',
      engineVersion: '1.8.4',
      workingDir: 'stacks/a',
      stateRef: 'ref',
    });
    await db.insert(iacPlanRuns).values({
      id: runId,
      workspaceId,
      accountId,
      stackId,
      engine: 'opentofu',
      engineVersion: '1.8.4',
      state: 'succeeded',
      credentialVersion: 1,
      correlationId: 'corr',
    });
    for (let serial = 1; serial <= stateVersions; serial += 1) {
      await db.insert(iacStateVersions).values({
        id: randomUUID(),
        workspaceId,
        accountId,
        stackId,
        runId,
        serial,
        lineage: 'lin',
        keyId: 'k1',
        iv: 'iv',
        authTag: 'tag',
        ciphertext: 'ct',
        aadHash: 'aad',
        plaintextSha256: 'p',
        ciphertextSha256: 'c',
      });
    }
    return { workspaceId, accountId, stackId, runId };
  }

  const versions = (stackId: string) =>
    db.select().from(iacStateVersions).where(eq(iacStateVersions.stackId, stackId));
  const runs = (id: string) => db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, id));

  it('allows deleting a run that saved no state', async () => {
    const { runId } = await seed(0);
    await db.delete(iacPlanRuns).where(eq(iacPlanRuns.id, runId));
    expect(await runs(runId)).toHaveLength(0);
  });

  it.each([1, 3])('refuses to delete a run with %i saved state version(s) and keeps them intact', async (count) => {
    const { runId, stackId } = await seed(count);
    const error = await db
      .delete(iacPlanRuns)
      .where(eq(iacPlanRuns.id, runId))
      .then(() => null, (e: { code?: string; cause?: { code?: string } }) => e.cause ?? e);
    expect(error?.code).toBe('23503'); // foreign_key_violation, not a not-null side effect
    expect(await runs(runId)).toHaveLength(1);
    const kept = await versions(stackId);
    expect(kept).toHaveLength(count);
    expect(kept.every((v) => v.runId === runId)).toBe(true);
  });

  it.each(['stack', 'account', 'workspace'] as const)('still deletes everything with its %s', async (owner) => {
    const ids = await seed(2);
    if (owner === 'stack') await db.delete(iacStacks).where(eq(iacStacks.id, ids.stackId));
    if (owner === 'account') await db.delete(cloudAccounts).where(eq(cloudAccounts.id, ids.accountId));
    if (owner === 'workspace') await db.delete(workspaces).where(eq(workspaces.id, ids.workspaceId));
    expect(await runs(ids.runId)).toHaveLength(0);
    expect(await versions(ids.stackId)).toHaveLength(0);
  });
});
