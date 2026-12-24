import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PostgresEncryptedStateBackend,
  auditLogs,
  cloudAccounts,
  createIacStack,
  eq,
  iacStateVersions,
  managementTransaction,
  user,
  workspaces,
  type Database,
} from './index.js';
import { createTestDatabase } from './testing.js';

describe('PostgresEncryptedStateBackend', () => {
  let db: Database;
  let close: () => Promise<void>;
  const actorId = 'pg-state-tester';

  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
    await db.insert(user).values({ id: actorId, name: 'State Tester', email: 'state@iac.test' });
  }, 60_000);

  afterAll(async () => {
    await close();
  });

  async function seedStack() {
    const workspaceId = randomUUID();
    const accountId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'State WS', slug: workspaceId });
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
    const stack = await managementTransaction(db, workspaceId, (tx) =>
      createIacStack(
        tx,
        workspaceId,
        {
          accountId,
          name: `state-stk-${accountId.slice(0, 6)}`,
          engine: 'opentofu',
          engineVersion: '1.8.4',
          workingDir: 'stacks/state',
          environment: 'staging',
          stateBackend: 'pg_encrypted',
          autoApply: false,
          allowDestroy: false,
        },
        actorId,
        'admin',
      ),
    );
    return { workspaceId, accountId, stackId: stack.id };
  }

  it('persists AES-256-GCM envelopes, rotates keys, prevents cross-tenant reads, and manages distributed locks', async () => {
    const scope = await seedStack();
    const otherScope = await seedStack();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const store = new PostgresEncryptedStateBackend(db, 'k1', { k1 });

    const plaintext = JSON.stringify({ version: 4, secret_marker: 'do-not-store-plain' });
    const v1 = await store.putVersion(scope, {
      plaintextState: plaintext,
      lineage: 'lin-pg-1',
      serial: 1,
      actorUserId: actorId,
    });
    expect(v1.keyId).toBe('k1');

    // Stored DB ciphertext must never contain plaintext marker.
    const [rawRow] = await db
      .select()
      .from(iacStateVersions)
      .where(eq(iacStateVersions.stackId, scope.stackId));
    expect(rawRow?.ciphertext).not.toContain('do-not-store-plain');

    // Round-trip read works only under matching tenant scope.
    expect(await store.getVersion(scope, 1, actorId)).toBe(plaintext);
    await expect(store.getVersion(otherScope, 1)).rejects.toThrow('not found');

    // Key rotation preserves plaintext and updates keyId.
    store.registerKey('k2', k2, true);
    const rotated = await store.reencryptVersion(scope, 1, 'k2', actorId);
    expect(rotated.keyId).toBe('k2');
    expect(rotated.plaintextSha256).toBe(v1.plaintextSha256);
    expect(await store.verifyIntegrity(scope, 1)).toBe(true);

    // Distributed locking + stale recovery.
    const t0 = new Date('2026-12-22T12:00:00Z');
    expect(await store.acquireLock(scope, 'run-1', t0)).toBe(true);
    expect(await store.acquireLock(scope, 'run-2', t0)).toBe(false);
    expect(await store.recoverStaleLock(scope, 60_000, new Date('2026-12-22T12:00:30Z'))).toBe(false);
    expect(await store.recoverStaleLock(scope, 60_000, new Date('2026-12-22T12:02:00Z'))).toBe(true);
    expect(await store.acquireLock(scope, 'run-2', t0)).toBe(true);
    await store.releaseLock(scope, 'run-2');
    expect(await store.getLock(scope)).toBeNull();

    const audits = await db.select().from(auditLogs).where(eq(auditLogs.targetId, scope.stackId));
    const actions = new Set(audits.map((a) => a.action));
    expect(actions.has('iac.state.written')).toBe(true);
    expect(actions.has('iac.state.read')).toBe(true);
    expect(actions.has('iac.state.key_rotated')).toBe(true);
    expect(actions.has('iac.state.lock_acquired')).toBe(true);
    expect(actions.has('iac.state.lock_recovered')).toBe(true);
    expect(actions.has('iac.state.lock_released')).toBe(true);

    // Duplicate serial must be rejected without corrupting serial 1.
    await expect(
      store.putVersion(scope, { plaintextState: '{"dup":true}', lineage: 'lin-pg-1', serial: 1 }),
    ).rejects.toThrow();

    // Concurrent lock race: exactly one contender wins.
    const [lockA, lockB] = await Promise.all([
      store.acquireLock(scope, 'race-a', t0),
      store.acquireLock(scope, 'race-b', t0),
    ]);
    expect(Number(lockA) + Number(lockB)).toBe(1);
    const winner = lockA ? 'race-a' : 'race-b';
    await store.releaseLock(scope, winner);

    // Concurrent writers for the same serial: exactly one is saved, the rest are refused.
    const raceScope = await seedStack();
    const writes = await Promise.allSettled(
      Array.from({ length: 8 }, (_, i) =>
        new PostgresEncryptedStateBackend(db, 'k2', { k2 }).putVersion(raceScope, {
          plaintextState: `{"writer":${i}}`,
          lineage: 'race',
          serial: 1,
        }),
      ),
    );
    expect(writes.filter((w) => w.status === 'fulfilled')).toHaveLength(1);
    for (const w of writes) {
      if (w.status === 'rejected') expect(w.reason).toMatchObject({ code: 'STATE_CONFLICT' });
    }
    expect(await store.listVersions(raceScope)).toHaveLength(1);

    // Simulated worker restart: fresh backend instance reads persisted rotated envelope.
    const restarted = new PostgresEncryptedStateBackend(db, 'k2', { k2 });
    expect(await restarted.getVersion(scope, 1, actorId)).toBe(plaintext);
    expect(await restarted.listVersions(scope)).toHaveLength(1);
  });
});
