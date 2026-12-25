import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_IAC_RETENTION_POLICY, type IacRetentionPolicy } from '@cloudpilot/shared';
import {
  PostgresEncryptedStateBackend,
  auditLogs,
  cancelIacStatePurges,
  cloudAccounts,
  createIacStack,
  decideIacStatePurge,
  eq,
  executeIacStatePurge,
  iacApprovals,
  iacPlanRuns,
  iacSources,
  iacStateKeys,
  iacStateMetadata,
  iacStateRetirements,
  iacStateVersions,
  managementTransaction,
  memberships,
  purgeDueIacState,
  readIacKeyUsage,
  readIacStateHealth,
  requestIacStatePurge,
  saveIacRetentionPolicy,
  saveIacSource,
  sql,
  touchIacStateKeys,
  user,
  workspaces,
  type Database,
} from './index.js';
import { createTestDatabase } from './testing.js';

const DAY = 86_400_000;
const NOW = new Date('2027-01-01T00:00:00Z');
const later = (days: number) => new Date(NOW.getTime() + days * DAY);

describe('IaC state retirement', () => {
  let db: Database;
  let close: () => Promise<void>;
  let store: PostgresEncryptedStateBackend;

  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
    store = new PostgresEncryptedStateBackend(db, 'k1', { k1: randomBytes(32) });
    await store.verifyKeys(NOW);
    await db.insert(user).values(
      ['owner', 'owner2', 'admin', 'admin2'].map((id) => ({ id, name: id, email: `${id}@example.test` })),
    );
  }, 60_000);
  afterAll(async () => {
    await close();
  });

  /** An account that was disconnected at NOW and has one stack with two saved state versions. */
  async function seed(policy: Partial<IacRetentionPolicy> = {}) {
    const workspaceId = randomUUID();
    const accountId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'W', slug: workspaceId });
    await db.insert(memberships).values(
      ['owner', 'owner2', 'admin', 'admin2'].map((userId) => ({
        id: randomUUID(),
        workspaceId,
        userId,
        role: userId.replace('2', ''),
      })),
    );
    await db.insert(cloudAccounts).values({
      id: accountId,
      workspaceId,
      providerId: 'mock',
      displayName: 'Prod',
      externalAccountId: accountId,
      status: 'disconnected',
      detachedAt: NOW,
      secretRef: 'ref',
      capabilities: {} as never,
    });
    const tx = <T>(fn: Parameters<typeof managementTransaction<T>>[2]) => managementTransaction(db, workspaceId, fn);
    const stack = await tx((t) =>
      createIacStack(
        t,
        workspaceId,
        {
          accountId,
          name: 'network',
          engine: 'terraform',
          engineVersion: '1.9.8',
          workingDir: 'stacks/a',
          environment: 'staging',
          stateBackend: 'pg_encrypted',
          autoApply: false,
          allowDestroy: false,
        },
        'owner',
        'owner',
      ),
    );
    const scope = { workspaceId, accountId, stackId: stack.id };
    for (const serial of [1, 2]) await store.putVersion(scope, { plaintextState: `{"s":${serial}}`, lineage: 'l', serial });
    const setPolicy = (next: Partial<IacRetentionPolicy>) =>
      tx((t) => saveIacRetentionPolicy(t, workspaceId, { ...DEFAULT_IAC_RETENTION_POLICY, ...next }, 'owner', 'owner'));
    await setPolicy(policy);
    const request = (actor = 'owner', role = 'owner', confirmation = 'Prod/network') =>
      tx((t) => requestIacStatePurge(t, workspaceId, stack.id, { confirmation, reason: 'Project was closed' }, actor, role, NOW));
    const decide = (id: string, decision: 'approved' | 'cancelled' = 'approved', actor = 'owner2', role = 'owner') =>
      tx((t) => decideIacStatePurge(t, workspaceId, id, { decision, reason: 'Checked' }, actor, role, NOW));
    const run = (state: 'running' | 'succeeded', id: string = randomUUID()) =>
      db
        .insert(iacPlanRuns)
        .values({ ...scope, id, engine: 'terraform', engineVersion: '1.9.8', state, credentialVersion: 1, correlationId: 'c' })
        .then(() => id);
    const audits = async () =>
      (await db.select().from(auditLogs).where(eq(auditLogs.workspaceId, workspaceId)))
        .filter((a) => a.action.startsWith('iac.state.purge'))
        .map((a) => a.action.slice('iac.state.'.length));
    return { ...scope, tx, setPolicy, request, decide, run, audits, versions: () => store.listVersions(scope) };
  }

  it('deletes state only after request, second person, and retention period, and keeps the record', async () => {
    const s = await seed();
    const request = await s.request();
    expect(request).toMatchObject({
      status: 'pending', serials: [1, 2], keyIds: ['k1'], accountName: 'Prod', stackName: 'network',
      requestedBy: 'owner', reason: 'Project was closed', executeAfter: later(30),
    });
    // Asking again changes nothing.
    expect((await s.request()).id).toBe(request.id);
    await purgeDueIacState(db, later(400));
    expect(await s.versions()).toHaveLength(2);

    await expect(s.decide(request.id, 'approved', 'owner')).rejects.toMatchObject({ statusCode: 403 });
    await s.decide(request.id);
    await purgeDueIacState(db, later(29));
    expect(await executeIacStatePurge(db, s.workspaceId, request.id, later(29))).toMatchObject({ blockedBy: 'RETENTION_PERIOD' });
    expect(await s.versions()).toHaveLength(2);

    // Two workers at once, then a repetition.
    await Promise.all([purgeDueIacState(db, later(31)), purgeDueIacState(db, later(31))]);
    await purgeDueIacState(db, later(32));
    expect(await s.versions()).toEqual([]);
    expect(await s.audits()).toEqual(['purge_requested', 'purge_authorized', 'purge_blocked', 'purge_completed']);

    // The record and the audit survive the account; the stack does not.
    await db.delete(cloudAccounts).where(eq(cloudAccounts.id, s.accountId));
    const [record] = await db.select().from(iacStateRetirements).where(eq(iacStateRetirements.id, request.id));
    expect(record).toMatchObject({
      status: 'purged', requestedBy: 'owner', authorizedBy: 'owner2', blockedBy: null,
      purgedAt: later(31), backupsExpireAt: later(31 + 35),
    });
    const [completed] = (await db.select().from(auditLogs).where(eq(auditLogs.workspaceId, s.workspaceId))).filter(
      (a) => a.action === 'iac.state.purge_completed',
    );
    expect(completed!.metadata).toMatchObject({
      stackName: 'network', authorizedBy: 'owner2', keyIds: ['k1'],
      deleted: [{ serial: 1, ciphertextSha256: expect.stringMatching(/^[0-9a-f]{64}$/) }, { serial: 2 }],
    });
  });

  it('refuses to plan after a purge until state is imported again', async () => {
    const s = await seed({ minRetentionDays: 0 });
    await s.decide((await s.request()).id);
    await purgeDueIacState(db, NOW);
    const read = () => s.tx((t) => store.readCurrent(t, s, 'run'));
    await expect(read()).rejects.toMatchObject({ code: 'STATE_MISSING', message: expect.stringContaining('purged') });
    expect((await readIacStateHealth(db, s.workspaceId, NOW)).reasons).not.toContain('STATE_VERSION_MISSING');
    const content = JSON.stringify({ version: 4, serial: 1, lineage: 'new', resources: [] });
    await store.putVersion(s, { plaintextState: content, lineage: 'new', serial: 1 });
    expect(await read()).toMatchObject({ serial: 1, lineage: 'new' });
  });

  it('lets only owners and admins that an owner named act on purges', async () => {
    const s = await seed({ purgeAdmins: ['admin'] });
    await expect(s.request('admin2', 'admin')).rejects.toMatchObject({ statusCode: 403 });
    // The role counts, not only the list: a demoted admin has lost the right.
    await expect(s.request('admin', 'operator')).rejects.toMatchObject({ statusCode: 403 });
    const { id } = await s.request('admin', 'admin');
    await expect(s.decide(id, 'approved', 'admin2', 'admin')).rejects.toMatchObject({ statusCode: 403 });
    expect(await s.decide(id)).toMatchObject({ status: 'approved' });
    await expect(s.setPolicy({ purgeAdmins: ['owner2'] })).rejects.toMatchObject({ statusCode: 400 });
  });

  it('needs the exact confirmation and does not reach into other workspaces', async () => {
    const [s, other] = [await seed(), await seed()];
    for (const wrong of ['network', 'prod/network', 'Prod/network ']) {
      await expect(s.request('owner', 'owner', wrong), wrong).rejects.toMatchObject({ statusCode: 400 });
    }
    const { id } = await s.request();
    await expect(other.decide(id)).rejects.toMatchObject({ statusCode: 404 });
    await expect(
      other.tx((t) =>
        requestIacStatePurge(t, other.workspaceId, s.stackId, { confirmation: 'Prod/network', reason: 'x' }, 'owner', 'owner'),
      ),
    ).rejects.toMatchObject({ statusCode: 404 });
  });

  type Seeded = Awaited<ReturnType<typeof seed>>;
  it.each<[string, (s: Seeded) => Promise<unknown>, (s: Seeded) => Promise<unknown>]>([
    ['LEGAL_HOLD', (s) => s.setPolicy({ minRetentionDays: 0, legalHold: true, legalHoldReason: 'Case 1' }), (s) => s.setPolicy({ minRetentionDays: 0 })],
    [
      'ACCOUNT_ATTACHED',
      (s) => db.update(cloudAccounts).set({ status: 'connected', detachedAt: null }).where(eq(cloudAccounts.id, s.accountId)),
      (s) => db.update(cloudAccounts).set({ status: 'disconnected', detachedAt: NOW }).where(eq(cloudAccounts.id, s.accountId)),
    ],
    ['PLAN_ACTIVE', (s) => s.run('running'), (s) => db.delete(iacPlanRuns).where(eq(iacPlanRuns.stackId, s.stackId))],
    [
      'STATE_LOCKED',
      (s) => db.update(iacStateMetadata).set({ lockedByRunId: 'r' }).where(eq(iacStateMetadata.stackId, s.stackId)),
      (s) => db.update(iacStateMetadata).set({ lockedByRunId: null }).where(eq(iacStateMetadata.stackId, s.stackId)),
    ],
    [
      'APPROVAL_PENDING',
      (s) => s.run('succeeded', `run-${s.stackId}`),
      (s) =>
        db.insert(iacApprovals).values({
          workspaceId: s.workspaceId, accountId: s.accountId, stackId: s.stackId, id: randomUUID(), runId: `run-${s.stackId}`,
          planDigest: 'd', decision: 'rejected', reason: 'no', expiresAt: NOW,
        }),
    ],
  ])('%s stops the request, the approval, and the deletion', async (code, block, unblock) => {
    const s = await seed({ minRetentionDays: 0 });
    await block(s);
    await expect(s.request()).rejects.toMatchObject({ statusCode: 409 });
    await unblock(s);
    const { id } = await s.request();
    if (code !== 'APPROVAL_PENDING') {
      await block(s);
      await expect(s.decide(id)).rejects.toMatchObject({ statusCode: 409 });
      await unblock(s);
    }
    await s.decide(id);
    if (code === 'APPROVAL_PENDING') await db.delete(iacApprovals).where(eq(iacApprovals.stackId, s.stackId));
    else await block(s);
    const attempt = () => executeIacStatePurge(db, s.workspaceId, id, NOW);
    expect(await attempt()).toMatchObject({ status: 'approved', blockedBy: code });
    await attempt();
    expect(await s.versions()).toHaveLength(2);
    // Repeated attempts are audited once.
    expect((await s.audits()).filter((a) => a === 'purge_blocked')).toHaveLength(1);
    await unblock(s);
    expect(await attempt()).toMatchObject({ status: 'purged' });
  });

  it('does not delete state that was not part of the request', async () => {
    const s = await seed({ minRetentionDays: 0 });
    const { id } = await s.request();
    await s.decide(id);
    await store.putVersion(s, { plaintextState: '{"s":3}', lineage: 'l', serial: 3 });
    expect(await executeIacStatePurge(db, s.workspaceId, id, NOW)).toMatchObject({ blockedBy: 'STATE_CHANGED' });
    expect(await s.versions()).toHaveLength(3);
    await s.decide(id, 'cancelled');
    expect(await s.request()).toMatchObject({ serials: [1, 2, 3], status: 'pending' });
  });

  it('applies a retention period that became longer after the approval', async () => {
    const s = await seed({ minRetentionDays: 0 });
    const { id } = await s.request();
    await s.decide(id);
    await s.setPolicy({ minRetentionDays: 90 });
    expect(await executeIacStatePurge(db, s.workspaceId, id, later(60))).toMatchObject({ blockedBy: 'RETENTION_PERIOD' });
  });

  it('changes nothing if the deletion is interrupted, and succeeds when repeated', async () => {
    const s = await seed({ minRetentionDays: 0 });
    const { id } = await s.request();
    await s.decide(id);
    await db.execute(sql`create function purge_fails() returns trigger language plpgsql as $$ begin raise exception 'interrupted'; end $$`);
    await db.execute(sql`create trigger purge_fails before insert on audit_logs for each row when (new.action = 'iac.state.purge_completed') execute function purge_fails()`);
    await expect(purgeDueIacState(db, NOW)).rejects.toThrow();
    expect(await s.versions()).toHaveLength(2);
    await db.execute(sql`drop trigger purge_fails on audit_logs`);
    await purgeDueIacState(db, NOW);
    expect(await s.versions()).toEqual([]);
  });

  it('ends open requests when the account is connected again', async () => {
    const s = await seed();
    const { id } = await s.request();
    await s.decide(id);
    await s.tx((t) => cancelIacStatePurges(t, s.workspaceId, s.accountId, 'owner', 'owner', NOW));
    expect(await executeIacStatePurge(db, s.workspaceId, id, later(400))).toMatchObject({ status: 'cancelled' });
    expect(await s.versions()).toHaveLength(2);
  });

  it('never calls a key removable while state, backups, or a hold may need it', async () => {
    await db.delete(iacStateVersions);
    await db.delete(iacStateRetirements);
    await db.delete(iacStateKeys);
    const keys = { old: randomBytes(32), new: randomBytes(32) };
    const before = new PostgresEncryptedStateBackend(db, 'old', keys);
    const s = await seed({ minRetentionDays: 0, backupRetentionDays: 60 });
    await db.delete(iacStateVersions);
    await before.verifyKeys(NOW);
    await before.putVersion(s, { plaintextState: '{}', lineage: 'l', serial: 9 });
    const usage = async (at: Date) => (await readIacKeyUsage(db, at)).find((k) => k.keyId === 'old')!;
    expect(await usage(NOW)).toMatchObject({ removable: false, reasons: ['ACTIVE', 'STATE_USES_KEY', 'LAST_USE_UNKNOWN'] });

    const after = new PostgresEncryptedStateBackend(db, 'new', keys);
    await after.verifyKeys(NOW);
    await touchIacStateKeys(db, NOW);
    expect(await usage(later(400))).toMatchObject({ removable: false, reasons: ['STATE_USES_KEY'] });

    const { id } = await s.request();
    await s.decide(id);
    await executeIacStatePurge(db, s.workspaceId, id, later(10));
    await touchIacStateKeys(db, later(20));
    expect(await usage(later(69))).toMatchObject({ removable: false, reasons: ['BACKUPS_MAY_USE_KEY'], removableAfter: later(70).toISOString() });
    expect(await usage(later(71))).toMatchObject({ removable: true, reasons: [] });
    await s.setPolicy({ legalHold: true, legalHoldReason: 'Case 2' });
    expect(await usage(later(71))).toMatchObject({ removable: false, reasons: ['LEGAL_HOLD'] });
  });

  it('keeps every source version unchanged, even for direct database updates', async () => {
    const s = await seed();
    const save = (text: string) =>
      s.tx((t) =>
        saveIacSource(t, s.workspaceId, s.stackId, { archive: Buffer.from(text), sha256: text, fileCount: 1 }, 'owner', 'owner'),
      );
    const first = await save('one');
    expect(first).toMatchObject({ created: true, source: { version: 1 } });
    expect(await save('one')).toMatchObject({ created: false, source: { id: first.source.id } });
    expect((await save('two')).source.version).toBe(2);
    const change = db.update(iacSources).set({ archive: Buffer.from('x') }).where(eq(iacSources.id, first.source.id));
    await expect(change).rejects.toThrow();
    const [row] = await db.select().from(iacSources).where(eq(iacSources.id, first.source.id));
    expect(row!.archive.toString()).toBe('one');
  });
});
