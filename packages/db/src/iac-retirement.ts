import { randomUUID } from 'node:crypto';
import { and, asc, eq, inArray, lte, notExists, sql } from 'drizzle-orm';
import {
  AppError,
  DEFAULT_IAC_RETENTION_POLICY,
  iacRetentionPolicySchema,
  redactIacMessage,
  type IacRetentionPolicy,
} from '@cloudpilot/shared';
import type { Database } from './client.js';
import { recordIacAudit } from './iac.js';
import { managementTransaction, type Transaction } from './operations.js';
import {
  cloudAccounts,
  iacApprovals,
  iacPlanRuns,
  iacRetentionPolicies,
  iacStacks,
  iacStateKeys,
  iacStateMetadata,
  iacStateRetirements,
  iacStateVersions,
  memberships,
} from './schema.js';

export type IacStateRetirementRow = typeof iacStateRetirements.$inferSelect;

const DAY_MS = 86_400_000;
const OPEN = ['pending', 'approved'] as const;

function fail(message: string, statusCode = 409, code: AppError['code'] = 'CONFLICT'): never {
  throw new AppError({ code, statusCode, message });
}

export async function readIacRetentionPolicy(
  db: Database | Transaction,
  workspaceId: string,
): Promise<IacRetentionPolicy> {
  const [row] = await db
    .select({ policy: iacRetentionPolicies.policy })
    .from(iacRetentionPolicies)
    .where(eq(iacRetentionPolicies.workspaceId, workspaceId));
  return row ? iacRetentionPolicySchema.parse(row.policy) : DEFAULT_IAC_RETENTION_POLICY;
}

export async function saveIacRetentionPolicy(
  tx: Transaction,
  workspaceId: string,
  policy: IacRetentionPolicy,
  actorUserId: string,
  actorRole: string,
): Promise<IacRetentionPolicy> {
  if (policy.purgeAdmins.length > 0) {
    const admins = await tx
      .select({ userId: memberships.userId })
      .from(memberships)
      .where(
        and(
          eq(memberships.workspaceId, workspaceId),
          eq(memberships.role, 'admin'),
          inArray(memberships.userId, policy.purgeAdmins),
        ),
      );
    if (admins.length !== new Set(policy.purgeAdmins).size) {
      fail('Only current admins of this workspace can be authorized to purge state', 400, 'VALIDATION_ERROR');
    }
  }
  const previous = await readIacRetentionPolicy(tx, workspaceId);
  const values = { policy, updatedBy: actorUserId, updatedAt: new Date() };
  await tx
    .insert(iacRetentionPolicies)
    .values({ workspaceId, ...values })
    .onConflictDoUpdate({ target: iacRetentionPolicies.workspaceId, set: values });
  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: 'retention.updated',
    targetType: 'workspace',
    targetId: workspaceId,
    outcome: 'success',
    metadata: { previous, next: policy },
  });
  return policy;
}

/** Owners may purge. Admins may only do so if an owner named them in the retention policy. */
function assertPurgeActor(policy: IacRetentionPolicy, actorUserId: string, actorRole: string): void {
  if (actorRole === 'owner') return;
  if (actorRole === 'admin' && policy.purgeAdmins.includes(actorUserId)) return;
  fail('Only a workspace owner, or an admin that an owner authorized, can purge state', 403, 'FORBIDDEN');
}

/** What currently forbids deleting this state, or null. Checked on request, on approval, and at deletion. */
async function purgeBlocker(
  tx: Transaction,
  scope: { workspaceId: string; accountId: string; stackId: string },
  policy: IacRetentionPolicy,
): Promise<{ code: string; message: string } | null> {
  if (policy.legalHold) return { code: 'LEGAL_HOLD', message: 'A legal hold forbids deleting state' };
  const [account] = await tx
    .select({ status: cloudAccounts.status, detachedAt: cloudAccounts.detachedAt })
    .from(cloudAccounts)
    .where(and(eq(cloudAccounts.workspaceId, scope.workspaceId), eq(cloudAccounts.id, scope.accountId)));
  if (!account?.detachedAt || account.status !== 'disconnected') {
    return { code: 'ACCOUNT_ATTACHED', message: 'Disconnect the cloud account before purging its state' };
  }
  const runs = and(eq(iacPlanRuns.workspaceId, scope.workspaceId), eq(iacPlanRuns.stackId, scope.stackId));
  const [active] = await tx
    .select({ id: iacPlanRuns.id })
    .from(iacPlanRuns)
    .where(and(runs, inArray(iacPlanRuns.state, ['queued', 'running'])))
    .limit(1);
  if (active) return { code: 'PLAN_ACTIVE', message: 'A plan for this stack is queued or running' };
  const [meta] = await tx
    .select({ lockedByRunId: iacStateMetadata.lockedByRunId })
    .from(iacStateMetadata)
    .where(and(eq(iacStateMetadata.workspaceId, scope.workspaceId), eq(iacStateMetadata.stackId, scope.stackId)));
  if (meta?.lockedByRunId) return { code: 'STATE_LOCKED', message: 'The state is locked' };
  const [undecided] = await tx
    .select({ id: iacPlanRuns.id })
    .from(iacPlanRuns)
    .where(
      and(
        runs,
        eq(iacPlanRuns.state, 'succeeded'),
        notExists(
          tx
            .select({ id: iacApprovals.id })
            .from(iacApprovals)
            .where(and(eq(iacApprovals.workspaceId, iacPlanRuns.workspaceId), eq(iacApprovals.runId, iacPlanRuns.id))),
        ),
      ),
    )
    .limit(1);
  if (undecided) return { code: 'APPROVAL_PENDING', message: 'A plan of this stack still waits for a decision' };
  return null;
}

async function lockVersions(tx: Transaction, workspaceId: string, stackId: string) {
  // Writers lock the metadata row first, so holding it keeps the list of versions stable.
  await tx
    .select({ stackId: iacStateMetadata.stackId })
    .from(iacStateMetadata)
    .where(and(eq(iacStateMetadata.workspaceId, workspaceId), eq(iacStateMetadata.stackId, stackId)))
    .for('update');
  return tx
    .select({ serial: iacStateVersions.serial, keyId: iacStateVersions.keyId })
    .from(iacStateVersions)
    .where(and(eq(iacStateVersions.workspaceId, workspaceId), eq(iacStateVersions.stackId, stackId)))
    .orderBy(asc(iacStateVersions.serial));
}

/** Asks for the deletion of all saved state of one stack. Nothing is deleted here. */
export async function requestIacStatePurge(
  tx: Transaction,
  workspaceId: string,
  stackId: string,
  input: { confirmation: string; reason: string },
  actorUserId: string,
  actorRole: string,
  now = new Date(),
): Promise<IacStateRetirementRow> {
  const policy = await readIacRetentionPolicy(tx, workspaceId);
  assertPurgeActor(policy, actorUserId, actorRole);
  const [target] = await tx
    .select({
      accountId: iacStacks.accountId,
      stackName: iacStacks.name,
      accountName: cloudAccounts.displayName,
      detachedAt: cloudAccounts.detachedAt,
    })
    .from(iacStacks)
    .innerJoin(
      cloudAccounts,
      and(eq(cloudAccounts.workspaceId, iacStacks.workspaceId), eq(cloudAccounts.id, iacStacks.accountId)),
    )
    .where(and(eq(iacStacks.workspaceId, workspaceId), eq(iacStacks.id, stackId)));
  if (!target) fail('IaC stack unavailable', 404, 'NOT_FOUND');
  if (input.confirmation !== `${target.accountName}/${target.stackName}`) {
    fail('Confirmation must be the exact account name and stack name, separated by a slash', 400, 'VALIDATION_ERROR');
  }
  const [open] = await tx
    .select()
    .from(iacStateRetirements)
    .where(
      and(
        eq(iacStateRetirements.workspaceId, workspaceId),
        eq(iacStateRetirements.stackId, stackId),
        inArray(iacStateRetirements.status, [...OPEN]),
      ),
    );
  // Asking again returns the open request instead of starting a second one.
  if (open) return open;
  const versions = await lockVersions(tx, workspaceId, stackId);
  if (versions.length === 0) fail('This stack has no saved state to purge');
  const blocker = await purgeBlocker(tx, { workspaceId, accountId: target.accountId, stackId }, policy);
  if (blocker) fail(blocker.message);

  const earliest = target.detachedAt!.getTime() + policy.minRetentionDays * DAY_MS;
  const [row] = await tx
    .insert(iacStateRetirements)
    .values({
      workspaceId,
      id: randomUUID(),
      accountId: target.accountId,
      accountName: target.accountName,
      stackId,
      stackName: target.stackName,
      reason: redactIacMessage(input.reason),
      serials: versions.map((v) => v.serial),
      keyIds: [...new Set(versions.map((v) => v.keyId))],
      requestedBy: actorUserId,
      requestedAt: now,
      executeAfter: new Date(Math.max(earliest, now.getTime())),
    })
    .returning();
  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: 'state.purge_requested',
    targetType: 'iac_state_retirement',
    targetId: row!.id,
    outcome: 'success',
    metadata: {
      accountId: row!.accountId,
      accountName: row!.accountName,
      stackId,
      stackName: row!.stackName,
      reason: row!.reason,
      serials: row!.serials,
      keyIds: row!.keyIds,
      executeAfter: row!.executeAfter.toISOString(),
    },
  });
  return row!;
}

/** A second authorized person approves the deletion, or anyone authorized cancels it. */
export async function decideIacStatePurge(
  tx: Transaction,
  workspaceId: string,
  retirementId: string,
  input: { decision: 'approved' | 'cancelled'; reason: string },
  actorUserId: string,
  actorRole: string,
  now = new Date(),
): Promise<IacStateRetirementRow> {
  const policy = await readIacRetentionPolicy(tx, workspaceId);
  assertPurgeActor(policy, actorUserId, actorRole);
  const key = and(eq(iacStateRetirements.workspaceId, workspaceId), eq(iacStateRetirements.id, retirementId));
  const [row] = await tx.select().from(iacStateRetirements).where(key).for('update');
  if (!row) fail('Purge request unavailable', 404, 'NOT_FOUND');
  if (input.decision === 'approved') {
    if (row.status !== 'pending') fail('Only a pending purge request can be approved');
    if (row.requestedBy === actorUserId) {
      fail('Another authorized person must approve this purge', 403, 'FORBIDDEN');
    }
    const blocker = await purgeBlocker(tx, row, policy);
    if (blocker) fail(blocker.message);
  } else if (row.status !== 'pending' && row.status !== 'approved') {
    fail('This purge request is already closed');
  }
  const reason = redactIacMessage(input.reason);
  const [updated] = await tx
    .update(iacStateRetirements)
    .set(
      input.decision === 'approved'
        ? { status: 'approved', authorizedBy: actorUserId, authorizedAt: now, authorizationReason: reason }
        : { status: 'cancelled', cancelledBy: actorUserId, cancelledAt: now },
    )
    .where(key)
    .returning();
  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: input.decision === 'approved' ? 'state.purge_authorized' : 'state.purge_cancelled',
    targetType: 'iac_state_retirement',
    targetId: retirementId,
    outcome: 'success',
    metadata: { stackId: row.stackId, requestedBy: row.requestedBy, reason, serials: row.serials },
  });
  return updated!;
}

/** Reconnecting an account means its state is wanted again, so open purge requests end. */
export async function cancelIacStatePurges(
  tx: Transaction,
  workspaceId: string,
  accountId: string,
  actorUserId: string,
  actorRole: string,
  now = new Date(),
): Promise<void> {
  const rows = await tx
    .update(iacStateRetirements)
    .set({ status: 'cancelled', cancelledBy: actorUserId, cancelledAt: now })
    .where(
      and(
        eq(iacStateRetirements.workspaceId, workspaceId),
        eq(iacStateRetirements.accountId, accountId),
        inArray(iacStateRetirements.status, [...OPEN]),
      ),
    )
    .returning();
  for (const row of rows) {
    await recordIacAudit(tx, {
      workspaceId,
      actorUserId,
      actorRole,
      action: 'state.purge_cancelled',
      targetType: 'iac_state_retirement',
      targetId: row.id,
      outcome: 'success',
      metadata: { stackId: row.stackId, reason: 'The cloud account was reconnected' },
    });
  }
}

/**
 * Carries out one approved purge. Every condition is checked again, and deletion, record, and audit
 * commit together, so an interrupted attempt changes nothing and can simply be repeated.
 */
export async function executeIacStatePurge(
  db: Database,
  workspaceId: string,
  retirementId: string,
  now = new Date(),
): Promise<IacStateRetirementRow> {
  return managementTransaction(db, workspaceId, async (tx) => {
    const key = and(eq(iacStateRetirements.workspaceId, workspaceId), eq(iacStateRetirements.id, retirementId));
    const [row] = await tx.select().from(iacStateRetirements).where(key).for('update');
    if (!row) fail('Purge request unavailable', 404, 'NOT_FOUND');
    if (row.status !== 'approved') return row;

    const policy = await readIacRetentionPolicy(tx, workspaceId);
    const versions = await lockVersions(tx, workspaceId, row.stackId);
    const [account] = await tx
      .select({ detachedAt: cloudAccounts.detachedAt })
      .from(cloudAccounts)
      .where(and(eq(cloudAccounts.workspaceId, workspaceId), eq(cloudAccounts.id, row.accountId)));
    // The policy may have become stricter since the request, so the date is calculated again.
    const earliest = Math.max(
      row.executeAfter.getTime(),
      (account?.detachedAt?.getTime() ?? 0) + policy.minRetentionDays * DAY_MS,
    );
    const blockedBy =
      (await purgeBlocker(tx, row, policy))?.code ??
      (now.getTime() < earliest
        ? 'RETENTION_PERIOD'
        : // Only what the request listed may be deleted.
          versions.map((v) => v.serial).join() !== row.serials.join()
          ? 'STATE_CHANGED'
          : null);
    if (blockedBy) {
      if (blockedBy === row.blockedBy) return row;
      await recordIacAudit(tx, {
        workspaceId,
        actorUserId: null,
        actorRole: 'iac-worker',
        action: 'state.purge_blocked',
        targetType: 'iac_state_retirement',
        targetId: row.id,
        outcome: 'denied',
        metadata: { stackId: row.stackId, blockedBy },
      });
      const [blocked] = await tx.update(iacStateRetirements).set({ blockedBy }).where(key).returning();
      return blocked!;
    }

    const deleted = await tx
      .delete(iacStateVersions)
      .where(and(eq(iacStateVersions.workspaceId, workspaceId), eq(iacStateVersions.stackId, row.stackId)))
      .returning({ serial: iacStateVersions.serial, ciphertextSha256: iacStateVersions.ciphertextSha256 });
    await tx
      .update(iacStateMetadata)
      .set({ serial: 0, lineage: null, checksumSha256: null, purgedAt: now, updatedAt: now })
      .where(and(eq(iacStateMetadata.workspaceId, workspaceId), eq(iacStateMetadata.stackId, row.stackId)));
    // Backups still hold what was just deleted, so the keys are needed for that much longer.
    const keyIds = [...new Set([...row.keyIds, ...versions.map((v) => v.keyId)])];
    await tx.update(iacStateKeys).set({ lastReferencedAt: now }).where(inArray(iacStateKeys.keyId, keyIds));
    const backupsExpireAt = new Date(now.getTime() + policy.backupRetentionDays * DAY_MS);
    const [purged] = await tx
      .update(iacStateRetirements)
      .set({ status: 'purged', purgedAt: now, backupsExpireAt, blockedBy: null, keyIds })
      .where(key)
      .returning();
    await recordIacAudit(tx, {
      workspaceId,
      actorUserId: null,
      actorRole: 'iac-worker',
      action: 'state.purge_completed',
      targetType: 'iac_state_retirement',
      targetId: row.id,
      outcome: 'success',
      metadata: {
        accountId: row.accountId,
        accountName: row.accountName,
        stackId: row.stackId,
        stackName: row.stackName,
        requestedBy: row.requestedBy,
        authorizedBy: row.authorizedBy,
        deleted,
        keyIds,
        backupsExpireAt: backupsExpireAt.toISOString(),
      },
    });
    return purged!;
  });
}

/** Attempts every purge that is due. One that fails does not stop the others and is retried later. */
export async function purgeDueIacState(db: Database, now = new Date(), limit = 20): Promise<number> {
  const due = await db
    .select({ workspaceId: iacStateRetirements.workspaceId, id: iacStateRetirements.id })
    .from(iacStateRetirements)
    .where(and(eq(iacStateRetirements.status, 'approved'), lte(iacStateRetirements.executeAfter, now)))
    // Blocked ones go last, so they cannot hold up the rest.
    .orderBy(sql`${iacStateRetirements.blockedBy} is not null`, asc(iacStateRetirements.executeAfter))
    .limit(limit);
  let purged = 0;
  let failure: unknown;
  for (const { workspaceId, id } of due) {
    try {
      if ((await executeIacStatePurge(db, workspaceId, id, now)).status === 'purged') purged++;
    } catch (error) {
      failure = error;
    }
  }
  if (failure) throw failure;
  return purged;
}

export interface IacKeyUsage {
  keyId: string;
  active: boolean;
  /** Saved versions that need this key now. */
  versions: number;
  lastReferencedAt: string | null;
  /** True only if neither saved state nor any backup within its retention can need the key. */
  removable: boolean;
  removableAfter: string | null;
  reasons: string[];
}

/** Keys that are needed right now stay marked, so their waiting time starts only after the last use. */
export async function touchIacStateKeys(db: Database, now = new Date()): Promise<void> {
  await db
    .update(iacStateKeys)
    .set({ lastReferencedAt: now })
    .where(
      sql`${iacStateKeys.active} or ${iacStateKeys.lastReferencedAt} is null or exists (select 1 from ${iacStateVersions} v where v.key_id = ${iacStateKeys.keyId})`,
    );
}

/** Keys are shared by all workspaces, so the longest backup period and any legal hold count for all. */
export async function readIacKeyUsage(db: Database, now = new Date()): Promise<IacKeyUsage[]> {
  const keys = await db.select().from(iacStateKeys).orderBy(asc(iacStateKeys.keyId));
  const used = await db
    .select({ keyId: iacStateVersions.keyId, versions: sql<number>`count(*)::int` })
    .from(iacStateVersions)
    .groupBy(iacStateVersions.keyId);
  const policies = (await db.select({ policy: iacRetentionPolicies.policy }).from(iacRetentionPolicies)).map((r) =>
    iacRetentionPolicySchema.parse(r.policy),
  );
  const purges = await db
    .select({ keyIds: iacStateRetirements.keyIds, backupsExpireAt: iacStateRetirements.backupsExpireAt })
    .from(iacStateRetirements)
    .where(eq(iacStateRetirements.status, 'purged'));
  const backupDays = Math.max(
    DEFAULT_IAC_RETENTION_POLICY.backupRetentionDays,
    ...policies.map((p) => p.backupRetentionDays),
  );
  const held = policies.some((p) => p.legalHold);
  return keys.map((key) => {
    const versions = used.find((u) => u.keyId === key.keyId)?.versions ?? 0;
    const after = key.lastReferencedAt
      ? Math.max(
          key.lastReferencedAt.getTime() + backupDays * DAY_MS,
          ...purges.filter((p) => p.keyIds.includes(key.keyId)).map((p) => p.backupsExpireAt?.getTime() ?? 0),
        )
      : null;
    const reasons = [
      ...(key.active ? ['ACTIVE'] : []),
      ...(versions > 0 ? ['STATE_USES_KEY'] : []),
      ...(held ? ['LEGAL_HOLD'] : []),
      ...(after === null ? ['LAST_USE_UNKNOWN'] : after > now.getTime() ? ['BACKUPS_MAY_USE_KEY'] : []),
    ];
    return {
      keyId: key.keyId,
      active: key.active,
      versions,
      lastReferencedAt: key.lastReferencedAt?.toISOString() ?? null,
      removable: reasons.length === 0,
      removableAfter: after === null || versions > 0 || key.active ? null : new Date(after).toISOString(),
      reasons,
    };
  });
}
