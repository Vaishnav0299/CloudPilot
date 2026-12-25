import { randomUUID } from 'node:crypto';
import { and, desc, eq } from 'drizzle-orm';
import { AppError, type IacPlanIdentity } from '@cloudpilot/shared';
import type { Database } from './client.js';
import { recordIacAudit } from './iac.js';
import type { Transaction } from './operations.js';
import { cloudAccounts, iacPlanIdentities, iacSources, iacStacks } from './schema.js';

const summary = {
  id: iacSources.id,
  stackId: iacSources.stackId,
  version: iacSources.version,
  sha256: iacSources.sha256,
  sizeBytes: iacSources.sizeBytes,
  fileCount: iacSources.fileCount,
  uploadedBy: iacSources.uploadedBy,
  createdAt: iacSources.createdAt,
};

/** Everything except the archive itself. */
export function listIacSources(db: Database | Transaction, workspaceId: string, stackId: string, limit = 50) {
  return db
    .select(summary)
    .from(iacSources)
    .where(and(eq(iacSources.workspaceId, workspaceId), eq(iacSources.stackId, stackId)))
    .orderBy(desc(iacSources.version))
    .limit(limit);
}
export type IacSourceSummary = Awaited<ReturnType<typeof listIacSources>>[number];

/** Saves an archive that the caller has already validated, as the next version for the stack. */
export async function saveIacSource(
  tx: Transaction,
  workspaceId: string,
  stackId: string,
  input: { archive: Buffer; sha256: string; fileCount: number },
  actorUserId: string,
  actorRole: string,
): Promise<{ source: IacSourceSummary; created: boolean }> {
  const [stack] = await tx
    .select({ accountId: iacStacks.accountId })
    .from(iacStacks)
    .where(and(eq(iacStacks.workspaceId, workspaceId), eq(iacStacks.id, stackId)))
    .for('update');
  if (!stack) throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'IaC stack unavailable' });
  const [latest] = await listIacSources(tx, workspaceId, stackId, 1);
  if (latest?.sha256 === input.sha256) return { source: latest, created: false };
  const [source] = await tx
    .insert(iacSources)
    .values({
      workspaceId,
      accountId: stack.accountId,
      id: randomUUID(),
      stackId,
      version: (latest?.version ?? 0) + 1,
      sha256: input.sha256,
      sizeBytes: input.archive.length,
      fileCount: input.fileCount,
      archive: input.archive,
      uploadedBy: actorUserId,
    })
    .returning(summary);
  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: 'source.uploaded',
    targetType: 'iac_source',
    targetId: source!.id,
    outcome: 'success',
    metadata: { stackId, version: source!.version, sha256: input.sha256, sizeBytes: input.archive.length },
  });
  return { source: source!, created: true };
}

export async function readIacSourceArchive(
  db: Database | Transaction,
  scope: { workspaceId: string; stackId: string },
  sourceId: string,
): Promise<Buffer | null> {
  const [row] = await db
    .select({ archive: iacSources.archive })
    .from(iacSources)
    .where(
      and(
        eq(iacSources.workspaceId, scope.workspaceId),
        eq(iacSources.stackId, scope.stackId),
        eq(iacSources.id, sourceId),
      ),
    );
  return row?.archive ?? null;
}

/** The identity must belong to the cloud account that was connected, not to another one. */
const identityAccount = (identity: IacPlanIdentity) =>
  identity.providerId === 'aws'
    ? identity.accountId
    : identity.providerId === 'gcp'
      ? identity.projectId
      : identity.subscriptionId;

export async function saveIacPlanIdentity(
  tx: Transaction,
  workspaceId: string,
  accountId: string,
  identity: IacPlanIdentity,
  actorUserId: string,
  actorRole: string,
): Promise<void> {
  const [account] = await tx
    .select({ providerId: cloudAccounts.providerId, externalAccountId: cloudAccounts.externalAccountId })
    .from(cloudAccounts)
    .where(and(eq(cloudAccounts.workspaceId, workspaceId), eq(cloudAccounts.id, accountId)));
  if (!account) throw new AppError({ code: 'NOT_FOUND', statusCode: 404, message: 'Cloud account unavailable' });
  if (account.providerId !== identity.providerId || account.externalAccountId !== identityAccount(identity)) {
    throw new AppError({
      code: 'CONFLICT',
      statusCode: 409,
      message: 'The identity belongs to a different cloud account than the connected one',
    });
  }
  const values = { identity, updatedBy: actorUserId, updatedAt: new Date() };
  await tx
    .insert(iacPlanIdentities)
    .values({ workspaceId, accountId, ...values })
    .onConflictDoUpdate({ target: [iacPlanIdentities.workspaceId, iacPlanIdentities.accountId], set: values });
  await recordIacAudit(tx, {
    workspaceId,
    actorUserId,
    actorRole,
    action: 'identity.updated',
    targetType: 'cloud_account',
    targetId: accountId,
    outcome: 'success',
    metadata: { ...identity },
  });
}

export async function readIacPlanIdentity(
  db: Database | Transaction,
  workspaceId: string,
  accountId: string,
): Promise<IacPlanIdentity | null> {
  const [row] = await db
    .select({ identity: iacPlanIdentities.identity })
    .from(iacPlanIdentities)
    .where(and(eq(iacPlanIdentities.workspaceId, workspaceId), eq(iacPlanIdentities.accountId, accountId)));
  return row?.identity ?? null;
}
