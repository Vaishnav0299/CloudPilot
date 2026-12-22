import { randomUUID, createHash } from 'node:crypto';
import { and, asc, desc, eq, inArray, isNull, lt, ne } from 'drizzle-orm';
import {
  AppError,
  defaultSecurityPolicy,
  securityKinds,
  mockOrigin,
  securityProvenance,
  type SecurityOrigin,
  type SecurityAsset,
  type SecurityScenario,
} from '@cloudpilot/shared';
import {
  securitySources as sources,
  securityPolicies as policies,
  securityFindings as findings,
  securityRuns as runs,
  securityEvents as events,
  securityExceptions as exceptions,
  cloudAccounts,
  cloudResources,
  notificationChannels,
  auditLogs,
} from './schema.js';
import type { Database } from './client.js';
import { managementTransaction, type Transaction } from './operations.js';

export type Finding = typeof findings.$inferSelect;
export type Assessment = typeof runs.$inferSelect;
export const securityAccount = (ws: string, id: string) =>
  and(eq(cloudAccounts.workspaceId, ws), eq(cloudAccounts.id, id));
export const securitySource = (ws: string, id: string) =>
  and(eq(sources.workspaceId, ws), eq(sources.accountId, id));
export const securityFinding = (ws: string, id: string) =>
  and(eq(findings.workspaceId, ws), eq(findings.id, id));
export const assessmentKey = (ws: string, accountId: string, id: string) =>
  and(eq(runs.workspaceId, ws), eq(runs.accountId, accountId), eq(runs.id, id));
export function inventoryComplete(
  account: Pick<typeof cloudAccounts.$inferSelect, 'lastSyncStatus' | 'lastSyncedAt' | 'lastErrorCode'>,
) {
  return (
    account.lastSyncStatus === 'succeeded' &&
    !!account.lastSyncedAt &&
    account.lastErrorCode !== 'PARTIAL_SYNC'
  );
}

// The worker and the overview must agree on the entire scope, including unsupported resources.
export function runProvenance(
  workspaceId: string,
  accountId: string,
  externalId: string,
  credentialVersion: number,
  origin: SecurityOrigin,
) {
  const scopeId = createHash('sha256')
    .update(JSON.stringify([workspaceId, accountId, origin.providerId, origin.mode, externalId]))
    .digest('hex');
  return securityProvenance.parse({ origin, credentialVersion, scopeId });
}

export async function securityInventory(
  db: Database | Transaction,
  workspaceId: string,
  accountId: string,
  provider: SecurityOrigin['providerId'] = 'mock',
): Promise<SecurityAsset[] | undefined> {
  const rows = await db
    .select({ id: cloudResources.id, externalId: cloudResources.externalId, kind: cloudResources.kind })
    .from(cloudResources)
    .where(
      and(
        eq(cloudResources.workspaceId, workspaceId),
        eq(cloudResources.cloudAccountId, accountId),
        eq(cloudResources.providerId, provider),
        provider === 'cloudflare' ? eq(cloudResources.kind, 'dns_zone') : undefined,
        isNull(cloudResources.deletedAt),
        ne(cloudResources.status, 'deleted_upstream'),
      ),
    )
    .orderBy(asc(cloudResources.id))
    .limit(101);
  if (!rows.length || rows.length > 100) return;
  const assets: SecurityAsset[] = rows.map((row) => ({
    ...row,
    // Mock DNS remains unsupported so historical mock coverage and rule assignments stay stable.
    kind:
      securityKinds.find(
        (kind) =>
          kind !== 'identity' && (kind !== 'dns_zone' || provider === 'cloudflare') && kind === row.kind,
      ) ?? 'unsupported',
  }));
  if (provider === 'cloudflare') return assets;
  assets.push({ id: 'identity', kind: 'identity', externalId: 'identity' });
  return assets;
}

export async function currentPolicy(db: Database | Transaction, workspaceId: string) {
  const [current] = await db
    .select()
    .from(policies)
    .where(eq(policies.workspaceId, workspaceId))
    .orderBy(desc(policies.version))
    .limit(1);
  return current ?? { workspaceId, policy: defaultSecurityPolicy, version: 1, actor: null, createdAt: null };
}
function refuse(message: string, statusCode = 409): never {
  throw new AppError({ code: 'CONFLICT', message, statusCode });
}
export async function requestSecurity(
  tx: Transaction,
  workspaceId: string,
  accountId: string,
  scenario: SecurityScenario,
  trigger: 'manual' | 'scheduled',
  now = new Date(),
  origin: SecurityOrigin = mockOrigin,
) {
  const [account] = await tx
    .select({
      provider: cloudAccounts.providerId,
      external: cloudAccounts.externalAccountId,
      status: cloudAccounts.status,
      revision: cloudAccounts.credentialVersion,
    })
    .from(cloudAccounts)
    .where(securityAccount(workspaceId, accountId))
    .for('update');
  if (!account) return refuse('Account unavailable', 404);
  if (
    account.provider !== origin.providerId ||
    origin.mode === 'live' ||
    (origin.providerId === 'cloudflare' && (trigger !== 'manual' || process.env.VITEST !== 'true'))
  )
    return refuse('Security assessment unsupported', 400);
  if (account.status !== 'connected') return refuse('Account unavailable');
  const [active] = await tx
    .select()
    .from(runs)
    .where(
      and(
        eq(runs.workspaceId, workspaceId),
        eq(runs.accountId, accountId),
        inArray(runs.state, ['queued', 'running']),
      ),
    );
  if (active) {
    if (active.scenario !== scenario) return refuse('Assessment already active');
    return active.id;
  }
  const [src] = await tx.select().from(sources).where(securitySource(workspaceId, accountId));
  if (src?.lastRequest && +now - +src.lastRequest < 5000)
    return refuse('Wait five seconds before requesting another assessment', 429);
  const policy = await currentPolicy(tx, workspaceId);
  if (!policy.createdAt) await tx.insert(policies).values({ workspaceId, version: 1, policy: policy.policy });
  const nextAt = src?.hours ? new Date(+now + src.hours * 3600000) : null;
  await tx
    .insert(sources)
    .values({ workspaceId, accountId, lastRequest: now })
    .onConflictDoUpdate({
      target: [sources.workspaceId, sources.accountId],
      // Repeated manual requests must not postpone a scheduled assessment.
      set: trigger === 'scheduled' ? { lastRequest: now, nextAt } : { lastRequest: now },
    });
  const id = randomUUID();
  await tx.insert(runs).values({
    workspaceId,
    accountId,
    id,
    scenario,
    trigger,
    revision: account.revision,
    provenance: runProvenance(workspaceId, accountId, account.external, account.revision, origin),
    policyVersion: policy.version,
  });
  return id;
}
export async function securityEvent(
  tx: Transaction,
  input: Omit<typeof events.$inferInsert, 'id' | 'dedup'> & { dedup?: string },
) {
  const id = randomUUID();
  const [saved] = await tx
    .insert(events)
    .values({ ...input, id, dedup: input.dedup ?? id })
    .onConflictDoNothing()
    .returning({ id: events.id });
  if (!saved) return;
  if (input.notify)
    await tx
      .insert(notificationChannels)
      .values({
        id: 'security-' + input.workspaceId,
        workspaceId: input.workspaceId,
        kind: 'in_app',
        enabled: true,
      })
      .onConflictDoNothing();
  await tx.insert(auditLogs).values({
    id: randomUUID(),
    workspaceId: input.workspaceId,
    actorUserId: input.actor,
    action: 'security.' + input.event,
    targetType: input.findingId ? 'security_finding' : 'security_run',
    targetId: input.findingId ?? input.runId,
    outcome: input.event === 'assessment_failed' ? 'failure' : 'success',
  });
}
export async function expireSecurity(db: Database, now = new Date()) {
  const expired = await db
    .select()
    .from(exceptions)
    .where(and(inArray(exceptions.status, ['approved', 'pending']), lt(exceptions.expiresAt, now)))
    .limit(100);
  for (const x of expired)
    await managementTransaction(db, x.workspaceId, async (tx) => {
      const [claimed] = await tx
        .update(exceptions)
        .set({ status: 'expired' })
        .where(
          and(
            eq(exceptions.workspaceId, x.workspaceId),
            eq(exceptions.id, x.id),
            eq(exceptions.status, x.status),
          ),
        )
        .returning();
      if (!claimed) return;
      await tx
        .update(findings)
        .set({ status: 'review' })
        .where(
          and(
            securityFinding(x.workspaceId, x.findingId),
            eq(findings.episode, x.episode),
            inArray(findings.status, ['accepted', 'review']),
          ),
        );
      await securityEvent(tx, {
        workspaceId: x.workspaceId,
        accountId: x.accountId,
        findingId: x.findingId,
        event: 'exception_expired',
        dedup: 'expired:' + x.id,
        notify: true,
      });
    });
}
