import { randomUUID } from 'node:crypto';
import {
  and,
  asc,
  eq,
  inArray,
  lt,
  securityRuns as runs,
  securitySources as sources,
  securityControls as controls,
  securityFindings as findings,
  securityRulesTable as catalog,
  securityExceptions as exceptions,
  cloudAccounts as accounts,
  securityInventory,
  runProvenance,
  inventoryComplete,
  securityAccount,
  securityFinding,
  securitySource,
  assessmentKey,
  securityEvent,
  expireSecurity,
  currentPolicy,
  managementTransaction,
  requestSecurity,
  type Database,
  type Transaction,
  type Assessment,
} from '@cloudpilot/db';
import {
  assessmentJob,
  mockOrigin,
  securityProvenance,
  type SecurityProvenance,
  securityWeights,
  type SecurityAsset,
  type SecurityCheck,
  type AssessmentJob,
  type SecurityPolicy,
} from '@cloudpilot/shared';
import {
  evaluateControl,
  ProviderRegistry,
  fingerprint,
  securityReport,
  securityRules,
  type SecurityAdapter,
} from '@cloudpilot/provider-core';

import { cloudflareRules, evaluateZone } from '@cloudpilot/providers-cloudflare';

const key = (r: Assessment) => assessmentKey(r.workspaceId, r.accountId, r.id);
async function fail(tx: Transaction, r: Assessment, reason: string) {
  await tx.update(runs).set({ state: 'failed', reason, claim: null, finishedAt: new Date() }).where(key(r));
  await securityEvent(tx, {
    workspaceId: r.workspaceId,
    accountId: r.accountId,
    runId: r.id,
    event: 'assessment_failed',
    reason,
    notify: true,
    dedup: 'failed:' + r.id,
  });
}
export async function scanSecurity(
  db: Database,
  publish: (job: AssessmentJob) => Promise<void>,
  now = new Date(),
) {
  await expireSecurity(db, now);
  const deadline = new Date(+now - 60000);
  const lost = await db
    .select()
    .from(runs)
    .where(and(eq(runs.state, 'running'), lt(runs.heartbeat, deadline)))
    .limit(50);
  for (const r of lost)
    await managementTransaction(db, r.workspaceId, async (tx) => {
      const [current] = await tx.select().from(runs).where(key(r));
      if (
        !current ||
        current.state !== 'running' ||
        current.claim !== r.claim ||
        current.heartbeat >= deadline
      )
        return;
      if (current.attempts >= 3) return fail(tx, current, 'interrupted');
      await tx.update(runs).set({ state: 'queued', claim: null, heartbeat: now }).where(key(r));
    });
  const due = await db
    .select()
    .from(sources)
    .where(lt(sources.nextAt, now))
    .orderBy(asc(sources.nextAt))
    .limit(30);
  for (const src of due)
    await managementTransaction(db, src.workspaceId, async (tx) => {
      const { workspaceId, accountId } = src;
      const [s] = await tx.select().from(sources).where(securitySource(workspaceId, accountId));
      if (!s?.hours || !s.nextAt || s.nextAt > now) return;
      const [active] = await tx
        .select({ id: runs.id })
        .from(runs)
        .where(
          and(
            eq(runs.workspaceId, workspaceId),
            eq(runs.accountId, accountId),
            inArray(runs.state, ['queued', 'running']),
          ),
        );
      if (active || (s.lastRequest && +now - +s.lastRequest < 5000)) return;
      const [a] = await tx
        .select({ status: accounts.status, provider: accounts.providerId })
        .from(accounts)
        .where(securityAccount(workspaceId, accountId))
        .for('update');
      if (a?.status !== 'connected' || a.provider !== 'mock') {
        await tx
          .update(sources)
          .set({ nextAt: new Date(+now + 3600000) })
          .where(securitySource(workspaceId, accountId));
        return;
      }
      await requestSecurity(tx, workspaceId, accountId, s.scenario, 'scheduled', now);
    });
  const queue = await db
    .select({ workspaceId: runs.workspaceId, accountId: runs.accountId, runId: runs.id })
    .from(runs)
    .where(eq(runs.state, 'queued'))
    .orderBy(asc(runs.createdAt))
    .limit(100);
  const selected = new Set<string>();
  for (const job of queue)
    if (!selected.has(job.workspaceId)) {
      selected.add(job.workspaceId);
      await publish(job);
    }
}
async function snapshot(tx: Transaction, r: Assessment) {
  const [account] = await tx
    .select({
      provider: accounts.providerId,
      status: accounts.status,
      revision: accounts.credentialVersion,
      external: accounts.externalAccountId,
      lastSyncedAt: accounts.lastSyncedAt,
      lastSyncStatus: accounts.lastSyncStatus,
      lastErrorCode: accounts.lastErrorCode,
    })
    .from(accounts)
    .where(securityAccount(r.workspaceId, r.accountId))
    .for('update');
  const policy = await currentPolicy(tx, r.workspaceId);
  if (
    !account ||
    (account.provider !== 'mock' && account.provider !== 'cloudflare') ||
    account.status !== 'connected' ||
    !inventoryComplete(account) ||
    account.revision !== r.revision ||
    policy.version !== r.policyVersion
  )
    return;
  const pinned = securityProvenance.safeParse(
    r.provenance ??
      (account.provider === 'mock'
        ? runProvenance(r.workspaceId, r.accountId, account.external, r.revision, mockOrigin)
        : null),
  );
  if (!pinned.success) return;
  const provenance = pinned.data,
    origin = provenance.origin;
  if (
    origin.providerId !== account.provider ||
    origin.mode === 'live' ||
    provenance.credentialVersion !== r.revision ||
    provenance.scopeId !==
      runProvenance(r.workspaceId, r.accountId, account.external, r.revision, origin).scopeId
  )
    return;
  const assets = await securityInventory(tx, r.workspaceId, r.accountId, account.provider);
  if (!assets) return;
  return { external: account.external, assets, policy: policy.policy, provenance };
}
async function record(
  tx: Transaction,
  r: Assessment,
  asset: SecurityAsset,
  check: SecurityCheck,
  complete: boolean,
  policy: SecurityPolicy,
  now: Date,
) {
  const { workspaceId, accountId } = r;
  const resourceId = asset.kind === 'identity' ? null : asset.id;
  const hash = fingerprint(workspaceId, accountId, resourceId, check);
  const data = {
    workspaceId,
    accountId,
    resourceId,
    runId: r.id,
    kind: asset.kind,
    fingerprint: hash,
    ruleId: check.ruleId,
    ruleVersion: check.version,
    check,
    evaluatedAt: now,
  };
  await tx.insert(controls).values(data);
  const [last] = await tx
    .select()
    .from(findings)
    .where(
      and(
        eq(findings.workspaceId, workspaceId),
        eq(findings.accountId, accountId),
        eq(findings.fingerprint, hash),
      ),
    );
  if (check.state === 'failed') {
    const recurring = last?.status === 'resolved';
    const episode = (last?.episode ?? 0) + (!last || recurring ? 1 : 0),
      id = last?.id ?? randomUUID();
    const values = {
      ...data,
      lastDetected: now,
      episode,
      severity: check.severity,
      status: !last || recurring ? ('open' as const) : last.status,
    };
    if (last) await tx.update(findings).set(values).where(securityFinding(workspaceId, id));
    else await tx.insert(findings).values({ id, ...values });
    if (!last || recurring)
      await securityEvent(tx, {
        workspaceId,
        accountId,
        findingId: id,
        runId: r.id,
        event: recurring ? 'recurred' : check.ruleId === 'EXPIRY' ? 'credential_expiration' : 'detected',
        notify:
          recurring ||
          check.ruleId === 'EXPIRY' ||
          securityWeights[check.severity] >=
            Math.min(securityWeights.high, securityWeights[policy.threshold]),
        dedup: id + ':' + episode,
      });
  } else if (last && complete && check.state === 'passed' && last.status !== 'resolved') {
    await tx
      .update(findings)
      .set({ status: 'resolved', evaluatedAt: now })
      .where(securityFinding(workspaceId, last.id));
    await tx
      .update(exceptions)
      .set({ status: 'closed' })
      .where(
        and(
          eq(exceptions.workspaceId, workspaceId),
          eq(exceptions.findingId, last.id),
          inArray(exceptions.status, ['approved', 'pending']),
        ),
      );
    await securityEvent(tx, {
      workspaceId,
      accountId,
      runId: r.id,
      findingId: last.id,
      event: 'resolved',
      dedup: 'resolved:' + last.id + ':' + last.episode,
    });
  } else if (last && complete && check.state === 'passed') {
    await tx.update(findings).set({ evaluatedAt: now }).where(securityFinding(workspaceId, last.id));
  }
}
async function bounded(
  adapter: SecurityAdapter,
  r: Assessment,
  assets: SecurityAsset[],
  timeout: number,
  provenance: SecurityProvenance,
  externalAccountId: string,
) {
  const attempts = provenance.origin.providerId === 'mock' ? 3 : 1;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const raw = await Promise.race([
        adapter.assess(
          {
            workspaceId: r.workspaceId,
            accountId: r.accountId,
            assets: structuredClone(assets),
            provenance: structuredClone(provenance),
            externalAccountId,
            scenario: r.scenario,
          },
          controller.signal,
        ),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(Error('Timeout'));
          }, timeout);
        }),
      ]);
      const result = securityReport.parse(raw);
      if (
        result.providerId !== provenance.origin.providerId ||
        result.mode !== provenance.origin.mode ||
        result.catalogVersion !== provenance.origin.catalogVersion ||
        (result.providerId === 'cloudflare' &&
          (result.provenance.scopeId !== provenance.scopeId ||
            result.provenance.credentialVersion !== provenance.credentialVersion)) ||
        result.assets.length !== assets.length ||
        assets.some((a, index) => a.id !== result.assets[index]?.id || a.kind !== result.assets[index]?.kind)
      )
        throw Error('Scope mismatch');
      return result;
    } catch {
      if (attempt === attempts) return;
      await new Promise((done) => setTimeout(done, attempt * 100));
    } finally {
      clearTimeout(timer);
    }
  }
}
export async function assessSecurity(
  db: Database,
  raw: unknown,
  dispatch: SecurityAdapter | ProviderRegistry,
  timeout = 4000,
) {
  const { workspaceId, accountId, runId } = assessmentJob.parse(raw);
  const scope = assessmentKey(workspaceId, accountId, runId),
    claim = randomUUID();
  const start = await managementTransaction(db, workspaceId, async (tx) => {
    const [r] = await tx.select().from(runs).where(scope);
    if (!r || r.state !== 'queued') return;
    const busy = await tx
      .select({ id: runs.id })
      .from(runs)
      .where(and(eq(runs.workspaceId, workspaceId), eq(runs.state, 'running')))
      .limit(1);
    if (busy.length) return;
    const snap = await snapshot(tx, r);
    if (!snap) return fail(tx, r, 'scope_unavailable');
    const { providerId, mode, catalogVersion } = snap.provenance.origin;
    const adapter =
      dispatch instanceof ProviderRegistry
        ? dispatch.has(providerId)
          ? dispatch.get(providerId).security
          : undefined
        : dispatch;
    if (
      !adapter ||
      !adapter.capabilities.readOnly ||
      !adapter.capabilities.simulated ||
      adapter.capabilities.providerId !== providerId ||
      adapter.capabilities.mode !== mode ||
      adapter.capabilities.catalogVersion !== catalogVersion ||
      (providerId === 'cloudflare' &&
        (process.env.VITEST !== 'true' || !(dispatch instanceof ProviderRegistry)))
    )
      return fail(tx, r, 'scope_unavailable');
    await tx
      .update(runs)
      .set({ state: 'running', attempts: r.attempts + 1, heartbeat: new Date(), claim })
      .where(scope);
    return { r, snap, adapter };
  });
  if (!start) return;
  const { r, snap, adapter } = start;
  const result = await bounded(adapter, r, snap.assets, timeout, snap.provenance, snap.external);
  await managementTransaction(db, workspaceId, async (tx) => {
    const [current] = await tx.select().from(runs).where(scope);
    if (current?.state !== 'running' || current.claim !== claim) return;
    if (!result) return fail(tx, r, 'collection_failed');
    if (JSON.stringify(await snapshot(tx, r)) !== JSON.stringify(snap)) return fail(tx, r, 'scope_changed');
    const denied = result.assets.every((a) => a.discovery === 'denied' || a.discovery === 'unsupported');
    const partial = result.assets.some(
      (a) =>
        a.discovery === 'denied' ||
        a.discovery === 'partial' ||
        (a.discovery === 'unsupported' && a.kind !== 'unsupported'),
    );
    const now = new Date();
    const rules = result.providerId === 'mock' ? securityRules : cloudflareRules;
    await tx
      .insert(catalog)
      .values(rules.map(({ id, version, title, control }) => ({ id, version, title, control })))
      .onConflictDoNothing();
    for (const [index, asset] of snap.assets.entries()) {
      const checks =
        result.providerId === 'mock'
          ? securityRules
              .filter((rule) => rule.kinds.some((kind) => kind === asset.kind))
              .map((rule) => evaluateControl(rule, result.assets[index]!, snap.policy))
          : cloudflareRules.map((rule) => evaluateZone(rule, result.assets[index]!, snap.policy));
      for (const check of checks) {
        await record(tx, r, asset, { ...check, provenance: snap.provenance }, !partial, snap.policy, now);
      }
    }
    if (denied) return fail(tx, r, 'permission_denied');
    await tx
      .update(runs)
      .set({
        state: partial ? 'partial' : 'succeeded',
        identities:
          result.providerId === 'mock' &&
          result.assets.some((a) => a.kind === 'identity' && a.discovery === 'complete')
            ? result.identities
            : [],
        reason: partial ? 'incomplete_discovery' : null,
        finishedAt: now,
        claim: null,
      })
      .where(scope);
  });
}
