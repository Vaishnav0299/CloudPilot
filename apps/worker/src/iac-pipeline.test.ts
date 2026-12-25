import { createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PostgresEncryptedStateBackend,
  auditLogs,
  cloudAccounts,
  createIacStack,
  decideIacStatePurge,
  desc,
  eq,
  iacPlanRuns,
  iacPolicyEvaluations,
  iacStateMetadata,
  managementTransaction,
  readIacRetentionPolicy,
  requestIacPlan,
  requestIacStatePurge,
  saveIacPlanIdentity,
  saveIacRetentionPolicy,
  saveIacSource,
  sql,
  user,
  workspaces,
  type Database,
} from '@cloudpilot/db';
import { createTestDatabase } from '@cloudpilot/db/testing';
import {
  ContainerIacExecutor,
  DockerPlanOnlyRunner,
  IacCredentialBroker,
  IacExecutorRegistry,
  IacSourceWorkspace,
  createDockerExec,
  loadVerifiedDigestsFromEnv,
  sourceDigest,
  type ContainerExecFn,
  type PlanOnlyContainerRunner,
} from '@cloudpilot/provider-core';
import { LIVE_FIXTURE_ACTIONS, liveFixtureState, localProcessExec, packFolder, packTar } from '@cloudpilot/provider-core/testing';
import { createPlanCredentialResolver, createVaultSigner, readDiscoveryDocuments } from './iac-credentials.js';
import { executeIacPlan } from './iac-processor.js';
import { importState, maintainState } from './iac-state.js';

const ISSUER = 'https://identity.example.test';
const STATE_SECRET = 'pipeline-state-secret-a81c';
const SESSION_SECRET = 'pipeline-session-secret-77';
const IMAGES = {
  CLOUDPILOT_IAC_VERIFIED_IMAGES: JSON.stringify({ terraform: { '1.9.8': `local/terraform@sha256:${'0'.repeat(64)}` } }),
};
const live = process.env.CLOUDPILOT_IAC_LIVE;
const fixture = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../../../packages/provider-core/test-fixtures/iac-workspace',
);

// A stand-in for the vault's transit engine: the private key is only ever used inside it.
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const transit = {
  readTransitKeys: async () => ({ latest: 1, publicKeys: { 1: publicKey.export({ type: 'spki', format: 'pem' }).toString() } }),
  signWithTransit: async (_name: string, _version: number, input: string) => sign('sha256', Buffer.from(input), privateKey),
};

describe('IaC plan pipeline', () => {
  let db: Database;
  let close: () => Promise<void>;
  let store: PostgresEncryptedStateBackend;
  let temp: string;
  beforeAll(async () => {
    ({ db, close } = await createTestDatabase());
    await db.insert(user).values(['ada', 'bob'].map((id) => ({ id, name: id, email: `${id}@example.test` })));
    store = new PostgresEncryptedStateBackend(db, 'k1', { k1: randomBytes(32) });
    temp = mkdtempSync(join(tmpdir(), 'cp-iac-pipe-'));
  }, 60_000);
  afterAll(async () => {
    rmSync(temp, { recursive: true, force: true });
    await close();
  });

  /** Issues a session only for a token that verifies against the published keys and expected subject. */
  function fakeSts(expectedSubject: () => string) {
    return (async (url: string, init: { body: string }) => {
      const form = new URLSearchParams(init.body);
      const [head, body, signature] = form.get('WebIdentityToken')!.split('.') as [string, string, string];
      const { jwks } = await readDiscoveryDocuments(transit, ISSUER);
      const { kid } = JSON.parse(Buffer.from(head, 'base64url').toString());
      const jwk = jwks.keys.find((k) => k.kid === kid)!;
      const key = createPublicKey({ key: { kty: jwk.kty, n: jwk.n!, e: jwk.e! }, format: 'jwk' });
      const claims = JSON.parse(Buffer.from(body, 'base64url').toString());
      const valid =
        url === 'https://sts.eu-west-1.amazonaws.com/' &&
        verify('sha256', Buffer.from(`${head}.${body}`), key, Buffer.from(signature, 'base64url')) &&
        claims.iss === ISSUER &&
        claims.sub === expectedSubject();
      if (!valid) return new Response('denied', { status: 403 });
      return Response.json({
        AssumeRoleWithWebIdentityResponse: {
          AssumeRoleWithWebIdentityResult: {
            AssumedRoleUser: { Arn: 'arn:aws:sts::111122223333:assumed-role/cloudpilot-plan/x' },
            Credentials: {
              AccessKeyId: 'ASIAPIPELINE',
              SecretAccessKey: SESSION_SECRET,
              SessionToken: `${SESSION_SECRET}-session`,
              Expiration: Date.now() / 1000 + 900,
            },
          },
        },
      });
    }) as unknown as typeof fetch;
  }

  async function seed(runner: PlanOnlyContainerRunner, options: { provider?: 'aws' | 'cloudflare'; root?: string; images?: NodeJS.ProcessEnv } = {}) {
    const provider = options.provider ?? 'aws';
    const workspaceId = randomUUID();
    const accountId = randomUUID();
    await db.insert(workspaces).values({ id: workspaceId, name: 'Pipe', slug: workspaceId });
    await db.insert(cloudAccounts).values({
      id: accountId,
      workspaceId,
      providerId: provider,
      displayName: 'Prod',
      externalAccountId: '111122223333',
      status: 'connected',
      secretRef: `openbao://secret/workspaces/${workspaceId}/accounts/${accountId}`,
      capabilities: {} as never,
    });
    const tx = <T>(fn: Parameters<typeof managementTransaction<T>>[2]) => managementTransaction(db, workspaceId, fn);
    const stack = await tx((t) =>
      createIacStack(
        t,
        workspaceId,
        {
          accountId,
          name: 'live',
          engine: 'terraform',
          engineVersion: '1.9.8',
          workingDir: 'stacks/live',
          environment: 'staging',
          stateBackend: 'pg_encrypted',
          autoApply: false,
          allowDestroy: false,
        },
        'ada',
        'owner',
      ),
    );
    const scope = { workspaceId, accountId, stackId: stack.id };
    const subject = `workspace:${workspaceId}:account:${accountId}:stack:${stack.id}:phase:plan`;
    const broker = new IacCredentialBroker({ issuer: ISSUER, signer: createVaultSigner(transit), fetchFn: fakeSts(() => subject) });
    const registry = new IacExecutorRegistry();
    registry.register(
      new ContainerIacExecutor({
        engine: 'terraform',
        runner,
        verifiedImages: loadVerifiedDigestsFromEnv(options.images ?? IMAGES),
        workspace: new IacSourceWorkspace({ root: options.root }),
        egressHosts: { aws: ['sts.eu-west-1.amazonaws.com'], cloudflare: ['api.cloudflare.com'] },
        resolveCredentials: createPlanCredentialResolver(db, broker),
      }),
    );
    const setIdentity = () =>
      tx((t) =>
        saveIacPlanIdentity(
          t,
          workspaceId,
          accountId,
          { providerId: 'aws', accountId: '111122223333', roleArn: 'arn:aws:iam::111122223333:role/cloudpilot-plan', region: 'eu-west-1' },
          'ada',
          'owner',
        ),
      );
    const upload = (archive: Buffer) =>
      tx((t) => saveIacSource(t, workspaceId, stack.id, { archive, sha256: sourceDigest(archive), fileCount: 1 }, 'ada', 'owner'));
    const plan = async () => {
      const run = await tx((t) =>
        requestIacPlan(t, workspaceId, stack.id, { trigger: 'manual', mode: 'plan', variables: { app_version: 'v2' } }, 'ada', 'owner', 'c'),
      );
      await executeIacPlan(
        db,
        { runId: run.id, ...scope, credentialVersion: 1, engine: 'terraform', mode: 'plan', correlationId: 'c' },
        registry,
        { stateStore: store, timeoutMs: 60_000 },
      );
      return (await db.select().from(iacPlanRuns).where(eq(iacPlanRuns.id, run.id)))[0]!;
    };
    const audits = async (action: string) =>
      (await db.select().from(auditLogs).where(eq(auditLogs.workspaceId, workspaceId)).orderBy(desc(auditLogs.createdAt))).filter(
        (a) => a.action === action,
      );
    return { scope, subject, tx, setIdentity, upload, plan, audits };
  }
  const neverRuns: PlanOnlyContainerRunner = {
    isAvailable: async () => ({ available: true }),
    execute: async () => {
      throw new Error('must not start');
    },
  };
  const simple = packTar([{ name: 'stacks/live/main.tf' }, { name: 'stacks/live/.terraform.lock.hcl' }]);
  const root = () => mkdtempSync(join(temp, 'src-'));

  it('starts nothing without source, an identity, or a provider with short-lived credentials', async () => {
    const aws = await seed(neverRuns, { root: root() });
    expect(await aws.plan()).toMatchObject({ state: 'failed', errorCode: 'SOURCE_MISSING', sourceId: null });
    await aws.upload(simple);
    expect(await aws.plan()).toMatchObject({ state: 'failed', errorCode: 'CREDENTIALS_UNAVAILABLE' });
    expect(await aws.audits('iac.access.refused')).toHaveLength(1);
    const cloudflare = await seed(neverRuns, { root: root(), provider: 'cloudflare' });
    await cloudflare.upload(simple);
    expect(await cloudflare.plan()).toMatchObject({ state: 'failed', errorCode: 'CREDENTIALS_UNSUPPORTED' });
  });

  it('runs exactly the source recorded for the run, and blocks a resource it cannot interpret', async () => {
    const plan = JSON.stringify({
      format_version: '1.2',
      resource_changes: [
        { address: 'aws_new.x', type: 'aws_new', provider_name: 'a/b/aws', change: { actions: ['create'], after: {}, after_unknown: {} } },
      ],
    });
    const s = await seed(
      {
        isAvailable: async () => ({ available: true }),
        execute: async () => ({
          stage: 'show', exitCode: 2, stdout: '', stderr: '', timedOut: false, cancelled: false, durationMs: 1, planJson: plan,
        }),
      },
      { root: root() },
    );
    await s.setIdentity();
    await s.upload(simple);
    const run = await s.plan();
    expect(run).toMatchObject({ state: 'succeeded', sourceSha256: sourceDigest(simple) });
    const [policy] = await db.select().from(iacPolicyEvaluations).where(eq(iacPolicyEvaluations.runId, run.id));
    expect(policy).toMatchObject({ passed: false, violations: [{ ruleId: 'IAC-POL-007' }] });
    const [issued] = await s.audits('iac.access.issued');
    expect(issued!.metadata).toMatchObject({ subject: s.subject, provider: 'aws' });
    expect(JSON.stringify(issued)).not.toContain(SESSION_SECRET);
  });

  it('carries out approved purges during maintenance, also when no key is configured', async () => {
    const s = await seed(neverRuns);
    await store.putVersion(s.scope, { plaintextState: '{}', lineage: 'l', serial: 1 });
    const { workspaceId, stackId, accountId } = s.scope;
    await db.update(cloudAccounts).set({ status: 'disconnected', detachedAt: new Date() }).where(eq(cloudAccounts.id, accountId));
    await s.tx(async (t) =>
      saveIacRetentionPolicy(t, workspaceId, { ...(await readIacRetentionPolicy(t, workspaceId)), minRetentionDays: 0 }, 'ada', 'owner'),
    );
    const request = await s.tx((t) =>
      requestIacStatePurge(t, workspaceId, stackId, { confirmation: 'Prod/live', reason: 'Closed down' }, 'ada', 'owner'),
    );
    await maintainState(db, undefined);
    expect(await store.listVersions(s.scope)).toHaveLength(1);
    await s.tx((t) => decideIacStatePurge(t, workspaceId, request.id, { decision: 'approved', reason: 'Yes' }, 'bob', 'owner'));
    await maintainState(db, undefined);
    expect(await store.listVersions(s.scope)).toEqual([]);
    expect(await s.audits('iac.state.purge_completed')).toHaveLength(1);
  });

  /**
   * The whole path with a real Terraform: uploaded source, encrypted saved state, temporary cloud
   * session, inspection, and policy. See provider-core's iac-runner-live.test.ts for the two modes.
   */
  it.runIf(live)('plans the same result twice from saved state, verified source, and temporary credentials', async () => {
    let sourceRoot: string | undefined;
    let real: ContainerExecFn = createDockerExec();
    if (live === 'local') {
      sourceRoot = join(temp, 'live-source');
      mkdirSync(sourceRoot);
      real = localProcessExec({
        terraform: process.env.CLOUDPILOT_IAC_TERRAFORM_BIN!,
        mirror: process.env.CLOUDPILOT_IAC_PROVIDER_MIRROR!,
        workspaceRoot: sourceRoot,
        temp,
      });
    }
    const commands: string[] = [];
    const credentialSteps = new Set<string>();
    const exec: ContainerExecFn = (binary, args, options) => {
      commands.push(args.join(' '));
      if (JSON.stringify(options.env ?? {}).includes(SESSION_SECRET)) credentialSteps.add(args[args.indexOf('terraform') + 1]!);
      return real(binary, args, options);
    };
    const s = await seed(new DockerPlanOnlyRunner(exec, { egressProxyUrl: 'http://egress-proxy:3128' }), {
      root: sourceRoot,
      images: live === 'local' ? IMAGES : process.env,
    });
    const archive = packFolder(fixture);
    await s.setIdentity();
    await s.upload(archive);
    await importState(store, s.scope, liveFixtureState(STATE_SECRET));

    const [first, second] = [await s.plan(), await s.plan()];
    for (const run of [first, second]) {
      expect(run).toMatchObject({ state: 'succeeded', errorCode: null, sourceSha256: sourceDigest(archive) });
      expect(run.summary!.resourceChanges.map((c) => `${c.address} ${c.action}`).sort()).toEqual(LIVE_FIXTURE_ACTIONS);
      const [policy] = await db.select().from(iacPolicyEvaluations).where(eq(iacPolicyEvaluations.runId, run.id));
      // Both deletions block; every other resource could be interpreted.
      expect(policy!.violations.map((v) => v.ruleId)).toEqual(['IAC-POL-001', 'IAC-POL-001']);
    }
    expect(second.planDigest).toBe(first.planDigest);
    // Read-only: the saved state is the one that was imported, and nothing holds the lock.
    const [meta] = await db.select().from(iacStateMetadata).where(eq(iacStateMetadata.stackId, s.scope.stackId));
    expect(meta).toMatchObject({ serial: 7, lockedByRunId: null });
    expect(await store.listVersions(s.scope)).toHaveLength(1);
    expect(readdirSync(sourceRoot ?? '/var/lib/cloudpilot/iac-ro')).toEqual([]);

    expect([...credentialSteps]).toEqual(['plan']);
    expect(commands.some((c) => c.includes(STATE_SECRET) || c.includes(SESSION_SECRET))).toBe(false);
    expect(await s.audits('iac.access.issued')).toHaveLength(2);
    const tables = (await db.execute(sql`select table_name from information_schema.tables where table_schema = 'public'`)).rows;
    expect(tables.length).toBeGreaterThan(60);
    for (const { table_name: table } of tables as Array<{ table_name: string }>) {
      const { rows } = await db.execute(
        sql`select 1 from ${sql.identifier(table)} t where strpos(t::text, ${STATE_SECRET}) > 0 or strpos(t::text, ${SESSION_SECRET}) > 0 limit 1`,
      );
      expect(rows, table).toEqual([]);
    }
  }, 120_000);
});
