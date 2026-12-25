import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  ContainerIacExecutor,
  IacCredentialError,
  IacSourceWorkspace,
  createDockerExec,
  evaluateIacPolicy,
  parsePlanJson,
  sourceDigest,
  summarizePlanChanges,
  type IacPlanContext,
  type RunnerExecutionRequest,
  type RunnerExecutionResponse,
} from './index.js';
import { packTar } from './testing.js';

const change = (actions: string[], extra: Record<string, unknown> = {}) => ({
  address: `aws_s3_bucket.${actions.join('_').replace('-', '')}`,
  type: 'aws_s3_bucket',
  provider_name: 'registry.terraform.io/hashicorp/aws',
  change: { actions, before: { password: 'value-in-plan' }, after: null },
  ...extra,
});
const planJson = (resource_changes: unknown[], extra: Record<string, unknown> = {}) =>
  JSON.stringify({ format_version: '1.2', resource_changes, ...extra });

describe('plan JSON parsing', () => {
  it('counts every action, treats a replacement as a deletion, and copies no resource values', () => {
    const changes = parsePlanJson(
      planJson([
        change(['no-op']),
        change(['create']),
        change(['update']),
        change(['delete']),
        change(['delete', 'create'], { action_reason: 'replace_because_cannot_update' }),
        change(['create', 'delete']),
        change(['read']),
      ]),
    );
    expect(summarizePlanChanges(changes)).toMatchObject({
      noOp: 1,
      add: 3,
      change: 1,
      destroy: 3,
      hasDestructiveChanges: true,
    });
    expect(changes[4]).toEqual({
      address: 'aws_s3_bucket.delete_create',
      type: 'aws_s3_bucket',
      provider: 'hashicorp/aws',
      action: 'delete',
      reason: 'replace_because_cannot_update',
    });
    expect(JSON.stringify(changes)).not.toContain('value-in-plan');
  });

  it.each([
    ['text that is not JSON', 'Error: secret-text'],
    ['another format', planJson([], { format_version: '2.0' })],
    ['an errored plan', planJson([], { errored: true })],
    ['an incomplete plan', planJson([], { complete: false })],
    ['an unknown action', planJson([change(['forget'])])],
    ['a missing change', planJson([{ address: 'a.b', type: 'a', provider_name: 'x' }])],
    ['a missing address', planJson([change(['create'], { address: undefined })])],
    ['too many resources', planJson(Array.from({ length: 201 }, () => change(['no-op'])))],
  ])('refuses %s instead of returning a partial plan', (_name, raw) => {
    expect(() => parsePlanJson(raw)).toThrow(/^Plan (output )?has/);
  });
});

describe('ContainerIacExecutor', () => {
  const root = mkdtempSync(join(tmpdir(), 'cp-iac-exec-'));
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  const archive = packTar([
    { name: 'stacks/a/main.tf', content: 'resource "aws_s3_bucket" "create" {}' },
    { name: 'stacks/a/.terraform.lock.hcl' },
  ]);
  const ctx: IacPlanContext = {
    workspaceId: 'ws',
    accountId: 'acc',
    stackId: 'stk',
    runId: 'run_exec_1',
    providerId: 'cloudflare',
    engine: 'terraform',
    engineVersion: '1.9.8',
    workingDir: 'stacks/a',
    stateRef: 'ref',
    credentialVersion: 1,
    credentialRef: 'ref',
    variables: { size: 2 },
    currentState: { content: '{"state":1}', serial: 1, lineage: 'l' },
    source: { archive, sha256: sourceDigest(archive) },
    signal: new AbortController().signal,
  };
  const TOKEN = 'short-lived-token-value';
  async function plan(
    response: Partial<RunnerExecutionResponse>,
    overrides: Partial<IacPlanContext> = {},
    issue: () => Promise<string> = async () => TOKEN,
  ) {
    const requests: RunnerExecutionRequest[] = [];
    let issued = 0;
    let mounted: string[] = [];
    const executor = new ContainerIacExecutor({
      engine: 'terraform',
      verifiedImages: { terraform: { '1.9.8': `hashicorp/terraform@sha256:${'a'.repeat(64)}` } },
      egressHosts: { cloudflare: ['api.cloudflare.com'] },
      workspace: new IacSourceWorkspace({ root }),
      resolveCredentials: async () => {
        issued++;
        return { providerId: 'cloudflare', env: { CLOUDFLARE_API_TOKEN: await issue() } };
      },
      runner: {
        isAvailable: async () => ({ available: true }),
        execute: async (request) => {
          requests.push(request);
          mounted = readdirSync(join(root, ctx.runId, 'stacks/a'));
          return {
            stage: 'show',
            exitCode: 0,
            stdout: '',
            stderr: '',
            timedOut: false,
            cancelled: false,
            durationMs: 1,
            ...response,
          };
        },
      },
    });
    const result = await executor.plan({ ...ctx, ...overrides });
    expect(readdirSync(root)).toEqual([]);
    return { result, request: requests[0]!, issued, mounted };
  }

  it('passes the real state, credentials, and hosts to the runner and returns the parsed plan', async () => {
    const { result, request, mounted } = await plan({ exitCode: 2, planJson: planJson([change(['create'])]) });
    expect(mounted.sort()).toEqual(['.terraform.lock.hcl', 'main.tf']);
    expect(request).toMatchObject({
      state: '{"state":1}',
      credentials: { env: { CLOUDFLARE_API_TOKEN: TOKEN } },
      spec: { networkMode: 'restricted_egress', allowedEgressHosts: ['api.cloudflare.com'] },
    });
    expect(request.spec.commandArgs).toContain('-var=size=2');
    expect(result).toMatchObject({ status: 'succeeded', exitCode: 2, summary: { add: 1 } });
    // A plan does not change state, so there is nothing new to save.
    expect(result.newState).toBeUndefined();
  });

  it.each([
    ['has no source', { source: null }, 'SOURCE_MISSING'],
    ['has source that differs from the pinned digest', { source: { archive, sha256: '0'.repeat(64) } }, 'SOURCE_INTEGRITY'],
    ['has source without its working directory', { workingDir: 'stacks/other' }, 'SOURCE_INVALID'],
  ])('starts no container and issues no credentials when the stack %s', async (_name, overrides, errorCode) => {
    const { result, request, issued } = await plan({}, overrides);
    expect(result).toMatchObject({ status: 'failed', errorCode });
    expect(request).toBeUndefined();
    expect(issued).toBe(0);
  });

  it('starts no container without credentials', async () => {
    const { result, request } = await plan({}, {}, async () => {
      throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'No plan identity');
    });
    expect(result).toMatchObject({ status: 'failed', errorCode: 'CREDENTIALS_UNAVAILABLE' });
    expect(request).toBeUndefined();
  });

  it('lets policy judge the planned configuration, not only the action', async () => {
    const bucket = (after: unknown) => change(['create'], { change: { actions: ['create'], before: null, after } });
    const judge = async (entry: unknown) => {
      const { result } = await plan({ exitCode: 2, planJson: planJson([entry]) });
      const policy = evaluateIacPolicy({ environment: 'development', summary: result.summary! });
      return policy.violations.filter((v) => v.blocking).map((v) => v.ruleId);
    };
    expect(await judge(bucket({ acl: 'private' }))).toEqual([]);
    expect(await judge(bucket({ acl: 'public-read' }))).toEqual(['IAC-POL-002']);
    expect(await judge(bucket(null))).toEqual(['IAC-POL-007']);
  });

  it.each([
    [{ stage: 'start', exitCode: 125 }, 'failed', 'RUNNER_START_FAILED'],
    [{ stage: 'state', exitCode: 1 }, 'failed', 'STATE_INJECTION_FAILED'],
    [{ stage: 'init', exitCode: 1 }, 'failed', 'INIT_FAILED'],
    [{ stage: 'command', exitCode: 1 }, 'failed', 'PLAN_FAILED'],
    [{ stage: 'show', exitCode: 1 }, 'failed', 'PLAN_UNPARSABLE'],
    [{ planJson: planJson([change(['forget'])]) }, 'failed', 'PLAN_UNPARSABLE'],
    [{ stage: 'command', exitCode: 124, timedOut: true }, 'failed', 'TIMEOUT'],
    [{ stage: 'command', exitCode: 130, cancelled: true }, 'cancelled', 'CANCELLED'],
  ] as const)('reports %o as %s with %s and no summary', async (response, status, errorCode) => {
    const { result } = await plan({ stderr: `failed using ${TOKEN}`, ...response });
    expect(result).toMatchObject({ status, errorCode });
    expect(result.summary).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });
});

describe('createDockerExec', () => {
  const node = (script: string, options = {}) =>
    createDockerExec(process.execPath, { prefixArgs: ['-e', script], ...options });
  const options = () => ({ timeoutMs: 10_000, signal: new AbortController().signal });

  it('passes arguments literally, delivers stdin, and hides the worker environment', async () => {
    process.env.WORKER_ONLY_SECRET = 'must-not-pass';
    try {
      const res = await node(
        `process.stdin.on('data', (d) => process.stdout.write(d)).on('end', () => {
           console.log(JSON.stringify([process.argv.slice(1), process.env.WORKER_ONLY_SECRET, process.env.GIVEN]));
           process.exitCode = 2; })`,
      )('docker', ['$(id)', '; echo x'], { ...options(), input: 'state|', env: { GIVEN: 'yes' } });
      expect(res).toEqual({
        exitCode: 2,
        stdout: 'state|[["$(id)","; echo x"],null,"yes"]\n',
        stderr: '',
      });
    } finally {
      delete process.env.WORKER_ONLY_SECRET;
    }
  });

  it('ends the process on cancel, time limit, or too much output', async () => {
    const hang = node('setInterval(() => {}, 1000)');
    await expect(hang('docker', [], { ...options(), timeoutMs: 100 })).rejects.toThrow();
    await expect(hang('docker', [], { ...options(), signal: AbortSignal.timeout(100) })).rejects.toThrow();
    await expect(
      node(`process.stdout.write('x'.repeat(100000)); setInterval(() => {}, 1000)`, {
        maxOutputBytes: 1000,
      })('docker', [], options()),
    ).rejects.toThrow('exceeded');
  });
});
