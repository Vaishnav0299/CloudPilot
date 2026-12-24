import { describe, expect, it } from 'vitest';
import {
  ContainerIacExecutor,
  createDockerExec,
  parsePlanJson,
  summarizePlanChanges,
  type IacPlanContext,
  type RunnerExecutionRequest,
  type RunnerExecutionResponse,
} from './index.js';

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
    signal: new AbortController().signal,
  };
  const TOKEN = 'short-lived-token-value';
  async function plan(response: Partial<RunnerExecutionResponse>) {
    const requests: RunnerExecutionRequest[] = [];
    const executor = new ContainerIacExecutor({
      engine: 'terraform',
      verifiedImages: { terraform: { '1.9.8': `hashicorp/terraform@sha256:${'a'.repeat(64)}` } },
      egressHosts: { cloudflare: ['api.cloudflare.com'] },
      resolveCredentials: async () => ({
        providerId: 'cloudflare',
        env: { CLOUDFLARE_API_TOKEN: TOKEN },
      }),
      runner: {
        isAvailable: async () => ({ available: true }),
        execute: async (request) => {
          requests.push(request);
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
    return { result: await executor.plan(ctx), request: requests[0]! };
  }

  it('passes the real state, credentials, and hosts to the runner and returns the parsed plan', async () => {
    const { result, request } = await plan({ exitCode: 2, planJson: planJson([change(['create'])]) });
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
