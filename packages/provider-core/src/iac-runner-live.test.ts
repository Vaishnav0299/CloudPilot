import { createHash, randomUUID } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  ContainerIacExecutor,
  DockerPlanOnlyRunner,
  createDockerExec,
  loadVerifiedDigestsFromEnv,
  type ContainerExecFn,
  type IacPlanContext,
} from './index.js';

/**
 * Drives the production runner and executor with a real Terraform binary and provider.
 * CLOUDPILOT_IAC_LIVE=docker: in real containers. Needs CLOUDPILOT_IAC_VERIFIED_IMAGES, a writable
 *   /var/lib/cloudpilot/iac-ro, and an unpacked mirror in /var/lib/cloudpilot/iac-providers/terraform.
 * CLOUDPILOT_IAC_LIVE=local: the docker commands are translated to local processes, which proves plan
 *   correctness but NOT container isolation. Needs CLOUDPILOT_IAC_TERRAFORM_BIN and
 *   CLOUDPILOT_IAC_PROVIDER_MIRROR.
 */
const mode = process.env.CLOUDPILOT_IAC_LIVE;
const fixture = resolve(dirname(fileURLToPath(import.meta.url)), '../test-fixtures/iac-workspace');
const STATE_SECRET = 'state-only-secret-5d1e';

const fileAttributes = (name: string, content: string) => {
  const hash = (algorithm: string, encoding: 'hex' | 'base64') =>
    createHash(algorithm).update(content).digest(encoding);
  return {
    content,
    content_base64: null,
    content_base64sha256: hash('sha256', 'base64'),
    content_base64sha512: hash('sha512', 'base64'),
    content_md5: hash('md5', 'hex'),
    content_sha1: hash('sha1', 'hex'),
    content_sha256: hash('sha256', 'hex'),
    content_sha512: hash('sha512', 'hex'),
    directory_permission: '0777',
    file_permission: '0777',
    filename: `./${name}.txt`,
    id: hash('sha1', 'hex'),
    sensitive_content: null,
    source: null,
  };
};
const resource = (type: string, name: string, provider: string, attributes: unknown) => ({
  mode: 'managed',
  type,
  name,
  provider: `provider["${provider}"]`,
  instances: [{ schema_version: 0, attributes, sensitive_attributes: [] }],
});
const localFile = (name: string, content: string) =>
  resource('local_file', name, 'registry.terraform.io/hashicorp/local', fileAttributes(name, content));
const terraformData = (name: string, input: string) =>
  resource('terraform_data', name, 'terraform.io/builtin/terraform', {
    id: randomUUID(),
    input: { value: input, type: 'string' },
    output: { value: input, type: 'string' },
    triggers_replace: null,
  });
const state = JSON.stringify({
  version: 4,
  terraform_version: '1.9.8',
  serial: 7,
  lineage: 'live-fixture',
  outputs: { secret: { value: STATE_SECRET, type: 'string', sensitive: true } },
  resources: [
    localFile('existing', 'existing'),
    localFile('replaced', 'old'),
    localFile('vanished', 'vanished'),
    terraformData('app', 'v1'),
    terraformData('removed', 'gone'),
  ],
  check_results: null,
});

describe.runIf(mode)(`real Terraform through the production runner (${mode})`, () => {
  let temp: string;
  let images: Parameters<typeof loadVerifiedDigestsFromEnv>[0] = process.env;
  const calls: Array<readonly string[]> = [];
  const probes: Array<(name: string) => Promise<void>> = [];
  const workspaces: string[] = [];
  let beforePlan: (() => Promise<void>) | undefined;
  let exec: ContainerExecFn;

  beforeAll(() => {
    if (mode !== 'docker' && mode !== 'local') throw new Error('CLOUDPILOT_IAC_LIVE must be docker or local');
    temp = mkdtempSync(join(tmpdir(), 'cp-iac-live-'));
    const real =
      mode === 'docker'
        ? createDockerExec()
        : localProcesses(process.env.CLOUDPILOT_IAC_TERRAFORM_BIN!, process.env.CLOUDPILOT_IAC_PROVIDER_MIRROR!);
    if (mode === 'local') {
      images = {
        CLOUDPILOT_IAC_VERIFIED_IMAGES: JSON.stringify({
          terraform: { '1.9.8': `local/terraform@sha256:${'0'.repeat(64)}` },
        }),
      };
    }
    exec = async (binary, args, options) => {
      calls.push(args);
      if (args.includes('plan')) await beforePlan?.();
      const res = await real(binary, args, options);
      if (args.includes('plan')) for (const probe of probes) await probe(args[args.indexOf('terraform') - 1]!);
      return res;
    };
  });
  afterAll(() => {
    for (const dir of [temp, ...workspaces]) rmSync(dir, { recursive: true, force: true });
  });

  /** Maps the runner's docker commands to local processes and its container paths to local folders. */
  function localProcesses(terraform: string, mirror: string): ContainerExecFn {
    const containers = new Map<string, { env: Record<string, string>; cwd: string; tmpfs: string }>();
    return async (_binary, args, options) => {
      const ok = { exitCode: 0, stdout: '', stderr: '' };
      if (args[0] === 'rm') {
        const c = containers.get(args[2]!);
        // Docker ends every process with the container; here a killed plugin may need a moment.
        if (c) rmSync(join(temp, 'fs', c.tmpfs), { recursive: true, force: true, maxRetries: 20, retryDelay: 50 });
        return ok;
      }
      const map = (value: string) =>
        value
          .replace('/cloudpilot/providers', mirror.replaceAll('\\', '/'))
          .replace('/workspace', fixture.replaceAll('\\', '/'))
          .replace('/tmp/cloudpilot-iac-', `${temp.replaceAll('\\', '/')}/fs/tmp/cloudpilot-iac-`);
      const after = (flag: string) => args.flatMap((a, i) => (args[i - 1] === flag ? [a] : []));
      if (args[0] === 'run') {
        const tmpfs = after('--tmpfs')[0]!.split(':')[0]!;
        mkdirSync(join(temp, 'fs', tmpfs), { recursive: true });
        const env = Object.fromEntries(
          after('-e').map((e) => [e.slice(0, e.indexOf('=')), map(e.slice(e.indexOf('=') + 1))]),
        );
        const tmp = map(tmpfs);
        containers.set(after('--name')[0]!, { env: { ...env, TMP: tmp, TEMP: tmp }, cwd: map(after('-w')[0]!), tmpfs });
        return ok;
      }
      const at = args.findIndex((a) => containers.has(a));
      const container = containers.get(args[at]!)!;
      const [program, ...rest] = args.slice(at + 1);
      if (program === '/bin/dd') {
        writeFileSync(map(rest[0]!.slice(3)), options.input ?? '');
        return ok;
      }
      return createDockerExec(terraform, { prefixArgs: [`-chdir=${container.cwd}`] })('docker', rest.map(map), {
        ...options,
        env: { ...container.env, ...options.env },
      });
    };
  }

  function plan(currentState: IacPlanContext['currentState'], overrides: Partial<IacPlanContext> = {}, timeoutMs = 60_000) {
    const runId = `run_live_${randomUUID().slice(0, 8)}`;
    if (mode === 'docker') {
      const workspace = `/var/lib/cloudpilot/iac-ro/${runId}`;
      cpSync(fixture, workspace, { recursive: true });
      workspaces.push(workspace);
    }
    calls.length = 0;
    return new ContainerIacExecutor({
      engine: 'terraform',
      runner: new DockerPlanOnlyRunner(exec),
      verifiedImages: loadVerifiedDigestsFromEnv(images),
      timeoutMs,
    }).plan({
      workspaceId: 'ws',
      accountId: 'acc',
      stackId: 'stk',
      runId,
      providerId: 'mock',
      engine: 'terraform',
      engineVersion: '1.9.8',
      workingDir: 'stacks/live',
      stateRef: 'ref',
      credentialVersion: 1,
      credentialRef: 'ref',
      variables: { app_version: 'v2' },
      currentState,
      signal: new AbortController().signal,
      ...overrides,
    });
  }
  const current = { content: state, serial: 7, lineage: 'live-fixture' };
  const before = readdirSync(join(fixture, 'stacks/live')).sort();

  it('classifies existing, changed, replaced, removed, vanished, and new resources from real state', async () => {
    const result = await plan(current);
    expect(result, JSON.stringify(result.logs)).toMatchObject({ status: 'succeeded', exitCode: 2 });
    const actions = result.summary!.resourceChanges.map((c) => `${c.address} ${c.action}`).sort();
    expect(actions).toEqual([
      'local_file.added create',
      'local_file.existing no-op',
      'local_file.replaced create',
      'local_file.replaced delete',
      'local_file.vanished create',
      'terraform_data.app update',
      'terraform_data.removed delete',
    ]);
    expect(result.summary).toMatchObject({ noOp: 1, change: 1, destroy: 2, hasDestructiveChanges: true });

    expect(JSON.stringify(result)).not.toContain(STATE_SECRET);
    expect(JSON.stringify(calls)).not.toContain(STATE_SECRET);
    expect(readdirSync(join(fixture, 'stacks/live')).sort()).toEqual(before);
  }, 60_000);

  it('would report everything as new without state, which is why the worker refuses to plan then', async () => {
    const result = await plan(null);
    expect(new Set(result.summary!.resourceChanges.map((c) => c.action))).toEqual(new Set(['create']));
    expect(result.summary).toMatchObject({ add: 5, destroy: 0, hasDestructiveChanges: false });
    expect(result.logs).toContainEqual(
      expect.objectContaining({ level: 'warn', message: expect.stringContaining('No saved state') }),
    );
  }, 60_000);

  it('fails without a summary for corrupt state, a missing variable, a time limit, and a cancellation', async () => {
    const corrupt = await plan({ ...current, content: `{"version":4,"broken":"${STATE_SECRET}` });
    expect(corrupt).toMatchObject({ status: 'failed', errorCode: 'PLAN_FAILED' });
    const variable = await plan(current, { variables: {} });
    expect(variable).toMatchObject({ status: 'failed', errorCode: 'PLAN_FAILED' });
    // Both interruptions arrive while Terraform is running, 100 ms after the plan command starts.
    const started = Date.now();
    beforePlan = () => new Promise((done) => setTimeout(done, 2_900 - (Date.now() - started)));
    const limited = await plan(current, {}, 3_000);
    expect(limited).toMatchObject({ status: 'failed', errorCode: 'TIMEOUT' });
    const controller = new AbortController();
    beforePlan = async () => void setTimeout(() => controller.abort(), 100);
    const cancelled = await plan(current, { signal: controller.signal });
    beforePlan = undefined;
    expect(cancelled).toMatchObject({ status: 'cancelled', errorCode: 'CANCELLED' });
    for (const result of [corrupt, variable, limited, cancelled]) expect(result.summary).toBeUndefined();
    expect(JSON.stringify([corrupt, variable, limited, cancelled])).not.toContain(STATE_SECRET);
    expect(calls.at(-1)![0]).toBe('rm');
    if (mode === 'local') {
      // Windows lists a deleted folder until the killed process has closed its handles.
      await vi.waitFor(() => expect(readdirSync(join(temp, 'fs/tmp'))).toEqual([]), 5_000);
    }
  }, 120_000);

  it.runIf(mode === 'docker')('runs in a container that matches the hardening rules and is removed after', async () => {
    const docker = createDockerExec();
    const run = (...args: string[]) =>
      docker('docker', args, { timeoutMs: 15_000, signal: new AbortController().signal });
    let container = '';
    probes.push(async (name) => {
      container = name;
      const [info] = JSON.parse((await run('inspect', name)).stdout);
      expect(info.Config.User).toBe('65532:65532');
      expect(info.HostConfig).toMatchObject({
        ReadonlyRootfs: true,
        NetworkMode: 'none',
        Privileged: false,
        PidsLimit: 64,
        Memory: 512 * 1024 * 1024,
      });
      expect(info.HostConfig.CapDrop).toEqual(['ALL']);
      expect(info.HostConfig.SecurityOpt).toContain('no-new-privileges');
      expect(info.Mounts.filter((m: { Type: string; RW: boolean }) => m.Type === 'bind' && m.RW)).toEqual([]);
      expect(JSON.stringify(info)).not.toContain(STATE_SECRET);

      expect((await run('exec', name, '/bin/id', '-u')).stdout.trim()).toBe('65532');
      for (const path of ['/probe', '/workspace/probe', '/cloudpilot/providers/probe']) {
        expect((await run('exec', name, '/bin/touch', path)).exitCode, path).not.toBe(0);
      }
      expect((await run('exec', name, '/bin/cat', '/proc/net/route')).stdout.trim().split('\n')).toHaveLength(1);
      expect((await run('exec', name, '/bin/cat', '/proc/1/status')).stdout).toMatch(/CapEff:\s+0{16}/);
      expect((await run('exec', name, '/bin/ls', '/var/run/docker.sock')).exitCode).not.toBe(0);
    });
    try {
      expect(await plan(current)).toMatchObject({ status: 'succeeded' });
    } finally {
      probes.length = 0;
    }
    expect(container).not.toBe('');
    expect((await run('ps', '-aq', '--filter', `name=${container}`)).stdout.trim()).toBe('');
    expect(existsSync('/tmp/cloudpilot-iac-run_live')).toBe(false);
  }, 60_000);
});
