import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  ContainerIacExecutor,
  DockerPlanOnlyRunner,
  IacSourceWorkspace,
  createDockerExec,
  loadVerifiedDigestsFromEnv,
  sourceDigest,
  type ContainerExecFn,
  type IacPlanContext,
} from './index.js';
import { LIVE_FIXTURE_ACTIONS, liveFixtureState, localProcessExec, packFolder } from './testing.js';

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

const state = liveFixtureState(STATE_SECRET);

describe.runIf(mode)(`real Terraform through the production runner (${mode})`, () => {
  let temp: string;
  let images: Parameters<typeof loadVerifiedDigestsFromEnv>[0] = process.env;
  const calls: Array<readonly string[]> = [];
  const probes: Array<(name: string) => Promise<void>> = [];
  const probeErrors: unknown[] = [];
  let workspaceRoot: string | undefined;
  const archive = packFolder(fixture);
  let beforePlan: (() => Promise<void>) | undefined;
  let exec: ContainerExecFn;

  beforeAll(() => {
    if (mode !== 'docker' && mode !== 'local') throw new Error('CLOUDPILOT_IAC_LIVE must be docker or local');
    temp = mkdtempSync(join(tmpdir(), 'cp-iac-live-'));
    let real = createDockerExec();
    if (mode === 'local') {
      workspaceRoot = join(temp, 'source');
      mkdirSync(workspaceRoot);
      real = localProcessExec({
        terraform: process.env.CLOUDPILOT_IAC_TERRAFORM_BIN!,
        mirror: process.env.CLOUDPILOT_IAC_PROVIDER_MIRROR!,
        workspaceRoot,
        temp,
      });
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
      // Thrown here, the runner would report a failed check as a failed plan and hide the reason.
      if (args.includes('plan')) {
        for (const probe of probes) await probe(args[args.indexOf('terraform') - 1]!).catch((e) => probeErrors.push(e));
      }
      return res;
    };
  });
  afterAll(() => {
    rmSync(temp, { recursive: true, force: true });
  });

  function plan(currentState: IacPlanContext['currentState'], overrides: Partial<IacPlanContext> = {}, timeoutMs = 60_000) {
    const runId = `run_live_${randomUUID().slice(0, 8)}`;
    calls.length = 0;
    return new ContainerIacExecutor({
      engine: 'terraform',
      runner: new DockerPlanOnlyRunner(exec),
      workspace: new IacSourceWorkspace({ root: workspaceRoot }),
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
      source: { archive, sha256: sourceDigest(archive) },
      signal: new AbortController().signal,
      ...overrides,
    });
  }
  const current = { content: state, serial: 7, lineage: 'live-fixture' };

  it('classifies existing, changed, replaced, removed, vanished, and new resources from real state', async () => {
    const result = await plan(current);
    expect(result, JSON.stringify(result.logs)).toMatchObject({ status: 'succeeded', exitCode: 2 });
    const actions = result.summary!.resourceChanges.map((c) => `${c.address} ${c.action}`).sort();
    expect(actions).toEqual(LIVE_FIXTURE_ACTIONS);
    expect(result.summary).toMatchObject({ noOp: 1, change: 1, destroy: 2, hasDestructiveChanges: true });

    expect(JSON.stringify(result)).not.toContain(STATE_SECRET);
    expect(JSON.stringify(calls)).not.toContain(STATE_SECRET);
    // The unpacked source is gone as soon as the plan ends.
    expect(readdirSync(workspaceRoot ?? '/var/lib/cloudpilot/iac-ro')).toEqual([]);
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

      // Process 1, and a process started through `docker exec`, which is how Terraform runs.
      for (const pid of ['1', 'self']) {
        const { stdout } = await run('exec', name, '/bin/cat', `/proc/${pid}/status`);
        expect(stdout, pid).toMatch(/^Uid:\s+65532\s+65532\s+65532\s+65532$/m);
        expect(stdout, pid).toMatch(/^CapEff:\s+0{16}$/m);
        expect(stdout, pid).toMatch(/^CapBnd:\s+0{16}$/m);
        expect(stdout, pid).toMatch(/^NoNewPrivs:\s+1$/m);
      }
      // Each refusal must have the expected reason: a missing program also exits with an error.
      const [tmpfs] = Object.keys(info.HostConfig.Tmpfs);
      expect(await run('exec', name, '/bin/touch', `${tmpfs}/probe`)).toMatchObject({ exitCode: 0 });
      for (const path of ['/probe', '/workspace/probe', '/cloudpilot/providers/probe']) {
        expect((await run('exec', name, '/bin/touch', path)).stderr, path).toContain('Read-only file system');
      }
      const routes = (await run('exec', name, '/bin/cat', '/proc/net/route')).stdout.trim().split('\n');
      expect(routes).toEqual([expect.stringMatching(/^Iface\s+Destination/)]);
      expect((await run('exec', name, '/bin/ls', '/var/run/docker.sock')).stderr).toContain('No such file or directory');
    });
    const result = await plan(current);
    probes.length = 0;
    if (probeErrors.length > 0) throw probeErrors[0];
    expect(result, JSON.stringify(result.logs)).toMatchObject({ status: 'succeeded' });
    expect(container).not.toBe('');
    expect((await run('ps', '-aq', '--filter', `name=${container}`)).stdout.trim()).toBe('');
    expect(existsSync('/tmp/cloudpilot-iac-run_live')).toBe(false);
  }, 60_000);
});
