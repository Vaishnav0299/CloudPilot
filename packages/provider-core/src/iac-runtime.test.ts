import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  DockerPlanOnlyRunner,
  InMemoryEncryptedStateBackend,
  UnavailableContainerRunner,
  buildDockerRunArgs,
  buildIsolatedPlanSpec,
  classifyDrift,
  decryptStateEnvelope,
  encryptStateEnvelope,
  evaluateIacPolicy,
  evaluateWithOpaHttp,
  loadVerifiedDigestsFromEnv,
  resolveVerifiedImageRef,
  summarizePlanChanges,
  validateIsolatedPlanSpec,
  type ContainerExecFn,
} from './index.js';

const TEST_VERIFIED_IMAGES = {
  terraform: {
    '1.9.8': `hashicorp/terraform:1.9.8@sha256:${'a'.repeat(64)}`,
  },
  opentofu: {
    '1.8.4': `ghcr.io/opentofu/opentofu:1.8.4@sha256:${'b'.repeat(64)}`,
  },
};

describe('Phase 7.2 isolated container runner', () => {
  it('fails closed when no verified digest is configured and builds hardened Docker args when supplied', () => {
    expect(() => resolveVerifiedImageRef('terraform', '1.9.8')).toThrow('No verified sha256-pinned');
    expect(loadVerifiedDigestsFromEnv({})).toEqual({});
    expect(() =>
      loadVerifiedDigestsFromEnv({ CLOUDPILOT_IAC_VERIFIED_IMAGES: 'not-json' }),
    ).toThrow('valid JSON');
    expect(() =>
      loadVerifiedDigestsFromEnv({
        CLOUDPILOT_IAC_VERIFIED_IMAGES: JSON.stringify({
          terraform: { '1.9.8': 'hashicorp/terraform:1.9.8' },
        }),
      }),
    ).toThrow('sha256 digest');
    const loaded = loadVerifiedDigestsFromEnv({
      CLOUDPILOT_IAC_VERIFIED_IMAGES: JSON.stringify(TEST_VERIFIED_IMAGES),
    });
    expect(resolveVerifiedImageRef('opentofu', '1.8.4', loaded)).toBe(
      TEST_VERIFIED_IMAGES.opentofu['1.8.4'],
    );

    const spec = buildIsolatedPlanSpec({
      engine: 'terraform',
      engineVersion: '1.9.8',
      workingDir: 'stacks/network',
      verifiedImages: TEST_VERIFIED_IMAGES,
      runId: 'run_1234',
    });
    expect(spec.user).toBe('65532:65532');
    expect(spec.readOnlyRootFilesystem).toBe(true);
    expect(spec.capDrop).toEqual(['ALL']);
    expect(spec.noNewPrivileges).toBe(true);
    expect(spec.dockerSocketMounted).toBe(false);
    expect(spec.networkMode).toBe('none');
    expect(spec.imageRef).toMatch(/@sha256:[a-f0-9]{64}$/);

    const args = buildDockerRunArgs(spec, 'cloudpilot-iac-test-1');
    expect(args).toContain('--read-only');
    expect(args).toContain('--cap-drop');
    expect(args).toContain('ALL');
    expect(args).toContain('no-new-privileges');
    expect(args).toContain('none');
    expect(args.join(' ')).not.toContain('docker.sock');
  });

  it('executes DockerPlanOnlyRunner with safe argv and force-removes container on abort', async () => {
    const calls: Array<readonly string[]> = [];
    const controller = new AbortController();
    const runner = new DockerPlanOnlyRunner(async (_bin, args) => {
      calls.push(args);
      if (args[0] === 'version') return { exitCode: 0, stdout: '27.0.0', stderr: '' };
      if (args[0] === 'run') {
        controller.abort();
        throw new Error('aborted');
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    expect(await runner.isAvailable()).toEqual({ available: true });
    const spec = buildIsolatedPlanSpec({
      engine: 'opentofu',
      engineVersion: '1.8.4',
      workingDir: 'stacks/a',
      verifiedImages: TEST_VERIFIED_IMAGES,
      runId: 'run_abort_1',
    });
    const res = await runner.execute({ spec, state: null, signal: controller.signal });
    expect(res.cancelled).toBe(true);
    expect(calls.some((c) => c[0] === 'rm' && c[1] === '-f')).toBe(true);
  });

  it('rejects unpinned versions, apply/destroy args, docker socket mounts, and shell metacharacters', () => {
    expect(() =>
      buildIsolatedPlanSpec({
        engine: 'terraform',
        engineVersion: '1.0.0',
        workingDir: 'stacks/a',
        verifiedImages: TEST_VERIFIED_IMAGES,
        runId: 'run_1234',
      }),
    ).toThrow('No verified sha256-pinned');

    expect(() =>
      buildIsolatedPlanSpec({
        engine: 'terraform',
        engineVersion: '1.9.8',
        workingDir: 'stacks/a',
        verifiedImages: TEST_VERIFIED_IMAGES,
        commandArgs: ['apply', '-auto-approve'],
        runId: 'run_1234',
      }),
    ).toThrow('plan-only');

    expect(() =>
      buildIsolatedPlanSpec({
        engine: 'opentofu',
        engineVersion: '1.8.4',
        workingDir: 'stacks/a',
        verifiedImages: TEST_VERIFIED_IMAGES,
        commandArgs: ['plan', '-var=x=$(id)'],
        runId: 'run_1234',
      }),
    ).toThrow('Forbidden');

    const base = buildIsolatedPlanSpec({
      engine: 'opentofu',
      engineVersion: '1.8.4',
      workingDir: 'stacks/a',
      verifiedImages: TEST_VERIFIED_IMAGES,
      runId: 'run_1234',
    });
    expect(() =>
      validateIsolatedPlanSpec({
        ...base,
        mounts: [{ source: '/var/run/docker.sock', target: '/var/run/docker.sock', readOnly: true }],
      }),
    ).toThrow('Forbidden mount');
  });

  describe('provider initialization and network strategy', () => {
    const planSpec = (extra: Partial<Parameters<typeof buildIsolatedPlanSpec>[0]> = {}) =>
      buildIsolatedPlanSpec({
        engine: 'opentofu',
        engineVersion: '1.8.4',
        workingDir: 'stacks/a',
        verifiedImages: TEST_VERIFIED_IMAGES,
        runId: 'run_init_1',
        ...extra,
      });

    function fakeDocker(reply: (args: readonly string[]) => { exitCode?: number; stdout?: string; stderr?: string } = () => ({})) {
      const calls: Array<readonly string[]> = [];
      const exec: ContainerExecFn = async (_bin, args) => {
        calls.push(args);
        return { exitCode: 0, stdout: '', stderr: '', ...reply(args) };
      };
      return { calls, exec };
    }
    const signal = () => new AbortController().signal;

    it('initializes offline from the read-only mirror, then plans in the same container', async () => {
      const { calls, exec } = fakeDocker((args) =>
        args.includes('plan')
          ? { exitCode: 2, stdout: 'changes' }
          : args.includes('show')
            ? { stdout: '{"format_version":"1.2"}' }
            : {},
      );
      const res = await new DockerPlanOnlyRunner(exec).execute({ spec: planSpec(), state: null, signal: signal() });

      expect(res).toMatchObject({
        stage: 'show',
        exitCode: 2,
        stdout: 'changes',
        planJson: '{"format_version":"1.2"}',
      });
      expect(calls.map((c) => c[0])).toEqual(['run', 'exec', 'exec', 'exec', 'rm']);
      const [run, init, plan, show, rm] = calls as [string[], string[], string[], string[], string[]];
      const name = run[run.indexOf('--name') + 1]!;
      expect([init[1], plan[1], rm[2]]).toEqual([name, name, name]);
      const planFile = '/tmp/cloudpilot-iac-run_init_1/plan.bin';
      expect(plan).toContain(`-out=${planFile}`);
      expect(show.slice(2)).toEqual(['tofu', 'show', '-json', '-no-color', planFile]);

      expect(init.slice(2)).toEqual([
        'tofu',
        'init',
        '-input=false',
        '-no-color',
        '-backend=false',
        '-lockfile=readonly',
        '-plugin-dir=/cloudpilot/providers',
      ]);
      expect(plan.slice(2, 4)).toEqual(['tofu', 'plan']);
      expect(plan).toContain('-state=/tmp/cloudpilot-iac-run_init_1/terraform.tfstate');

      expect(run[run.indexOf('--network') + 1]).toBe('none');
      expect(run[run.indexOf('--entrypoint') + 1]).toBe('/bin/sleep');
      expect(run).toContain('TF_DATA_DIR=/tmp/cloudpilot-iac-run_init_1/data');
      expect(run.find((a) => a.startsWith('/tmp/cloudpilot-iac-run_init_1:'))).toContain('noexec');
      const mounts = run.filter((a) => a.startsWith('type=bind'));
      expect(mounts).toHaveLength(2);
      expect(mounts.every((m) => m.endsWith(',readonly'))).toBe(true);
    });

    it('stops at a failed start or init and still removes the container', async () => {
      for (const [failing, stage, expected] of [
        ['run', 'start', ['run', 'rm']],
        ['init', 'init', ['run', 'exec', 'rm']],
      ] as const) {
        const { calls, exec } = fakeDocker((args) =>
          args[0] === failing || args[3] === failing ? { exitCode: 1, stderr: 'failed' } : {},
        );
        const res = await new DockerPlanOnlyRunner(exec).execute({ spec: planSpec(), state: null, signal: signal() });
        expect(res).toMatchObject({ stage, exitCode: 1, stderr: 'failed' });
        expect(calls.map((c) => c[0])).toEqual(expected);
      }
    });

    it('allows restricted egress only through a proxy on an internal network', async () => {
      const spec = planSpec({
        networkMode: 'restricted_egress',
        allowedEgressHosts: ['api.cloudflare.com'],
      });
      const egressProxyUrl = 'http://egress-proxy:3128';
      const run = async (internal: string, options: { egressProxyUrl?: string }) => {
        const { calls, exec } = fakeDocker((args) => (args[0] === 'network' ? { stdout: internal } : {}));
        const result = await new DockerPlanOnlyRunner(exec, options)
          .execute({ spec, state: null, signal: signal() })
          .catch((e: Error) => e);
        return { result, calls };
      };

      const noProxy = await run('true', {});
      expect(noProxy.result).toBeInstanceOf(Error);
      expect(noProxy.calls).toHaveLength(0);

      const routable = await run('false', { egressProxyUrl });
      expect(routable.result).toMatchObject({ stage: 'start', exitCode: 1 });
      expect(routable.calls.map((c) => c[0])).toEqual(['network']);

      const allowed = await run('true', { egressProxyUrl });
      expect(allowed.result).toMatchObject({ stage: 'show', exitCode: 0 });
      expect(allowed.calls[1]).toContain(`HTTPS_PROXY=${egressProxyUrl}`);

      expect(() => planSpec({ networkMode: 'restricted_egress' })).toThrow('host allowlist');
    });

    it('rejects caller-supplied init, reserved paths, and writable mounts', async () => {
      expect(() => planSpec({ commandArgs: ['init', '-upgrade'] })).toThrow('plan-only');
      for (const arg of ['-state=/workspace/x', '-plugin-dir=/workspace/p', '--chdir=/', '-out=/x', '-json']) {
        expect(() => planSpec({ commandArgs: ['plan', arg] })).toThrow('Forbidden');
      }
      expect(() =>
        validateIsolatedPlanSpec({
          ...planSpec(),
          mounts: [{ source: '/srv/x', target: '/workspace', readOnly: false }],
        }),
      ).toThrow('read-only');
    });

    it('puts state in the container through stdin before init, and stops if that fails', async () => {
      const state = '{"secret":"in-state"}';
      const calls: Array<{ args: readonly string[]; input?: string }> = [];
      const run = (failing?: string) => {
        calls.length = 0;
        return new DockerPlanOnlyRunner(async (_bin, args, { input }) => {
          calls.push({ args, input });
          return { exitCode: args.includes(failing ?? '-') ? 1 : 0, stdout: '', stderr: '' };
        }).execute({ spec: planSpec(), state, signal: signal() });
      };
      expect(await run()).toMatchObject({ stage: 'show', exitCode: 0 });
      expect(calls[1]!.args.slice(0, 2)).toEqual(['exec', '-i']);
      expect(calls[1]!.args.slice(3)).toEqual([
        '/bin/dd',
        'of=/tmp/cloudpilot-iac-run_init_1/terraform.tfstate',
      ]);
      expect(calls.map((c) => c.input)).toEqual([undefined, state, undefined, undefined, undefined, undefined]);
      expect(JSON.stringify(calls.map((c) => c.args))).not.toContain('in-state');

      expect(await run('/bin/dd')).toMatchObject({ stage: 'state', exitCode: 1 });
      expect(calls.map((c) => c.args[0])).toEqual(['run', 'exec', 'rm']);
    });

    it('gives credentials to the plan step only, by name, and removes their values from output', async () => {
      const env = {
        AWS_ACCESS_KEY_ID: 'ASIAEXAMPLEKEY',
        AWS_SECRET_ACCESS_KEY: 'very-secret-value',
        AWS_SESSION_TOKEN: 'session-token-value',
      };
      const spec = planSpec({
        networkMode: 'restricted_egress',
        allowedEgressHosts: ['sts.amazonaws.com'],
      });
      const calls: Array<{ args: readonly string[]; env?: Record<string, string> }> = [];
      const exec: ContainerExecFn = async (_bin, args, options) => {
        calls.push({ args, env: options.env });
        if (args[0] === 'network') return { exitCode: 0, stdout: 'true', stderr: '' };
        return {
          exitCode: args.includes('plan') ? 1 : 0,
          stdout: '',
          stderr: args.includes('plan') ? `denied for ${env.AWS_SECRET_ACCESS_KEY}` : '',
        };
      };
      const runner = new DockerPlanOnlyRunner(exec, { egressProxyUrl: 'http://egress-proxy:3128' });
      const res = await runner.execute({
        spec,
        state: '{}',
        credentials: { providerId: 'aws', env },
        signal: signal(),
      });

      expect(res).toMatchObject({ stage: 'command', exitCode: 1, stderr: 'denied for [REDACTED]' });
      const withEnv = calls.filter((c) => Object.keys(c.env ?? {}).length > 0);
      expect(withEnv).toHaveLength(1);
      expect(withEnv[0]!.env).toEqual(env);
      expect(withEnv[0]!.args).toContain('plan');
      expect(withEnv[0]!.args.filter((a) => a.startsWith('AWS_'))).toEqual(Object.keys(env));
      for (const value of Object.values(env)) {
        expect(JSON.stringify(calls.map((c) => c.args))).not.toContain(value);
      }

      const refused: Array<[string, Parameters<typeof runner.execute>[0]['credentials'], typeof spec]> = [
        ['AWS_SESSION_TOKEN', { providerId: 'aws', env: { ...env, AWS_SESSION_TOKEN: '' } }, spec],
        ['LD_PRELOAD', { providerId: 'aws', env: { ...env, LD_PRELOAD: '/x' } }, spec],
        ['not allowed for cloudflare', { providerId: 'cloudflare', env }, spec],
        ['not supported for mock', { providerId: 'mock', env: {} }, spec],
        ['single-line', { providerId: 'aws', env: { ...env, AWS_SESSION_TOKEN: 'a\nb' } }, spec],
        ['restricted egress', { providerId: 'aws', env }, planSpec()],
      ];
      calls.length = 0;
      for (const [message, credentials, target] of refused) {
        await expect(
          runner.execute({ spec: target, state: null, credentials, signal: signal() }),
        ).rejects.toThrow(message);
      }
      expect(calls).toHaveLength(0);
    });
  });

  it('fails closed when container runtime is unavailable', async () => {
    const runner = new UnavailableContainerRunner('Docker daemon offline');
    expect(await runner.isAvailable()).toMatchObject({ available: false });
    const spec = buildIsolatedPlanSpec({
      engine: 'terraform',
      engineVersion: '1.9.8',
      workingDir: 'stacks/a',
      verifiedImages: TEST_VERIFIED_IMAGES,
      runId: 'run_1234',
    });
    await expect(
      runner.execute({ spec, state: null, signal: new AbortController().signal }),
    ).rejects.toThrow('RUNTIME_UNAVAILABLE');
  });
});

describe('Phase 7.2 encrypted versioned state store', () => {
  const scope = { workspaceId: 'ws_1', accountId: 'acc_1', stackId: 'stk_1' };
  const otherScope = { workspaceId: 'ws_2', accountId: 'acc_1', stackId: 'stk_1' };

  it('encrypts with AES-256-GCM, blocks cross-tenant decryption, and detects tampering', () => {
    const key = randomBytes(32);
    const plaintext = JSON.stringify({ version: 4, resources: [{ name: 'db' }] });
    const envelope = encryptStateEnvelope({
      scope,
      serial: 1,
      lineage: 'lin-1',
      plaintextState: plaintext,
      keyId: 'k1',
      key,
    });
    expect(envelope.ciphertext).not.toContain('resources');

    expect(
      decryptStateEnvelope({ envelope, expectedScope: scope, keys: { k1: key } }),
    ).toBe(plaintext);

    // Cross-tenant decryption must fail.
    expect(() =>
      decryptStateEnvelope({ envelope, expectedScope: otherScope, keys: { k1: key } }),
    ).toThrow('Cross-tenant');

    // Tampered ciphertext must fail integrity check.
    expect(() =>
      decryptStateEnvelope({
        envelope: { ...envelope, ciphertext: envelope.ciphertext.slice(0, -2) + 'AA' },
        expectedScope: scope,
        keys: { k1: key },
      }),
    ).toThrow('integrity');
  });

  it('supports versioning, key rotation, locking, and stale lock recovery', async () => {
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const backend = new InMemoryEncryptedStateBackend('k1', { k1 });

    await backend.putVersion(scope, { plaintextState: '{"v":1}', lineage: 'l1', serial: 1 });
    backend.rotateActiveKey('k2', k2);
    await backend.putVersion(scope, { plaintextState: '{"v":2}', lineage: 'l1', serial: 2 });

    expect(await backend.getVersion(scope, 1)).toBe('{"v":1}');
    expect(await backend.getVersion(scope, 2)).toBe('{"v":2}');
    expect(await backend.verifyIntegrity(scope, 2)).toBe(true);
    await expect(
      backend.putVersion(scope, { plaintextState: '{"dup":true}', lineage: 'l1', serial: 2 }),
    ).rejects.toThrow('already exists');

    const t0 = new Date('2026-12-22T10:00:00Z');
    expect(await backend.acquireLock(scope, 'run_a', t0)).toBe(true);
    expect(await backend.acquireLock(scope, 'run_b', t0)).toBe(false);
    expect(await backend.recoverStaleLock(scope, 60_000, new Date('2026-12-22T10:00:30Z'))).toBe(false);
    expect(await backend.recoverStaleLock(scope, 60_000, new Date('2026-12-22T10:02:00Z'))).toBe(true);
    expect(await backend.acquireLock(scope, 'run_b', t0)).toBe(true);
    await backend.releaseLock(scope, 'run_b');
    expect(await backend.getLock(scope)).toBeNull();
  });
});

describe('Phase 7.2 drift detection and policy-as-code', () => {
  it('classifies in_sync, drifted, missing, and unmanaged without auto-remediation', () => {
    const clean = classifyDrift({
      summary: summarizePlanChanges([
        { address: 'mock_a.1', type: 'mock_a', provider: 'mock', action: 'no-op' },
      ]),
    });
    expect(clean).toMatchObject({ status: 'in_sync', severity: 'none', autoRemediated: false });

    const unmanaged = classifyDrift({
      summary: summarizePlanChanges([]),
      trackedAddresses: ['mock_a.1'],
      discoveredAddresses: ['mock_a.1', 'mock_a.rogue'],
    });
    expect(unmanaged).toMatchObject({
      status: 'unmanaged',
      unmanagedCount: 1,
      unmanagedAddresses: ['mock_a.rogue'],
      autoRemediated: false,
    });

    const missing = classifyDrift({
      summary: summarizePlanChanges([
        { address: 'mock_db.legacy', type: 'mock_db', provider: 'mock', action: 'delete' },
      ]),
    });
    expect(missing).toMatchObject({ status: 'missing', severity: 'high', autoRemediated: false });
  });

  it('blocks destructive, public, unencrypted, and prod restricted resources; skips cost when unavailable', () => {
    const summary = summarizePlanChanges([
      { address: 'mock_db.old', type: 'mock_db', provider: 'mock', action: 'delete' },
      {
        address: 'mock_sg.open',
        type: 'mock_sg',
        provider: 'mock',
        action: 'create',
        reason: 'public_ingress 0.0.0.0/0',
      },
      {
        address: 'mock_bucket.raw',
        type: 'mock_bucket',
        provider: 'mock',
        action: 'create',
        reason: 'encryption_disabled',
      },
      { address: 'null_resource.hook', type: 'null_resource', provider: 'mock', action: 'create' },
    ]);

    const res = evaluateIacPolicy({ environment: 'production', summary, simulated: true });
    expect(res.passed).toBe(false);
    expect(res.blockingCount).toBe(4);
    expect(res.skippedRules).toContain('IAC-POL-005:no_reliable_cost_data');

    const costWarn = evaluateIacPolicy({
      environment: 'production',
      summary: summarizePlanChanges([]),
      estimatedMonthlyCostDeltaUsd: 950,
      maxProductionCostDeltaUsd: 500,
    });
    expect(costWarn.passed).toBe(true);
    expect(costWarn.warningCount).toBe(1);
    expect(costWarn.violations[0]?.ruleId).toBe('IAC-POL-005');
  });

  it.each([
    ['missing', undefined, true],
    ['empty', '', true],
    ['whitespace-only', ' \t\n ', true],
    ['valid', 'Resize for Q1 load', false],
  ])('IAC-POL-006 handles a %s reason on production updates', (_label, reason, warns) => {
    const base = summarizePlanChanges([
      { address: 'mock_vm.web', type: 'mock_vm', provider: 'mock', action: 'update' },
    ]);
    const summary = {
      ...base,
      resourceChanges: base.resourceChanges.map((c) => ({ ...c, reason })),
    };
    const res = evaluateIacPolicy({ environment: 'production', summary, simulated: true });
    expect(res.violations.some((v) => v.ruleId === 'IAC-POL-006')).toBe(warns);
    expect(res.passed).toBe(true);
  });

  it('supports external OPA HTTP endpoint and rejects insecure non-loopback HTTP', async () => {
    const summary = summarizePlanChanges([]);
    await expect(
      evaluateWithOpaHttp({
        endpointUrl: 'http://opa.example.com/v1/data/cloudpilot/iac',
        input: { environment: 'production', summary },
      }),
    ).rejects.toThrow('HTTPS or loopback');

    const res = await evaluateWithOpaHttp({
      endpointUrl: 'http://127.0.0.1:8181/v1/data/cloudpilot/iac',
      input: { environment: 'staging', summary },
      fetchFn: async () =>
        Response.json({
          result: {
            violations: [
              {
                ruleId: 'REGO-001',
                title: 'Denied by Rego',
                severity: 'high',
                blocking: true,
                reason: 'tag missing',
              },
            ],
            skippedRules: [],
          },
        }),
    });
    expect(res).toMatchObject({ engine: 'opa-http', passed: false, blockingCount: 1 });

    // IAC-POL-006: production updates missing reason emit warning.
    const missingReason = evaluateIacPolicy({
      environment: 'production',
      summary: summarizePlanChanges([
        { address: 'mock_vm.web', type: 'mock_vm', provider: 'mock', action: 'update' },
      ]),
    });
    expect(missingReason.violations.some((v) => v.ruleId === 'IAC-POL-006')).toBe(true);

    // Fail closed on unreachable server, HTTP 500, and malformed response.
    await expect(
      evaluateWithOpaHttp({
        endpointUrl: 'http://127.0.0.1:8181/v1/data/cloudpilot/iac',
        input: { environment: 'production', summary },
        fetchFn: async () => {
          throw new Error('ECONNREFUSED');
        },
      }),
    ).rejects.toThrow('ECONNREFUSED');

    await expect(
      evaluateWithOpaHttp({
        endpointUrl: 'http://127.0.0.1:8181/v1/data/cloudpilot/iac',
        input: { environment: 'production', summary },
        fetchFn: async () => new Response('boom', { status: 500 }),
      }),
    ).rejects.toThrow('HTTP 500');

    await expect(
      evaluateWithOpaHttp({
        endpointUrl: 'http://127.0.0.1:8181/v1/data/cloudpilot/iac',
        input: { environment: 'production', summary },
        fetchFn: async () => Response.json({ unexpected: true }),
      }),
    ).rejects.toThrow('Malformed OPA');
  });
});
