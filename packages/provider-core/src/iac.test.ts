import { describe, expect, it } from 'vitest';
import {
  IacExecutorRegistry,
  buildPlanDigest,
  sanitizeIacLogs,
  summarizePlanChanges,
  type IacExecutor,
} from './iac.js';

describe('IaC executor registry and plan helpers', () => {
  it('refuses executors that do not declare strictly read-only plan-only mode', () => {
    const registry = new IacExecutorRegistry();
    const unsafe = {
      engine: 'terraform',
      simulated: false,
      capabilities: () => ({
        engine: 'terraform',
        supportedProviders: ['mock'],
        readOnlyPlanOnly: false,
        simulated: false,
        supportsCancellation: false,
        supportsStateLocking: false,
      }),
      plan: async () => {
        throw new Error('should never run');
      },
    } as unknown as IacExecutor;

    expect(() => registry.register(unsafe)).toThrow('plan-only');
  });

  it('computes deterministic plan digests independent of resource ordering', () => {
    const a = buildPlanDigest([
      { address: 'mock_a.one', type: 'mock_a', provider: 'mock', action: 'create' },
      { address: 'mock_b.two', type: 'mock_b', provider: 'mock', action: 'delete' },
    ]);
    const b = buildPlanDigest([
      { address: 'mock_b.two', type: 'mock_b', provider: 'mock', action: 'delete' },
      { address: 'mock_a.one', type: 'mock_a', provider: 'mock', action: 'create' },
    ]);
    expect(a).toBe(b);

    const items = [
      { address: 'mock_a.one', type: 'mock_a', provider: 'mock', action: 'create' as const },
      { address: 'mock_b.two', type: 'mock_b', provider: 'mock', action: 'delete' as const },
      { address: 'mock_c.three', type: 'mock_c', provider: 'mock', action: 'no-op' as const },
    ];
    const summary = summarizePlanChanges(items);
    expect(summary).toMatchObject({
      add: 1,
      change: 0,
      destroy: 1,
      noOp: 1,
      hasChanges: true,
      hasDestructiveChanges: true,
      digest: buildPlanDigest(items),
    });
  });

  it('sanitizes and re-sequences IaC logs without leaking secrets', () => {
    const logs = sanitizeIacLogs(
      [
        {
          seq: 9,
          level: 'warn',
          stage: 'plan',
          message: 'Error with CLOUDFLARE_API_TOKEN=topsecret123456 and customSecretValue99',
          timestamp: new Date().toISOString(),
        },
      ],
      ['customSecretValue99'],
    );
    expect(logs).toHaveLength(1);
    expect(logs[0]?.seq).toBe(1);
    expect(logs[0]?.message).not.toContain('topsecret123456');
    expect(logs[0]?.message).not.toContain('customSecretValue99');
  });
});
