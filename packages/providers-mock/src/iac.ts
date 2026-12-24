import { createHash } from 'node:crypto';
import {
  sanitizeIacLogs,
  summarizePlanChanges,
  type IacCapabilities,
  type IacExecutor,
  type IacPlanContext,
  type IacPlanResult,
} from '@cloudpilot/provider-core';
import type { IacEngine, IacLogEntry, IacResourceChange } from '@cloudpilot/shared';

function makeLog(
  seq: number,
  level: IacLogEntry['level'],
  stage: IacLogEntry['stage'],
  message: string,
): IacLogEntry {
  return { seq, level, stage, message, timestamp: new Date().toISOString() };
}

function scenarioChanges(scenario: string, provider: string): IacResourceChange[] {
  switch (scenario) {
    case 'no_changes':
      return [
        { address: 'mock_network.primary', type: 'mock_network', provider, action: 'no-op' },
        { address: 'mock_compute.app', type: 'mock_compute', provider, action: 'no-op' },
      ];
    case 'drift_update':
      return [
        {
          address: 'mock_compute.app',
          type: 'mock_compute',
          provider,
          action: 'update',
          reason: 'instance_size_drift',
        },
        { address: 'mock_storage.assets', type: 'mock_storage', provider, action: 'no-op' },
      ];
    case 'destructive_warning':
      return [
        {
          address: 'mock_database.legacy',
          type: 'mock_database',
          provider,
          action: 'delete',
          reason: 'removed_from_configuration',
        },
        { address: 'mock_compute.app', type: 'mock_compute', provider, action: 'create' },
      ];
    case 'additive':
    default:
      return [
        { address: 'mock_compute.worker', type: 'mock_compute', provider, action: 'create' },
        { address: 'mock_network.primary', type: 'mock_network', provider, action: 'no-op' },
      ];
  }
}

/**
 * Deterministic plan-only simulator for Terraform and OpenTofu.
 * Executes no subprocesses, contacts no cloud APIs, and performs zero writes.
 */
export class MockIacExecutor implements IacExecutor {
  readonly simulated = true;

  constructor(readonly engine: IacEngine) {}

  capabilities(): IacCapabilities {
    return {
      engine: this.engine,
      supportedProviders: ['mock', 'cloudflare', 'aws', 'gcp', 'azure', 'digitalocean'],
      readOnlyPlanOnly: true,
      simulated: true,
      supportsCancellation: true,
      supportsStateLocking: true,
    };
  }

  async plan(ctx: IacPlanContext): Promise<IacPlanResult> {
    const started = Date.now();
    const scenario = String(ctx.variables.scenario ?? 'additive');
    const logs: IacLogEntry[] = [
      makeLog(1, 'info', 'validate', `Validated ${this.engine} ${ctx.engineVersion} plan-only request`),
      makeLog(2, 'info', 'init', `Initialized isolated simulated backend for ${ctx.workingDir}`),
    ];

    if (ctx.signal.aborted) {
      logs.push(makeLog(3, 'warn', 'cancel', 'Plan cancelled before execution started'));
      return {
        status: 'cancelled',
        logs: sanitizeIacLogs(logs),
        errorCode: 'CANCELLED',
        durationMs: Date.now() - started,
      };
    }

    if (scenario === 'auth_failure') {
      logs.push(
        makeLog(
          3,
          'error',
          'plan',
          'Provider authentication failed with Bearer cfut_simulatedLeakToken123456',
        ),
      );
      return {
        status: 'failed',
        logs: sanitizeIacLogs(logs),
        exitCode: 1,
        errorCode: 'AUTH_FAILED',
        durationMs: Date.now() - started,
      };
    }

    if (scenario === 'slow_cancel') {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 2500);
        ctx.signal.addEventListener(
          'abort',
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true },
        );
      });
      if (ctx.signal.aborted) {
        logs.push(makeLog(3, 'warn', 'cancel', 'In-flight plan cancelled via signal'));
        return {
          status: 'cancelled',
          logs: sanitizeIacLogs(logs),
          errorCode: 'CANCELLED',
          durationMs: Date.now() - started,
        };
      }
    }

    if (scenario === 'secret_leak_attempt') {
      logs.push(
        makeLog(
          3,
          'warn',
          'plan',
          'Simulated output with AWS_SECRET_ACCESS_KEY=supersecretvalue123 and ?token=abc123def456',
        ),
      );
    }

    const changes = scenarioChanges(scenario, ctx.providerId);
    const summary = summarizePlanChanges(changes);
    if (summary.hasDestructiveChanges) {
      logs.push(
        makeLog(
          logs.length + 1,
          'warn',
          'parse',
          `Plan reports ${summary.destroy} destructive change(s); apply and destroy remain disabled in Phase 7.1`,
        ),
      );
    }
    logs.push(
      makeLog(
        logs.length + 1,
        'info',
        'parse',
        `Plan complete: ${summary.add} to add, ${summary.change} to change, ${summary.destroy} to destroy (read-only)`,
      ),
    );

    const lineage = createHash('sha256')
      .update(`${ctx.workspaceId}:${ctx.accountId}:${ctx.stackId}`)
      .digest('hex')
      .slice(0, 32);
    return {
      status: 'succeeded',
      summary,
      logs: sanitizeIacLogs(logs),
      exitCode: summary.hasChanges ? 2 : 0,
      durationMs: Date.now() - started,
      // A plan never changes existing state; the simulator only creates a first, empty version.
      ...(ctx.currentState
        ? {}
        : {
            newState: JSON.stringify({
              version: 4,
              terraform_version: ctx.engineVersion,
              serial: 1,
              lineage,
              outputs: {},
              resources: [],
            }),
          }),
    };
  }
}
