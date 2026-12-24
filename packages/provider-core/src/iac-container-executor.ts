import {
  IAC_MAX_RESOURCE_CHANGES,
  redactIacMessage,
  type IacChangeAction,
  type IacEngine,
  type IacLogEntry,
  type IacResourceChange,
} from '@cloudpilot/shared';
import {
  sanitizeIacLogs,
  summarizePlanChanges,
  type IacCapabilities,
  type IacExecutor,
  type IacPlanContext,
  type IacPlanResult,
} from './iac.js';
import {
  buildIsolatedPlanSpec,
  type PlanOnlyContainerRunner,
  type RunnerExecutionRequest,
  type RunnerStage,
} from './iac-runner.js';

export class IacPlanParseError extends Error {
  constructor(
    readonly code: 'PLAN_UNPARSABLE' | 'PLAN_TOO_LARGE',
    message: string,
  ) {
    super(message);
    this.name = 'IacPlanParseError';
  }
}

const ACTIONS: Record<string, IacChangeAction[]> = {
  'no-op': ['no-op'],
  read: ['read'],
  create: ['create'],
  update: ['update'],
  delete: ['delete'],
  // A replacement destroys something, so it must count as a deletion for policy and approval.
  'delete,create': ['delete', 'create'],
  'create,delete': ['delete', 'create'],
};

/**
 * Reduces `show -json` output to addresses, types, and actions; resource values are never copied.
 * Anything not understood is an error, because a dropped entry could hide a destructive change.
 */
export function parsePlanJson(raw: string): IacResourceChange[] {
  const invalid = (what: string) => new IacPlanParseError('PLAN_UNPARSABLE', `Plan output has ${what}`);
  let plan: Record<string, unknown> | null = null;
  try {
    plan = JSON.parse(raw);
  } catch {
    // Reported below without the parser message, which can quote plan content.
  }
  if (!plan || typeof plan !== 'object' || !/^1\./.test(String(plan.format_version))) {
    throw invalid('an unsupported format');
  }
  if (plan.errored === true || plan.complete === false) throw invalid('an incomplete result');
  const entries = plan.resource_changes ?? [];
  if (!Array.isArray(entries)) throw invalid('no resource list');

  const changes = entries.flatMap((entry): IacResourceChange[] => {
    const { address, type, provider_name: provider, action_reason: reason, change } = entry ?? {};
    const actions = Array.isArray(change?.actions) ? ACTIONS[change.actions.join(',')] : undefined;
    if (!actions) throw invalid('an unsupported resource action');
    if (
      typeof address !== 'string' || !address || address.length > 200 ||
      typeof type !== 'string' || !type || type.length > 100 ||
      typeof provider !== 'string' || !provider
    ) {
      throw invalid('an invalid resource entry');
    }
    return actions.map((action) => ({
      address,
      type,
      provider: provider.split('/').slice(-2).join('/').slice(0, 64),
      action,
      ...(typeof reason === 'string' ? { reason: reason.slice(0, 160) } : {}),
    }));
  });
  if (changes.length > IAC_MAX_RESOURCE_CHANGES) {
    throw new IacPlanParseError(
      'PLAN_TOO_LARGE',
      `Plan has more than ${IAC_MAX_RESOURCE_CHANGES} resource entries`,
    );
  }
  return changes;
}

const STAGE_ERRORS: Record<RunnerStage, string> = {
  start: 'RUNNER_START_FAILED',
  state: 'STATE_INJECTION_FAILED',
  init: 'INIT_FAILED',
  command: 'PLAN_FAILED',
  show: 'PLAN_UNPARSABLE',
};

export interface ContainerIacExecutorOptions {
  engine: IacEngine;
  runner: PlanOnlyContainerRunner;
  verifiedImages: Partial<Record<IacEngine, Record<string, string>>>;
  /** Hosts this provider needs. Without any, the container has no network at all. */
  egressHosts?: Partial<Record<IacPlanContext['providerId'], string[]>>;
  /** Resolves short-lived credentials for this run only. */
  resolveCredentials?: (ctx: IacPlanContext) => Promise<RunnerExecutionRequest['credentials']>;
  timeoutMs?: number;
}

/**
 * Real plan-only executor. Not registered in the worker: nothing delivers a stack's source code to
 * the read-only workspace mount yet, and containerized execution still needs live verification.
 */
export class ContainerIacExecutor implements IacExecutor {
  readonly simulated = false;
  readonly engine: IacEngine;

  constructor(private readonly options: ContainerIacExecutorOptions) {
    this.engine = options.engine;
  }

  capabilities(): IacCapabilities {
    return {
      engine: this.engine,
      supportedProviders: ['mock', 'cloudflare', 'aws', 'gcp', 'azure', 'digitalocean'],
      readOnlyPlanOnly: true,
      simulated: false,
      supportsCancellation: true,
      supportsStateLocking: true,
    };
  }

  async plan(ctx: IacPlanContext): Promise<IacPlanResult> {
    const started = Date.now();
    const logs: IacLogEntry[] = [];
    const log = (level: IacLogEntry['level'], stage: IacLogEntry['stage'], message: string) =>
      logs.push({ seq: logs.length + 1, level, stage, message, timestamp: new Date().toISOString() });

    const hosts = this.options.egressHosts?.[ctx.providerId] ?? [];
    const spec = buildIsolatedPlanSpec({
      engine: this.engine,
      engineVersion: ctx.engineVersion,
      workingDir: ctx.workingDir,
      verifiedImages: this.options.verifiedImages,
      runId: ctx.runId,
      timeoutMs: this.options.timeoutMs,
      ...(hosts.length > 0
        ? { networkMode: 'restricted_egress' as const, allowedEgressHosts: hosts }
        : {}),
      commandArgs: [
        'plan',
        '-input=false',
        '-lock=true',
        '-detailed-exitcode',
        '-no-color',
        ...Object.entries(ctx.variables).map(([k, v]) => `-var=${k}=${v}`),
      ],
    });
    const credentials = await this.options.resolveCredentials?.(ctx);
    const res = await this.options.runner.execute({
      spec,
      signal: ctx.signal,
      state: ctx.currentState?.content ?? null,
      ...(credentials ? { credentials } : {}),
    });
    const secrets = Object.values(credentials?.env ?? {});
    const finish = (result: Omit<IacPlanResult, 'logs' | 'durationMs'>): IacPlanResult => ({
      ...result,
      logs: sanitizeIacLogs(logs, secrets),
      durationMs: Date.now() - started,
    });

    if (res.cancelled) {
      log('warn', 'cancel', 'Plan container cancelled and removed');
      return finish({ status: 'cancelled', errorCode: 'CANCELLED' });
    }
    if (res.timedOut) {
      log('error', 'plan', 'Plan container timed out and was removed');
      return finish({ status: 'failed', errorCode: 'TIMEOUT' });
    }
    if (res.planJson === undefined) {
      // Redaction happens before shortening, so a secret at the cut cannot be left half visible.
      log('error', res.stage === 'init' ? 'init' : 'plan', redactIacMessage(res.stderr, secrets));
      return finish({ status: 'failed', exitCode: res.exitCode, errorCode: STAGE_ERRORS[res.stage] });
    }
    if (!ctx.currentState) {
      log('warn', 'plan', 'No saved state: resources that already exist are shown as new until state is imported');
    }
    try {
      const summary = summarizePlanChanges(parsePlanJson(res.planJson));
      log(
        'info',
        'parse',
        `Plan complete: ${summary.add} to add, ${summary.change} to change, ${summary.destroy} to destroy (read-only)`,
      );
      return finish({ status: 'succeeded', exitCode: res.exitCode, summary });
    } catch (error) {
      if (!(error instanceof IacPlanParseError)) throw error;
      log('error', 'parse', error.message);
      return finish({ status: 'failed', exitCode: res.exitCode, errorCode: error.code });
    }
  }
}
