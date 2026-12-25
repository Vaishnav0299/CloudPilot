import { createHash } from 'node:crypto';
import {
  IAC_MAX_LOGS,
  iacLogEntrySchema,
  iacPlanSummarySchema,
  iacResourceChangeSchema,
  redactIacMessage,
  type IacEngine,
  type IacLogEntry,
  type IacPlanSummary,
  type IacResourceChange,
  type IacVariables,
  type ProviderId,
} from '@cloudpilot/shared';

export interface IacCapabilities {
  engine: IacEngine;
  supportedProviders: readonly ProviderId[];
  readOnlyPlanOnly: true;
  simulated: boolean;
  supportsCancellation: boolean;
  supportsStateLocking: boolean;
}

export interface IacPlanContext {
  workspaceId: string;
  accountId: string;
  stackId: string;
  runId: string;
  providerId: ProviderId;
  engine: IacEngine;
  engineVersion: string;
  workingDir: string;
  stateRef: string;
  credentialVersion: number;
  // Opaque reference only; live executors in Phase 7.2+ resolve short-lived tokens from OpenBao.
  credentialRef: string;
  variables: IacVariables;
  /** Decrypted current state, or null when the stack verifiably has none. Sensitive: never log it. */
  currentState: { content: string; serial: number; lineage: string } | null;
  /** The source archive pinned to this run, or null if the stack has none. */
  source?: { archive: Buffer; sha256: string } | null;
  signal: AbortSignal;
}

export interface IacPlanResult {
  status: 'succeeded' | 'failed' | 'cancelled';
  summary?: IacPlanSummary;
  logs: IacLogEntry[];
  exitCode?: number;
  errorCode?: string;
  durationMs: number;
  /** New state JSON to save, if the run produced any. The worker validates and encrypts it. */
  newState?: string;
}

export interface IacExecutor {
  readonly engine: IacEngine;
  readonly simulated: boolean;
  capabilities(): IacCapabilities;
  plan(ctx: IacPlanContext): Promise<IacPlanResult>;
}

export class IacExecutorRegistry {
  private readonly executors = new Map<IacEngine, IacExecutor>();

  register(executor: IacExecutor): void {
    const caps = executor.capabilities();
    // Phase 7.1 refuses any executor that does not declare strictly read-only plan-only mode.
    if (caps.engine !== executor.engine || caps.readOnlyPlanOnly !== true) {
      throw new Error('Only read-only plan-only IaC executors are permitted in Phase 7.1');
    }
    if (this.executors.has(executor.engine)) {
      throw new Error(`IaC executor already registered for engine: ${executor.engine}`);
    }
    this.executors.set(executor.engine, executor);
  }

  get(engine: IacEngine): IacExecutor | undefined {
    return this.executors.get(engine);
  }

  listCapabilities(): IacCapabilities[] {
    return Array.from(this.executors.values()).map((e) => e.capabilities());
  }
}

export function buildPlanDigest(changes: readonly IacResourceChange[]): string {
  const normalized = changes
    .map((c) => iacResourceChangeSchema.parse(c))
    .sort((a, b) => a.address.localeCompare(b.address) || a.action.localeCompare(b.action));
  return createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

export function summarizePlanChanges(changes: readonly IacResourceChange[]): IacPlanSummary {
  let add = 0;
  let change = 0;
  let destroy = 0;
  let noOp = 0;
  const validated = changes.map((c) => iacResourceChangeSchema.parse(c));
  for (const item of validated) {
    if (item.action === 'create') add += 1;
    else if (item.action === 'update') change += 1;
    else if (item.action === 'delete') destroy += 1;
    else if (item.action === 'no-op') noOp += 1;
  }
  return iacPlanSummarySchema.parse({
    add,
    change,
    destroy,
    noOp,
    hasChanges: add > 0 || change > 0 || destroy > 0,
    hasDestructiveChanges: destroy > 0,
    resourceChanges: validated,
    digest: buildPlanDigest(validated),
  });
}

export function sanitizeIacLogs(
  entries: readonly IacLogEntry[],
  extraSecrets: readonly string[] = [],
): IacLogEntry[] {
  return entries.slice(0, IAC_MAX_LOGS).map((entry, idx) =>
    iacLogEntrySchema.parse({
      seq: idx + 1,
      level: entry.level,
      stage: entry.stage,
      message: redactIacMessage(entry.message, extraSecrets),
      timestamp: entry.timestamp,
    }),
  );
}
