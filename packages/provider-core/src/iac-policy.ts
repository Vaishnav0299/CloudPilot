import type { IacEnvironment, IacPlanSummary } from '@cloudpilot/shared';

export type IacPolicySeverity = 'low' | 'medium' | 'high' | 'critical';

export interface IacPolicyViolation {
  ruleId: string;
  title: string;
  severity: IacPolicySeverity;
  blocking: boolean;
  address?: string;
  reason: string;
}

export interface IacPolicyEvaluationResult {
  engine: 'builtin-rego-compat' | 'opa-http';
  passed: boolean;
  blockingCount: number;
  warningCount: number;
  skippedRules: string[];
  violations: IacPolicyViolation[];
  evaluatedAt: string;
}

export interface IacPolicyInput {
  environment: IacEnvironment;
  summary: IacPlanSummary;
  estimatedMonthlyCostDeltaUsd?: number | null;
  restrictedResourceTypes?: readonly string[];
  maxProductionCostDeltaUsd?: number;
  /**
   * Set only for the simulator, whose resources have no configuration to inspect. Anything else must
   * carry inspection findings for each created or updated resource, or it is blocked.
   */
  simulated?: boolean;
}

const PUBLIC_EXPOSURE_PATTERN = /(public_access|public_ingress|0\.0\.0\.0\/0|world_readable|unrestricted)/i;
const UNENCRYPTED_PATTERN = /(unencrypted|encryption_disabled|no_encryption|plaintext_storage)/i;

/**
 * Deterministic policy-as-code evaluator matching CloudPilot's approval boundary.
 * Blocks approvals when any blocking policy violation is present.
 */
export function evaluateIacPolicy(input: IacPolicyInput, now = new Date()): IacPolicyEvaluationResult {
  const violations: IacPolicyViolation[] = [];
  const skippedRules: string[] = [];
  const restricted = new Set(input.restrictedResourceTypes ?? ['aws_iam_user_policy', 'null_resource']);
  const maxProdDelta = input.maxProductionCostDeltaUsd ?? 500;

  for (const change of input.summary.resourceChanges) {
    const findings = change.findings ?? [];
    const failed = (rule: string) => findings.some((f) => f.rule === rule && f.outcome === 'fail');
    const contextText = `${change.address} ${change.type} ${change.reason ?? ''}`;

    // IAC-POL-001: Destructive changes are blocking in plan-only / approval governance.
    if (change.action === 'delete') {
      violations.push({
        ruleId: 'IAC-POL-001',
        title: 'Destructive resource change detected',
        severity: 'high',
        blocking: true,
        address: change.address,
        reason: 'Planned deletion requires explicit override/exception outside standard approval',
      });
    }

    // IAC-POL-002: Publicly exposed resources are blocked.
    if (change.action !== 'delete' && (PUBLIC_EXPOSURE_PATTERN.test(contextText) || failed('public_exposure'))) {
      violations.push({
        ruleId: 'IAC-POL-002',
        title: 'Public network or storage exposure detected',
        severity: 'critical',
        blocking: true,
        address: change.address,
        reason: 'Resource configuration indicates public or unrestricted exposure',
      });
    }

    // IAC-POL-003: Unencrypted resources are blocked.
    if (change.action !== 'delete' && (UNENCRYPTED_PATTERN.test(contextText) || failed('encryption'))) {
      violations.push({
        ruleId: 'IAC-POL-003',
        title: 'Encryption requirement violated',
        severity: 'high',
        blocking: true,
        address: change.address,
        reason: 'Resource metadata indicates disabled encryption',
      });
    }

    // IAC-POL-004: Restricted resource types.
    if (change.action === 'create' && restricted.has(change.type)) {
      violations.push({
        ruleId: 'IAC-POL-004',
        title: 'Restricted resource type',
        severity: 'medium',
        blocking: input.environment === 'production',
        address: change.address,
        reason: `Resource type '${change.type}' is restricted in ${input.environment}`,
      });
    }

    // IAC-POL-006: Production updates require an explicit change reason.
    if (input.environment === 'production' && change.action === 'update' && !change.reason?.trim()) {
      violations.push({
        ruleId: 'IAC-POL-006',
        title: 'Production change reason missing',
        severity: 'low',
        blocking: false,
        address: change.address,
        reason: 'Production updates must document a change reason',
      });
    }

    // IAC-POL-007: What the plan does not show, or nobody has taught us to read, is not assumed safe.
    if (
      input.simulated !== true &&
      (change.action === 'create' || change.action === 'update') &&
      (!change.findings || findings.some((f) => f.outcome === 'unknown'))
    ) {
      violations.push({
        ruleId: 'IAC-POL-007',
        title: 'Resource configuration could not be evaluated',
        severity: 'high',
        blocking: true,
        address: change.address,
        reason: 'The planned configuration is missing, not supported, or only known after apply',
      });
    }

    // IAC-POL-008: Settings that weaken access control or protection against data loss.
    if (failed('restricted_setting')) {
      violations.push({
        ruleId: 'IAC-POL-008',
        title: 'Restricted resource setting',
        severity: 'high',
        blocking: true,
        address: change.address,
        reason: 'Resource configuration uses a restricted setting',
      });
    }
  }

  // IAC-POL-005: Cost threshold evaluated only when reliable cost delta data exists.
  if (
    typeof input.estimatedMonthlyCostDeltaUsd === 'number' &&
    Number.isFinite(input.estimatedMonthlyCostDeltaUsd)
  ) {
    if (input.environment === 'production' && input.estimatedMonthlyCostDeltaUsd > maxProdDelta) {
      violations.push({
        ruleId: 'IAC-POL-005',
        title: 'Production cost threshold exceeded',
        severity: 'medium',
        blocking: false,
        reason: `Estimated monthly delta ($${input.estimatedMonthlyCostDeltaUsd}) exceeds $${maxProdDelta}`,
      });
    }
  } else {
    skippedRules.push('IAC-POL-005:no_reliable_cost_data');
  }

  const blockingCount = violations.filter((v) => v.blocking).length;
  const warningCount = violations.filter((v) => !v.blocking).length;

  return {
    engine: 'builtin-rego-compat',
    passed: blockingCount === 0,
    blockingCount,
    warningCount,
    skippedRules,
    violations,
    evaluatedAt: now.toISOString(),
  };
}

/**
 * Adapter for an external OPA/Rego HTTP decision endpoint.
 * Fails closed on unreachable server, timeout, or malformed decision payload.
 */
export async function evaluateWithOpaHttp(options: {
  endpointUrl: string;
  input: IacPolicyInput;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}): Promise<IacPolicyEvaluationResult> {
  const url = new URL(options.endpointUrl);
  if (url.protocol !== 'https:' && url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') {
    throw new Error('OPA endpoint must use HTTPS or loopback');
  }
  const fetchImpl = options.fetchFn ?? fetch;
  const response = await fetchImpl(url.toString(), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ input: options.input }),
    signal: AbortSignal.timeout(options.timeoutMs ?? 3000),
  });
  if (!response.ok) {
    throw new Error(`OPA policy evaluation failed (HTTP ${response.status})`);
  }
  const body = (await response.json()) as {
    result?: { violations?: unknown; skippedRules?: unknown };
  };
  if (!body?.result || !Array.isArray(body.result.violations)) {
    throw new Error('Malformed OPA policy response');
  }
  const violations = body.result.violations as IacPolicyViolation[];
  const blockingCount = violations.filter((v) => v.blocking).length;
  const warningCount = violations.filter((v) => !v.blocking).length;
  return {
    engine: 'opa-http',
    passed: blockingCount === 0,
    blockingCount,
    warningCount,
    skippedRules: Array.isArray(body.result.skippedRules)
      ? body.result.skippedRules.filter((x): x is string => typeof x === 'string')
      : [],
    violations,
    evaluatedAt: new Date().toISOString(),
  };
}
