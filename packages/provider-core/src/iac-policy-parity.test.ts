import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  evaluateIacPolicy,
  evaluateWithOpaHttp,
  type IacPolicyEvaluationResult,
  type IacPolicyInput,
} from './index.js';

interface ParityCase {
  name: string;
  input: IacPolicyInput;
  expected: { violations: string[]; skippedRules: string[] };
}

// Also executed by `opa test infra/opa`, so both engines meet one expectation.
const { cases } = (
  JSON.parse(
    readFileSync(new URL('../../../infra/opa/iac_parity_cases.json', import.meta.url), 'utf8'),
  ) as { iac_parity: { cases: ParityCase[] } }
).iac_parity;

const compact = (res: IacPolicyEvaluationResult) => ({
  violations: res.violations
    .map((v) => `${v.ruleId}|${v.address ?? ''}|${v.blocking ? 'blocking' : 'warning'}`)
    .sort(),
  skippedRules: res.skippedRules,
});

// Full decision, including titles, severities, and reasons, without engine name, time, or order.
const decision = (res: IacPolicyEvaluationResult) => ({
  passed: res.passed,
  blockingCount: res.blockingCount,
  warningCount: res.warningCount,
  skippedRules: res.skippedRules,
  violations: [...res.violations].sort((a, b) =>
    `${a.ruleId}|${a.address ?? ''}`.localeCompare(`${b.ruleId}|${b.address ?? ''}`),
  ),
});

describe('IaC policy parity', () => {
  it.each(cases)('TypeScript evaluator: $name', ({ input, expected }) => {
    expect(compact(evaluateIacPolicy(input))).toEqual(expected);
  });

  // CI starts a pinned OPA server and sets this URL.
  const endpointUrl = process.env.CLOUDPILOT_OPA_TEST_URL;
  describe.runIf(endpointUrl)('live OPA server', () => {
    it.each(cases)('returns the same decision as TypeScript: $name', async ({ input }) => {
      const opa = await evaluateWithOpaHttp({ endpointUrl: endpointUrl!, input });
      expect(opa.engine).toBe('opa-http');
      expect(decision(opa)).toEqual(decision(evaluateIacPolicy(input)));
    });
  });
});
