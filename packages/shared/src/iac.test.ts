import { describe, expect, it } from 'vitest';
import {
  assertIacStateRef,
  buildIacStateRef,
  hasPermission,
  iacPlanJobSchema,
  iacPlanRequestSchema,
  iacStackCreateSchema,
  isSafeWorkingDir,
  parseIacStateRef,
  redactIacMessage,
} from './index.js';

describe('shared IaC contracts and RBAC', () => {
  it('enforces least-privilege IaC permissions per workspace role', () => {
    expect(hasPermission('owner', 'iac:approve')).toBe(true);
    expect(hasPermission('admin', 'iac:manage')).toBe(true);
    expect(hasPermission('operator', 'iac:plan')).toBe(true);
    expect(hasPermission('operator', 'iac:manage')).toBe(false);
    expect(hasPermission('operator', 'iac:approve')).toBe(false);
    expect(hasPermission('viewer', 'iac:read')).toBe(true);
    expect(hasPermission('viewer', 'iac:plan')).toBe(false);
  });

  it('rejects path traversal in workingDir and enforces plan-only stack flags', () => {
    expect(isSafeWorkingDir('infra/prod/network')).toBe(true);
    expect(isSafeWorkingDir('../secrets')).toBe(false);
    expect(isSafeWorkingDir('/etc/passwd')).toBe(false);
    expect(isSafeWorkingDir('infra\\win')).toBe(false);

    const valid = iacStackCreateSchema.parse({
      accountId: 'acc_1',
      name: 'prod-network',
      engine: 'opentofu',
      engineVersion: '1.8.4',
      workingDir: 'stacks/network',
      environment: 'production',
    });
    expect(valid.autoApply).toBe(false);
    expect(valid.allowDestroy).toBe(false);

    expect(() =>
      iacStackCreateSchema.parse({
        accountId: 'acc_1',
        name: 'bad-stack',
        engine: 'terraform',
        engineVersion: '1.9.8',
        workingDir: 'stacks/app',
        autoApply: true,
      }),
    ).toThrow();

    expect(() =>
      iacStackCreateSchema.parse({
        accountId: 'acc_1',
        name: 'bad-destroy',
        engine: 'terraform',
        engineVersion: '1.9.8',
        workingDir: 'stacks/app',
        allowDestroy: true,
      }),
    ).toThrow();
  });

  it('rejects non-plan modes, secret-like variables, and extra queue fields', () => {
    expect(() => iacPlanRequestSchema.parse({ mode: 'apply' })).toThrow();
    expect(() => iacPlanRequestSchema.parse({ mode: 'destroy' })).toThrow();
    expect(() =>
      iacPlanRequestSchema.parse({ mode: 'plan', variables: { api_token: 'leak123' } }),
    ).toThrow();
    expect(() =>
      iacPlanRequestSchema.parse({ mode: 'plan', variables: { db_password: 'secret' } }),
    ).toThrow();

    expect(() =>
      iacPlanJobSchema.parse({
        runId: 'run_1',
        workspaceId: 'ws_1',
        accountId: 'acc_1',
        stackId: 'stk_1',
        credentialVersion: 1,
        engine: 'terraform',
        mode: 'plan',
        correlationId: 'corr_1',
        rawToken: 'must-not-enter-queue',
      }),
    ).toThrow();
  });

  it('binds IaC state references strictly to workspace, account, and stack', () => {
    const ref = buildIacStateRef({
      backend: 'pg_encrypted',
      workspaceId: 'ws_1',
      accountId: 'acc_1',
      stackId: 'stk_1',
    });
    expect(parseIacStateRef(ref)).toMatchObject({
      scheme: 'iacstate',
      backend: 'pg_encrypted',
      workspaceId: 'ws_1',
      accountId: 'acc_1',
      stackId: 'stk_1',
    });
    expect(() =>
      assertIacStateRef({ workspaceId: 'ws_2', accountId: 'acc_1', id: 'stk_1', stateRef: ref }),
    ).toThrow();
    expect(() =>
      buildIacStateRef({
        backend: 's3',
        workspaceId: '../admin',
        accountId: 'acc_1',
        stackId: 'stk_1',
      }),
    ).toThrow();
  });

  it('redacts cloud keys, bearer tokens, and sensitive env assignments from logs', () => {
    const clean = redactIacMessage(
      'Err AKIAIOSFODNN7EXAMPLE TF_TOKEN_app=secret999 Bearer cfut_abcdefgh1234',
    );
    expect(clean).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(clean).not.toContain('secret999');
    expect(clean).not.toContain('cfut_abcdefgh1234');
    expect(clean).toContain('[REDACTED');
  });
});
