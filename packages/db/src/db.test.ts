import { getTableName } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import {
  auditLogs,
  cloudAccounts,
  cloudResources,
  idempotencyKeys,
  memberships,
  schema,
  syncRuns,
  user,
  workspaces,
} from './index.js';

describe('database schema invariants', () => {
  it('defines workspace-scoped domain tables without plaintext credential columns', () => {
    expect(getTableName(user)).toBe('user');
    expect(getTableName(workspaces)).toBe('workspaces');
    expect(getTableName(memberships)).toBe('memberships');
    expect(getTableName(cloudAccounts)).toBe('cloud_accounts');
    expect(getTableName(cloudResources)).toBe('cloud_resources');
    expect(getTableName(syncRuns)).toBe('sync_runs');
    expect(getTableName(auditLogs)).toBe('audit_logs');
    expect(getTableName(idempotencyKeys)).toBe('idempotency_keys');

    const accountCols = Object.keys(cloudAccounts);
    expect(accountCols).toContain('secretRef');
    expect(accountCols).toContain('workspaceId');
    expect(accountCols).not.toContain('credentials');
    expect(accountCols).not.toContain('apiToken');
    expect(Object.keys(schema).length).toBe(71);
    expect(Object.keys(schema.iacStateVersions)).toContain('ciphertext');
    expect(Object.keys(schema.iacStateVersions)).not.toContain('plaintextState');
    expect(Object.keys(schema.iacStacks)).not.toContain('credentials');
    expect(Object.keys(schema.iacStateMetadata)).not.toContain('stateContent');
    expect(Object.keys(schema.iacStateMetadata)).toContain('stateRef');
  });
});
