import { spawnSync } from 'node:child_process';
import { describe, expect, it, vi } from 'vitest';
import {
  clusterId,
  verifyContainer,
  verifyDatabase,
  verifyJournal,
  verifyMigrationTarget,
} from './migration-target.js';
const url = 'postgresql://cloudpilot_test:fixture@127.0.0.1:5433/cloudpilot_test';
const project = 'cloudpilot-test-unit';
const env = {
  DATABASE_URL: url,
  DIRECT_DATABASE_URL: url,
  CLOUDPILOT_E2E_ID: 'ci-fixture-101',
  CLOUDPILOT_TEST_CONTAINER: 'a'.repeat(64),
  CLOUDPILOT_TEST_PROJECT: project,
};
const args = ['--target=test'];
const target = verifyMigrationTarget(env, args);
const info = {
  Id: target.container,
  State: { Running: true, Health: { Status: 'healthy' } },
  Config: {
    Labels: {
      'cloudpilot.test-id': env.CLOUDPILOT_E2E_ID,
      'com.docker.compose.project': project,
      'com.docker.compose.service': 'postgres',
    },
  },
  NetworkSettings: { Ports: { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '5433' }] } },
};
const systemId = '1234567890123456789';
const hosted = 'postgresql://owner:fixture@db.example.com:5432/cloud?sslmode=verify-full';
const file = { DATABASE_URL: hosted, DIRECT_DATABASE_URL: hosted, MIGRATION_CLUSTER_ID: systemId };
const confirm = ['--target=hosted', '--confirm-target=owner@db.example.com:5432/cloud'];
describe('fail-closed migration target', () => {
  it('blocks implicit remote database selection and connection overrides', () => {
    const remote = 'postgresql://db.example.com:6543/cloud';
    const legacy = { DATABASE_URL: remote, DIRECT_DATABASE_URL: remote };
    for (const flags of [
      [],
      ['--confirm-target=wrong:6543/cloud'],
      ['--confirm-target=db.example.com:6543/cloud'],
      args,
    ])
      expect(() => verifyMigrationTarget(legacy, flags)).toThrow();
    const loadHosted = vi.fn(() => file);
    expect(() => verifyMigrationTarget({ TEST_SECURITY: 'true' }, confirm, loadHosted)).toThrow();
    expect(loadHosted).not.toHaveBeenCalled();
  });
  it('terminates the CLI with redacted output before Docker or a connection on inherited remote URLs', () => {
    const child = spawnSync(process.execPath, ['--import', 'tsx', 'src/migrate.ts', '--target=test'], {
      encoding: 'utf8',
      timeout: 45_000,
      env: { ...process.env, ...env, DATABASE_URL: hosted, DIRECT_DATABASE_URL: hosted },
    });
    expect(child.status).toBe(1);
    expect(child.stderr).toContain('Migration blocked or failed');
    expect(child.stderr + child.stdout).not.toMatch(/postgresql:|fixture|db\.example|owner/);
  }, 60_000);
  it('never infers a test or hosted target from the environment', () => {
    expect(() => verifyMigrationTarget(env, [])).toThrow();
    expect(() => verifyMigrationTarget(file, confirm, () => file)).toThrow();
    expect(() => verifyMigrationTarget({}, confirm)).toThrow();
    expect(() => verifyMigrationTarget({}, confirm.slice(0, 1), () => file)).toThrow();
    expect(() => verifyMigrationTarget({}, [confirm[0]!, confirm[1] + '2'], () => file)).toThrow();
    expect(verifyMigrationTarget({}, confirm, () => file).mode).toBe('hosted');
  });
  it('requires both matching URLs without libpq overrides', () => {
    for (const overrides of [
      { DIRECT_DATABASE_URL: undefined },
      { DATABASE_URL: undefined },
      { DIRECT_DATABASE_URL: hosted },
      { PGOPTIONS: 'unsafe' },
      { PGHOST: 'other' },
      { DOCKER_HOST: 'tcp://remote' },
    ]) {
      expect(() => verifyMigrationTarget({ ...env, ...overrides }, args)).toThrow();
    }
    for (const connection of [
      hosted,
      url + '?host=other',
      url.replace('127.0.0.1', 'localhost'),
      url.replace('/cloudpilot_test:', '/owner:'),
      url + 'other',
    ]) {
      expect(() =>
        verifyMigrationTarget({ ...env, DATABASE_URL: connection, DIRECT_DATABASE_URL: connection }, args),
      ).toThrow();
    }
  });
  it('rejects missing test identities and any automated remote deployment', () => {
    for (const name of ['CLOUDPILOT_E2E_ID', 'CLOUDPILOT_TEST_PROJECT', 'CLOUDPILOT_TEST_CONTAINER'])
      expect(() => verifyMigrationTarget({ ...env, [name]: '' }, args)).toThrow();
    for (const flags of [{ CI: 'true' }, { NODE_ENV: 'test' }, { CLOUDPILOT_E2E_ID: 'test' }])
      expect(() => verifyMigrationTarget(flags, confirm, () => file)).toThrow();
    const local = url.replaceAll('cloudpilot_test', 'cloudpilot');
    expect(
      verifyMigrationTarget({ DATABASE_URL: local, DIRECT_DATABASE_URL: local }, ['--target=local']).mode,
    ).toBe('local');
    expect(() =>
      verifyMigrationTarget({ ...env, DATABASE_URL: local, DIRECT_DATABASE_URL: local }, ['--target=local']),
    ).toThrow();
  });
  it('stops immediately when Compose did not create the service', () => {
    const run = vi
      .fn()
      .mockReturnValueOnce('unix:///docker.sock')
      .mockImplementation(() => {
        throw Error('container not found');
      });
    expect(() => clusterId(target, run)).toThrow('container not found');
    expect(run).toHaveBeenCalledTimes(2);
  });
  it('rejects a different container, project, marker, port or unhealthy service', () => {
    for (const override of [
      { Id: 'b'.repeat(64) },
      { State: { Running: false } },
      { Config: { Labels: { ...info.Config.Labels, 'cloudpilot.test-id': 'other' } } },
      { Config: { Labels: { ...info.Config.Labels, 'com.docker.compose.project': 'prod' } } },
      { NetworkSettings: { Ports: {} } },
    ]) {
      expect(() => verifyContainer(target, { ...info, ...override })).toThrow();
    }
    expect(verifyContainer(target, info)).toBe(target.container);
    expect(
      verifyContainer(
        { ...target, project: 'cloudpilot-test-ci' },
        {
          ...info,
          Config: {
            Labels: { 'cloudpilot.test-id': target.testId, 'cloudpilot.project': 'cloudpilot-test-ci' },
          },
        },
      ),
    ).toBe(target.container);
  });
  it('compares server identity with the container even on a loopback tunnel', () => {
    const run = vi
      .fn()
      .mockReturnValueOnce('unix:///docker.sock')
      .mockReturnValueOnce(JSON.stringify([info]))
      .mockReturnValueOnce(systemId);
    const expected = clusterId(target, run);
    const row = {
      name: target.database,
      actor: target.user,
      cluster: systemId,
      readonly: 'on',
      replica: false,
    };
    expect(() => verifyDatabase(target, expected, row)).not.toThrow();
    for (const override of [
      { name: 'production' },
      { actor: 'owner' },
      { cluster: '9999999999999999999' },
      { readonly: 'off' },
      { replica: true },
    ]) {
      expect(() => verifyDatabase(target, expected, { ...row, ...override })).toThrow();
    }
  });
  it('requires an ordered matching migration prefix and rejects unjournaled business tables', () => {
    const local = [
      { hash: 'a', folderMillis: 1 },
      { hash: 'b', folderMillis: 2 },
    ];
    const journal = [
      { hash: 'a', created_at: '1' },
      { hash: 'b', created_at: '2' },
    ];
    expect(() => verifyJournal(local, [], false)).not.toThrow();
    expect(() => verifyJournal(local, journal.slice(0, 1), true)).not.toThrow();
    expect(() => verifyJournal(local, journal, true)).not.toThrow();
    for (const rows of [
      [],
      [...journal].reverse(),
      [...journal, ...journal],
      [{ hash: 'changed', created_at: '1' }],
      [{ hash: 'a', created_at: '2' }],
    ]) {
      expect(() => verifyJournal(local, rows, true)).toThrow();
    }
  });
});
