import { describe, it, expect, vi } from 'vitest';
import { cloudflareFixtureOrigin, defaultSecurityPolicy, securityPolicy } from '@cloudpilot/shared';
import { fingerprint, securityReport, type ZoneResult } from '@cloudpilot/provider-core';
import {
  CloudflareProviderAdapter,
  cloudflareFixtureAdapter,
  cloudflareRules,
  evaluateZone,
  type CloudflareHttpTransport,
} from './index.js';

const account = 'a'.repeat(32),
  zone = 'b'.repeat(32);
const binding = {
  workspaceId: 'ws',
  accountId: 'local',
  externalAccountId: account,
  credentialVersion: 1,
  tokenType: 'user' as const,
  zones: [zone],
};
const provenance = { origin: cloudflareFixtureOrigin, scopeId: '1'.repeat(64), credentialVersion: 1 };
const scope = {
  workspaceId: 'ws',
  accountId: 'local',
  externalAccountId: account,
  scenario: 'mixed' as const,
  provenance,
  assets: [{ id: 'zone', kind: 'dns_zone' as const, externalId: 'cf:' + account + ':zone:' + zone }],
};
const zoneRow = { id: zone, name: 'example.test', account: { id: account }, status: 'active', paused: false };
const page = { page: 1, per_page: 50, count: 1, total_count: 1, total_pages: 1 };
const ok = (result: unknown, result_info?: unknown) => Response.json({ success: true, result, result_info });
const problem = (status: number, code = 1) =>
  Response.json(
    { success: false, errors: [{ code, message: 'private-data' }] },
    { status, headers: { 'Retry-After': '60' } },
  );
const values: Record<string, unknown> = {
  min_tls_version: '1.2',
  ssl: 'strict',
  always_use_https: 'on',
  security_header: { strict_transport_security: { enabled: true, max_age: 3600 } },
};
function fixture(
  override: (key: string, url: URL) => Response | undefined = () => undefined,
  tokenType: 'account' | 'user' = 'user',
) {
  const paths: string[] = [];
  const transport: CloudflareHttpTransport = async (input, init) => {
    const url = new URL(input),
      key = url.pathname.split('/').at(-1)!;
    paths.push(url.pathname + url.search);
    if (init.method !== 'GET' || init.redirect !== 'error' || url.origin !== 'https://api.cloudflare.com')
      throw Error('wrong request');
    const custom = override(key, url);
    if (custom) return custom;
    if (key === 'verify') return ok({ id: 'id', status: 'active' });
    if (key === account) return ok({ id: account, name: 'Test' });
    if (key === 'zones') return ok([zoneRow], page);
    if (key === 'dnssec') return ok({ status: 'active', public_key: 'private-data' });
    return ok({ id: key, value: values[key], other: 'private-data' });
  };
  const adapter = cloudflareFixtureAdapter({ ...binding, tokenType }, transport);
  const run = async () => {
    const result = await adapter.assess(scope, new AbortController().signal);
    if (result.mode !== 'fixture') throw Error('invalid mode');
    return result;
  };
  return { paths, run };
}
const evaluate = (row: ZoneResult, policy = defaultSecurityPolicy) =>
  cloudflareRules.map((r) => evaluateZone(r, row, policy));
describe('Cloudflare zone assessment fixtures', () => {
  it.each(['user', 'account'] as const)(
    'binds %s token, account and active zone before five read-only checks',
    async (type) => {
      const { run, paths } = fixture(undefined, type);
      const report = await run();
      expect(paths).toHaveLength(8);
      expect(paths[0]).toBe(
        '/client/v4/' + (type === 'user' ? 'user' : 'accounts/' + account) + '/tokens/verify',
      );
      expect(paths[1]).toBe('/client/v4/accounts/' + account);
      expect(paths[2]).toContain('account.id=' + account);
      expect(paths.slice(3)).toEqual(
        cloudflareRules.map(
          (rule) =>
            '/client/v4/zones/' +
            zone +
            '/' +
            (rule.field === 'dnssec' ? 'dnssec' : 'settings/' + rule.field),
        ),
      );
      expect(evaluate(report.assets[0]!).map((c) => c.state)).toEqual(Array(5).fill('passed'));
      expect(JSON.stringify(report)).not.toMatch(/private-data|public_key|synthetic-cloudpilot|example.test/);
      expect(report).toMatchObject({ simulated: true, provenance });
    },
  );
  it('keeps fixture registration out of the normal inventory adapter and refuses implicit network access', () => {
    expect(new CloudflareProviderAdapter().security).toBeUndefined();
    expect(() => cloudflareFixtureAdapter(binding, fetch)).toThrow();
    expect(() => cloudflareFixtureAdapter({ ...binding, zones: [zone, zone] }, vi.fn())).toThrow();
    expect(() => cloudflareFixtureAdapter({ ...binding, zones: Array(5).fill(zone) }, vi.fn())).toThrow();
  });
  it('rejects account, workspace, zone, mode, catalog and revision drift before transport', async () => {
    const transport = vi.fn(),
      adapter = cloudflareFixtureAdapter(binding, transport);
    for (const change of [
      { workspaceId: 'other' },
      { accountId: 'other' },
      { externalAccountId: 'other' },
      { assets: [{ ...scope.assets[0]!, externalId: 'other' }] },
      { provenance: { ...provenance, credentialVersion: 2 } },
      { provenance: { ...provenance, origin: { ...cloudflareFixtureOrigin, mode: 'live' as const } } },
      { provenance: { ...provenance, origin: { ...cloudflareFixtureOrigin, catalogVersion: 2 } } },
    ]) {
      await expect(adapter.assess({ ...scope, ...change }, new AbortController().signal)).rejects.toThrow();
    }
    expect(transport).not.toHaveBeenCalled();
  });
  it('stops before settings for invalid identity, expiry, zone membership or incomplete pagination', async () => {
    for (const [field, response] of [
      ['verify', () => ok({ id: 'id', status: 'active', expires_on: '2000-01-01T00:00:00Z' })],
      ['verify', () => ok({ id: 'id', status: 'private-data' })],
      [account, () => ok({ id: zone, name: 'Other' })],
      ['zones', () => ok([{ ...zoneRow, account: { id: zone } }], page)],
      ['zones', () => ok([{ ...zoneRow, id: account }], page)],
      ['zones', () => ok([{ ...zoneRow, paused: true }], page)],
      ['zones', () => ok([zoneRow])],
      ['zones', () => ok([zoneRow], { ...page, total_pages: 5 })],
      ['zones', () => ok([zoneRow], { ...page, total_count: 2 })],
      ['zones', () => ok([zoneRow], { ...page, total_pages: 2, total_count: 2 })],
    ] as const) {
      const { run, paths } = fixture((k) => (k === field ? response() : undefined));
      await expect(run()).rejects.toThrow(/^(?!.*private-data).+/);
      expect(paths.length).toBeLessThanOrEqual(4);
      expect(paths.join('')).not.toContain('settings');
    }
  });
  it('keeps denials, unavailable plans, unsupported settings, throttling and invalid evidence distinct', async () => {
    const responses: Record<string, () => Response> = {
      min_tls_version: () => problem(403),
      ssl: () => problem(403, 10042),
      always_use_https: () => problem(404),
      security_header: () => ok({ id: 'other', value: true }),
      dnssec: () => problem(429),
    };
    const { run, paths } = fixture((k) => responses[k]?.());
    const row = (await run()).assets[0]!;
    expect(row).toMatchObject({
      discovery: 'partial',
      fields: {},
      issues: {
        min_tls_version: 'denied',
        ssl: 'plan',
        always_use_https: 'unsupported',
        security_header: 'malformed',
        dnssec: 'rate_limited',
      },
    });
    expect(evaluate(row).every((c) => c.state === 'not_evaluated')).toBe(true);
    expect(JSON.stringify(row)).not.toContain('private-data');
    expect(paths.length).toBeLessThanOrEqual(9);
  });
  it('withholds a complete assessment on missing, uncertain, malformed or oversized values', async () => {
    const { run } = fixture((k) =>
      k === 'ssl'
        ? ok({ id: k, value: null })
        : k === 'dnssec'
          ? ok({ status: 'pending' })
          : k === 'min_tls_version'
            ? ok({ id: k, value: 1.3 })
            : k === 'always_use_https'
              ? ok({ id: k, value: 'on', extra: 'x'.repeat(65536) })
              : undefined,
    );
    const row = (await run()).assets[0]!;
    expect(row.discovery).toBe('partial');
    expect(evaluate(row).map((c) => c.state)).toEqual([
      'not_evaluated',
      'unknown',
      'not_evaluated',
      'passed',
      'unknown',
    ]);
  });
  it('evaluates explicit weaknesses, versioned severity overrides and the workspace encryption gate', async () => {
    const report = await fixture((k) =>
      k === 'dnssec'
        ? ok({ status: 'disabled' })
        : k in values
          ? ok({
              id: k,
              value:
                k === 'min_tls_version'
                  ? '1.1'
                  : k === 'ssl'
                    ? 'full'
                    : k === 'security_header'
                      ? { strict_transport_security: { enabled: true, max_age: 0 } }
                      : 'off',
            })
          : undefined,
    ).run();
    const row = report.assets[0]!;
    expect(evaluate(row).every((c) => c.state === 'failed')).toBe(true);
    const policy = {
      ...defaultSecurityPolicy,
      requireEncryption: false,
      cloudflareSeverity: { 'CF-DNSSEC': 'high' as const },
    };
    expect(evaluate(row, policy).map((c) => c.state)).toEqual([...Array(4).fill('not_applicable'), 'failed']);
    expect(evaluate(row, policy)[4]?.severity).toBe('high');
    expect(securityPolicy.safeParse({ ...policy, cloudflareSeverity: { other: 'high' } }).success).toBe(
      false,
    );
  });
  it('rejects mixed or arbitrary reports and separates stable fingerprints by source and tenant', async () => {
    const report = await fixture().run(),
      row = report.assets[0]!;
    for (const change of [
      { mode: 'live' },
      { mode: 'live', simulated: false },
      { providerId: 'mock' },
      { simulated: false },
      { assets: [{ ...row, fields: { ...row.fields, secret: 'x' } }] },
      { assets: [{ ...row, fields: {} }] },
      { assets: [{ ...row, issues: { ssl: 'denied' } }] },
    ])
      expect(securityReport.safeParse({ ...report, ...change }).success).toBe(false);
    const check = { ...evaluate(row)[0]!, provenance };
    const hash = fingerprint('ws', 'local', 'zone', check);
    expect(
      fingerprint('ws', 'local', 'zone', { ...check, provenance: { ...provenance, credentialVersion: 2 } }),
    ).toBe(hash);
    expect(
      fingerprint('ws', 'local', 'zone', {
        ...check,
        provenance: { ...provenance, origin: { ...cloudflareFixtureOrigin, mode: 'live' } },
      }),
    ).not.toBe(hash);
    expect(fingerprint('other', 'local', 'zone', check)).not.toBe(hash);
  });
});
