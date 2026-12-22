import { z } from 'zod';
import {
  ProviderError,
  securityReport,
  zoneFields,
  zoneResult,
  type SecurityAdapter,
  type ZoneField,
  type ZoneResult,
} from '@cloudpilot/provider-core';
import {
  cloudflareFixtureOrigin,
  securityProvenance,
  securityPolicy,
  type cloudflareRuleIds,
  type SecurityPolicy,
  type SecurityCheck,
  type Severity,
} from '@cloudpilot/shared';
import { CloudflareApiClient, type CloudflareHttpTransport } from './client.js';

const docs = 'https://developers.cloudflare.com/';
const edge = docs + 'ssl/edge-certificates/additional-options/';
function control(
  id: (typeof cloudflareRuleIds)[number],
  title: string,
  field: ZoneField,
  severity: Severity,
  guidance: string,
  reference: string,
  limitation: string,
) {
  return {
    id,
    version: 1,
    provider: 'cloudflare' as const,
    kinds: ['dns_zone'] as const,
    title,
    field,
    severity,
    guidance,
    reference,
    limitation,
    control: 'CP1-' + id,
  };
}
export const cloudflareRules = [
  control(
    'CF-TLS',
    'Minimum TLS 1.2 or higher',
    'min_tls_version',
    'high',
    'Review legacy client requirements before raising the minimum.',
    edge + 'minimum-tls/',
    'Zone default only. Hostname overrides and Pages are outside scope.',
  ),
  control(
    'CF-SSL',
    'Strict origin certificate validation',
    'ssl',
    'high',
    'Review origin certificate trust and compatibility with strict validation.',
    docs + 'ssl/origin-configuration/ssl-modes/',
    'Configuration cannot prove that a particular origin is reachable or trusted.',
  ),
  control(
    'CF-HTTPS',
    'Always Use HTTPS enabled',
    'always_use_https',
    'medium',
    'Review certificate coverage and redirect interactions before enabling.',
    edge + 'always-use-https/',
    'Separate redirect rules can also enforce HTTPS.',
  ),
  control(
    'CF-HSTS',
    'HSTS enabled with positive duration',
    'security_header',
    'low',
    'Review HTTPS readiness and recovery before enabling HSTS.',
    edge + 'http-strict-transport-security/',
    'Browser policy only. This does not evaluate preload or subdomain readiness.',
  ),
  control(
    'CF-DNSSEC',
    'DNSSEC status active',
    'dnssec',
    'medium',
    'Review delegation and registrar coordination before any change.',
    docs + 'dns/dnssec/',
    'Provider status only. No public DNS or delegation probe is made.',
  ),
];
export function evaluateZone(
  rule: (typeof cloudflareRules)[number],
  input: ZoneResult,
  policy: SecurityPolicy,
): SecurityCheck {
  const row = zoneResult.parse(input);
  policy = securityPolicy.parse(policy);
  const field = rule.field;
  const raw = row.fields[field],
    reason = row.issues[field];
  const applicable = field === 'dnssec' || policy.requireEncryption;
  let value: boolean | number | null = null;
  if (raw !== undefined) {
    if (field === 'min_tls_version') value = Number(raw);
    if (field === 'ssl') value = raw === 'strict' || raw === 'origin_pull';
    if (field === 'always_use_https') value = raw === 'on';
    if (field === 'security_header' && typeof raw === 'boolean') value = raw;
    if (field === 'dnssec' && (raw === 'active' || raw === 'disabled')) value = raw === 'active';
  }
  const passed = typeof value === 'number' ? value >= 1.2 : value === true;
  const state = !applicable
    ? 'not_applicable'
    : reason
      ? 'not_evaluated'
      : value === null
        ? 'unknown'
        : passed
          ? 'passed'
          : 'failed';
  return {
    ruleId: rule.id,
    version: rule.version,
    title: rule.title,
    description: rule.limitation,
    limitation: rule.limitation,
    severity: policy.cloudflareSeverity?.[rule.id] ?? rule.severity,
    state,
    evidence: { field, value, expected: field === 'min_tls_version' ? 1.2 : true },
    reason,
    guidance: rule.guidance,
    control: rule.control,
    manual: false,
    simulated: true,
  };
}

const hex = z.string().regex(/^[a-f0-9]{32}$/);
const fixtureBinding = z
  .object({
    workspaceId: z.string().min(1),
    accountId: z.string().min(1),
    externalAccountId: hex,
    credentialVersion: z.number().int().positive(),
    tokenType: z.enum(['user', 'account']),
    zones: z.array(hex).min(1).max(4),
  })
  .strict();
export type FixtureBinding = z.infer<typeof fixtureBinding>;

// Explicitly injected deterministic transport. There is no default transport or credential input.
export function cloudflareFixtureAdapter(
  input: FixtureBinding,
  transport: CloudflareHttpTransport,
): SecurityAdapter {
  if (process.env.VITEST !== 'true' || typeof transport !== 'function' || transport === fetch)
    throw Error('Fixture transport required');
  const binding = fixtureBinding.parse(input);
  if (new Set(binding.zones).size !== binding.zones.length) throw Error('Repeated zone scope');
  return {
    capabilities: {
      ...cloudflareFixtureOrigin,
      readOnly: true,
      simulated: true,
      identity: false,
      kinds: ['dns_zone'],
    },
    async assess(scope, signal) {
      signal.throwIfAborted();
      const p = securityProvenance.parse(scope.provenance);
      const external = binding.externalAccountId;
      const allowed = binding.zones.map((z) => 'cf:' + external + ':zone:' + z);
      if (
        scope.workspaceId !== binding.workspaceId ||
        scope.accountId !== binding.accountId ||
        scope.externalAccountId !== external ||
        p.origin.providerId !== 'cloudflare' ||
        p.origin.mode !== 'fixture' ||
        p.origin.catalogVersion !== cloudflareFixtureOrigin.catalogVersion ||
        p.credentialVersion !== binding.credentialVersion ||
        scope.assets.length !== allowed.length ||
        new Set(scope.assets.map((a) => a.id)).size !== allowed.length ||
        !allowed.every((k) => scope.assets.some((a) => a.kind === 'dns_zone' && a.externalId === k))
      )
        throw Error('Invalid assessment scope');
      let budget = 28;
      let nextAt = 0;
      const client = new CloudflareApiClient({
        apiToken: 'synthetic-cloudpilot-fixture',
        maxAttempts: 2,
        timeoutMs: 1200,
        maxConcurrent: 1,
        sleep: async (ms) => {
          if (ms > 1200)
            throw new ProviderError({
              providerId: 'cloudflare',
              code: 'RATE_LIMITED',
              message: 'Retry budget exceeded',
              retryable: false,
            });
          await new Promise((done) => setTimeout(done, ms));
        },
        transport: async (url, init) => {
          signal.throwIfAborted();
          if (--budget < 0) throw Error('Request budget exhausted');
          const wait = nextAt - Date.now();
          if (wait > 0) await new Promise((done) => setTimeout(done, wait));
          signal.throwIfAborted();
          nextAt = Date.now() + 25;
          return transport(url, { ...init, signal: AbortSignal.any([signal, init.signal!]) });
        },
      });
      await client.verifyToken(external, binding.tokenType);
      await client.getAccount(external);
      const available = await client.listAllZones(external, true);
      if (
        binding.zones.some(
          (z) =>
            !available.some(
              (a) => a.id === z && a.account?.id === external && a.status === 'active' && !a.paused,
            ),
        )
      )
        throw Error('Zone scope unavailable');
      const assets: ZoneResult[] = [];
      for (const asset of scope.assets) {
        const zone = binding.zones[allowed.indexOf(asset.externalId)]!;
        const fields: Record<string, unknown> = {},
          issues: ZoneResult['issues'] = {};
        for (const key of zoneFields) {
          signal.throwIfAborted();
          try {
            const value = await client.readZoneSetting(zone, key);
            if (value != null) fields[key] = value;
          } catch (error) {
            if (!(error instanceof ProviderError) || error.code === 'AUTH_FAILED' || signal.aborted)
              throw error;
            issues[key] = error.details?.unsupported
              ? 'plan'
              : error.code === 'PERMISSION_DENIED'
                ? 'denied'
                : error.code === 'RATE_LIMITED'
                  ? 'rate_limited'
                  : error.details?.httpStatus === 404
                    ? 'unsupported'
                    : error.retryable
                      ? 'unavailable'
                      : 'malformed';
          }
        }
        const discovery = zoneFields.every((k) => issues[k] === 'denied')
          ? 'denied'
          : Object.keys(issues).length ||
              zoneFields.some((k) => fields[k] === undefined) ||
              !['active', 'disabled'].includes(String(fields.dnssec))
            ? 'partial'
            : 'complete';
        assets.push(zoneResult.parse({ id: asset.id, kind: asset.kind, discovery, fields, issues }));
      }
      return securityReport.parse({
        ...cloudflareFixtureOrigin,
        simulated: true,
        provenance: p,
        assets,
        identities: [],
      });
    },
  };
}
