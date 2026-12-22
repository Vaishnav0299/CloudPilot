import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
  securityKinds,
  mockOrigin,
  cloudflareFixtureOrigin,
  securityProvenance,
  type SecurityOrigin,
  securityPolicy,
  type SecurityKind,
  type SecurityAsset,
  type AssessmentScope,
  type Severity,
  type SecurityCheck,
  type SecurityPolicy,
  type SecurityProposal,
} from '@cloudpilot/shared';

const flag = z.boolean().optional();
const elapsedDays = z.number().int().min(0).max(36500);
const remainingDays = z.number().int().min(-3650).max(36500);
export const configuration = z
  .object({
    private: flag,
    protected: flag,
    encrypted: flag,
    backedUp: flag,
    monitored: flag,
    versioning: flag,
    retained: flag,
    restricted: flag,
    firewall: flag,
    adminPrivate: flag,
    dependencies: flag,
    limited: flag,
    mfa: flag,
    audited: flag,
    classified: flag,
    ageDays: elapsedDays.optional(),
    expiresDays: remainingDays.optional(),
    documented: flag,
  })
  .strict();
export type SecurityConfiguration = z.infer<typeof configuration>;
export const configurationResult = z
  .object({
    id: z.string().min(1).max(128),
    kind: z.enum(securityKinds).refine((kind) => kind !== 'dns_zone'),
    discovery: z.enum(['complete', 'denied', 'unsupported', 'partial']),
    fields: configuration,
  })
  .strict();
export type AssessmentResult = z.infer<typeof configurationResult>;
export const identitySchema = z
  .object({
    name: z.enum(['sandbox-operator', 'sandbox-reader']),
    role: z.enum(['administrator', 'reader']),
    permissions: z.enum(['all_mock_actions', 'read_inventory']),
    privileged: z.boolean(),
    mfa: z.boolean().nullable(),
    lastUsedDays: elapsedDays.nullable(),
    ageDays: elapsedDays.nullable(),
    expiresDays: remainingDays.nullable(),
  })
  .strict();
export const mockSecurityReport = z
  .object({
    assets: z.array(configurationResult).max(101),
    identities: z.array(identitySchema).max(10),
    simulated: z.literal(true),
    providerId: z.literal(mockOrigin.providerId),
    mode: z.literal(mockOrigin.mode),
    catalogVersion: z.literal(mockOrigin.catalogVersion),
  })
  .strict();
const issue = z.enum(['denied', 'unavailable', 'unsupported', 'plan', 'malformed', 'rate_limited']);
export const zoneFields = [
  'min_tls_version',
  'ssl',
  'always_use_https',
  'security_header',
  'dnssec',
] as const;
export type ZoneField = (typeof zoneFields)[number];
export const zoneResult = z
  .object({
    id: z.string().min(1).max(128),
    kind: z.literal('dns_zone'),
    discovery: z.enum(['complete', 'partial', 'denied', 'unsupported']),
    fields: z
      .object({
        min_tls_version: z.enum(['1.0', '1.1', '1.2', '1.3']).optional(),
        ssl: z.enum(['off', 'flexible', 'full', 'strict', 'origin_pull']).optional(),
        always_use_https: z.enum(['on', 'off']).optional(),
        security_header: z.boolean().optional(),
        dnssec: z.enum(['active', 'pending', 'disabled', 'pending-disabled', 'error']).optional(),
      })
      .strict(),
    issues: z.record(z.enum(zoneFields), issue),
  })
  .strict()
  .superRefine((row, ctx) => {
    const keys = Object.keys(row.issues) as ZoneField[];
    const incomplete =
      zoneFields.some((k) => row.fields[k] === undefined) ||
      !['active', 'disabled'].includes(row.fields.dnssec ?? '');
    if (
      keys.some((k) => row.fields[k] !== undefined) ||
      (row.discovery === 'complete') === incomplete ||
      (['denied', 'unsupported'].includes(row.discovery) &&
        !zoneFields.every((k) => row.issues[k] === row.discovery))
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent discovery scope' });
  });
export type ZoneResult = z.infer<typeof zoneResult>;
const cloudflareReport = z
  .object({
    providerId: z.literal('cloudflare'),
    catalogVersion: z.literal(cloudflareFixtureOrigin.catalogVersion),
    assets: z.array(zoneResult).min(1).max(4),
    identities: z.tuple([]),
    provenance: securityProvenance,
  })
  .strict();
export const securityReport = z
  .discriminatedUnion('mode', [
    mockSecurityReport,
    cloudflareReport.extend({ mode: z.literal('fixture'), simulated: z.literal(true) }),
    cloudflareReport.extend({ mode: z.literal('live'), simulated: z.literal(false) }),
  ])
  .superRefine((report, ctx) => {
    if (
      report.providerId === 'cloudflare' &&
      (report.provenance.origin.providerId !== report.providerId ||
        report.provenance.origin.mode !== report.mode ||
        report.provenance.origin.catalogVersion !== report.catalogVersion)
    )
      ctx.addIssue({ code: 'custom', message: 'Provenance mismatch' });
  });
export type SecurityCapabilities = SecurityOrigin & {
  readOnly: true;
  simulated: boolean;
  kinds: SecurityKind[];
  identity: boolean;
};
export interface SecurityAdapter {
  capabilities: SecurityCapabilities;
  assess(scope: AssessmentScope, signal: AbortSignal): Promise<z.infer<typeof securityReport>>;
}
export interface SecurityFinding extends SecurityCheck {
  fingerprint: string;
  accountId: string;
  workspaceId: string;
  resourceId: string | null;
}
type Gate =
  | 'restrictPublic'
  | 'requireEncryption'
  | 'requireBackups'
  | 'requireMonitoring'
  | 'requireEnvironment';
export interface SecurityRule {
  id: string;
  version: number;
  provider: 'mock';
  kinds: AssessmentResult['kind'][];
  title: string;
  description: string;
  field: keyof SecurityConfiguration;
  severity: Severity;
  guidance: string;
  control: string;
  gate?: Gate;
  compare: 'true' | 'minimum' | 'maximum';
}
const c = 'compute_instance',
  s = 'object_storage',
  d = 'database',
  n = 'network',
  i = 'identity';
function rule(
  id: string,
  kinds: AssessmentResult['kind'][],
  title: string,
  field: keyof SecurityConfiguration,
  severity: Severity,
  guidance: string,
  gate?: Gate,
): SecurityRule {
  return {
    id,
    version: 1,
    provider: 'mock',
    kinds,
    title,
    field,
    severity,
    guidance,
    gate,
    control: 'CP1-' + id,
    description: 'Verify ' + title.toLowerCase() + ' using the documented ' + field + ' configuration field.',
    compare: field === 'ageDays' ? 'maximum' : field === 'expiresDays' ? 'minimum' : 'true',
  };
}
export const securityRules: SecurityRule[] = [
  rule(
    'EXPOSURE',
    [c, s, d],
    'Private access',
    'private',
    'critical',
    'Review public access and restrict it to approved consumers.',
    'restrictPublic',
  ),
  rule(
    'PROTECTION',
    [c],
    'Resource protection',
    'protected',
    'high',
    'Review deletion protection and enable it through the approved workflow.',
  ),
  rule(
    'ENCRYPTION',
    [c, s, d],
    'Encryption at rest',
    'encrypted',
    'high',
    'Review encryption settings and plan a protected migration.',
    'requireEncryption',
  ),
  rule(
    'BACKUP',
    [c, d],
    'Backup coverage',
    'backedUp',
    'high',
    'Establish a backup schedule and test a restoration. A snapshot alone is insufficient.',
    'requireBackups',
  ),
  rule(
    'MONITOR',
    [c],
    'Monitoring coverage',
    'monitored',
    'medium',
    'Enroll the instance in an approved monitoring service.',
    'requireMonitoring',
  ),
  rule(
    'VERSIONING',
    [s],
    'Object versioning',
    'versioning',
    'medium',
    'Review versioning and recovery requirements.',
  ),
  rule(
    'RETENTION',
    [s],
    'Retention configuration',
    'retained',
    'low',
    'Review retention and deletion schedules.',
  ),
  rule(
    'INGRESS',
    [n, d],
    'Restricted ingress',
    'restricted',
    'critical',
    'Limit inbound access to approved networks.',
  ),
  rule(
    'FIREWALL',
    [n],
    'Firewall coverage',
    'firewall',
    'high',
    'Review firewall association and allowed traffic.',
  ),
  rule(
    'ADMIN',
    [n],
    'Private administrative access',
    'adminPrivate',
    'critical',
    'Restrict administrative interfaces to approved networks.',
    'restrictPublic',
  ),
  rule(
    'DEPENDENCIES',
    [n],
    'Documented network dependencies',
    'dependencies',
    'low',
    'Map dependent services before changing network rules.',
  ),
  rule(
    'IAM-SCOPE',
    [i],
    'Limited IAM permissions',
    'limited',
    'high',
    'Review privileged mock roles against documented duties.',
  ),
  rule(
    'IAM-DOC',
    [i],
    'Documented permission scope',
    'documented',
    'informational',
    'Obtain an approved permission inventory.',
  ),
  rule('MFA', [i], 'Multi-factor authentication', 'mfa', 'high', 'Require MFA for privileged identities.'),
  rule(
    'AGE',
    [i],
    'Credential age within 90 days',
    'ageDays',
    'medium',
    'Plan credential rotation through the existing account workflow.',
  ),
  rule(
    'EXPIRY',
    [i],
    'Credential expiration window',
    'expiresDays',
    'high',
    'Review and renew the credential before the warning window.',
  ),
  rule('AUDIT', [i], 'Audit logging enabled', 'audited', 'high', 'Enable and verify audit event collection.'),
  rule(
    'ENVIRONMENT',
    [c, d, s, n, 'unsupported'],
    'Environment classification',
    'classified',
    'low',
    'Document the environment classification.',
    'requireEnvironment',
  ),
];
export function evaluateControl(
  rule: SecurityRule,
  input: AssessmentResult,
  rawPolicy: SecurityPolicy,
): SecurityCheck {
  const { kind, fields, discovery } = configurationResult.parse(input);
  const policy = securityPolicy.parse(rawPolicy);
  const value = discovery === 'complete' ? (fields[rule.field] ?? null) : null;
  const expected = rule.compare === 'minimum' ? policy.expiryDays : rule.compare === 'maximum' ? 90 : true;
  let state: SecurityCheck['state'];
  if (!rule.kinds.includes(kind) || (rule.gate && !policy[rule.gate])) state = 'not_applicable';
  else if (discovery !== 'complete') state = 'not_evaluated';
  else if (value === null) state = 'unknown';
  else
    state = (
      rule.compare === 'minimum'
        ? Number(value) > Number(expected)
        : rule.compare === 'maximum'
          ? Number(value) <= 90
          : value === true
    )
      ? 'passed'
      : 'failed';
  return {
    ruleId: rule.id,
    version: rule.version,
    title: rule.title,
    description: rule.description,
    control: rule.control,
    severity: rule.severity,
    guidance: rule.guidance,
    simulated: true,
    manual: false,
    state,
    evidence: { field: rule.field, value, expected },
  };
}
// Never advertise a current score for a previous inventory or a superseded rule version.
export function coversSecurityScope(
  assets: SecurityAsset[] | undefined,
  results: {
    resourceId: string | null;
    kind: SecurityKind;
    check: Pick<SecurityCheck, 'ruleId' | 'version'>;
  }[],
) {
  if (!assets?.length) return false;
  const expected = new Set<string>();
  for (const asset of assets) {
    if (asset.kind === 'dns_zone') return false;
    const id = asset.kind === 'identity' ? null : asset.id;
    for (const rule of securityRules) {
      if (rule.kinds.includes(asset.kind))
        expected.add(JSON.stringify([id, asset.kind, rule.id, rule.version]));
    }
  }
  if (results.length !== expected.size) return false;
  return results.every(({ resourceId, kind, check }) =>
    expected.delete(JSON.stringify([resourceId, kind, check.ruleId, check.version])),
  );
}

export function fingerprint(
  workspaceId: string,
  accountId: string,
  resourceId: string | null,
  rule: Pick<SecurityCheck, 'ruleId' | 'version' | 'provenance'>,
) {
  return createHash('sha256')
    .update(
      JSON.stringify([
        workspaceId,
        accountId,
        resourceId,
        rule.ruleId,
        rule.version,
        ...(rule.provenance?.origin.providerId === 'cloudflare'
          ? [rule.provenance.scopeId, rule.provenance.origin.mode]
          : []),
      ]),
    )
    .digest('hex');
}
export function remediation(
  finding: { id: string; resourceId: string | null; check: SecurityCheck },
  snapshotSupported: boolean,
): SecurityProposal {
  const snapshot = snapshotSupported && finding.check.ruleId === 'BACKUP' && !!finding.resourceId;
  return {
    findingId: finding.id,
    resourceId: finding.resourceId,
    guidance: finding.check.guidance,
    action: snapshot ? 'snapshot' : null,
    benefit: snapshot
      ? 'Add a recovery point while reviewing scheduled backups.'
      : 'Address the documented control gap.',
    downtime: snapshot ? 'None expected for the simulation' : 'Review manually',
    cost: snapshot ? 'Storage cost confirmation required' : 'Review manually',
    risk: snapshot ? 'Low, simulated' : 'Requires manual review',
    permission: snapshot ? 'operation:request' : 'Provider-specific authorization',
    dependencies: snapshot
      ? 'Active resource, management grant and policy preview'
      : 'Review resource dependencies',
    approval: snapshot
      ? 'Use the management preview and all required approvals.'
      : 'Manual change review required.',
    advisoryOnly: true,
    evidence: finding.check.evidence,
  };
}
