import type { IacInspectionFinding } from '@cloudpilot/shared';

/**
 * Reads the planned configuration of a resource and reduces it to findings. Attribute values never
 * leave this file: a finding holds only the rule, whether it failed or could not be decided, and the
 * attribute name. Anything that cannot be decided is reported as `unknown`, which policy blocks.
 */
export interface PlannedResource {
  type: string;
  after: Record<string, unknown> | null;
  afterUnknown: Record<string, unknown>;
  /** Attributes set in the source code, or null if the configuration could not be found. */
  configured: ReadonlySet<string> | null;
  /** Blocks the source code generates with `dynamic`, or null if that is not known. */
  dynamicBlocks: ReadonlySet<string> | null;
}

type Rule = IacInspectionFinding['rule'];
type Inspector = (r: Reader) => void;

const PUBLIC_RANGES = new Set(['0.0.0.0/0', '::/0', '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1']);
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : value == null ? [] : [value]);
const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
const anyTrue = (value: unknown): boolean =>
  value === true || (value !== null && typeof value === 'object' && Object.values(value).some(anyTrue));

class Reader {
  readonly findings: IacInspectionFinding[] = [];

  constructor(
    private readonly after: Record<string, unknown>,
    private readonly unknown: Record<string, unknown>,
    private readonly configured: ReadonlySet<string> | null,
    private readonly dynamicBlocks: ReadonlySet<string> | null,
  ) {}

  add(rule: Rule, outcome: 'fail' | 'unknown', attribute: string): void {
    if (!this.findings.some((f) => f.rule === rule && f.attribute === attribute && f.outcome === outcome)) {
      this.findings.push({ rule, outcome, attribute });
    }
  }

  value(key: string): unknown {
    return this.after[key] ?? null;
  }

  /**
   * True if the value, or a part of it, is only decided on apply. An attribute that the code does not
   * set is filled in by the provider; it counts as unset, not as an unknown choice by the author.
   */
  undecided(key: string): boolean {
    if (!anyTrue(this.unknown[key])) return false;
    if (this.configured === null || this.configured.has(key)) return true;
    return this.dynamicBlocks === null || this.dynamicBlocks.has(key);
  }

  /** Runs `isBad` on the value; a bad value fails even when other parts of it are unknown. */
  check(rule: Rule, key: string, isBad: (value: unknown) => boolean): void {
    if (this.after[key] !== undefined && isBad(this.value(key))) this.add(rule, 'fail', key);
    else if (this.undecided(key)) this.add(rule, 'unknown', key);
    else if (isBad(this.value(key))) this.add(rule, 'fail', key);
  }

  mustBe(rule: Rule, key: string, expected: unknown): void {
    if (this.undecided(key)) this.add(rule, 'unknown', key);
    else if (this.value(key) !== expected) this.add(rule, 'fail', key);
  }

  mustNotBe(rule: Rule, key: string, ...bad: unknown[]): void {
    this.check(rule, key, (v) => bad.includes(v));
  }

  noPublicRange(...keys: string[]): void {
    for (const key of keys) {
      this.check('public_exposure', key, (v) => list(v).some((x) => PUBLIC_RANGES.has(String(x).trim())));
    }
  }

  /** Same checks for each nested block of `key`. */
  blocks(key: string, inspect: Inspector): void {
    const unknown = this.unknown[key];
    if (unknown === true) {
      if (this.undecided(key)) this.add('configuration', 'unknown', key);
      return;
    }
    list(this.value(key)).forEach((block, i) => {
      const inner = new Reader(record(block), record(list(unknown)[i]), null, null);
      inspect(inner);
      for (const f of inner.findings) this.add(f.rule, f.outcome, `${key}.${f.attribute}`.slice(0, 100));
    });
  }

  /** An AWS policy document. `resource`: attached to a resource, so its principals matter. */
  policy(key: string, kind: 'resource' | 'identity'): void {
    if (this.undecided(key)) return this.add('configuration', 'unknown', key);
    const raw = this.value(key);
    if (raw === null || raw === '') return;
    let statements: Record<string, unknown>[];
    try {
      const doc = JSON.parse(String(raw)) as { Statement?: unknown };
      statements = list(doc.Statement).map(record);
      if (statements.length === 0) throw new Error('no statements');
    } catch {
      return this.add('configuration', 'unknown', key);
    }
    for (const s of statements) {
      if (s.Effect === 'Deny') continue;
      if (s.Effect !== 'Allow') this.add('configuration', 'unknown', key);
      const principals = typeof s.Principal === 'string' ? [s.Principal] : Object.values(record(s.Principal)).flatMap(list);
      const open = kind === 'resource' && (s.NotPrincipal !== undefined || principals.includes('*'));
      // A condition may or may not narrow this enough; that needs a person.
      if (open) this.add('public_exposure', s.Condition ? 'unknown' : 'fail', key);
      const everyAction = s.NotAction !== undefined || list(s.Action).some((a) => a === '*' || a === '*:*');
      const everyResource = s.NotResource !== undefined || list(s.Resource).includes('*');
      if (kind === 'identity' && everyAction && everyResource) this.add('restricted_setting', 'fail', key);
    }
  }
}

const nothingToCheck: Inspector = () => {};
const PUBLIC_ACL = ['public-read', 'public-read-write', 'authenticated-read', 'website'];
const awsIngress: Inspector = (r) => r.noPublicRange('cidr_blocks', 'ipv6_cidr_blocks');
const awsIdentityPolicy: Inspector = (r) => r.policy('policy', 'identity');
const awsResourcePolicy: Inspector = (r) => r.policy('policy', 'resource');
const publicMember = (v: unknown) => list(v).some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers');
const gcpIam: Inspector = (r) => {
  r.check('public_exposure', 'member', publicMember);
  r.check('public_exposure', 'members', publicMember);
  r.mustNotBe('restricted_setting', 'role', 'roles/owner', 'roles/editor');
};
const azureRule: Inspector = (r) => {
  if (!r.undecided('direction') && String(r.value('direction')).toLowerCase() === 'outbound') return;
  if (!r.undecided('access') && String(r.value('access')).toLowerCase() === 'deny') return;
  const open = (v: unknown) =>
    list(v).some((x) => ['*', 'internet', 'any'].includes(String(x).toLowerCase()) || PUBLIC_RANGES.has(String(x)));
  r.check('public_exposure', 'source_address_prefix', open);
  r.check('public_exposure', 'source_address_prefixes', open);
};

/**
 * Types whose planned configuration is understood. A type that is not listed is not assumed to be
 * safe: it stays uninspected and policy blocks it until someone adds it here.
 */
const INSPECTORS: Record<string, Inspector> = {
  terraform_data: nothingToCheck,
  null_resource: nothingToCheck,
  local_file: nothingToCheck,
  random_id: nothingToCheck,
  random_password: nothingToCheck,
  random_string: nothingToCheck,

  aws_vpc: nothingToCheck,
  aws_route_table: nothingToCheck,
  aws_route_table_association: nothingToCheck,
  aws_iam_instance_profile: nothingToCheck,
  aws_cloudwatch_log_group: nothingToCheck,
  aws_dynamodb_table: nothingToCheck,
  aws_s3_bucket_versioning: nothingToCheck,
  aws_s3_bucket_ownership_controls: nothingToCheck,
  aws_s3_bucket_server_side_encryption_configuration: nothingToCheck,
  aws_subnet: (r) => r.mustNotBe('public_exposure', 'map_public_ip_on_launch', true),
  aws_security_group: (r) => r.blocks('ingress', awsIngress),
  aws_security_group_rule: (r) => {
    if (r.undecided('type') || r.value('type') !== 'egress') awsIngress(r);
  },
  aws_vpc_security_group_ingress_rule: (r) => r.noPublicRange('cidr_ipv4', 'cidr_ipv6'),
  aws_vpc_security_group_egress_rule: nothingToCheck,
  aws_s3_bucket: (r) => {
    r.mustNotBe('public_exposure', 'acl', ...PUBLIC_ACL);
    r.mustNotBe('restricted_setting', 'force_destroy', true);
    r.blocks('grant', (g) => g.check('public_exposure', 'uri', (v) => String(v).includes('/groups/global/')));
    r.policy('policy', 'resource');
  },
  aws_s3_bucket_acl: (r) => {
    r.mustNotBe('public_exposure', 'acl', ...PUBLIC_ACL);
    r.check('public_exposure', 'access_control_policy', (v) => JSON.stringify(v ?? '').includes('/groups/global/'));
  },
  aws_s3_bucket_policy: awsResourcePolicy,
  aws_s3_bucket_public_access_block: (r) => {
    for (const key of ['block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets']) {
      r.mustBe('public_exposure', key, true);
    }
  },
  aws_db_instance: (r) => {
    r.mustNotBe('public_exposure', 'publicly_accessible', true);
    r.mustBe('encryption', 'storage_encrypted', true);
  },
  aws_rds_cluster: (r) => r.mustBe('encryption', 'storage_encrypted', true),
  aws_ebs_volume: (r) => r.mustBe('encryption', 'encrypted', true),
  aws_efs_file_system: (r) => r.mustBe('encryption', 'encrypted', true),
  aws_instance: (r) => {
    // Unless it is switched off here, the subnet decides, and the plan does not show that.
    if (r.value('associate_public_ip_address') === true) r.add('public_exposure', 'fail', 'associate_public_ip_address');
    else if (r.value('associate_public_ip_address') !== false) {
      r.add('public_exposure', 'unknown', 'associate_public_ip_address');
    }
    for (const disk of ['root_block_device', 'ebs_block_device']) {
      r.blocks(disk, (d) => d.mustBe('encryption', 'encrypted', true));
    }
    // Without the block, both depend on account and image defaults that the plan does not show.
    if (list(r.value('root_block_device')).length === 0) r.add('encryption', 'unknown', 'root_block_device');
    if (list(r.value('metadata_options')).length === 0) r.add('restricted_setting', 'unknown', 'metadata_options');
    r.blocks('metadata_options', (m) => m.mustBe('restricted_setting', 'http_tokens', 'required'));
  },
  aws_lb: (r) => r.mustBe('public_exposure', 'internal', true),
  aws_lambda_function_url: (r) => r.mustNotBe('public_exposure', 'authorization_type', 'NONE'),
  aws_sqs_queue: awsResourcePolicy,
  aws_sqs_queue_policy: awsResourcePolicy,
  aws_sns_topic: awsResourcePolicy,
  aws_sns_topic_policy: awsResourcePolicy,
  aws_kms_key: awsResourcePolicy,
  aws_iam_policy: awsIdentityPolicy,
  aws_iam_role_policy: awsIdentityPolicy,
  aws_iam_role: (r) => r.policy('assume_role_policy', 'resource'),
  aws_iam_role_policy_attachment: (r) =>
    r.check('restricted_setting', 'policy_arn', (v) => /:policy\/(AdministratorAccess|PowerUserAccess|IAMFullAccess)$/.test(String(v))),

  google_compute_network: nothingToCheck,
  google_compute_subnetwork: nothingToCheck,
  google_compute_firewall: (r) => {
    if (!r.undecided('direction') && r.value('direction') === 'EGRESS') return;
    r.noPublicRange('source_ranges');
    // With no source of any kind, the rule applies to every address.
    const sources = ['source_ranges', 'source_tags', 'source_service_accounts'];
    if (sources.every((k) => !r.undecided(k) && list(r.value(k)).length === 0)) {
      r.add('public_exposure', 'fail', 'source_ranges');
    }
  },
  google_storage_bucket: (r) => r.mustNotBe('restricted_setting', 'force_destroy', true),
  google_storage_bucket_iam_member: gcpIam,
  google_storage_bucket_iam_binding: gcpIam,
  google_project_iam_member: gcpIam,
  google_project_iam_binding: gcpIam,
  google_compute_instance: (r) =>
    r.blocks('network_interface', (n) => n.check('public_exposure', 'access_config', (v) => list(v).length > 0)),

  azurerm_resource_group: nothingToCheck,
  azurerm_virtual_network: nothingToCheck,
  azurerm_subnet: nothingToCheck,
  azurerm_network_security_rule: azureRule,
  azurerm_network_security_group: (r) => r.blocks('security_rule', azureRule),
  azurerm_storage_container: (r) =>
    r.check('public_exposure', 'container_access_type', (v) => v !== null && v !== 'private'),
  azurerm_storage_account: (r) => {
    r.mustBe('public_exposure', 'allow_nested_items_to_be_public', false);
    r.mustNotBe('encryption', 'https_traffic_only_enabled', false);
    r.mustNotBe('encryption', 'enable_https_traffic_only', false);
  },

  cloudflare_record: nothingToCheck,
  cloudflare_dns_record: nothingToCheck,
};

/** Findings for a created or updated resource, or null if its configuration cannot be interpreted. */
export function inspectPlannedResource(resource: PlannedResource): IacInspectionFinding[] | null {
  const inspect = Object.hasOwn(INSPECTORS, resource.type) ? INSPECTORS[resource.type] : undefined;
  if (!inspect || !resource.after) return null;
  const reader = new Reader(resource.after, resource.afterUnknown, resource.configured, resource.dynamicBlocks);
  inspect(reader);
  return reader.findings.slice(0, 20);
}

/** Attribute names each resource sets in code, by address without instance keys. */
export function configuredAttributes(configuration: unknown): Map<string, ReadonlySet<string>> {
  const found = new Map<string, ReadonlySet<string>>();
  const walk = (module: Record<string, unknown>, prefix: string) => {
    for (const entry of list(module.resources).map(record)) {
      if (typeof entry.address === 'string') {
        found.set(prefix + entry.address, new Set(Object.keys(record(entry.expressions))));
      }
    }
    for (const [name, call] of Object.entries(record(module.module_calls))) {
      walk(record(record(call).module), `${prefix}module.${name}.`);
    }
  };
  walk(record(record(configuration).root_module), '');
  return found;
}

/** `module.a["x"].aws_vpc.b[0]` is configured at `module.a.aws_vpc.b`. */
export const configurationAddress = (address: string) =>
  address.replace(/\[(?:\d+|"(?:[^"\\]|\\.)*")\]/g, '');
