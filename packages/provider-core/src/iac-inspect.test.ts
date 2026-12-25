import { describe, expect, it } from 'vitest';
import { dynamicBlockNames, parsePlanJson } from './index.js';

interface Planned {
  after?: Record<string, unknown> | null;
  unknown?: Record<string, unknown>;
  /** Attribute names written in the code; `null` leaves the resource out of the configuration. */
  code?: string[] | null;
  dynamic?: string[] | null;
}

/** Findings of one created resource, read through the same entry point as a real plan. */
function inspect(type: string, { after = {}, unknown = {}, code, dynamic = [] }: Planned) {
  const expressions = Object.fromEntries((code ?? Object.keys(after ?? {})).map((name) => [name, {}]));
  const plan = {
    format_version: '1.2',
    resource_changes: [
      {
        address: `module.m["x.y"].${type}.r[0]`,
        type,
        provider_name: 'registry.terraform.io/hashicorp/aws',
        change: { actions: ['create'], before: null, after, after_unknown: unknown },
      },
    ],
    configuration: {
      root_module: {
        module_calls: {
          m: { module: { resources: code === null ? [] : [{ address: `${type}.r`, expressions }] } },
        },
      },
    },
  };
  const [entry] = parsePlanJson(JSON.stringify(plan), dynamic && new Set(dynamic));
  return entry!.findings?.map((f) => `${f.rule} ${f.outcome} ${f.attribute}`);
}
const policy = (...statements: unknown[]) => JSON.stringify({ Version: '2012-10-17', Statement: statements });
const allow = (extra: object) => ({ Effect: 'Allow', Action: 's3:GetObject', Resource: '*', ...extra });

describe('planned resource inspection', () => {
  it.each<[string, string, Planned, string[]]>([
    ['a private database', 'aws_db_instance', { after: { storage_encrypted: true, publicly_accessible: false } }, []],
    ['a public database', 'aws_db_instance', { after: { storage_encrypted: true, publicly_accessible: true } }, ['public_exposure fail publicly_accessible']],
    ['encryption that is off', 'aws_db_instance', { after: { storage_encrypted: false } }, ['encryption fail storage_encrypted']],
    ['encryption that is not set', 'aws_ebs_volume', { after: { size: 1 } }, ['encryption fail encrypted']],
    ['encryption decided on apply', 'aws_ebs_volume', { after: {}, unknown: { encrypted: true }, code: ['encrypted'] }, ['encryption unknown encrypted']],
    ['one public range among others', 'aws_security_group_rule', { after: { type: 'ingress', cidr_blocks: ['10.0.0.0/8', '0.0.0.0/0'] } }, ['public_exposure fail cidr_blocks']],
    ['all addresses split in two halves', 'aws_security_group_rule', { after: { type: 'ingress', cidr_blocks: ['0.0.0.0/1', '128.0.0.0/1'] } }, ['public_exposure fail cidr_blocks']],
    ['public egress', 'aws_security_group_rule', { after: { type: 'egress', cidr_blocks: ['0.0.0.0/0'] } }, []],
    ['public IPv6 ingress in a block', 'aws_security_group', { after: { ingress: [{ ipv6_cidr_blocks: ['::/0'] }] } }, ['public_exposure fail ingress.ipv6_cidr_blocks']],
    ['a policy open to everyone', 'aws_s3_bucket_policy', { after: { policy: policy(allow({ Principal: '*' })) } }, ['public_exposure fail policy']],
    ['a policy open to everyone with a condition', 'aws_s3_bucket_policy', { after: { policy: policy(allow({ Principal: { AWS: ['*'] }, Condition: {} })) } }, ['public_exposure unknown policy']],
    ['a policy that is not JSON', 'aws_s3_bucket_policy', { after: { policy: 'x' } }, ['configuration unknown policy']],
    ['administrator rights', 'aws_iam_policy', { after: { policy: policy(allow({ Action: '*' })) } }, ['restricted_setting fail policy']],
    ['rights for one service', 'aws_iam_policy', { after: { policy: policy(allow({})) } }, []],
    ['a firewall without any source', 'google_compute_firewall', { after: { direction: 'INGRESS' } }, ['public_exposure fail source_ranges']],
    ['a rule open to the internet', 'azurerm_network_security_rule', { after: { direction: 'Inbound', access: 'Allow', source_address_prefix: 'Internet' } }, ['public_exposure fail source_address_prefix']],
    ['a bucket shared with all users', 'google_storage_bucket_iam_member', { after: { member: 'allUsers', role: 'roles/storage.objectViewer' } }, ['public_exposure fail member']],
  ])('reports %s', (_name, type, planned, expected) => {
    expect(inspect(type, planned)).toEqual(expected);
  });

  it('returns nothing for a type it does not know, or without a planned configuration', () => {
    expect(inspect('aws_unheard_of_thing', { after: { public: false } })).toBeUndefined();
    expect(inspect('constructor', {})).toBeUndefined();
    expect(inspect('aws_ebs_volume', { after: null })).toBeUndefined();
  });

  it('separates a value left to the provider from one that the author left undecided', () => {
    const planned = { after: {}, unknown: { cidr_blocks: true } };
    const unknown = ['public_exposure unknown cidr_blocks'];
    expect(inspect('aws_security_group_rule', { ...planned, code: [] })).toEqual([]);
    expect(inspect('aws_security_group_rule', { ...planned, code: ['cidr_blocks'] })).toEqual(unknown);
    // Configuration not found, or possibly generated by a dynamic block.
    expect(inspect('aws_security_group_rule', { ...planned, code: null })).toEqual(unknown);
    expect(inspect('aws_security_group_rule', { ...planned, code: [], dynamic: ['cidr_blocks'] })).toEqual(unknown);
    expect(inspect('aws_security_group_rule', { ...planned, code: [], dynamic: null })).toEqual(unknown);
  });

  it('never repeats a value from the plan', () => {
    const after = { publicly_accessible: true, password: 'db-secret-value', storage_encrypted: false };
    expect(JSON.stringify(inspect('aws_db_instance', { after }))).not.toContain('db-secret-value');
  });
});

describe('dynamic block names', () => {
  const names = (content: string, path = 'a/main.tf') => {
    const found = dynamicBlockNames([{ path, content: Buffer.from(content) }]);
    return found && [...found];
  };
  it('finds them, ignores other files, and gives up on anything unusual', () => {
    expect(names('dynamic "ingress" {\n}\n  dynamic "setting" { }')).toEqual(['ingress', 'setting']);
    expect(names('resource "a" "b" {}')).toEqual([]);
    expect(names('dynamic things', 'README.md')).toEqual([]);
    for (const odd of ['dynamic ingress {}', 'dynamic /* x */ "ingress" {', '{"dynamic": {"ingress": []}}']) {
      expect(names(odd), odd).toBeNull();
    }
  });
});
