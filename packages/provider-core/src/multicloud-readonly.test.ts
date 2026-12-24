import { describe, expect, it } from 'vitest';
import {
  AwsReadOnlyAdapter,
  AzureReadOnlyAdapter,
  GcpReadOnlyAdapter,
  ProviderError,
  awsReadOnlyCredentialSchema,
  azureReadOnlyCredentialSchema,
  gcpReadOnlyCredentialSchema,
  type MultiCloudTransport,
} from './index.js';

const awsCreds = {
  accountId: '123456789012',
  roleArn: 'arn:aws:iam::123456789012:role/cloudpilot-readonly',
  region: 'us-east-1',
};

const azureCreds = {
  tenantId: '11111111-1111-1111-1111-111111111111',
  subscriptionId: '22222222-2222-2222-2222-222222222222',
  clientId: '33333333-3333-3333-3333-333333333333',
  credentialRef: 'openbao://secret/workspaces/ws_1/accounts/acc_az',
};

const gcpCreds = {
  projectId: 'cloudpilot-sandbox-01',
  workloadIdentityProvider:
    'projects/123456789/locations/global/workloadIdentityPools/cp-pool/providers/cp-oidc',
  serviceAccountEmail: 'cloudpilot-ro@cloudpilot-sandbox-01.iam.gserviceaccount.com',
};

describe('read-only multi-cloud adapter contracts (fixture-only)', () => {
  it('validates explicit account, subscription, and project identities and rejects mismatches', () => {
    expect(() => awsReadOnlyCredentialSchema.parse(awsCreds)).not.toThrow();
    expect(() =>
      awsReadOnlyCredentialSchema.parse({
        ...awsCreds,
        roleArn: 'arn:aws:iam::999999999999:role/other',
      }),
    ).toThrow();
    expect(() => azureReadOnlyCredentialSchema.parse(azureCreds)).not.toThrow();
    expect(() =>
      azureReadOnlyCredentialSchema.parse({ ...azureCreds, credentialRef: 'raw-secret-value' }),
    ).toThrow();
    expect(() => gcpReadOnlyCredentialSchema.parse(gcpCreds)).not.toThrow();
    expect(() =>
      gcpReadOnlyCredentialSchema.parse({ ...gcpCreds, projectId: 'BAD_PROJECT' }),
    ).toThrow();
  });

  it('fails closed when no authorized live transport is configured', async () => {
    await expect(new AwsReadOnlyAdapter().validateCredentials(awsCreds)).rejects.toMatchObject({
      code: 'UNAVAILABLE',
    });
    await expect(new AzureReadOnlyAdapter().validateCredentials(azureCreds)).rejects.toMatchObject({
      code: 'UNAVAILABLE',
    });
    await expect(new GcpReadOnlyAdapter().validateCredentials(gcpCreds)).rejects.toMatchObject({
      code: 'UNAVAILABLE',
    });
  });

  it('declares strictly read-only capabilities with readOnlyVerified=false before live acceptance', async () => {
    for (const adapter of [
      new AwsReadOnlyAdapter(),
      new AzureReadOnlyAdapter(),
      new GcpReadOnlyAdapter(),
    ]) {
      const caps = await adapter.detectCapabilities();
      expect(caps.mutationsSupported).toBe(false);
      expect(caps.readOnlyVerified).toBe(false);
      expect(adapter.requiresSecureSecretStore).toBe(true);
    }
  });

  it('enforces account/subscription/project boundaries, retries transient errors, and sanitizes diagnostics', async () => {
    let attempts = 0;
    const aws = new AwsReadOnlyAdapter({
      maxAttempts: 2,
      transport: async ({ operation }) => {
        if (operation === 'sts:GetCallerIdentity') {
          return { accountBoundaryId: awsCreds.accountId, label: 'Sandbox' };
        }
        attempts += 1;
        if (attempts === 1) throw new Error('Transient timeout with Bearer cfut_leakToken123456');
        return {
          items: [
            {
              externalId: 'i-0abc123',
              accountBoundaryId: awsCreds.accountId,
              kind: 'compute_instance',
              name: 'web-1',
              region: 'us-east-1',
              status: 'active',
              metadata: { apiToken: 'must-redact' },
            },
          ],
          nextCursor: null,
        };
      },
    });
    const validated = await aws.validateCredentials(awsCreds);
    expect(validated.externalAccountId).toBe(awsCreds.accountId);
    const page = await aws.discoverResources(awsCreds, {});
    expect(page.resources).toHaveLength(1);
    expect(page.resources[0]?.metadata.apiToken).toBe('[REDACTED]');
    expect(attempts).toBe(2);

    // Foreign resource outside AWS account boundary fails closed.
    const badAws = new AwsReadOnlyAdapter({
      transport: async () => ({
        items: [
          {
            externalId: 'i-foreign',
            accountBoundaryId: '999999999999',
            kind: 'compute_instance',
            name: 'rogue',
            region: 'us-east-1',
            status: 'active',
          },
        ],
      }),
    });
    await expect(badAws.discoverResources(awsCreds, {})).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });

    // Azure rejects resource ID outside configured subscription path.
    const badAzure = new AzureReadOnlyAdapter({
      transport: async () => ({
        items: [
          {
            externalId: '/subscriptions/99999999-9999-9999-9999-999999999999/resourceGroups/rg/vm',
            accountBoundaryId: azureCreds.subscriptionId,
            kind: 'compute_instance',
            name: 'vm-bad',
            region: 'eastus',
            status: 'active',
          },
        ],
      }),
    });
    await expect(badAzure.discoverResources(azureCreds, {})).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });

    // GCP validates project match and surfaces sanitized health check failure.
    const gcpDenied = new GcpReadOnlyAdapter({
      transport: async () => {
        throw new ProviderError({
          providerId: 'gcp',
          code: 'PERMISSION_DENIED',
          message: 'Missing viewer role',
        });
      },
    });
    expect(await gcpDenied.healthCheck(gcpCreds)).toMatchObject({
      healthy: false,
      status: 'permission_denied',
    });
  });

  it.each([
    [
      'aws',
      (transport: MultiCloudTransport) => new AwsReadOnlyAdapter({ transport }),
      { ...awsCreds, externalId: 'cloudpilot-ext-01' },
      {
        providerId: 'aws',
        accountId: awsCreds.accountId,
        roleArn: awsCreds.roleArn,
        externalId: 'cloudpilot-ext-01',
      },
      awsCreds.accountId,
    ],
    [
      'azure',
      (transport: MultiCloudTransport) => new AzureReadOnlyAdapter({ transport }),
      azureCreds,
      { providerId: 'azure', ...azureCreds },
      azureCreds.subscriptionId,
    ],
    [
      'gcp',
      (transport: MultiCloudTransport) => new GcpReadOnlyAdapter({ transport }),
      gcpCreds,
      { providerId: 'gcp', ...gcpCreds },
      gcpCreds.projectId,
    ],
  ])('passes the validated %s identity to the transport on every call', async (_id, create, creds, identity, boundary) => {
    const seen: Array<{ operation: string; identity: unknown }> = [];
    let failNext = true;
    const adapter = create(async (request) => {
      seen.push({ operation: request.operation, identity: request.identity });
      if (failNext) {
        failNext = false;
        throw new Error('transient');
      }
      return seen.length < 3 ? { accountBoundaryId: boundary } : { items: [], nextCursor: null };
    });

    await adapter.validateCredentials(creds);
    await adapter.discoverResources(creds, {});

    expect(seen).toHaveLength(3); // failed attempt, retry, discovery
    for (const call of seen) {
      expect(call.identity).toEqual(identity);
      expect(Object.isFrozen(call.identity)).toBe(true);
    }
  });

  it('keeps two accounts on one adapter separate and never calls the transport with invalid identity', async () => {
    const roles: string[] = [];
    const adapter = new AwsReadOnlyAdapter({
      transport: async ({ identity }) => {
        if (identity.providerId !== 'aws') throw new Error('wrong identity');
        roles.push(identity.roleArn);
        return { accountBoundaryId: identity.accountId };
      },
    });
    const other = {
      accountId: '210987654321',
      roleArn: 'arn:aws:iam::210987654321:role/cloudpilot-readonly',
    };
    const results = await Promise.all([
      adapter.validateCredentials(awsCreds),
      adapter.validateCredentials(other),
    ]);
    expect(results.map((r) => r.externalAccountId)).toEqual([awsCreds.accountId, other.accountId]);
    expect(roles.sort()).toEqual([awsCreds.roleArn, other.roleArn].sort());

    await expect(
      adapter.validateCredentials({ ...awsCreds, roleArn: other.roleArn }),
    ).rejects.toThrow('must match configured AWS accountId');
    expect(roles).toHaveLength(2);
  });
});
