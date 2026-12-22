export { MockIacExecutor } from './iac.js';
import {mockSecurity} from './security.js';
import {mockMonitoring} from './monitoring.js';
import { mockBilling } from './billing.js';
import { mockManagement } from './management.js';
import { createHash } from 'node:crypto';
import {
  ProviderError,
  type CloudProviderAdapter,
  type DiscoverResourcesOptions,
  type DiscoverResourcesPage,
  type NormalizedCloudResource,
  type ProviderHealthResult,
  type ValidatedAccountInfo,
} from '@cloudpilot/provider-core';
import {
  decodeOffsetCursor,
  encodeOffsetCursor,
  sanitizeMetadata,
  type ProviderCapabilities,
} from '@cloudpilot/shared';
import { z } from 'zod';

export const mockCredentialSchema = z.object({
  apiToken: z.string().trim().min(8, 'Mock API token must be at least 8 characters'),
  environment: z.enum(['sandbox', 'staging', 'production']).default('sandbox'),
  scenario: z
    .enum([
      'healthy',
      'degraded',
      'rate_limited_once',
      'permission_denied',
      'auth_failed_on_sync',
      'empty',
    ])
    .default('healthy'),
});

export type MockCredentials = z.infer<typeof mockCredentialSchema>;

const MOCK_CAPABILITIES: ProviderCapabilities = {
  resources: true,
  billing: true,
  metrics: true,
  regions: true,
  pagination: true,
  readOnlyVerified: true,
  mutationsSupported: false,
  supportedResourceKinds: [
    'compute_instance',
    'database',
    'object_storage',
    'network',
    'dns_zone',
  ],
};

function buildCatalog(
  accountSlug: string,
  environment: string,
  degraded: boolean,
): NormalizedCloudResource[] {
  return [
    {
      externalId: `${accountSlug}-vpc-core`,
      kind: 'network',
      name: `${environment}-core-vpc`,
      region: 'us-east-1',
      status: 'active',
      tags: { env: environment, managedBy: 'terraform' },
      metadata: { cidr: '10.24.0.0/16', subnets: 4 },
    },
    {
      externalId: `${accountSlug}-vm-api-01`,
      kind: 'compute_instance',
      name: `${environment}-api-01`,
      parentExternalId: `${accountSlug}-vpc-core`,
      region: 'us-east-1',
      status: 'active',
      tags: { env: environment, tier: 'app' },
      metadata: { instanceType: 'c6i.large', vcpus: 2, memoryGb: 4 },
    },
    {
      externalId: `${accountSlug}-vm-worker-01`,
      kind: 'compute_instance',
      name: `${environment}-worker-01`,
      region: 'eu-west-1',
      status: degraded ? 'degraded' : 'active',
      tags: { env: environment, tier: 'worker' },
      metadata: { instanceType: 'm6i.large', vcpus: 2, memoryGb: 8 },
    },
    {
      externalId: `${accountSlug}-db-primary`,
      kind: 'database',
      name: `${environment}-postgres-main`,
      region: 'us-east-1',
      status: degraded ? 'degraded' : 'active',
      tags: { env: environment, engine: 'postgres' },
      metadata: { engine: 'postgres', version: '17.2', storageGb: 120 },
    },
    {
      externalId: `${accountSlug}-bucket-artifacts`,
      kind: 'object_storage',
      name: `${environment}-build-artifacts`,
      region: 'ap-south-1',
      status: 'active',
      tags: { env: environment, retention: '90d' },
      metadata: { versioning: true, publicAccessBlocked: true },
    },
    {
      externalId: `${accountSlug}-dns-internal`,
      kind: 'dns_zone',
      name: `${environment}.internal.cloudpilot.local`,
      region: 'global',
      status: 'active',
      tags: { env: environment, visibility: 'private' },
      metadata: { recordCount: 14 },
    },
  ];
}

function parseCredentials(raw: Record<string, unknown>): MockCredentials {
  const parsed = mockCredentialSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ProviderError({
      code: 'INVALID_CONFIG',
      providerId: 'mock',
      message: parsed.error.issues[0]?.message ?? 'Invalid mock provider credentials',
      retryable: false,
    });
  }
  return parsed.data;
}

function deriveExternalAccountId(token: string, environment: string): string {
  const suffix = createHash('sha256').update(token).digest('hex').slice(0, 10);
  return `mock-${environment}-${suffix}`;
}

export class MockCloudProvider implements CloudProviderAdapter {
  readonly providerId = 'mock' as const;
  readonly security = mockSecurity;
  readonly monitoring = mockMonitoring;
  readonly billing = mockBilling;
  readonly management = mockManagement;
  readonly displayName = 'Mock Cloud';
  readonly description =
    'Deterministic read-only cloud simulator for onboarding, pagination, retries, and reconciliation.';
  readonly integrationOrder = 1;
  readonly credentialSchema = mockCredentialSchema;

  async detectCapabilities(): Promise<ProviderCapabilities> {
    return MOCK_CAPABILITIES;
  }

  async validateCredentials(credentials: Record<string, unknown>): Promise<ValidatedAccountInfo> {
    const parsed = parseCredentials(credentials);

    if (parsed.apiToken.startsWith('invalid_')) {
      throw new ProviderError({
        code: 'AUTH_FAILED',
        providerId: 'mock',
        message: 'Mock token rejected by simulated identity endpoint',
        retryable: false,
      });
    }

    if (parsed.apiToken.startsWith('denied_')) {
      throw new ProviderError({
        code: 'PERMISSION_DENIED',
        providerId: 'mock',
        message: 'Mock token lacks read-only inventory scope',
        retryable: false,
      });
    }

    const externalAccountId = deriveExternalAccountId(parsed.apiToken, parsed.environment);
    return {
      externalAccountId,
      accountLabel: `Mock ${parsed.environment}`,
      capabilities: MOCK_CAPABILITIES,
      metadata: sanitizeMetadata({
        environment: parsed.environment,
        scenario: parsed.scenario,
        readOnlyScope: 'inventory:read',
      }),
    };
  }

  async discoverResources(
    credentials: Record<string, unknown>,
    options: DiscoverResourcesOptions,
  ): Promise<DiscoverResourcesPage> {
    const parsed = parseCredentials(credentials);

    if (parsed.apiToken.startsWith('invalid_') || parsed.scenario === 'auth_failed_on_sync') {
      throw new ProviderError({
        code: 'AUTH_FAILED',
        providerId: 'mock',
        message: 'Mock account credentials expired or revoked',
        retryable: false,
      });
    }

    if (parsed.apiToken.startsWith('denied_') || parsed.scenario === 'permission_denied') {
      throw new ProviderError({
        code: 'PERMISSION_DENIED',
        providerId: 'mock',
        message: 'Mock account does not have permission to list infrastructure resources',
        retryable: false,
      });
    }

    if (parsed.scenario === 'rate_limited_once' && (options.attempt ?? 1) === 1) {
      throw new ProviderError({
        code: 'RATE_LIMITED',
        providerId: 'mock',
        message: 'Simulated upstream rate limit reached',
        retryable: true,
        retryAfterMs: 25,
      });
    }

    if (parsed.scenario === 'empty') {
      return { resources: [], nextCursor: null };
    }

    const externalAccountId = deriveExternalAccountId(parsed.apiToken, parsed.environment);
    const catalog = buildCatalog(
      externalAccountId,
      parsed.environment,
      parsed.scenario === 'degraded',
    );

    const limit = Math.max(1, Math.min(options.limit ?? 3, 25));
    const offset = decodeOffsetCursor(options.cursor);
    const slice = catalog.slice(offset, offset + limit);
    const nextOffset = offset + slice.length;
    const nextCursor = nextOffset < catalog.length ? encodeOffsetCursor(nextOffset) : null;

    return {
      resources: slice,
      nextCursor,
    };
  }

  async healthCheck(credentials: Record<string, unknown>): Promise<ProviderHealthResult> {
    const checkedAt = new Date().toISOString();
    try {
      await this.validateCredentials(credentials);
      return {
        healthy: true,
        status: 'connected',
        checkedAt,
      };
    } catch (err) {
      if (err instanceof ProviderError) {
        return {
          healthy: false,
          status:
            err.code === 'PERMISSION_DENIED'
              ? 'permission_denied'
              : err.code === 'AUTH_FAILED'
                ? 'disconnected'
                : 'error',
          message: err.message,
          checkedAt,
        };
      }
      return {
        healthy: false,
        status: 'error',
        message: 'Unexpected mock health check failure',
        checkedAt,
      };
    }
  }
}
