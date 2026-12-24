import { z } from 'zod';
import { redactString, sanitizeMetadata, type ProviderCapabilities } from '@cloudpilot/shared';
import {
  ProviderError,
  type CloudProviderAdapter,
  type DiscoverResourcesOptions,
  type DiscoverResourcesPage,
  type NormalizedCloudResource,
  type ProviderHealthResult,
  type ValidatedAccountInfo,
} from './types.js';

/** Validated, non-secret identity a transport must assume. Azure carries an opaque vault reference. */
export type MultiCloudIdentity =
  | { readonly providerId: 'aws'; readonly accountId: string; readonly roleArn: string; readonly externalId?: string }
  | {
      readonly providerId: 'azure';
      readonly tenantId: string;
      readonly subscriptionId: string;
      readonly clientId: string;
      readonly credentialRef: string;
    }
  | {
      readonly providerId: 'gcp';
      readonly projectId: string;
      readonly workloadIdentityProvider: string;
      readonly serviceAccountEmail: string;
    };

export type MultiCloudTransport<TResult = unknown> = (request: {
  identity: MultiCloudIdentity;
  operation: string;
  accountBoundaryId: string;
  region?: string;
  cursor?: string;
  signal: AbortSignal;
}) => Promise<TResult>;

export interface MultiCloudAdapterOptions<TResult = unknown> {
  transport?: MultiCloudTransport<TResult>;
  timeoutMs?: number;
  maxAttempts?: number;
}

interface RawItem {
  externalId: string;
  accountBoundaryId: string;
  kind: NormalizedCloudResource['kind'];
  name: string;
  region: string;
  status: NormalizedCloudResource['status'];
  tags?: Record<string, string>;
  metadata?: Record<string, unknown>;
  providerResourceType?: string;
}

interface RawPage {
  items: RawItem[];
  nextCursor?: string | null;
}

interface RawIdentity {
  accountBoundaryId: string;
  label?: string;
  metadata?: Record<string, unknown>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const awsReadOnlyCredentialSchema = z
  .object({
    accountId: z.string().regex(/^\d{12}$/, 'AWS accountId must be 12 digits'),
    roleArn: z
      .string()
      .regex(/^arn:aws[a-z-]*:iam::\d{12}:role\/[A-Za-z0-9+=,.@/_-]+$/, 'Invalid IAM role ARN')
      .refine((arn) => !arn.endsWith(':root'), 'Root ARN is forbidden'),
    externalId: z.string().min(8).max(128).optional(),
    region: z.string().regex(/^[a-z]{2}-[a-z-]+-\d$/).default('us-east-1'),
  })
  .strict()
  .refine(
    (c) => c.roleArn.includes(`::${c.accountId}:role/`),
    'IAM role ARN account ID must match configured AWS accountId',
  );

export const azureReadOnlyCredentialSchema = z
  .object({
    tenantId: z.string().regex(UUID, 'Azure tenantId must be a UUID'),
    subscriptionId: z.string().regex(UUID, 'Azure subscriptionId must be a UUID'),
    clientId: z.string().regex(UUID, 'Azure clientId must be a UUID'),
    credentialRef: z.string().startsWith('openbao://', 'Use an opaque OpenBao credentialRef'),
  })
  .strict();

export const gcpReadOnlyCredentialSchema = z
  .object({
    projectId: z
      .string()
      .regex(/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/, 'Invalid GCP projectId'),
    workloadIdentityProvider: z
      .string()
      .regex(
        /^projects\/\d+\/locations\/global\/workloadIdentityPools\/[a-z0-9-]+\/providers\/[a-z0-9-]+$/,
        'Invalid GCP Workload Identity provider resource name',
      ),
    serviceAccountEmail: z
      .string()
      .regex(/^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$/, 'Invalid service account email'),
  })
  .strict();

async function invokeWithRetry<T>(
  identity: MultiCloudIdentity,
  transport: MultiCloudTransport | undefined,
  req: { operation: string; accountBoundaryId: string; region?: string; cursor?: string },
  opts: { timeoutMs: number; maxAttempts: number },
): Promise<T> {
  const { providerId } = identity;
  const frozenIdentity = Object.freeze({ ...identity });
  if (!transport) {
    throw new ProviderError({
      providerId,
      code: 'UNAVAILABLE',
      retryable: false,
      message: `${providerId.toUpperCase()} live transport is not authorized or configured`,
    });
  }

  let lastErr: unknown;
  for (let attempt = 1; attempt <= opts.maxAttempts; attempt += 1) {
    try {
      const result = await transport({
        ...req,
        identity: frozenIdentity,
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
      return result as T;
    } catch (error) {
      lastErr = error;
      const isProviderErr = error instanceof ProviderError;
      const retryable = isProviderErr ? error.retryable : attempt < opts.maxAttempts;
      if (isProviderErr && (error.code === 'AUTH_FAILED' || error.code === 'PERMISSION_DENIED')) {
        throw error;
      }
      if (!retryable || attempt === opts.maxAttempts) break;
    }
  }

  if (lastErr instanceof ProviderError) throw lastErr;
  const safeMsg = redactString(
    lastErr instanceof Error ? lastErr.message : `${providerId} read-only request failed`,
  );
  throw new ProviderError({
    providerId,
    code: 'UNAVAILABLE',
    retryable: true,
    message: safeMsg,
  });
}

function normalizePage(
  providerId: 'aws' | 'azure' | 'gcp',
  expectedBoundaryId: string,
  page: RawPage,
  boundaryCheck: (item: RawItem, expected: string) => boolean,
): DiscoverResourcesPage {
  if (!page || !Array.isArray(page.items)) {
    throw new ProviderError({
      providerId,
      code: 'INVALID_CONFIG',
      retryable: false,
      message: `Malformed ${providerId} discovery page`,
    });
  }
  const resources: NormalizedCloudResource[] = [];
  for (const item of page.items) {
    if (!boundaryCheck(item, expectedBoundaryId)) {
      throw new ProviderError({
        providerId,
        code: 'PERMISSION_DENIED',
        retryable: false,
        message: `Discovered ${providerId} resource fell outside authorized account boundary`,
      });
    }
    resources.push({
      externalId: item.externalId,
      kind: item.kind,
      name: item.name,
      region: item.region,
      status: item.status,
      tags: item.tags ?? {},
      metadata: sanitizeMetadata(item.metadata ?? {}),
      providerResourceType: item.providerResourceType,
    });
  }
  return { resources, nextCursor: page.nextCursor ?? null };
}

function readOnlyCaps(kinds: ProviderCapabilities['supportedResourceKinds']): ProviderCapabilities {
  return {
    resources: true,
    billing: false,
    metrics: false,
    regions: true,
    pagination: true,
    // readOnlyVerified stays false until live read-only acceptance passes against an approved account.
    readOnlyVerified: false,
    mutationsSupported: false,
    supportedResourceKinds: kinds,
  };
}

function awsIdentity(c: z.output<typeof awsReadOnlyCredentialSchema>): MultiCloudIdentity {
  return {
    providerId: 'aws',
    accountId: c.accountId,
    roleArn: c.roleArn,
    ...(c.externalId ? { externalId: c.externalId } : {}),
  };
}

export class AwsReadOnlyAdapter implements CloudProviderAdapter {
  readonly providerId = 'aws' as const;
  readonly displayName = 'AWS (Read-Only)';
  readonly description = 'Read-only STS role-assumed inventory contract (live acceptance pending).';
  readonly integrationOrder = 4;
  readonly requiresSecureSecretStore = true;
  readonly credentialSchema = awsReadOnlyCredentialSchema;
  private readonly opts: { timeoutMs: number; maxAttempts: number };

  constructor(private readonly options: MultiCloudAdapterOptions = {}) {
    this.opts = { timeoutMs: options.timeoutMs ?? 5_000, maxAttempts: options.maxAttempts ?? 2 };
  }

  async detectCapabilities(): Promise<ProviderCapabilities> {
    return readOnlyCaps(['compute_instance', 'object_storage', 'database', 'network']);
  }

  async validateCredentials(credentials: Record<string, unknown>): Promise<ValidatedAccountInfo> {
    const parsed = awsReadOnlyCredentialSchema.parse(credentials);
    const id = await invokeWithRetry<RawIdentity>(
      awsIdentity(parsed),
      this.options.transport,
      { operation: 'sts:GetCallerIdentity', accountBoundaryId: parsed.accountId, region: parsed.region },
      this.opts,
    );
    if (id.accountBoundaryId !== parsed.accountId) {
      throw new ProviderError({
        providerId: 'aws',
        code: 'AUTH_FAILED',
        retryable: false,
        message: 'Caller identity account does not match configured AWS accountId',
      });
    }
    return {
      externalAccountId: id.accountBoundaryId,
      accountLabel: id.label,
      capabilities: await this.detectCapabilities(),
      metadata: sanitizeMetadata({ region: parsed.region, ...(id.metadata ?? {}) }),
    };
  }

  async discoverResources(
    credentials: Record<string, unknown>,
    options: DiscoverResourcesOptions,
  ): Promise<DiscoverResourcesPage> {
    const parsed = awsReadOnlyCredentialSchema.parse(credentials);
    const page = await invokeWithRetry<RawPage>(
      awsIdentity(parsed),
      this.options.transport,
      {
        operation: 'inventory:ListResources',
        accountBoundaryId: parsed.accountId,
        region: parsed.region,
        cursor: options.cursor,
      },
      this.opts,
    );
    return normalizePage(
      'aws',
      parsed.accountId,
      page,
      (item, expected) => item.accountBoundaryId === expected,
    );
  }

  async healthCheck(credentials: Record<string, unknown>): Promise<ProviderHealthResult> {
    try {
      await this.validateCredentials(credentials);
      return { healthy: true, status: 'connected', checkedAt: new Date().toISOString() };
    } catch (err) {
      return {
        healthy: false,
        status: err instanceof ProviderError && err.code === 'PERMISSION_DENIED' ? 'permission_denied' : 'error',
        message: redactString(err instanceof Error ? err.message : 'AWS health check failed'),
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

export class AzureReadOnlyAdapter implements CloudProviderAdapter {
  readonly providerId = 'azure' as const;
  readonly displayName = 'Microsoft Azure (Read-Only)';
  readonly description = 'Read-only federated ARM subscription inventory contract (live acceptance pending).';
  readonly integrationOrder = 7;
  readonly requiresSecureSecretStore = true;
  readonly credentialSchema = azureReadOnlyCredentialSchema;
  private readonly opts: { timeoutMs: number; maxAttempts: number };

  constructor(private readonly options: MultiCloudAdapterOptions = {}) {
    this.opts = { timeoutMs: options.timeoutMs ?? 5_000, maxAttempts: options.maxAttempts ?? 2 };
  }

  async detectCapabilities(): Promise<ProviderCapabilities> {
    return readOnlyCaps(['compute_instance', 'object_storage', 'database', 'network']);
  }

  async validateCredentials(credentials: Record<string, unknown>): Promise<ValidatedAccountInfo> {
    const parsed = azureReadOnlyCredentialSchema.parse(credentials);
    const id = await invokeWithRetry<RawIdentity>(
      { providerId: 'azure', ...parsed },
      this.options.transport,
      { operation: 'subscriptions:get', accountBoundaryId: parsed.subscriptionId },
      this.opts,
    );
    if (id.accountBoundaryId.toLowerCase() !== parsed.subscriptionId.toLowerCase()) {
      throw new ProviderError({
        providerId: 'azure',
        code: 'AUTH_FAILED',
        retryable: false,
        message: 'Azure subscription ID mismatch',
      });
    }
    return {
      externalAccountId: parsed.subscriptionId.toLowerCase(),
      accountLabel: id.label,
      capabilities: await this.detectCapabilities(),
      metadata: sanitizeMetadata({ tenantId: parsed.tenantId, ...(id.metadata ?? {}) }),
    };
  }

  async discoverResources(
    credentials: Record<string, unknown>,
    options: DiscoverResourcesOptions,
  ): Promise<DiscoverResourcesPage> {
    const parsed = azureReadOnlyCredentialSchema.parse(credentials);
    const page = await invokeWithRetry<RawPage>(
      { providerId: 'azure', ...parsed },
      this.options.transport,
      {
        operation: 'resources:list',
        accountBoundaryId: parsed.subscriptionId,
        cursor: options.cursor,
      },
      this.opts,
    );
    return normalizePage(
      'azure',
      parsed.subscriptionId.toLowerCase(),
      page,
      (item, expected) =>
        item.accountBoundaryId.toLowerCase() === expected &&
        item.externalId.toLowerCase().startsWith(`/subscriptions/${expected}/`),
    );
  }

  async healthCheck(credentials: Record<string, unknown>): Promise<ProviderHealthResult> {
    try {
      await this.validateCredentials(credentials);
      return { healthy: true, status: 'connected', checkedAt: new Date().toISOString() };
    } catch (err) {
      return {
        healthy: false,
        status: err instanceof ProviderError && err.code === 'PERMISSION_DENIED' ? 'permission_denied' : 'error',
        message: redactString(err instanceof Error ? err.message : 'Azure health check failed'),
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

export class GcpReadOnlyAdapter implements CloudProviderAdapter {
  readonly providerId = 'gcp' as const;
  readonly displayName = 'Google Cloud (Read-Only)';
  readonly description = 'Read-only Workload Identity project inventory contract (live acceptance pending).';
  readonly integrationOrder = 8;
  readonly requiresSecureSecretStore = true;
  readonly credentialSchema = gcpReadOnlyCredentialSchema;
  private readonly opts: { timeoutMs: number; maxAttempts: number };

  constructor(private readonly options: MultiCloudAdapterOptions = {}) {
    this.opts = { timeoutMs: options.timeoutMs ?? 5_000, maxAttempts: options.maxAttempts ?? 2 };
  }

  async detectCapabilities(): Promise<ProviderCapabilities> {
    return readOnlyCaps(['compute_instance', 'object_storage', 'database', 'network']);
  }

  async validateCredentials(credentials: Record<string, unknown>): Promise<ValidatedAccountInfo> {
    const parsed = gcpReadOnlyCredentialSchema.parse(credentials);
    const id = await invokeWithRetry<RawIdentity>(
      { providerId: 'gcp', ...parsed },
      this.options.transport,
      { operation: 'cloudresourcemanager:projects.get', accountBoundaryId: parsed.projectId },
      this.opts,
    );
    if (id.accountBoundaryId !== parsed.projectId) {
      throw new ProviderError({
        providerId: 'gcp',
        code: 'AUTH_FAILED',
        retryable: false,
        message: 'GCP project ID mismatch',
      });
    }
    return {
      externalAccountId: parsed.projectId,
      accountLabel: id.label,
      capabilities: await this.detectCapabilities(),
      metadata: sanitizeMetadata({ serviceAccountEmail: parsed.serviceAccountEmail, ...(id.metadata ?? {}) }),
    };
  }

  async discoverResources(
    credentials: Record<string, unknown>,
    options: DiscoverResourcesOptions,
  ): Promise<DiscoverResourcesPage> {
    const parsed = gcpReadOnlyCredentialSchema.parse(credentials);
    const page = await invokeWithRetry<RawPage>(
      { providerId: 'gcp', ...parsed },
      this.options.transport,
      {
        operation: 'cloudasset:assets.list',
        accountBoundaryId: parsed.projectId,
        cursor: options.cursor,
      },
      this.opts,
    );
    return normalizePage(
      'gcp',
      parsed.projectId,
      page,
      (item, expected) => item.accountBoundaryId === expected,
    );
  }

  async healthCheck(credentials: Record<string, unknown>): Promise<ProviderHealthResult> {
    try {
      await this.validateCredentials(credentials);
      return { healthy: true, status: 'connected', checkedAt: new Date().toISOString() };
    } catch (err) {
      return {
        healthy: false,
        status: err instanceof ProviderError && err.code === 'PERMISSION_DENIED' ? 'permission_denied' : 'error',
        message: redactString(err instanceof Error ? err.message : 'GCP health check failed'),
        checkedAt: new Date().toISOString(),
      };
    }
  }
}
