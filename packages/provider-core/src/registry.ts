import { AppError, type ProviderCapabilities, type ProviderDescriptorDto, type ProviderId } from '@cloudpilot/shared';
import type { CloudProviderAdapter } from './types.js';

interface PlannedProviderMeta {
  providerId: ProviderId;
  displayName: string;
  description: string;
  integrationOrder: number;
}

const PLANNED_PROVIDERS: PlannedProviderMeta[] = [
  {
    providerId: 'cloudflare',
    displayName: 'Cloudflare',
    description: 'Account, DNS, edge compute and storage metadata (Phase 2.2).',
    integrationOrder: 2,
  },
  {
    providerId: 'supabase',
    displayName: 'Supabase',
    description: 'Organization, project, database and Edge Function metadata (Phase 2.3).',
    integrationOrder: 3,
  },
  {
    providerId: 'aws',
    displayName: 'AWS',
    description: 'Multi-region inventory with IAM role assumption (Phase 2.4).',
    integrationOrder: 4,
  },
  {
    providerId: 'digitalocean',
    displayName: 'DigitalOcean',
    description: 'Droplets, volumes, databases, networks and apps (Phase 2.5).',
    integrationOrder: 5,
  },
  {
    providerId: 'vercel',
    displayName: 'Vercel',
    description: 'Teams, projects, deployments and domains (Phase 2.6).',
    integrationOrder: 6,
  },
  {
    providerId: 'azure',
    displayName: 'Microsoft Azure',
    description: 'Tenant and subscription inventory (Phase 2.7).',
    integrationOrder: 7,
  },
  {
    providerId: 'gcp',
    displayName: 'Google Cloud',
    description: 'Project and regional inventory (Phase 2.8).',
    integrationOrder: 8,
  },
  {
    providerId: 'oracle',
    displayName: 'Oracle Cloud',
    description: 'Tenancies and compartment inventory (Phase 2.9).',
    integrationOrder: 9,
  },
  {
    providerId: 'hetzner',
    displayName: 'Hetzner Cloud',
    description: 'Project servers, volumes and networks (Phase 2.9).',
    integrationOrder: 10,
  },
];

const UNIMPLEMENTED_CAPABILITIES: ProviderCapabilities = {
  resources: false,
  billing: false,
  metrics: false,
  regions: false,
  pagination: false,
  readOnlyVerified: false,
  mutationsSupported: false,
  supportedResourceKinds: [],
};

export class ProviderRegistry {
  private readonly adapters = new Map<ProviderId, CloudProviderAdapter>();

  register(adapter: CloudProviderAdapter): void {
    const security = adapter.security?.capabilities;
    if (security && (security.providerId !== adapter.providerId || !security.readOnly ||
        security.simulated !== (security.mode !== 'live'))) {
      throw Error('Invalid provider security declaration');
    }
    if (this.adapters.has(adapter.providerId)) {
      throw new AppError({
        code: 'CONFLICT',
        statusCode: 409,
        message: `Provider adapter already registered: ${adapter.providerId}`,
      });
    }
    const actions = adapter.management?.definitions ?? [];
    if (new Set(actions.map(action => action.id)).size !== actions.length) {
      throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Duplicate provider action' });
    }
    this.adapters.set(adapter.providerId, adapter);
  }

  get(providerId: ProviderId): CloudProviderAdapter {
    const adapter = this.adapters.get(providerId);
    if (!adapter) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        statusCode: 400,
        message: `Provider '${providerId}' is not currently enabled`,
      });
    }
    return adapter;
  }

  has(providerId: ProviderId): boolean {
    return this.adapters.has(providerId);
  }

  async listDescriptors(): Promise<ProviderDescriptorDto[]> {
    const enabledDescriptors = await Promise.all(
      Array.from(this.adapters.values()).map(async (adapter) => ({
        providerId: adapter.providerId,
        displayName: adapter.displayName,
        description: adapter.description,
        integrationOrder: adapter.integrationOrder,
        enabled: true,
        requiresSecureSecretStore: Boolean(adapter.requiresSecureSecretStore),
        capabilities: await adapter.detectCapabilities(),
      })),
    );

    const planned = PLANNED_PROVIDERS.filter((item) => !this.adapters.has(item.providerId)).map(
      (item): ProviderDescriptorDto => ({
        providerId: item.providerId,
        displayName: item.displayName,
        description: item.description,
        integrationOrder: item.integrationOrder,
        enabled: false,
        capabilities: UNIMPLEMENTED_CAPABILITIES,
      }),
    );

    return [...enabledDescriptors, ...planned].sort(
      (a, b) => a.integrationOrder - b.integrationOrder,
    );
  }
}
