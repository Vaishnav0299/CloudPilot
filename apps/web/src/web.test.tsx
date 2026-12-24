import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CloudAccountsView } from '@/components/CloudAccountsView';
import { ConsoleShell, iacPages } from '@/components/ConsoleShell';
import {
  DisconnectedAccountBanner,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  PartialSyncBanner,
  PermissionDeniedPanel,
  StaleDataBanner,
  StatusBadge,
} from '@/components/StateViews';
import { api, ApiClientError } from '@/lib/api';

afterEach(() => {
  cleanup();
});

describe('CloudPilot UI states and console shell', () => {
  it('renders loading, empty, error, disconnected, permission-denied, and stale-data states', () => {
    const onRetry = vi.fn();
    const onAction = vi.fn();
    const onNav = vi.fn();

    render(
      <div>
        <LoadingPanel message="Loading connected cloud accounts..." />
        <EmptyPanel
          title="No cloud accounts"
          description="Connect a Mock Cloud account."
          actionLabel="Connect account"
          onAction={onAction}
        />
        <ErrorPanel
          error={new ApiClientError({ code: 'INTERNAL_ERROR', statusCode: 500, message: 'DB unreachable' })}
          onRetry={onRetry}
        />
        <PermissionDeniedPanel
          message="Viewer cannot read audit log"
          requiredPermission="audit_log:read"
          currentRole="viewer"
        />
        <StaleDataBanner staleAccountCount={2} onNavigateAccounts={onNav} />
        <DisconnectedAccountBanner
          disconnectedCount={1}
          permissionDeniedCount={1}
          onNavigateAccounts={onNav}
        />
        <StatusBadge status="disconnected" />
      </div>,
    );

    expect(screen.getByText('Loading connected cloud accounts...')).toBeInTheDocument();
    expect(screen.getByText('No cloud accounts')).toBeInTheDocument();
    expect(screen.getByText('Error (INTERNAL_ERROR)')).toBeInTheDocument();
    expect(screen.getByText('Viewer cannot read audit log')).toBeInTheDocument();
    expect(screen.getByText(/stale data from 2 accounts/i)).toBeInTheDocument();
    expect(screen.getByText(/1 cloud account is disconnected/i)).toBeInTheDocument();
    expect(screen.getByText('Disconnected')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Connect account' }));
    expect(onAction).toHaveBeenCalledTimes(1);
  });

  it('supports sidebar collapse, mobile menu Escape close, theme toggle, and navigation', () => {
    const onSelectSection = vi.fn();
    const onToggleTheme = vi.fn();

    render(
      <ConsoleShell
        activeSection="resources"
        onSelectSection={onSelectSection}
        workspaces={[
          {
            id: 'ws-1',
            name: 'Platform Core',
            slug: 'platform-core',
            role: 'owner',
            createdAt: new Date().toISOString(),
          },
        ]}
        activeWorkspace={{
          id: 'ws-1',
          name: 'Platform Core',
          slug: 'platform-core',
          role: 'owner',
          createdAt: new Date().toISOString(),
        }}
        onSelectWorkspace={vi.fn()}
        onCreateWorkspace={vi.fn(async () => {})}
        userEmail="ops@cloudpilot.local"
        onSignOut={vi.fn(async () => {})}
        theme="light"
        onToggleTheme={onToggleTheme}
      >
        <div>Workspace Content</div>
      </ConsoleShell>,
    );

    const collapseBtn = screen.getByRole('button', { name: 'Collapse sidebar' });
    expect(collapseBtn).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(collapseBtn);
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute(
      'aria-expanded',
      'false',
    );

    fireEvent.click(screen.getByRole('button', { name: 'Switch to dark theme' }));
    expect(onToggleTheme).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Open navigation menu' }));
    expect(screen.getByRole('dialog', { name: 'Navigation menu' })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Navigation menu' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Cloud Accounts' }));
    expect(onSelectSection).toHaveBeenCalledWith('accounts');

    for (const [id, label] of Object.entries(iacPages)) {
      fireEvent.click(screen.getByRole('button', { name: label }));
      expect(onSelectSection).toHaveBeenLastCalledWith(id);
    }
  });

  it('renders PartialSyncBanner and Cloudflare onboarding + service scope overview cleanly', async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    vi.spyOn(api, 'listProviders').mockResolvedValue({
      items: [
        {
          providerId: 'mock',
          displayName: 'Mock Cloud',
          description: 'Mock simulator',
          integrationOrder: 1,
          enabled: true,
          secretsReady: true,
          capabilities: {
            resources: true,
            billing: false,
            metrics: false,
            regions: true,
            pagination: true,
            readOnlyVerified: true,
            mutationsSupported: false,
            supportedResourceKinds: ['compute_instance'],
          },
        },
        {
          providerId: 'cloudflare',
          displayName: 'Cloudflare',
          description: 'Cloudflare read-only',
          integrationOrder: 2,
          enabled: true,
          requiresSecureSecretStore: true,
          secretsReady: true,
          capabilities: {
            resources: true,
            billing: false,
            metrics: false,
            regions: true,
            pagination: true,
            readOnlyVerified: true,
            mutationsSupported: false,
            supportedResourceKinds: ['dns_zone', 'network', 'serverless_function', 'object_storage'],
          },
        },
      ],
    });

    vi.spyOn(api, 'listCloudAccounts').mockResolvedValue({
      items: [
        {
          id: 'acc-cf-1',
          workspaceId: 'ws-1',
          providerId: 'cloudflare',
          displayName: 'Cloudflare Edge',
          externalAccountId: '023e105f4ecef8ad9ca31a8372d0c353',
          status: 'connected',
          hasSecretRef: true,
          capabilities: {
            resources: true,
            billing: false,
            metrics: false,
            regions: true,
            pagination: true,
            readOnlyVerified: true,
            mutationsSupported: false,
            supportedResourceKinds: ['dns_zone', 'serverless_function'],
          },
          metadata: {},
          lastSyncedAt: new Date().toISOString(),
          lastSyncStatus: 'succeeded',
          lastErrorCode: 'PARTIAL_SYNC',
          lastErrorMessage: 'Partial sync: unavailable/denied scopes (DNS Records)',
          isStale: false,
          resourceCount: 3,
          hasPartialSync: true,
          scopeStatuses: [
            {
              scopeKey: 'zones',
              displayName: 'Zones',
              status: 'authorized',
              resourceCount: 1,
              lastCheckedAt: new Date().toISOString(),
              lastSyncedAt: new Date().toISOString(),
              stale: false,
            },
            {
              scopeKey: 'dns_records',
              displayName: 'DNS Records',
              status: 'permission_denied',
              resourceCount: 0,
              lastCheckedAt: new Date().toISOString(),
              lastSyncedAt: null,
              errorMessage: 'Missing Zone:DNS:Read permission',
              stale: true,
            },
          ],
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      ],
      nextCursor: null,
      totalCount: 1,
    });

    vi.spyOn(api, 'listResources').mockResolvedValue({
      items: [],
      nextCursor: null,
      totalCount: 3,
    });

    const onNav = vi.fn();
    render(
      <QueryClientProvider client={qc}>
        <PartialSyncBanner partialAccountCount={1} onNavigateAccounts={onNav} />
        <CloudAccountsView workspaceId="ws-1" role="admin" />
      </QueryClientProvider>,
    );

    expect(screen.getByText(/1 account has partially unavailable or permission-denied service scopes/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText('Cloudflare Edge').length).toBeGreaterThan(0);
    });
    expect(screen.getAllByText('1 service ok').length).toBeGreaterThan(0);
    expect(screen.getAllByText('1 scope restricted').length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: 'Connect cloud account' }));
    fireEvent.change(screen.getByLabelText('Cloud provider'), { target: { value: 'cloudflare' } });
    expect(screen.getByLabelText('Cloudflare Account ID')).toBeInTheDocument();
    expect(screen.getByLabelText('API Token Type')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Token guide/i })).toHaveAttribute(
      'href',
      'https://developers.cloudflare.com/fundamentals/api/get-started/create-token/',
    );
    vi.restoreAllMocks();
  });
});
