import { useState } from 'react';
import {
  hasPermission,
  type CloudAccountDto,
  type ServiceScopeSummary,
  type WorkspaceRole,
} from '@cloudpilot/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Cloud,
  ExternalLink,
  Layers,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  StatusBadge,
} from '@/components/StateViews';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { api } from '@/lib/api';

function formatTimestamp(iso: string | null): string {
  if (!iso) return 'Never';
  return new Date(iso).toLocaleString();
}

function ProviderBadge({ providerId }: { providerId: string }) {
  if (providerId === 'cloudflare') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
        <Cloud className="size-4 text-[var(--status-warning-fg)]" aria-hidden="true" />
        <span>Cloudflare</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 font-medium text-foreground capitalize">
      <Layers className="size-4 text-muted-foreground" aria-hidden="true" />
      <span>{providerId}</span>
    </span>
  );
}

function ScopeSummaryPills({ scopes }: { scopes?: ServiceScopeSummary[] }) {
  const serviceScopes = (scopes ?? []).filter((s) => s.scopeKey !== 'account');
  if (serviceScopes.length === 0) {
    return <span className="text-xs text-muted-foreground">Default inventory</span>;
  }

  const authorized = serviceScopes.filter((s) => s.status === 'authorized');
  const blocked = serviceScopes.filter(
    (s) => s.status === 'permission_denied' || s.status === 'temporarily_unavailable',
  );
  const unsupported = serviceScopes.filter((s) => s.status === 'unsupported');

  return (
    <div className="flex flex-wrap gap-1">
      {authorized.length > 0 && (
        <Badge tone="success" className="whitespace-nowrap">
          {authorized.length} {authorized.length === 1 ? 'service ok' : 'services ok'}
        </Badge>
      )}
      {blocked.length > 0 && (
        <Badge tone="warning" className="whitespace-nowrap">
          {blocked.length} {blocked.length === 1 ? 'scope restricted' : 'scopes restricted'}
        </Badge>
      )}
      {unsupported.length > 0 && (
        <Badge tone="neutral" className="whitespace-nowrap">
          {unsupported.length} unsupported
        </Badge>
      )}
    </div>
  );
}

export function CloudAccountsView({
  workspaceId,
  role,
  onViewResources,
}: {
  workspaceId: string;
  role: WorkspaceRole;
  onViewResources?: (accountId: string) => void;
}) {
  const queryClient = useQueryClient();
  const canOnboard = hasPermission(role, 'cloud_account:onboard');
  const canValidate = hasPermission(role, 'cloud_account:validate');
  const canSync = hasPermission(role, 'cloud_account:sync');
  const canDisconnect = hasPermission(role, 'cloud_account:disconnect');

  const [reviewing, setReviewing] = useState(false);
  const [onboardOpen, setOnboardOpen] = useState(false);
  const [reconnectTarget, setReconnectTarget] = useState<CloudAccountDto | null>(null);
  const [disconnectTarget, setDisconnectTarget] = useState<CloudAccountDto | null>(null);
  const [overviewTarget, setOverviewTarget] = useState<CloudAccountDto | null>(null);

  const [onboardProviderId, setOnboardProviderId] = useState<'mock' | 'cloudflare'>('mock');
  const [displayName, setDisplayName] = useState('');
  const [apiToken, setApiToken] = useState('');
  const [cfAccountId, setCfAccountId] = useState('');
  const [cfTokenType, setCfTokenType] = useState<'user' | 'account'>('user');
  const [environment, setEnvironment] = useState<'sandbox' | 'staging' | 'production'>('sandbox');
  const [scenario, setScenario] = useState<
    'healthy' | 'degraded' | 'rate_limited_once' | 'permission_denied' | 'auth_failed_on_sync' | 'empty'
  >('healthy');
  const [formError, setFormError] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [validatedSummaryAccount, setValidatedSummaryAccount] = useState<CloudAccountDto | null>(
    null,
  );

  const providersQuery = useQuery({
    queryKey: ['providers'],
    queryFn: () => api.listProviders(),
  });

  const accountsQuery = useQuery({
    queryKey: ['cloud-accounts', workspaceId],
    queryFn: () => api.listCloudAccounts(workspaceId),
    staleTime: 0,
    refetchInterval: (query) => {
      const hasSyncing = query.state.data?.items.some((item) => item.status === 'syncing');
      return hasSyncing ? 2000 : false;
    },
  });

  const overviewResourcesQuery = useQuery({
    queryKey: ['inventory-summary', workspaceId],
    queryFn: () => api.inventorySummary(workspaceId),
    staleTime: 0,
    enabled: Boolean(overviewTarget),
  });

  function clearCredentialInputs() {
    setReviewing(false);
    setApiToken('');
    setCfAccountId('');
  }

  const onboardMutation = useMutation({
    mutationFn: () => {
      if (onboardProviderId === 'cloudflare') {
        return api.onboardCloudAccount(
          workspaceId,
          {
            providerId: 'cloudflare',
            displayName: displayName.trim(),
            credentials: {
              accountId: cfAccountId.trim(),
              tokenType: cfTokenType,
              apiToken: apiToken.trim(),
            },
          },
          crypto.randomUUID(),
        );
      }
      return api.onboardCloudAccount(
        workspaceId,
        {
          providerId: 'mock',
          displayName: displayName.trim(),
          credentials: {
            apiToken: apiToken.trim(),
            environment,
            scenario,
          },
        },
        crypto.randomUUID(),
      );
    },
    onSuccess: async (data) => {
      setDisplayName('');
      clearCredentialInputs();
      setFormError(null);
      setOnboardOpen(false);
      setValidatedSummaryAccount(data.account);
      setActionFeedback(`Connected "${data.account.displayName}". Initial sync queued.`);
      await queryClient.invalidateQueries({ queryKey: ['cloud-accounts', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['sync-runs', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['resources', workspaceId] });
    },
    onError: (err) => {
      setReviewing(false);
      setApiToken('');
      setFormError(err instanceof Error ? err.message : 'Unable to connect account');
    },
  });

  const reconnectMutation = useMutation({
    mutationFn: (account: CloudAccountDto) => {
      if (account.providerId === 'cloudflare') {
        return api.reconnectCloudAccount(workspaceId, account.id, {
          credentials: {
            accountId: account.externalAccountId,
            tokenType: cfTokenType,
            apiToken: apiToken.trim(),
          },
        });
      }
      return api.reconnectCloudAccount(workspaceId, account.id, {
        credentials: {
          apiToken: apiToken.trim(),
          environment,
          scenario,
        },
      });
    },
    onSuccess: async (data) => {
      clearCredentialInputs();
      setFormError(null);
      setReconnectTarget(null);
      setValidatedSummaryAccount(data.account);
      setActionFeedback(
        `Updated credentials in OpenBao for "${data.account.displayName}" and queued sync.`,
      );
      await queryClient.invalidateQueries({ queryKey: ['cloud-accounts', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['sync-runs', workspaceId] });
    },
    onError: (err) => {
      setApiToken('');
      setFormError(err instanceof Error ? err.message : 'Credential update failed');
    },
  });

  const validateMutation = useMutation({
    mutationFn: (accountId: string) => api.validateCloudAccount(workspaceId, accountId),
    onSuccess: async (data) => {
      setValidatedSummaryAccount(data.account);
      setActionFeedback(
        `Health check completed for "${data.account.displayName}": ${data.account.status}.`,
      );
      await queryClient.invalidateQueries({ queryKey: ['cloud-accounts', workspaceId] });
    },
  });

  const syncMutation = useMutation({
    mutationFn: (accountId: string) =>
      api.triggerSync(workspaceId, accountId, crypto.randomUUID()),
    onSuccess: async (data) => {
      setActionFeedback(`Sync run ${data.syncRun.id.slice(0, 8)} queued.`);
      await queryClient.invalidateQueries({ queryKey: ['cloud-accounts', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['sync-runs', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['resources', workspaceId] });
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: (accountId: string) => api.disconnectCloudAccount(workspaceId, accountId),
    onSuccess: async ({ stateRetained }) => {
      setDisconnectTarget(null);
      setValidatedSummaryAccount(null);
      setActionFeedback(
        stateRetained
          ? 'Account disconnected and credential deleted from OpenBao. Its saved IaC state was kept.'
          : 'Account disconnected and secret reference purged from OpenBao.',
      );
      await queryClient.invalidateQueries({ queryKey: ['cloud-accounts', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['resources', workspaceId] });
      await queryClient.invalidateQueries({ queryKey: ['sync-runs', workspaceId] });
    },
  });

  function openOnboardModal() {
    setFormError(null);
    setOnboardProviderId('mock');
    setDisplayName('');
    clearCredentialInputs();
    setCfTokenType('user');
    setEnvironment('sandbox');
    setScenario('healthy');
    setOnboardOpen(true);
  }

  const selectedProviderDescriptor = providersQuery.data?.items.find(
    (p) => p.providerId === onboardProviderId,
  );
  const selectedProviderBlocked =
    onboardProviderId === 'cloudflare' &&
    (!selectedProviderDescriptor?.enabled || selectedProviderDescriptor.secretsReady !== true);

  const overviewCountsByType = new Map<string, number>();
  for (const item of overviewResourcesQuery.data?.items ?? []) {
    if (item.cloudAccountId !== overviewTarget?.id) continue;
    const key = item.resourceType ?? item.kind;
    overviewCountsByType.set(key, (overviewCountsByType.get(key) ?? 0) + item.count);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold text-foreground">Cloud Accounts</h1>
          <p className="text-sm text-muted-foreground">
            Connect accounts to discover resources. OpenBao stores the credentials.
          </p>
        </div>
        {canOnboard ? (
          <Button onClick={openOnboardModal}>
            <Plus className="size-4" aria-hidden="true" />
            <span>Connect cloud account</span>
          </Button>
        ) : (
          <Badge tone="neutral">
            <Lock className="size-3.5" aria-hidden="true" />
            <span>Read-only access ({role})</span>
          </Badge>
        )}
      </div>

      {actionFeedback && (
        <div
          role="status"
          className="space-y-2 rounded-md border border-[var(--status-success-border)] bg-[var(--status-success-bg)] px-4 py-3 text-sm text-[var(--status-success-fg)]"
        >
          <p>{actionFeedback}</p>
          {validatedSummaryAccount && (validatedSummaryAccount.scopeStatuses?.length ?? 0) > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {validatedSummaryAccount.scopeStatuses?.map((scope) => (
                <Badge
                  key={scope.scopeKey}
                  tone={
                    scope.status === 'authorized'
                      ? 'success'
                      : scope.status === 'permission_denied'
                        ? 'danger'
                        : scope.status === 'temporarily_unavailable'
                          ? 'warning'
                          : 'neutral'
                  }
                >
                  {scope.displayName}: {scope.status}
                </Badge>
              ))}
            </div>
          )}
        </div>
      )}

      {(syncMutation.error || validateMutation.error || disconnectMutation.error) && (
        <p role="alert" className="text-sm text-[var(--status-danger-fg)]">
          {(syncMutation.error ?? validateMutation.error ?? disconnectMutation.error)?.message}
        </p>
      )}

      {/* Provider registry & capability summary */}
      <section aria-label="Provider capabilities" className="rounded-md border border-border bg-card p-4">
        <h2 className="text-sm font-semibold text-foreground">Registered Providers &amp; Capabilities</h2>
        {providersQuery.isLoading ? (
          <p className="mt-2 text-sm text-muted-foreground">Loading provider registry...</p>
        ) : providersQuery.error ? (
          <p className="mt-2 text-sm text-[var(--status-danger-fg)]">Unable to load provider list.</p>
        ) : (
          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            {providersQuery.data?.items.filter((provider) => provider.enabled).map((provider) => (
              <div
                key={provider.providerId}
                className="rounded-md border border-border bg-background p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-foreground">{provider.displayName}</span>
                  {provider.requiresSecureSecretStore && provider.secretsReady === false ? (
                    <Badge tone="warning">Hardened OpenBao needed</Badge>
                  ) : (
                    <Badge tone="success">Enabled</Badge>
                  )}
                </div>
                <p className="mt-1 text-muted-foreground">{provider.description}</p>

              </div>
            ))}
          </div>
        )}
      </section>

      {accountsQuery.isLoading ? (
        <LoadingPanel message="Loading connected cloud accounts..." />
      ) : accountsQuery.error ? (
        <ErrorPanel
          error={accountsQuery.error}
          onRetry={() => void accountsQuery.refetch()}
          currentRole={role}
        />
      ) : !accountsQuery.data || accountsQuery.data.items.length === 0 ? (
        <EmptyPanel
          title="No cloud accounts connected"
          description={
            canOnboard
              ? 'Connect a Mock Cloud or Cloudflare account to validate OpenBao credential storage and trigger background inventory discovery.'
              : 'No cloud accounts are connected in this workspace yet. Ask a workspace admin or owner to onboard one.'
          }
          actionLabel={canOnboard ? 'Connect cloud account' : undefined}
          onAction={canOnboard ? openOnboardModal : undefined}
        />
      ) : (
        <>
          {/* Desktop data table */}
          <div className="hidden overflow-x-auto rounded-md border border-border bg-card md:block">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-border bg-secondary text-xs font-medium text-muted-foreground">
                  <th className="px-4 py-2.5">Account</th>
                  <th className="px-4 py-2.5">Provider</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Resources</th>
                  <th className="px-4 py-2.5">Service Scopes</th>
                  <th className="px-4 py-2.5">Last Sync</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {accountsQuery.data.items.map((account) => (
                  <tr key={account.id} className="hover:bg-secondary/50">
                    <td className="px-4 py-3">
                      <div className="font-medium text-foreground">{account.displayName}</div>
                      <div className="font-mono text-xs text-muted-foreground">
                        {account.externalAccountId}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <ProviderBadge providerId={account.providerId} />
                      <div className="text-xs text-muted-foreground">
                        {account.capabilities.mutationsSupported ? 'Provider access' : 'Read-only inventory'}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusBadge status={account.status} />
                        {account.hasPartialSync && <Badge tone="warning">Partial sync</Badge>}
                        {account.isStale && <Badge tone="warning">Stale</Badge>}
                      </div>
                      {account.lastErrorMessage && (
                        <p className="mt-1 max-w-xs text-xs text-[var(--status-danger-fg)]">
                          {account.lastErrorMessage}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => setOverviewTarget(account)}
                        className="whitespace-nowrap font-mono text-sm font-semibold text-primary underline-offset-4 hover:underline"
                      >
                        {account.resourceCount ?? 0} resources
                      </button>
                    </td>
                    <td className="px-4 py-3">
                      <ScopeSummaryPills scopes={account.scopeStatuses} />
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-muted-foreground">
                      <div>{formatTimestamp(account.lastSyncedAt)}</div>
                      <div>{account.hasSecretRef ? 'OpenBao KV ref' : 'Missing ref'}</div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap justify-end gap-1.5">
                        {canValidate && (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => validateMutation.mutate(account.id)}
                            disabled={validateMutation.isPending}
                          >
                            <ShieldCheck className="size-3.5" aria-hidden="true" />
                            <span>Validate</span>
                          </Button>
                        )}
                        {canSync && (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => syncMutation.mutate(account.id)}
                            disabled={syncMutation.isPending || account.status === 'syncing'}
                          >
                            <RefreshCw className="size-3.5" aria-hidden="true" />
                            <span>Sync</span>
                          </Button>
                        )}
                        {canOnboard &&
                          (account.providerId === 'cloudflare' ||
                            account.status === 'disconnected' ||
                            account.status === 'permission_denied' ||
                            account.status === 'error') && (
                            <Button
                              variant={account.status === 'connected' ? 'outline' : 'default'}
                              size="sm"
                              onClick={() => {
                                setFormError(null);
                                clearCredentialInputs();
                                setCfTokenType('user');
                                setScenario('healthy');
                                setReconnectTarget(account);
                              }}
                            >
                              <Wrench className="size-3.5" aria-hidden="true" />
                              <span>Reconnect</span>
                            </Button>
                          )}
                        {canDisconnect && (
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={`Disconnect ${account.displayName}`}
                            onClick={() => setDisconnectTarget(account)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Mobile stacked layout */}
          <div className="space-y-3 md:hidden">
            {accountsQuery.data.items.map((account) => (
              <article
                key={account.id}
                className="space-y-3 rounded-md border border-border bg-card p-4"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h3 className="font-semibold text-foreground">{account.displayName}</h3>
                    <p className="font-mono text-xs text-muted-foreground">
                      {account.externalAccountId}
                    </p>
                  </div>
                  <StatusBadge status={account.status} />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <ProviderBadge providerId={account.providerId} />
                  <button
                    type="button"
                    onClick={() => setOverviewTarget(account)}
                    className="font-mono font-semibold text-primary underline"
                  >
                    {account.resourceCount ?? 0} resources
                  </button>
                </div>
                <ScopeSummaryPills scopes={account.scopeStatuses} />
                {account.lastErrorMessage && (
                  <p className="text-xs text-[var(--status-danger-fg)]">{account.lastErrorMessage}</p>
                )}
                <div className="text-xs text-muted-foreground">
                  Last sync: <span className="font-mono">{formatTimestamp(account.lastSyncedAt)}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {canValidate && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => validateMutation.mutate(account.id)}
                    >
                      Validate
                    </Button>
                  )}
                  {canSync && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => syncMutation.mutate(account.id)}
                    >
                      Sync
                    </Button>
                  )}
                  {canOnboard &&
                    (account.providerId === 'cloudflare' ||
                      account.status === 'disconnected' ||
                      account.status === 'permission_denied' ||
                      account.status === 'error') && (
                      <Button
                        size="sm"
                        variant={account.status === 'connected' ? 'outline' : 'default'}
                        onClick={() => {
                          setFormError(null);
                          clearCredentialInputs();
                          setCfTokenType('user');
                          setScenario('healthy');
                          setReconnectTarget(account);
                        }}
                      >
                        Reconnect
                      </Button>
                    )}
                  {canDisconnect && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setDisconnectTarget(account)}
                    >
                      Disconnect
                    </Button>
                  )}
                </div>
              </article>
            ))}
          </div>
        </>
      )}

      {/* Onboard modal */}
      <Dialog
        open={onboardOpen}
        onOpenChange={(open) => {
          if (!open) {
            clearCredentialInputs();
            setFormError(null);
          }
          setOnboardOpen(open);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Connect cloud account</DialogTitle>
            <DialogDescription>
              {reviewing ? 'Review this connection before validating your credentials.' :
                'Choose a provider and enter read-only credentials.'}
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setFormError(null);
              if (selectedProviderBlocked || onboardMutation.isPending) return;
              if (!reviewing) {
                setReviewing(true);
                return;
              }
              onboardMutation.mutate();
            }}
            className="space-y-4"
          >
            {reviewing && (
              <div className="space-y-2 text-sm">
                <p className="font-medium">{displayName}</p>
                <p>{onboardProviderId === 'cloudflare'
                  ? `Cloudflare · ${cfTokenType}-owned token · ${cfAccountId}`
                  : `Mock Cloud · ${environment} · ${scenario}`}</p>
                <p className="text-muted-foreground">
                  CloudPilot will verify access, store the token in OpenBao and start a read-only inventory sync.
                </p>
              </div>
            )}
            <fieldset hidden={reviewing} className="min-w-0 space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="onboard-provider">Cloud provider</Label>
                <select
                  id="onboard-provider"
                  value={onboardProviderId}
                  onChange={(e) => {
                    clearCredentialInputs();
                    setFormError(null);
                    setOnboardProviderId(e.target.value as 'mock' | 'cloudflare');
                  }}
                  className="min-h-11 sm:min-h-9 w-full rounded-md border border-input bg-card px-2.5 text-sm text-foreground"
                >
                  <option value="mock">Mock Cloud (Simulator)</option>
                  <option value="cloudflare">Cloudflare (Read-Only Inventory)</option>
                </select>
              </div>

              {selectedProviderBlocked && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-[var(--status-warning-border)] bg-[var(--status-warning-bg)] p-3 text-xs text-[var(--status-warning-fg)]"
                >
                  <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>
                    {selectedProviderDescriptor?.unavailableReason ??
                      'Real provider onboarding requires hardened TLS + non-root OpenBao.'}
                  </span>
                </div>
              )}

              <div className="space-y-1.5">
                <Label htmlFor="onboard-name">Display name</Label>
                <Input
                  id="onboard-name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder={
                    onboardProviderId === 'cloudflare'
                      ? 'Cloudflare Production'
                      : 'Sandbox Mock Account'
                  }
                  required
                  minLength={2}
                />
              </div>

              {onboardProviderId === 'cloudflare' ? (
                <>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="onboard-cf-account-id">Cloudflare Account ID</Label>
                      <Input
                        id="onboard-cf-account-id"
                        value={cfAccountId}
                        onChange={(e) => setCfAccountId(e.target.value)}
                        placeholder="32-char hexadecimal ID"
                        required
                        pattern="[a-fA-F0-9]{32}"
                        minLength={32}
                        maxLength={32}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="onboard-cf-token-type">API Token Type</Label>
                      <select
                        id="onboard-cf-token-type"
                        value={cfTokenType}
                        onChange={(e) => setCfTokenType(e.target.value as 'user' | 'account')}
                        className="min-h-11 sm:min-h-9 w-full rounded-md border border-input bg-card px-2.5 text-sm text-foreground"
                      >
                        <option value="user">User-owned API token</option>
                        <option value="account">Account-owned API token</option>
                      </select>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="onboard-token">Scoped Cloudflare API Token</Label>
                    <Input
                      id="onboard-token"
                      type="password"
                      autoComplete="new-password"
                      value={apiToken}
                      onChange={(e) => setApiToken(e.target.value)}
                      placeholder="Read-only scoped Bearer token"
                      required
                      minLength={16}
                    />
                  </div>

                  <div className="space-y-1.5 rounded-md border border-border bg-secondary/50 p-3 text-xs text-muted-foreground">
                    <div className="flex items-center justify-between font-medium text-foreground">
                      <span>Required read-only Cloudflare permissions</span>
                      <a
                        href={cfTokenType === 'account'
                          ? 'https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/'
                          : 'https://developers.cloudflare.com/fundamentals/api/get-started/create-token/'}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-primary hover:underline"
                      >
                        <span>Token guide</span>
                        <ExternalLink className="size-3" aria-hidden="true" />
                      </a>
                    </div>
                    <p>Create a scoped token for this account. Grant Account Settings Read and choose
                      Zone Read and DNS Read for the zones to include.</p>
                    <p>Use metadata read access for Workers, Pages, R2, D1, Workers KV and Queues.
                      Grant Cloudflare Tunnel Read for tunnels.</p>
                  </div>
                </>
              ) : (
                <>
                  <div className="space-y-1.5">
                    <Label htmlFor="onboard-token">Read-only API token</Label>
                    <Input
                      id="onboard-token"
                      type="password"
                      autoComplete="new-password"
                      value={apiToken}
                      onChange={(e) => setApiToken(e.target.value)}
                      placeholder="mock_readonly_token_01"
                      required
                      minLength={8}
                    />
                    <p className="text-xs text-muted-foreground">
                      Use a sample token such as mock_readonly_token_01 for six simulated resources in the healthy scenario.
                      Prefix with <code className="font-mono">invalid_</code> to test auth failure or{' '}
                      <code className="font-mono">denied_</code> to test permission denial.
                    </p>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="onboard-env">Environment</Label>
                      <select
                        id="onboard-env"
                        value={environment}
                        onChange={(e) =>
                          setEnvironment(e.target.value as 'sandbox' | 'staging' | 'production')
                        }
                        className="min-h-11 sm:min-h-9 w-full rounded-md border border-input bg-card px-2.5 text-sm text-foreground"
                      >
                        <option value="sandbox">sandbox</option>
                        <option value="staging">staging</option>
                        <option value="production">production</option>
                      </select>
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="onboard-scenario">Simulation scenario</Label>
                      <select
                        id="onboard-scenario"
                        value={scenario}
                        onChange={(e) =>
                          setScenario(
                            e.target.value as
                              | 'healthy'
                              | 'degraded'
                              | 'rate_limited_once'
                              | 'permission_denied'
                              | 'auth_failed_on_sync'
                              | 'empty',
                          )
                        }
                        className="min-h-11 sm:min-h-9 w-full rounded-md border border-input bg-card px-2.5 text-sm text-foreground"
                      >
                        <option value="healthy">healthy</option>
                        <option value="degraded">degraded</option>
                        <option value="rate_limited_once">rate_limited_once</option>
                        <option value="permission_denied">permission_denied</option>
                        <option value="auth_failed_on_sync">auth_failed_on_sync</option>
                        <option value="empty">empty</option>
                      </select>
                    </div>
                  </div>
                </>
              )}

            </fieldset>
            {formError && (
              <p role="alert" className="text-sm text-[var(--status-danger-fg)]">
                {formError}
              </p>
            )}

            <div className="flex justify-end gap-2">
              <Button variant="outline" disabled={onboardMutation.isPending} onClick={() => {
                if (reviewing) setReviewing(false);
                else { clearCredentialInputs(); setOnboardOpen(false); }
              }}>
                {reviewing ? 'Back' : 'Cancel'}
              </Button>
              <Button
                type="submit"
                disabled={onboardMutation.isPending || selectedProviderBlocked}
              >
                {onboardMutation.isPending ? 'Validating...' : reviewing ? 'Connect account' : 'Review connection'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* Account Resource Overview modal */}
      <Dialog
        open={Boolean(overviewTarget)}
        onOpenChange={(open) => !open && setOverviewTarget(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{overviewTarget?.displayName} Overview</DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {overviewTarget?.providerId} | {overviewTarget?.externalAccountId}
            </DialogDescription>
          </DialogHeader>
          {overviewTarget && (
            <div className="space-y-4 text-sm">
              <div className="grid gap-3 rounded-md border border-border bg-secondary/50 p-3 sm:grid-cols-2">
                <div>
                  <div className="text-xs text-muted-foreground">Synchronized resources</div>
                  <div className="font-mono text-base font-semibold text-foreground">
                    {overviewTarget.resourceCount ?? 0}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">Last successful sync</div>
                  <div className="font-mono text-xs text-foreground">
                    {formatTimestamp(overviewTarget.lastSyncedAt)}
                  </div>
                </div>
              </div>

              {(overviewTarget.scopeStatuses?.length ?? 0) > 0 && (
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Service Capabilities &amp; Permissions
                  </h3>
                  <div className="mt-2 divide-y divide-border rounded-md border border-border">
                    {overviewTarget.scopeStatuses?.map((scope) => (
                      <div
                        key={scope.scopeKey}
                        className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
                      >
                        <div>
                          <div className="font-medium text-foreground">{scope.displayName}</div>
                          {scope.errorMessage && (
                            <div className="text-[var(--status-danger-fg)]">
                              {scope.errorMessage}
                            </div>
                          )}
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-muted-foreground">
                            {scope.resourceCount} items
                          </span>
                          <StatusBadge status={scope.status} />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Inventory Breakdown by Resource Type
                </h3>
                {overviewResourcesQuery.isLoading ? (
                  <p className="mt-1 text-xs text-muted-foreground">Loading resource breakdown...</p>
                ) : overviewResourcesQuery.error ? (
                  <p role="alert" className="mt-1.5 text-xs">Unable to load the inventory breakdown.</p>
                ) : overviewCountsByType.size === 0 ? (
                  <p className="mt-1 text-xs text-muted-foreground">
                    No active resources discovered for this account yet.
                  </p>
                ) : (
                  <div className="mt-2 flex flex-wrap gap-2">
                    {Array.from(overviewCountsByType.entries()).map(([type, total]) => (
                      <Badge key={type} tone="neutral">
                        <span className="font-mono">
                          {type}: {total}
                        </span>
                      </Badge>
                    ))}
                  </div>
                )}
              </div>

              <div className="flex justify-end gap-2">
                <Button variant="outline" onClick={() => setOverviewTarget(null)}>
                  Close
                </Button>
                {onViewResources && (
                  <Button
                    onClick={() => {
                      const targetId = overviewTarget.id;
                      setOverviewTarget(null);
                      onViewResources(targetId);
                    }}
                  >
                    Filter in Inventory
                  </Button>
                )}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Reconnect modal */}
      <Dialog
        open={Boolean(reconnectTarget)}
        onOpenChange={(open) => {
          if (!open) {
            clearCredentialInputs();
            setFormError(null);
            setReconnectTarget(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Reconnect {reconnectTarget?.displayName}</DialogTitle>
            <DialogDescription>
              Rotate the stored OpenBao credential for external account{' '}
              <code className="font-mono">{reconnectTarget?.externalAccountId}</code>.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (reconnectTarget) {
                reconnectMutation.mutate(reconnectTarget);
              }
            }}
            className="space-y-4"
          >
            {reconnectTarget?.providerId === 'cloudflare' && (
              <div className="space-y-1.5">
                <Label htmlFor="reconnect-token-type">API Token Type</Label>
                <select
                  id="reconnect-token-type"
                  value={cfTokenType}
                  onChange={(e) => setCfTokenType(e.target.value as 'user' | 'account')}
                  className="min-h-11 sm:min-h-9 w-full rounded-md border border-input bg-card px-2.5 text-sm text-foreground"
                >
                  <option value="user">User-owned API token</option>
                  <option value="account">Account-owned API token</option>
                </select>
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="reconnect-token">Replacement API token</Label>
              <Input
                id="reconnect-token"
                type="password"
                autoComplete="new-password"
                value={apiToken}
                onChange={(e) => setApiToken(e.target.value)}
                placeholder={
                  reconnectTarget?.providerId === 'cloudflare'
                    ? 'Scoped read-only Cloudflare token'
                    : 'mock_readonly_token_01'
                }
                required
                minLength={reconnectTarget?.providerId === 'cloudflare' ? 16 : 8}
              />
            </div>
            {formError && (
              <p role="alert" className="text-sm text-[var(--status-danger-fg)]">
                {formError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => { clearCredentialInputs(); setReconnectTarget(null); }}>
                Cancel
              </Button>
              <Button type="submit" disabled={reconnectMutation.isPending}>
                {reconnectMutation.isPending ? 'Updating...' : 'Save & sync'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* Disconnect confirmation modal */}
      <Dialog
        open={Boolean(disconnectTarget)}
        onOpenChange={(open) => !open && setDisconnectTarget(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Disconnect {disconnectTarget?.displayName}</DialogTitle>
            <DialogDescription>
              This deletes the credential from OpenBao and removes discovered inventory records for
              this account inside this workspace. If the account has saved IaC state, the account and
              its records are kept without a credential, and state is only deleted by a separate purge.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setDisconnectTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={disconnectMutation.isPending}
              onClick={() => disconnectTarget && disconnectMutation.mutate(disconnectTarget.id)}
            >
              {disconnectMutation.isPending ? 'Disconnecting...' : 'Disconnect account'}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
