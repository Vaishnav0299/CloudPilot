import { lazy, Suspense, useEffect, useState } from 'react';
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query';
import { AuthScreen } from '@/components/AuthScreen';
import { ConsoleShell, areas, finance, iacPages, monitoring, securityPages, type IacSection, type SecuritySection, type MonitoringSection, type FinanceSection, type ManagementSection, type NavSection } from '@/components/ConsoleShell';
import { ResourcesView } from '@/components/ResourcesView';
import { ErrorPanel, LoadingPanel } from '@/components/StateViews';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { api } from '@/lib/api';
import { authClient, useSession } from '@/lib/auth-client';

const IaC = lazy(() => import('@/components/IaC'));
const Security = lazy(() => import('@/components/Security'));
const Monitoring = lazy(() => import('@/components/Monitoring'));
const FinOps = lazy(() => import('@/components/FinOps'));
const Management = lazy(() => import('@/components/Management'));
const CloudAccountsView = lazy(() => import('@/components/CloudAccountsView').then((m) => ({ default: m.CloudAccountsView })));
const operations = () => import('@/components/OperationsViews');
const AuditLogView = lazy(() => operations().then((m) => ({ default: m.AuditLogView })));
const MembersView = lazy(() => operations().then((m) => ({ default: m.MembersView })));
const SyncRunsView = lazy(() => operations().then((m) => ({ default: m.SyncRunsView })));
const workspaceViews = () => import('@/components/WorkspaceViews');
const WorkspaceInventory = lazy(() => workspaceViews().then((m) => ({ default: m.WorkspaceInventory })));
const WorkspaceSettings = lazy(() => workspaceViews().then((m) => ({ default: m.WorkspaceSettings })));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

function WorkspaceBootstrap({
  userEmail,
  onCreated,
  onSignOut,
}: {
  userEmail: string;
  onCreated: (workspaceId: string) => void;
  onSignOut: () => Promise<void>;
}) {
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const ws = await api.createWorkspace({ name: name.trim(), slug: slug.trim().toLowerCase() });
      onCreated(ws.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create workspace');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-dvh items-center justify-center bg-background p-4 text-foreground">
      <main className="w-full max-w-md rounded-md border border-border bg-card p-6">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold">CloudPilot</span>
          <Button variant="ghost" size="sm" onClick={() => void onSignOut()}>
            Sign out
          </Button>
        </div>
        <h1 className="mt-4 text-xl font-semibold">Create your first workspace</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Signed in as <span className="font-medium text-foreground">{userEmail}</span>. Workspaces
          isolate cloud accounts and audit history per tenant.
        </p>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="bootstrap-ws-name">Workspace name</Label>
            <Input
              id="bootstrap-ws-name"
              value={name}
              onChange={(e) => {
                const val = e.target.value;
                setName(val);
                setSlug(val.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''));
              }}
              placeholder="Core Infrastructure"
              required
              minLength={2}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bootstrap-ws-slug">Workspace slug</Label>
            <Input
              id="bootstrap-ws-slug"
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="core-infrastructure"
              required
              pattern="[a-z0-9\-]+"
            />
          </div>

          {error && (
            <p role="alert" className="text-sm text-[var(--status-danger-fg)]">
              {error}
            </p>
          )}

          <Button type="submit" className="w-full" disabled={submitting}>
            {submitting ? 'Creating workspace...' : 'Create workspace'}
          </Button>
        </form>
      </main>
    </div>
  );
}

function AuthenticatedConsole({
  theme,
  onToggleTheme,
}: {
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}) {
  const qc = useQueryClient();
  const { data: sessionData, isPending: sessionPending, refetch: refetchSession } = useSession();
  const [section, setSection] = useState<NavSection>('resources');
  const [inventoryAccountId, setInventoryAccountId] = useState<string>('');
  const [selectedWorkspaceId, setSelectedWorkspaceId] = useState<string | null>(() => {
    return localStorage.getItem('cloudpilot:workspaceId');
  });

  const [signingOut, setSigningOut] = useState(false);

  const workspacesQuery = useQuery({
    queryKey: ['workspaces'],
    queryFn: () => api.listWorkspaces(),
    enabled: Boolean(sessionData?.user) && !signingOut,
  });

  const derivedWorkspaceId =
    workspacesQuery.data?.items.find((w) => w.id === selectedWorkspaceId)?.id ??
    workspacesQuery.data?.items[0]?.id ??
    null;

  useEffect(() => {
    if (derivedWorkspaceId) {
      localStorage.setItem('cloudpilot:workspaceId', derivedWorkspaceId);
    }
  }, [derivedWorkspaceId]);

  async function handleSignOut() {
    setSigningOut(true);
    try {
      await qc.cancelQueries();
      await authClient.signOut();
      localStorage.removeItem('cloudpilot:workspaceId');
      qc.clear();
      await refetchSession();
    } catch (err) {
      setSigningOut(false);
      throw err;
    }
  }

  if (sessionPending) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-background p-6">
        <LoadingPanel message="Restoring CloudPilot session..." />
      </div>
    );
  }

  if (!sessionData?.user || signingOut) {
    return (
      <AuthScreen
        theme={theme}
        onToggleTheme={onToggleTheme}
        onAuthenticated={() => {
          setSigningOut(false);
          void refetchSession();
          void qc.invalidateQueries({ queryKey: ['workspaces'] });
        }}
      />
    );
  }

  if (workspacesQuery.isLoading) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-background p-6">
        <LoadingPanel message="Loading workspace memberships..." />
      </div>
    );
  }

  if (workspacesQuery.error) {
    return (
      <div className="mx-auto max-w-2xl p-6">
        <ErrorPanel error={workspacesQuery.error} onRetry={() => void workspacesQuery.refetch()} />
      </div>
    );
  }

  const workspaces = workspacesQuery.data?.items ?? [];
  if (workspaces.length === 0) {
    return (
      <WorkspaceBootstrap
        userEmail={sessionData.user.email}
        onSignOut={handleSignOut}
        onCreated={(wsId) => {
          setSelectedWorkspaceId(wsId);
          localStorage.setItem('cloudpilot:workspaceId', wsId);
          void qc.invalidateQueries({ queryKey: ['workspaces'] });
        }}
      />
    );
  }

  const activeWorkspace = workspaces.find((w) => w.id === selectedWorkspaceId) ?? workspaces[0];
  if (!activeWorkspace) {
    return null;
  }

  function showInventory(accountId: string) {
    setInventoryAccountId(accountId);
    setSection('resources');
  }

  return (
    <ConsoleShell
      activeSection={section}
      onSelectSection={(next) => {
        setInventoryAccountId('');
        setSection(next);
      }}
      workspaces={workspaces}
      activeWorkspace={activeWorkspace}
      onSelectWorkspace={(wsId) => {
        setInventoryAccountId('');
        setSelectedWorkspaceId(wsId);
        localStorage.setItem('cloudpilot:workspaceId', wsId);
      }}
      onCreateWorkspace={async (input) => {
        const created = await api.createWorkspace(input);
        setInventoryAccountId('');
        setSelectedWorkspaceId(created.id);
        localStorage.setItem('cloudpilot:workspaceId', created.id);
        await qc.invalidateQueries({ queryKey: ['workspaces'] });
      }}
      userEmail={sessionData.user.email}
      onSignOut={handleSignOut}
      theme={theme}
      onToggleTheme={onToggleTheme}
    >
      <Suspense key={activeWorkspace.id} fallback={<LoadingPanel message="Loading workspace view..." />}>
        {(section === 'overview' || section === 'infrastructure') && (
          <WorkspaceInventory
            workspaceId={activeWorkspace.id}
            infrastructure={section === 'infrastructure'}
            onAccounts={() => setSection('accounts')}
            onInventory={showInventory}
          />
        )}
        {section in iacPages && (
          <IaC key={activeWorkspace.id} section={section as IacSection}
            workspaceId={activeWorkspace.id} role={activeWorkspace.role} navigate={setSection} />
        )}
        {section in securityPages && (
          <Security key={activeWorkspace.id} section={section as SecuritySection}
            workspaceId={activeWorkspace.id} role={activeWorkspace.role} navigate={setSection} />
        )}
        {section in monitoring && (
          <Monitoring key={activeWorkspace.id + section} section={section as MonitoringSection}
            workspaceId={activeWorkspace.id} role={activeWorkspace.role} navigate={setSection} />
        )}
        {section in finance && (activeWorkspace.role === 'viewer'
          ? <p>Cost access is restricted in this workspace.</p>
          : <FinOps key={section} section={section as FinanceSection} workspaceId={activeWorkspace.id}
              role={activeWorkspace.role} navigate={setSection} />)}
        {section === 'settings' && (
          <WorkspaceSettings workspace={activeWorkspace} theme={theme} onToggleTheme={onToggleTheme} />
        )}
        {['operations','approvals','protections','access','policies'].includes(section) && (
          <Management key={section} workspaceId={activeWorkspace.id} section={section as ManagementSection}
            role={activeWorkspace.role} userId={sessionData.user.id} />
        )}
        {(section === 'resources' || section in areas) && (
          <ResourcesView
            key={`${activeWorkspace.id}-${inventoryAccountId}-${section}`}
            area={section in areas ? section as keyof typeof areas : undefined}
            workspaceId={activeWorkspace.id}
            role={activeWorkspace.role}
            initialAccountId={inventoryAccountId}
            onNavigateAccounts={() => setSection('accounts')}
          />
        )}
        {section === 'accounts' && (
          <CloudAccountsView
            key={activeWorkspace.id}
            workspaceId={activeWorkspace.id}
            role={activeWorkspace.role}
            onViewResources={showInventory}
          />
        )}
        {section === 'sync-runs' && (
          <SyncRunsView workspaceId={activeWorkspace.id} role={activeWorkspace.role} />
        )}
        {section === 'audit-logs' && (
          <AuditLogView workspaceId={activeWorkspace.id} role={activeWorkspace.role} />
        )}
        {section === 'members' && (
          <MembersView workspaceId={activeWorkspace.id} role={activeWorkspace.role} />
        )}
      </Suspense>
    </ConsoleShell>
  );
}

export function App() {
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    const stored = localStorage.getItem('cloudpilot:theme');
    return stored === 'dark' ? 'dark' : 'light';
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    localStorage.setItem('cloudpilot:theme', theme);
  }, [theme]);

  return (
    <QueryClientProvider client={queryClient}>
      <AuthenticatedConsole
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
      />
    </QueryClientProvider>
  );
}
