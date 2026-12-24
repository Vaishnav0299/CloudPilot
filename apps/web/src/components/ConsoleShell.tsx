import { useEffect, useRef, useState } from 'react';
import {
  ChartNoAxesCombined, ChartColumn, Wallet, Receipt, Gauge, Coins, TrendingUp, Bell, Lightbulb, Tags, FileChartColumn,
  Server, HardDrive, Database, Globe, Boxes, Cable, History, ClipboardCheck, ShieldCheck, SlidersHorizontal, KeyRound,
  Activity,
  LayoutDashboard,
  Network,
  Settings,
  Cloud,
  FileText,
  Layers,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Sun,
  Users,
  X,
} from 'lucide-react';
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
import type { WorkspaceSummary } from '@/lib/api';
import { cn } from '@/lib/utils';

export const areas = {
  compute: 'Compute', storage: 'Storage', databases: 'Databases', networking: 'Networking',
  dns: 'Domains and DNS', applications: 'Applications',
};
export type ManagementSection = 'operations' | 'approvals' | 'protections' | 'policies' | 'access';
export const finance = {
  finops: 'FinOps overview', costs: 'Cost Explorer', payers: 'Billing Accounts', budgets: 'Budgets',
  usage: 'Usage and Credits', forecasts: 'Forecasts', anomalies: 'Cost Anomalies', optimization: 'Optimization',
  allocation: 'Cost Allocation', invoices: 'Invoices', reports: 'Reports',
};
export type FinanceSection = keyof typeof finance;
export const monitoring = {
  monitoring: 'Monitoring Overview',
  measurements: 'Infrastructure Metrics',
  monitored: 'Resource Monitoring',
  uptime: 'Uptime',
  alerts: 'Alerts',
  rules: 'Alert Rules',
  monitorSettings: 'Monitoring Settings',
};
export type MonitoringSection = keyof typeof monitoring;
export const securityPages = {
  security: 'Security Overview',
  findings: 'Security Findings',
  assessments: 'Security Assessment History',
  securityPolicy: 'Security Policies',
  compliance: 'Compliance Controls',
  credentials: 'Credential Security',
};
export type SecuritySection = keyof typeof securityPages;
export const iacPages = {
  iac: 'IaC Overview',
  iacStacks: 'IaC Stacks',
  iacPlans: 'Plan Execution',
  iacDrift: 'Drift Management',
  iacPolicies: 'IaC Policies',
  iacApprovals: 'IaC Approvals',
};
export type IacSection = keyof typeof iacPages;
export type NavSection = IacSection | SecuritySection | MonitoringSection | FinanceSection | keyof typeof areas | ManagementSection | 'overview' | 'infrastructure' | 'settings' | 'resources' | 'accounts' | 'sync-runs' | 'audit-logs' | 'members';

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  disabled?: boolean;
  group: 'IaC' | 'Security and Compliance' | 'Monitoring' | 'FinOps' | 'Inventory' | 'Services' | 'Management' | 'Operations' | 'Workspace';
  icon: typeof Layers;
}> = [
  { id: 'overview', label: 'Overview', group: 'Inventory', icon: LayoutDashboard },
  { id: 'accounts', label: 'Cloud Accounts', group: 'Inventory', icon: Cloud },
  { id: 'resources', label: 'Resource Inventory', group: 'Inventory', icon: Layers },
  { id: 'infrastructure', label: 'Infrastructure', group: 'Inventory', icon: Network },
  { id: 'compute', label: areas.compute, group: 'Services', icon: Server },
  { id: 'storage', label: areas.storage, group: 'Services', icon: HardDrive },
  { id: 'databases', label: areas.databases, group: 'Services', icon: Database },
  { id: 'networking', label: areas.networking, group: 'Services', icon: Cable },
  { id: 'dns', label: areas.dns, group: 'Services', icon: Globe },
  { id: 'applications', label: areas.applications, group: 'Services', icon: Boxes },
  { id: 'iac', label: iacPages.iac, group: 'IaC', icon: Boxes },
  { id: 'iacStacks', label: iacPages.iacStacks, group: 'IaC', icon: Layers },
  { id: 'iacPlans', label: iacPages.iacPlans, group: 'IaC', icon: Activity },
  { id: 'iacDrift', label: iacPages.iacDrift, group: 'IaC', icon: Network },
  { id: 'iacPolicies', label: iacPages.iacPolicies, group: 'IaC', icon: ShieldCheck },
  { id: 'iacApprovals', label: iacPages.iacApprovals, group: 'IaC', icon: ClipboardCheck },
  { id: 'security', label: securityPages.security, group: 'Security and Compliance', icon: ShieldCheck },
  { id: 'findings', label: securityPages.findings, group: 'Security and Compliance', icon: ClipboardCheck },
  { id: 'assessments', label: securityPages.assessments, group: 'Security and Compliance', icon: History },
  { id: 'securityPolicy', label: securityPages.securityPolicy, group: 'Security and Compliance', icon: SlidersHorizontal },
  { id: 'compliance', label: securityPages.compliance, group: 'Security and Compliance', icon: FileText },
  { id: 'credentials', label: securityPages.credentials, group: 'Security and Compliance', icon: KeyRound },
  { id: 'monitoring', label: monitoring.monitoring, group: 'Monitoring', icon: Activity },
  { id: 'measurements', label: monitoring.measurements, group: 'Monitoring', icon: ChartColumn },
  { id: 'monitored', label: monitoring.monitored, group: 'Monitoring', icon: Server },
  { id: 'uptime', label: monitoring.uptime, group: 'Monitoring', icon: Globe },
  { id: 'alerts', label: monitoring.alerts, group: 'Monitoring', icon: Bell },
  { id: 'rules', label: monitoring.rules, group: 'Monitoring', icon: ClipboardCheck },
  { id: 'monitorSettings', label: monitoring.monitorSettings, group: 'Monitoring', icon: SlidersHorizontal },
  { id: 'finops', label: finance.finops, group: 'FinOps', icon: ChartNoAxesCombined },
  { id: 'costs', label: finance.costs, group: 'FinOps', icon: ChartColumn },
  { id: 'payers', label: finance.payers, group: 'FinOps', icon: Wallet },
  { id: 'budgets', label: finance.budgets, group: 'FinOps', icon: Gauge },
  { id: 'usage', label: finance.usage, group: 'FinOps', icon: Coins },
  { id: 'forecasts', label: finance.forecasts, group: 'FinOps', icon: TrendingUp, disabled: true },
  { id: 'anomalies', label: finance.anomalies, group: 'FinOps', icon: Bell, disabled: true },
  { id: 'optimization', label: finance.optimization, group: 'FinOps', icon: Lightbulb, disabled: true },
  { id: 'allocation', label: finance.allocation, group: 'FinOps', icon: Tags, disabled: true },
  { id: 'invoices', label: finance.invoices, group: 'FinOps', icon: Receipt, disabled: true },
  { id: 'reports', label: finance.reports, group: 'FinOps', icon: FileChartColumn, disabled: true },
  { id: 'operations', label: 'Operations history', group: 'Operations', icon: History },
  { id: 'approvals', label: 'Approval requests', group: 'Operations', icon: ClipboardCheck },
  { id: 'protections', label: 'Resource protections', group: 'Operations', icon: ShieldCheck },
  { id: 'policies', label: 'Policies', group: 'Management', icon: SlidersHorizontal },
  { id: 'access', label: 'Management access', group: 'Management', icon: KeyRound },
  { id: 'sync-runs', label: 'Sync Runs', group: 'Operations', icon: Activity },
  { id: 'audit-logs', label: 'Audit Logs', group: 'Operations', icon: FileText },
  { id: 'members', label: 'Members & RBAC', group: 'Workspace', icon: Users },
  { id: 'settings', label: 'Settings', group: 'Workspace', icon: Settings },
];

export interface ConsoleShellProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  workspaces: WorkspaceSummary[];
  activeWorkspace: WorkspaceSummary;
  onSelectWorkspace: (workspaceId: string) => void;
  onCreateWorkspace: (input: { name: string; slug: string }) => Promise<void>;
  userEmail: string;
  onSignOut: () => Promise<void>;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  children: React.ReactNode;
}

export function ConsoleShell({
  activeSection,
  onSelectSection,
  workspaces,
  activeWorkspace,
  onSelectWorkspace,
  onCreateWorkspace,
  userEmail,
  onSignOut,
  theme,
  onToggleTheme,
  children,
}: ConsoleShellProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [wsName, setWsName] = useState('');
  const [wsSlug, setWsSlug] = useState('');
  const [wsError, setWsError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const mobileMenuTriggerRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!mobileOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileOpen(false);
        mobileMenuTriggerRef.current?.focus();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileOpen]);

  async function handleCreateWorkspaceSubmit(event: React.FormEvent) {
    event.preventDefault();
    setWsError(null);
    setCreating(true);
    try {
      await onCreateWorkspace({ name: wsName.trim(), slug: wsSlug.trim().toLowerCase() });
      setWsName('');
      setWsSlug('');
      setCreateOpen(false);
    } catch (err) {
      setWsError(err instanceof Error ? err.message : 'Unable to create workspace');
    } finally {
      setCreating(false);
    }
  }

  function renderNavList(isCollapsed: boolean, onAfterNavigate?: () => void) {
    const groups: Array<(typeof NAV_ITEMS)[number]['group']> = [
      'Inventory',
      'Services',
      'Monitoring',
      'Security and Compliance',
      'IaC',
      'Operations',
      'Management',
      ...(activeWorkspace.role === 'viewer' ? [] : ['FinOps' as const]),
      'Workspace',
    ];

    return (
      <nav aria-label="Console navigation" className="min-h-0 flex-1 space-y-3 overflow-y-auto px-2 py-3">
        {groups.map((group) => (
          <div key={group} className="space-y-1">
            {!isCollapsed && (
              <div className="px-2.5 text-xs font-medium text-muted-foreground">{group}</div>
            )}
            <ul className="space-y-0.5">
              {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                const Icon = item.icon;
                const active = activeSection === item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      aria-current={active ? 'page' : undefined}
                      aria-label={isCollapsed ? item.label : undefined}
                      disabled={item.disabled}
                      title={item.disabled ? item.label + ' unavailable in this milestone' : item.label}
                      onClick={() => {
                        onSelectSection(item.id);
                        onAfterNavigate?.();
                      }}
                      className={cn(
                        'disabled:cursor-not-allowed disabled:opacity-50 flex min-h-11 md:min-h-8 w-full items-center gap-2.5 rounded-md border px-2.5 py-2 text-left text-sm transition-colors',
                        isCollapsed && 'justify-center px-0',
                        active
                          ? 'border-primary bg-accent font-semibold text-accent-foreground'
                          : 'border-transparent text-foreground hover:bg-secondary',
                      )}
                    >
                      <Icon className="size-4 shrink-0" aria-hidden="true" />
                      {!isCollapsed && <span className="truncate">{item.label}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
    );
  }

  return (
    <div className="flex min-h-dvh bg-background text-foreground">
      {/* Desktop sidebar */}
      <aside
        className={cn(
          'sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-border bg-card md:flex',
          collapsed ? 'w-16' : 'w-60',
        )}
      >
        <div className="flex h-14 items-center justify-between border-b border-border px-3">
          {!collapsed && (
            <span className="text-sm font-semibold tracking-tight text-foreground">
              CloudPilot
            </span>
          )}
          <Button
            variant="ghost"
            size="icon"
            aria-expanded={!collapsed}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={() => setCollapsed((prev) => !prev)}
          >
            {collapsed ? (
              <PanelLeftOpen className="size-4" aria-hidden="true" />
            ) : (
              <PanelLeftClose className="size-4" aria-hidden="true" />
            )}
          </Button>
        </div>

        {renderNavList(collapsed)}

        <div className="border-t border-border p-3">
          {!collapsed ? (
            <div className="space-y-1 text-xs">
              <div className="truncate font-medium text-foreground">{userEmail}</div>
              <div className="flex items-center justify-between gap-2">
                <Badge tone="neutral">{activeWorkspace.role}</Badge>
                <button
                  type="button"
                  onClick={() => void onSignOut()}
                  className="inline-flex min-h-8 items-center gap-1 rounded px-2 text-xs text-muted-foreground hover:bg-secondary hover:text-foreground"
                >
                  <LogOut className="size-3.5" aria-hidden="true" />
                  <span>Sign out</span>
                </button>
              </div>
            </div>
          ) : (
            <Button
              variant="ghost"
              size="icon"
              aria-label="Sign out"
              title="Sign out"
              onClick={() => void onSignOut()}
            >
              <LogOut className="size-4" aria-hidden="true" />
            </Button>
          )}
        </div>
      </aside>

      {/* Mobile navigation drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => {
              setMobileOpen(false);
              mobileMenuTriggerRef.current?.focus();
            }}
          />
          <div className="relative z-10 flex w-72 max-w-[85vw] flex-col border-r border-border bg-card">
            <div className="flex h-14 items-center justify-between border-b border-border px-4">
              <span className="text-sm font-semibold text-foreground">CloudPilot</span>
              <Button
                variant="ghost"
                size="icon"
                aria-label="Close navigation menu"
                onClick={() => {
                  setMobileOpen(false);
                  mobileMenuTriggerRef.current?.focus();
                }}
              >
                <X className="size-4" aria-hidden="true" />
              </Button>
            </div>
            {renderNavList(false, () => setMobileOpen(false))}
            <div className="border-t border-border p-4 text-xs">
              <div className="truncate font-medium text-foreground">{userEmail}</div>
              <div className="mt-2 flex items-center justify-between">
                <Badge tone="neutral">{activeWorkspace.role}</Badge>
                <Button variant="outline" size="sm" onClick={() => void onSignOut()}>
                  Sign out
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Main workspace column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-card px-4 py-2.5">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Button
              ref={mobileMenuTriggerRef}
              variant="outline"
              size="sm"
              className="md:hidden"
              aria-expanded={mobileOpen}
              aria-label="Open navigation menu"
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="size-4" aria-hidden="true" />
              <span>Menu</span>
            </Button>

            <label htmlFor="workspace-switcher" className="sr-only">
              Active workspace
            </label>
            <select
              id="workspace-switcher"
              value={activeWorkspace.id}
              onChange={(e) => onSelectWorkspace(e.target.value)}
              className="min-h-11 sm:min-h-9 min-w-0 max-w-44 sm:max-w-72 rounded-md border border-input bg-card px-2.5 py-1 text-sm font-medium text-foreground"
            >
              {workspaces.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.name} ({ws.role})
                </option>
              ))}
            </select>

            <Button
              variant="outline"
              size="sm"
              onClick={() => setCreateOpen(true)}
            >
              <Plus className="size-3.5" aria-hidden="true" />
              <span>New workspace</span>
            </Button>
          </div>

          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              onClick={onToggleTheme}
            >
              {theme === 'dark' ? (
                <>
                  <Sun className="size-4" aria-hidden="true" />
                  <span>Light</span>
                </>
              ) : (
                <>
                  <Moon className="size-4" aria-hidden="true" />
                  <span>Dark</span>
                </>
              )}
            </Button>
          </div>
        </header>

        <main className="min-w-0 flex-1 p-4 sm:p-6">{children}</main>
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Create workspace</DialogTitle>
            <DialogDescription>
              Workspaces isolate cloud accounts, inventory, and audit logs by tenant boundary.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={(e) => void handleCreateWorkspaceSubmit(e)} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="new-ws-name">Workspace name</Label>
              <Input
                id="new-ws-name"
                value={wsName}
                onChange={(e) => {
                  const val = e.target.value;
                  setWsName(val);
                  if (!wsSlug || wsSlug === wsName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')) {
                    setWsSlug(val.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''));
                  }
                }}
                placeholder="Platform Production"
                required
                minLength={2}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-ws-slug">Workspace slug</Label>
              <Input
                id="new-ws-slug"
                value={wsSlug}
                onChange={(e) => setWsSlug(e.target.value)}
                placeholder="platform-production"
                required
                pattern="[a-z0-9\-]+"
              />
            </div>
            {wsError && (
              <p role="alert" className="text-sm text-[var(--status-danger-fg)]">
                {wsError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creating}>
                {creating ? 'Creating...' : 'Create workspace'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
