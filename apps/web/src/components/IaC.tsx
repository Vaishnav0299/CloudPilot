import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Boxes, AlertTriangle, ShieldCheck, Activity, Lock } from 'lucide-react';
import {
  IAC_ENGINES,
  IAC_ENVIRONMENTS,
  hasPermission,
  type IacEngine,
  type IacEnvironment,
  type IacLogEntry,
  type IacPlanSummary,
  type WorkspaceRole,
} from '@cloudpilot/shared';
import { api, apiRequest } from '@/lib/api';
import { iacPages, type IacSection } from './ConsoleShell';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';

interface Props {
  workspaceId: string;
  role: WorkspaceRole;
  section: IacSection;
  navigate: (section: IacSection) => void;
}

interface IacOverviewData {
  mode: string;
  applyEnabled: boolean;
  destroyEnabled: boolean;
  totalStacks: number;
  succeededPlans: number;
  failedPlans: number;
  cancelledPlans: number;
  activePlans: number;
  driftedStacks: number;
  pendingApprovals: number;
  activeLocks: number;
  recentRuns: IacRunItem[];
}

interface IacHealthData {
  runner: { mode: string; containerRuntimeAvailable: boolean; reason: string };
  stateBackend: {
    status: 'not_configured' | 'unavailable' | 'degraded' | 'operational';
    reasons: string[];
    storage: string;
  };
  opa: { available: boolean; mode: string; reason: string };
  queue: { queued: number; running: number; staleRuns: number };
  locks: { active: number; stale: number };
}

interface IacStackItem {
  id: string;
  accountId: string;
  name: string;
  description: string | null;
  engine: IacEngine;
  engineVersion: string;
  workingDir: string;
  environment: IacEnvironment;
  stateBackend: string;
  stateRef: string;
  autoApply: boolean;
  allowDestroy: boolean;
  updatedAt: string;
}

interface IacRunItem {
  id: string;
  stackId: string;
  engine: IacEngine;
  engineVersion: string;
  mode: string;
  trigger: string;
  state: string;
  hasDestructiveChanges: boolean;
  planDigest: string | null;
  summary: IacPlanSummary | null;
  errorCode: string | null;
  durationMs: number | null;
  createdAt: string;
}

interface IacStateVersionItem {
  id: string;
  serial: number;
  lineage: string;
  schemaVersion: number;
  keyId: string;
  plaintextSha256: string;
  ciphertextSha256: string;
  createdAt: string;
}

interface IacDriftItem {
  id: string;
  stackId: string;
  runId: string;
  status: string;
  severity: string;
  modifiedCount: number;
  missingCount: number;
  unmanagedCount: number;
  planDigest: string;
  detectedAt: string;
}

interface IacPolicyItem {
  id: string;
  stackId: string;
  runId: string;
  engine: string;
  passed: boolean;
  blockingCount: number;
  warningCount: number;
  skippedRules: string[];
  violations: Array<{ ruleId: string; title?: string; severity?: string; blocking?: boolean; address?: string; reason: string }>;
  evaluatedAt: string;
}

interface IacPendingApproval {
  runId: string;
  stackId: string;
  engine: IacEngine;
  planDigest: string;
  hasDestructiveChanges: boolean;
  policyEvaluated: boolean;
  policyPassed: boolean;
  blockingCount: number;
  createdAt: string;
}

interface IacApprovalHistoryItem {
  id: string;
  runId: string;
  stackId: string;
  planDigest: string;
  decision: string;
  reason: string;
  actor: string | null;
  expiresAt: string;
  createdAt: string;
}

function stateTone(state: string): 'success' | 'danger' | 'warning' | 'neutral' {
  if (state === 'succeeded' || state === 'in_sync' || state === 'approved') return 'success';
  if (state === 'failed' || state === 'missing' || state === 'rejected') return 'danger';
  if (state === 'drifted' || state === 'unmanaged' || state === 'cancelled' || state === 'running') {
    return 'warning';
  }
  return 'neutral';
}

export default function IaC({ workspaceId, role, section, navigate }: Props) {
  const qc = useQueryClient();
  const base = `/api/workspaces/${workspaceId}/iac`;
  const [message, setMessage] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [selectedStackId, setSelectedStackId] = useState<string>('');
  const [selectedRunId, setSelectedRunId] = useState<string>('');
  const [editingStackId, setEditingStackId] = useState<string | null>(null);
  const [editDesc, setEditDesc] = useState('');
  const [editEnv, setEditEnv] = useState<IacEnvironment>('development');
  const [approvalReason, setApprovalReason] = useState('');

  const canManage = hasPermission(role, 'iac:manage');
  const canPlan = hasPermission(role, 'iac:plan');
  const canApprove = hasPermission(role, 'iac:approve');

  const overviewQuery = useQuery({
    queryKey: ['iac', workspaceId, 'overview'],
    queryFn: () => apiRequest<IacOverviewData>(`${base}/overview`),
  });
  const healthQuery = useQuery({
    queryKey: ['iac', workspaceId, 'health'],
    queryFn: () => apiRequest<IacHealthData>(`${base}/health`),
  });
  const stacksQuery = useQuery({
    queryKey: ['iac', workspaceId, 'stacks'],
    queryFn: () => apiRequest<{ items: IacStackItem[] }>(`${base}/stacks`),
  });
  const runsQuery = useQuery({
    queryKey: ['iac', workspaceId, 'runs'],
    queryFn: () => apiRequest<{ items: IacRunItem[] }>(`${base}/runs`),
  });
  const accountsQuery = useQuery({
    queryKey: ['cloud-accounts', workspaceId],
    queryFn: () => api.listCloudAccounts(workspaceId),
    enabled: section === 'iacStacks' && canManage,
  });
  const stateVersionsQuery = useQuery({
    queryKey: ['iac', workspaceId, 'state-versions', selectedStackId],
    queryFn: () =>
      apiRequest<{ items: IacStateVersionItem[] }>(`${base}/stacks/${selectedStackId}/state-versions`),
    enabled: section === 'iacStacks' && Boolean(selectedStackId),
  });
  const runDetailQuery = useQuery({
    queryKey: ['iac', workspaceId, 'run', selectedRunId],
    queryFn: () =>
      apiRequest<{ run: IacRunItem; logs: IacLogEntry[] }>(`${base}/runs/${selectedRunId}`),
    enabled: section === 'iacPlans' && Boolean(selectedRunId),
  });
  const driftQuery = useQuery({
    queryKey: ['iac', workspaceId, 'drift'],
    queryFn: () => apiRequest<{ items: IacDriftItem[] }>(`${base}/drift`),
    enabled: section === 'iacDrift',
  });
  const policiesQuery = useQuery({
    queryKey: ['iac', workspaceId, 'policies'],
    queryFn: () => apiRequest<{ items: IacPolicyItem[] }>(`${base}/policies`),
    enabled: section === 'iacPolicies',
  });
  const approvalsQuery = useQuery({
    queryKey: ['iac', workspaceId, 'approvals'],
    queryFn: () =>
      apiRequest<{ pending: IacPendingApproval[]; history: IacApprovalHistoryItem[] }>(
        `${base}/approvals`,
      ),
    enabled: section === 'iacApprovals',
  });

  const invalidateAll = () => qc.invalidateQueries({ queryKey: ['iac', workspaceId] });

  const createStack = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      apiRequest<{ stack: IacStackItem }>(`${base}/stacks`, {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    onSuccess: (res) => {
      setMessage({ kind: 'ok', text: `Created stack ${res.stack.name} (plan-only).` });
      void invalidateAll();
    },
    onError: (err) => setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Create failed' }),
  });

  const updateStack = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Record<string, unknown> }) =>
      apiRequest(`${base}/stacks/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
    onSuccess: () => {
      setEditingStackId(null);
      setMessage({ kind: 'ok', text: 'Updated stack metadata.' });
      void invalidateAll();
    },
    onError: (err) => setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Update failed' }),
  });

  const startPlan = useMutation({
    mutationFn: ({ stackId, trigger }: { stackId: string; trigger: 'manual' | 'drift_check' }) =>
      apiRequest<{ run: IacRunItem }>(`${base}/stacks/${stackId}/plans`, {
        method: 'POST',
        body: JSON.stringify({ mode: 'plan', trigger, variables: {} }),
      }),
    onSuccess: (res) => {
      setSelectedRunId(res.run.id);
      setMessage({ kind: 'ok', text: `Queued read-only ${res.run.trigger} run.` });
      void invalidateAll();
    },
    onError: (err) => setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Plan failed' }),
  });

  const cancelRun = useMutation({
    mutationFn: (runId: string) =>
      apiRequest(`${base}/runs/${runId}/cancel`, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setMessage({ kind: 'ok', text: 'Cancellation requested.' });
      void invalidateAll();
    },
    onError: (err) => setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Cancel failed' }),
  });

  const decideApproval = useMutation({
    mutationFn: (input: { runId: string; planDigest: string; decision: 'approved' | 'rejected' }) =>
      apiRequest(`${base}/runs/${input.runId}/approvals`, {
        method: 'POST',
        body: JSON.stringify({
          decision: input.decision,
          planDigest: input.planDigest,
          reason: approvalReason.trim() || `${input.decision} via console review`,
        }),
      }),
    onSuccess: () => {
      setApprovalReason('');
      setMessage({ kind: 'ok', text: 'Approval decision recorded (apply remains disabled).' });
      void invalidateAll();
    },
    onError: (err) => setMessage({ kind: 'err', text: err instanceof Error ? err.message : 'Decision failed' }),
  });

  function handleCreateStack(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    createStack.mutate({
      accountId: String(form.get('accountId') ?? ''),
      name: String(form.get('name') ?? ''),
      description: String(form.get('description') ?? '') || undefined,
      engine: String(form.get('engine') ?? 'opentofu'),
      engineVersion: String(form.get('engineVersion') ?? '1.8.4'),
      workingDir: String(form.get('workingDir') ?? ''),
      environment: String(form.get('environment') ?? 'development'),
      stateBackend: 'pg_encrypted',
      autoApply: false,
      allowDestroy: false,
    });
    e.currentTarget.reset();
  }

  const ov = overviewQuery.data;
  const hp = healthQuery.data;
  const stacks = stacksQuery.data?.items ?? [];
  const runs = runsQuery.data?.items ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">{iacPages[section]}</h1>
          <p className="text-sm text-muted-foreground">
            Read-only Terraform/OpenTofu planning. Apply, destroy, and automatic remediation are disabled.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Badge tone="warning">Plan-only mode</Badge>
          <Badge tone="neutral">Apply disabled</Badge>
        </div>
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-border pb-3">
        {(Object.keys(iacPages) as IacSection[]).map((key) => (
          <Button
            key={key}
            size="sm"
            variant={section === key ? 'default' : 'ghost'}
            onClick={() => navigate(key)}
          >
            {iacPages[key]}
          </Button>
        ))}
      </div>

      {message && (
        <p
          role="alert"
          className={`rounded-md border px-3 py-2 text-sm ${
            message.kind === 'err'
              ? 'border-destructive/40 text-[var(--status-danger-fg)]'
              : 'border-border text-foreground'
          }`}
        >
          {message.text}
        </p>
      )}

      {section === 'iac' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatCard label="Total Stacks" value={ov?.totalStacks ?? 0} icon={<Boxes className="h-4 w-4" />} />
            <StatCard label="Succeeded Plans" value={ov?.succeededPlans ?? 0} icon={<ShieldCheck className="h-4 w-4" />} />
            <StatCard label="Failed Plans" value={ov?.failedPlans ?? 0} icon={<AlertTriangle className="h-4 w-4" />} />
            <StatCard label="Drifted Stacks" value={ov?.driftedStacks ?? 0} icon={<Activity className="h-4 w-4" />} />
            <StatCard label="Pending Approvals" value={ov?.pendingApprovals ?? 0} icon={<ShieldCheck className="h-4 w-4" />} />
            <StatCard label="Active Locks" value={ov?.activeLocks ?? 0} icon={<Lock className="h-4 w-4" />} />
            <StatCard label="Queued / Running" value={ov?.activePlans ?? 0} icon={<Activity className="h-4 w-4" />} />
            <StatCard label="Cancelled Plans" value={ov?.cancelledPlans ?? 0} icon={<Boxes className="h-4 w-4" />} />
          </div>

          {hp && (
            <section className="rounded-md border border-border bg-card p-4">
              <h2 className="text-sm font-semibold">Operational Health</h2>
              <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-sm">
                <div>
                  <span className="text-muted-foreground">Runner: </span>
                  <Badge tone={hp.runner.containerRuntimeAvailable ? 'success' : 'warning'}>
                    {hp.runner.mode}
                  </Badge>
                </div>
                <div>
                  <span className="text-muted-foreground">State Backend: </span>
                  <Badge
                    tone={
                      hp.stateBackend.status === 'operational'
                        ? 'success'
                        : hp.stateBackend.status === 'not_configured'
                          ? 'warning'
                          : 'danger'
                    }
                  >
                    {hp.stateBackend.status.replace('_', ' ')}
                  </Badge>
                  {hp.stateBackend.reasons.length > 0 && (
                    <p className="mt-1 text-xs text-muted-foreground">
                      {hp.stateBackend.reasons.join(', ')}
                    </p>
                  )}
                </div>
                <div>
                  <span className="text-muted-foreground">OPA Policy: </span>
                  <Badge tone={hp.opa.available ? 'success' : 'warning'}>{hp.opa.mode}</Badge>
                </div>
                <div>
                  <span className="text-muted-foreground">Stale Locks / Runs: </span>
                  <span>
                    {hp.locks.stale} / {hp.queue.staleRuns}
                  </span>
                </div>
              </div>
            </section>
          )}

          <section className="rounded-md border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">Recent Activity</h2>
            {(ov?.recentRuns ?? []).length === 0 ? (
              <p className="mt-2 text-sm text-muted-foreground">No IaC plan runs recorded yet.</p>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-border text-xs text-muted-foreground">
                    <tr>
                      <th className="py-2 pr-4">Run</th>
                      <th className="py-2 pr-4">Engine</th>
                      <th className="py-2 pr-4">Trigger</th>
                      <th className="py-2 pr-4">Status</th>
                      <th className="py-2">Destructive</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(ov?.recentRuns ?? []).map((r) => (
                      <tr key={r.id} className="border-b border-border/60">
                        <td className="py-2 pr-4 font-mono text-xs">{r.id.slice(0, 8)}</td>
                        <td className="py-2 pr-4">{r.engine}</td>
                        <td className="py-2 pr-4">{r.trigger}</td>
                        <td className="py-2 pr-4">
                          <Badge tone={stateTone(r.state)}>{r.state}</Badge>
                        </td>
                        <td className="py-2">
                          {r.hasDestructiveChanges ? <Badge tone="danger">Warning</Badge> : 'No'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {section === 'iacStacks' && (
        <div className="space-y-6">
          {canManage && (
            <form onSubmit={handleCreateStack} className="rounded-md border border-border bg-card p-4 space-y-3">
              <h2 className="text-sm font-semibold">Create IaC Stack</h2>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                <div className="space-y-1">
                  <Label htmlFor="iac-name">Stack name</Label>
                  <Input id="iac-name" name="name" placeholder="core-network" required minLength={2} />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="iac-account">Cloud account</Label>
                  <select
                    id="iac-account"
                    name="accountId"
                    required
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                  >
                    <option value="">Select account...</option>
                    {(accountsQuery.data?.items ?? []).map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.displayName} ({a.providerId})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="iac-engine">Engine</Label>
                  <select
                    id="iac-engine"
                    name="engine"
                    defaultValue="opentofu"
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                  >
                    {IAC_ENGINES.map((e) => (
                      <option key={e} value={e}>
                        {e}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="iac-version">Engine version</Label>
                  <Input id="iac-version" name="engineVersion" defaultValue="1.8.4" required />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="iac-dir">Working directory</Label>
                  <Input id="iac-dir" name="workingDir" placeholder="stacks/network" required />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="iac-env">Environment</Label>
                  <select
                    id="iac-env"
                    name="environment"
                    defaultValue="development"
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                  >
                    {IAC_ENVIRONMENTS.map((e) => (
                      <option key={e} value={e}>
                        {e}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <Button type="submit" size="sm" disabled={createStack.isPending}>
                Create plan-only stack
              </Button>
            </form>
          )}

          <section className="rounded-md border border-border bg-card p-4 space-y-3">
            <h2 className="text-sm font-semibold">Workspace Stacks</h2>
            {stacks.length === 0 ? (
              <p className="text-sm text-muted-foreground">No stacks configured yet.</p>
            ) : (
              <div className="space-y-2">
                {stacks.map((s) => (
                  <div key={s.id} className="rounded-md border border-border p-3 text-sm space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{s.name}</span>
                        <Badge tone="neutral">{s.engine} {s.engineVersion}</Badge>
                        <Badge tone="neutral">{s.environment}</Badge>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" variant="outline" onClick={() => setSelectedStackId(s.id)}>
                          State metadata
                        </Button>
                        {canManage && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setEditingStackId(s.id);
                              setEditDesc(s.description ?? '');
                              setEditEnv(s.environment);
                            }}
                          >
                            Edit
                          </Button>
                        )}
                        {canPlan && (
                          <Button
                            size="sm"
                            onClick={() => startPlan.mutate({ stackId: s.id, trigger: 'manual' })}
                          >
                            Run plan
                          </Button>
                        )}
                      </div>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      Dir: <span className="font-mono">{s.workingDir}</span> · Ref:{' '}
                      <span className="font-mono">{s.stateRef}</span>
                    </p>
                    {editingStackId === s.id && (
                      <div className="flex flex-wrap items-end gap-2 pt-2 border-t border-border">
                        <div className="space-y-1">
                          <Label htmlFor={`edit-desc-${s.id}`}>Description</Label>
                          <Input
                            id={`edit-desc-${s.id}`}
                            value={editDesc}
                            onChange={(e) => setEditDesc(e.target.value)}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label htmlFor={`edit-env-${s.id}`}>Environment</Label>
                          <select
                            id={`edit-env-${s.id}`}
                            value={editEnv}
                            onChange={(e) => setEditEnv(e.target.value as IacEnvironment)}
                            className="h-9 rounded-md border border-input bg-background px-3 text-sm"
                          >
                            {IAC_ENVIRONMENTS.map((env) => (
                              <option key={env} value={env}>
                                {env}
                              </option>
                            ))}
                          </select>
                        </div>
                        <Button
                          size="sm"
                          onClick={() =>
                            updateStack.mutate({
                              id: s.id,
                              payload: { description: editDesc || null, environment: editEnv },
                            })
                          }
                        >
                          Save
                        </Button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {selectedStackId && (
            <section className="rounded-md border border-border bg-card p-4">
              <h2 className="text-sm font-semibold">Encrypted State Version Metadata</h2>
              <p className="text-xs text-muted-foreground">
                Metadata only — raw state JSON and ciphertext are never exposed.
              </p>
              {(stateVersionsQuery.data?.items ?? []).length === 0 ? (
                <p className="mt-2 text-sm text-muted-foreground">No state versions recorded.</p>
              ) : (
                <ul className="mt-3 space-y-1 text-xs font-mono">
                  {(stateVersionsQuery.data?.items ?? []).map((v) => (
                    <li key={v.id} className="rounded border border-border px-2 py-1.5">
                      serial={v.serial} keyId={v.keyId} sha256={v.plaintextSha256.slice(0, 12)}...
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
        </div>
      )}

      {section === 'iacPlans' && (
        <div className="space-y-6">
          <section className="rounded-md border border-border bg-card p-4 space-y-3">
            <h2 className="text-sm font-semibold">Plan Execution History</h2>
            {runs.length === 0 ? (
              <p className="text-sm text-muted-foreground">No plans executed yet.</p>
            ) : (
              <div className="space-y-2">
                {runs.map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border p-3 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs">{r.id.slice(0, 8)}</span>
                      <Badge tone={stateTone(r.state)}>{r.state}</Badge>
                      <Badge tone="neutral">{r.engine}</Badge>
                      {r.hasDestructiveChanges && <Badge tone="danger">Destructive change warning</Badge>}
                      {r.summary && (
                        <span className="text-xs text-muted-foreground">
                          +{r.summary.add} ~{r.summary.change} -{r.summary.destroy}
                        </span>
                      )}
                    </div>
                    <div className="flex gap-2">
                      <Button size="sm" variant="outline" onClick={() => setSelectedRunId(r.id)}>
                        Inspect logs
                      </Button>
                      {canPlan && (r.state === 'queued' || r.state === 'running') && (
                        <Button size="sm" variant="destructive" onClick={() => cancelRun.mutate(r.id)}>
                          Cancel
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {selectedRunId && runDetailQuery.data && (
            <section className="rounded-md border border-border bg-card p-4 space-y-2">
              <h2 className="text-sm font-semibold">
                Sanitized Execution Logs ({selectedRunId.slice(0, 8)})
              </h2>
              <p className="text-xs text-muted-foreground">
                Secrets and raw resource attribute maps are redacted before storage.
              </p>
              <div className="max-h-72 overflow-y-auto rounded bg-muted p-3 font-mono text-xs space-y-1">
                {runDetailQuery.data.logs.map((l) => (
                  <div key={l.seq}>
                    [{l.seq}] [{l.level.toUpperCase()}] [{l.stage}] {l.message}
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {section === 'iacDrift' && (
        <section className="rounded-md border border-border bg-card p-4 space-y-3">
          <h2 className="text-sm font-semibold">Drift Reports</h2>
          {(driftQuery.data?.items ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground">No drift checks recorded yet.</p>
          ) : (
            <div className="space-y-2">
              {(driftQuery.data?.items ?? []).map((d) => (
                <div key={d.id} className="rounded-md border border-border p-3 text-sm flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={stateTone(d.status)}>{d.status}</Badge>
                    <Badge tone="neutral">severity: {d.severity}</Badge>
                    <span className="text-xs text-muted-foreground">
                      modified: {d.modifiedCount} · missing: {d.missingCount} · unmanaged: {d.unmanagedCount}
                    </span>
                  </div>
                  <span className="text-xs text-muted-foreground">
                    {new Date(d.detectedAt).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {section === 'iacPolicies' && (
        <section className="rounded-md border border-border bg-card p-4 space-y-3">
          <h2 className="text-sm font-semibold">Policy-as-Code Evaluations</h2>
          {(policiesQuery.data?.items ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground">No policy evaluations recorded yet.</p>
          ) : (
            <div className="space-y-2">
              {(policiesQuery.data?.items ?? []).map((p) => (
                <div key={p.id} className="rounded-md border border-border p-3 text-sm space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={p.passed ? 'success' : 'danger'}>
                      {p.passed ? 'Eligible for review' : 'Blocked by policy'}
                    </Badge>
                    <Badge tone="neutral">{p.engine}</Badge>
                    <span className="text-xs text-muted-foreground">
                      blocking: {p.blockingCount} · warnings: {p.warningCount}
                    </span>
                  </div>
                  {p.violations.map((v, idx) => (
                    <p key={idx} className="text-xs text-muted-foreground">
                      [{v.ruleId}] {v.reason}
                    </p>
                  ))}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {section === 'iacApprovals' && (
        <div className="space-y-6">
          <section className="rounded-md border border-border bg-card p-4 space-y-3">
            <h2 className="text-sm font-semibold">Pending Approval Requests</h2>
            {canApprove && (
              <div className="max-w-md space-y-1">
                <Label htmlFor="iac-approval-reason">Review / rejection reason</Label>
                <Input
                  id="iac-approval-reason"
                  value={approvalReason}
                  onChange={(e) => setApprovalReason(e.target.value)}
                  placeholder="Reviewed plan digest and policy checks"
                />
              </div>
            )}
            {(approvalsQuery.data?.pending ?? []).length === 0 ? (
              <p className="text-sm text-muted-foreground">No pending plans awaiting review.</p>
            ) : (
              <div className="space-y-2">
                {(approvalsQuery.data?.pending ?? []).map((p) => (
                  <div key={p.runId} className="rounded-md border border-border p-3 text-sm flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs">{p.runId.slice(0, 8)}</span>
                        <Badge tone={p.policyPassed ? 'success' : p.policyEvaluated ? 'danger' : 'warning'}>
                          {p.policyPassed
                            ? 'Policy passed'
                            : p.policyEvaluated
                              ? `${p.blockingCount} blocking`
                              : 'Not evaluated'}
                        </Badge>
                        {p.hasDestructiveChanges && <Badge tone="danger">Destructive</Badge>}
                      </div>
                      <p className="text-xs font-mono text-muted-foreground">
                        digest: {p.planDigest.slice(0, 16)}...
                      </p>
                    </div>
                    {canApprove && (
                      <div className="flex gap-2">
                        <Button
                          size="sm"
                          disabled={!p.policyPassed}
                          onClick={() =>
                            decideApproval.mutate({
                              runId: p.runId,
                              planDigest: p.planDigest,
                              decision: 'approved',
                            })
                          }
                        >
                          Approve
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() =>
                            decideApproval.mutate({
                              runId: p.runId,
                              planDigest: p.planDigest,
                              decision: 'rejected',
                            })
                          }
                        >
                          Reject
                        </Button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rounded-md border border-border bg-card p-4 space-y-2">
            <h2 className="text-sm font-semibold">Approval History</h2>
            {(approvalsQuery.data?.history ?? []).length === 0 ? (
              <p className="text-sm text-muted-foreground">No approval decisions recorded yet.</p>
            ) : (
              <div className="space-y-2">
                {(approvalsQuery.data?.history ?? []).map((h) => (
                  <div key={h.id} className="rounded-md border border-border p-2.5 text-xs flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Badge tone={stateTone(h.decision)}>{h.decision}</Badge>
                      <span className="font-mono">{h.runId.slice(0, 8)}</span>
                      <span>{h.reason}</span>
                    </div>
                    <span className="text-muted-foreground">{new Date(h.createdAt).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function StatCard({ label, value, icon }: { label: string; value: number; icon: React.ReactNode }) {
  return (
    <div className="rounded-md border border-border bg-card p-4">
      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <span>{label}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums">{value}</div>
    </div>
  );
}
