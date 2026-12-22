import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ArrowRight } from 'lucide-react';
import {
  assessmentScenarios,
  cloudflareRuleIds,
  findingStates,
  framework,
  hasPermission,
  reviewReason,
  securityKinds,
  severities,
  type SecurityPolicy,
  type SecurityCheck,
  type SecurityOrigin,
  type SecurityIdentity,
  type SecurityProposal,
  type WorkspaceRole,
  type OperationPreview,
  type posture,
} from '@cloudpilot/shared';
import { apiRequest } from '@/lib/api';
import { securityPages, type SecuritySection } from './ConsoleShell';
import { field, panel, submit, Feedback, endpoint } from './ResourceManagement';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { Input } from './ui/input';

interface Props {
  workspaceId: string;
  role: WorkspaceRole;
  section: SecuritySection;
  navigate: (s: SecuritySection) => void;
}
interface Account {
  id: string;
  name: string;
  provider: string;
  status: string;
  supported: boolean;
  assessmentSupport: 'simulated' | 'fixture_only' | 'unsupported';
  catalogVersion: number | null;
  hours: number | null;
  scenario: string | null;
  nextAt: string | null;
}
interface Run {
  origin: SecurityOrigin | null;
  id: string;
  state: string;
  scenario: string;
  trigger: string;
  createdAt: string;
  finishedAt: string | null;
  reason: string | null;
  policyVersion: number;
  identities: SecurityIdentity[];
}
interface Notice {
  id: string;
  title: string | null;
  resource: string | null;
  severity: string | null;
  createdAt: string;
  event: string;
  readAt: string | null;
  findingId: string | null;
}
interface Overview {
  summary: ReturnType<typeof posture>;
  latest: Run | null;
  policy: { version: number; policy: SecurityPolicy };
  notifications: Notice[];
  stale: boolean;
}
interface Finding {
  id: string;
  provider: string;
  resource: string | null;
  resourceId: string | null;
  account: string;
  severity: string;
  status: string;
  kind: string;
  check: SecurityCheck & { origin?: SecurityOrigin };
  createdAt: string;
  lastDetected: string;
  evaluatedAt: string;
  episode: number;
}
interface Exception {
  id: string;
  findingId: string;
  status: string;
  reason: string;
  expiresAt: string;
  requester: string;
  approver: string | null;
}
interface Control {
  name: string | null;
  check: SecurityCheck & { origin?: SecurityOrigin };
  evaluatedAt: string;
  fingerprint: string;
}
interface Credentials {
  type: string;
  scope: string;
  reference: string;
  lastValidation: string | null;
  lastRotation: string | null;
  connectedAt: string;
  revocation: string;
  management: { enabled: boolean; expiresAt: string } | null;
}
const muted = 'text-xs text-muted-foreground';
const row = 'flex flex-wrap items-center justify-between gap-3';
const grid = 'grid gap-3 sm:grid-cols-2 xl:grid-cols-4';
const label = 'grid min-w-0 gap-1.5 text-xs font-medium';
const at = (v: string | null) => (v ? new Date(v).toLocaleString() : 'Unknown');
const pretty = (s: string) => s.replaceAll('_', ' ');
const sourceLabel = (origin?: SecurityOrigin | null) =>
  origin?.mode === 'fixture'
    ? 'Fixture · No live evidence'
    : origin?.mode === 'live'
      ? 'Live assessment'
      : origin?.mode === 'simulated'
        ? 'Simulated'
        : 'Unknown origin';
const runLabel = (run: Run) =>
  run.origin?.mode === 'simulated' ? 'Simulated · ' + run.scenario : sourceLabel(run.origin);
const nameOf = (f: Finding) => f.resource ?? 'Account identities';
const evidence = (c: SecurityCheck) =>
  c.evidence.field +
  ' = ' +
  (c.evidence.value ?? 'unknown') +
  ' · expected ' +
  (c.ruleId === 'CF-TLS' ? '≥ ' : c.ruleId === 'EXPIRY' ? '> ' : c.ruleId === 'AGE' ? '≤ ' : '') +
  String(c.evidence.expected);
function State({ state }: { state: string }) {
  return (
    <Badge
      tone={
        ['high', 'critical', 'failed'].includes(state)
          ? 'danger'
          : ['resolved', 'passed', 'succeeded'].includes(state)
            ? 'success'
            : ['partial', 'medium', 'unknown', 'review', 'open'].includes(state)
              ? 'warning'
              : 'neutral'
      }
    >
      {pretty(state)}
    </Badge>
  );
}
function Pager({ page, set, more }: { page: number; set: (n: number) => void; more: boolean }) {
  return page > 1 || more ? (
    <div className={row}>
      <Button size="sm" variant="outline" disabled={page === 1} onClick={() => set(page - 1)}>
        Previous
      </Button>
      <span className={muted}>Page {page}</span>
      <Button size="sm" variant="outline" disabled={!more || page >= 1000} onClick={() => set(page + 1)}>
        Next
      </Button>
    </div>
  ) : null;
}
interface ControlPage {
  items: Control[];
  summary: ReturnType<typeof posture>;
  manualReview: string[];
}
function ControlRows({ data }: { data: ControlPage }) {
  const { evaluated, applicable, unknown, not_evaluated, coverage } = data.summary;
  return (
    <>
      <p className={muted}>
        {coverage === null ? 'Coverage unknown' : coverage + '% coverage'} · {evaluated} of {applicable}{' '}
        applicable · {unknown} unknown · {not_evaluated} unevaluated
      </p>
      {data.items.map((x) => (
        <div key={x.fingerprint} className={row + ' border-t pt-3'}>
          <div>
            <p>
              {x.check.control} · {x.check.title} · {x.name ?? 'Account identities'}
            </p>
            <p className={muted}>
              {sourceLabel(x.check.origin)} · {x.check.ruleId} v{x.check.version} · {evidence(x.check)} ·{' '}
              {at(x.evaluatedAt)}
              {x.check.reason &&
                ' · ' + (x.check.reason === 'denied' ? 'Missing permission' : pretty(x.check.reason))}
            </p>
          </div>
          <State state={x.check.state} />
        </div>
      ))}
    </>
  );
}

function HistoricalControls({ base, accountId, runId }: { base: string; accountId: string; runId: string }) {
  const [page, setPage] = useState(1);
  const params = new URLSearchParams({ accountId, runId, size: '25', page: String(page) });
  const path = 'controls?' + params.toString();
  const result = useQuery({
    queryKey: [base, path],
    queryFn: () => apiRequest<ControlPage>(base + '/' + path),
    retry: false,
  });
  if (result.isPending) return <p>Loading recorded controls…</p>;
  if (result.error) return <Feedback error={result.error} />;
  return (
    <div className="mt-3 space-y-3 rounded-md bg-muted/40 p-3">
      <h3 className="font-medium">Recorded controls</h3>
      {result.data.items.length ? (
        <ControlRows data={result.data} />
      ) : (
        <p>No control results recorded for this run.</p>
      )}
      <Pager page={page} set={setPage} more={result.data.items.length === 25} />
    </div>
  );
}

function Select({
  title,
  options,
  value,
  change,
  all = false,
}: {
  title: string;
  options: readonly string[];
  value: string;
  change: (s: string) => void;
  all?: boolean;
}) {
  return (
    <label className={label}>
      {title}
      <select className={field} value={value} onChange={(e) => change(e.target.value)}>
        {all && <option value="">All</option>}
        {options.map((o) => (
          <option key={o} value={o}>
            {pretty(o)}
          </option>
        ))}
      </select>
    </label>
  );
}
const requirements = {
  restrictPublic: 'Restrict public exposure',
  requireEncryption: 'Require encryption',
  requireBackups: 'Require backups',
  requireMonitoring: 'Require monitoring',
  requireEnvironment: 'Require environment classification',
};
function PolicyForm({
  current,
  save,
  busy,
}: {
  current: Overview['policy'];
  save: (data: unknown) => void;
  busy: boolean;
}) {
  const p = current.policy;
  function submitPolicy(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    save({
      version: current.version,
      policy: {
        ...Object.fromEntries(Object.keys(requirements).map((k) => [k, data.has(k)])),
        expiryDays: Number(data.get('days')),
        threshold: data.get('threshold'),
        cloudflareSeverity: Object.fromEntries(
          cloudflareRuleIds.filter((id) => data.get(id)).map((id) => [id, data.get(id)]),
        ),
      },
    });
  }
  return (
    <form className={panel + ' space-y-4'} onSubmit={submitPolicy}>
      <h2 className="font-semibold">Workspace policy · v{current.version}</h2>
      <div className="grid gap-3 sm:grid-cols-2">
        {Object.entries(requirements).map(([k, title]) => (
          <label key={k} className="flex items-center gap-2">
            <input name={k} type="checkbox" defaultChecked={p[k as keyof typeof requirements]} />
            {title}
          </label>
        ))}
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={label}>
          Expiration warning (days)
          <Input required type="number" name="days" min="1" max="90" defaultValue={p.expiryDays} />
        </label>
        <label className={label}>
          Notify at or above
          <select className={field} name="threshold" defaultValue={p.threshold}>
            {severities.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
      </div>
      <details>
        <summary className="cursor-pointer text-sm">Cloudflare severity overrides · Fixture only</summary>
        <p className={muted}>
          These rules have no live execution. Require encryption applies to TLS, SSL, HTTPS and HSTS.
        </p>
        <div className="grid gap-3 sm:grid-cols-2">
          {cloudflareRuleIds.map((id) => (
            <label className={label} key={id}>
              {id}
              <select className={field} name={id} defaultValue={p.cloudflareSeverity?.[id] ?? ''}>
                <option value="">Catalog default</option>
                {severities.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
          ))}
        </div>
      </details>
      <p className={muted}>High and critical findings always notify. Changes apply on the next assessment.</p>
      <Button type="submit" disabled={busy}>
        Save policy
      </Button>
    </form>
  );
}
function Detail({
  base,
  workspaceId,
  f,
  role,
  send,
  busy,
}: {
  base: string;
  workspaceId: string;
  f: Finding;
  role: WorkspaceRole;
  send: (path: string, data?: unknown) => void;
  busy: boolean;
}) {
  const path = 'findings/' + f.id;
  const [reason, setReason] = useState('temporary_migration');
  const detail = useQuery({
    queryKey: [base, path],
    queryFn: () => apiRequest<{ history: Notice[] }>(base + '/' + path),
  });
  const proposal = useQuery({
    queryKey: [base, path, 'proposal'],
    queryFn: () => apiRequest<SecurityProposal>(base + '/' + path + '/remediation'),
  });
  const preview = useMutation({
    mutationFn: () =>
      submit<OperationPreview>(endpoint(workspaceId) + '/preview', {
        action: 'snapshot',
        resourceId: f.resourceId,
        params: {},
      }),
  });
  const p = proposal.data,
    review = hasPermission(role, 'security:review'),
    admin = hasPermission(role, 'security:manage');
  return (
    <div className="space-y-3 border-t pt-3">
      <Feedback error={detail.error ?? proposal.error ?? preview.error} />
      <p>{f.check.description}</p>
      <p className="break-words rounded-md bg-secondary p-3 font-mono text-xs">{evidence(f.check)}</p>
      <p className={muted}>
        First detected {at(f.createdAt)} · Last detected {at(f.lastDetected)} · Episode {f.episode}
      </p>
      <h3 className="font-semibold">Advisory remediation</h3>
      <p>{f.check.guidance}</p>
      {p && (
        <>
          <p>{p.benefit}</p>
          <dl className="grid gap-2 sm:grid-cols-2">
            {(['downtime', 'risk', 'cost', 'dependencies', 'permission', 'approval'] as const).map((k) => (
              <div key={k}>
                <dt className={muted + ' capitalize'}>{k}</dt>
                <dd>{p[k]}</dd>
              </div>
            ))}
          </dl>
          {p.action && hasPermission(role, 'operation:request') && (
            <Button variant="outline" size="sm" onClick={() => preview.mutate()}>
              Preview mock snapshot
            </Button>
          )}
          {preview.data && (
            <p>
              Preview only · {preview.data.risk} risk. Use Resource Inventory to request this operation and
              complete the required approvals.
            </p>
          )}
        </>
      )}
      {review && !['resolved', 'accepted'].includes(f.status) && (
        <div className="flex flex-wrap items-end gap-2">
          {f.status === 'open' && (
            <Button size="sm" disabled={busy} onClick={() => send(path + '/acknowledge')}>
              Acknowledge
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => send(path + '/review', { status: 'review', reason: 'investigating' })}
          >
            Start review
          </Button>
          {admin && (
            <Button
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => send(path + '/review', { status: 'false_positive', reason: 'fixture_mismatch' })}
            >
              Mark false positive
            </Button>
          )}
          {f.status !== 'false_positive' && (
            <>
              <Select
                title="Exception reason"
                options={reviewReason.options}
                value={reason}
                change={setReason}
              />
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => send('exceptions', { findingId: f.id, reason, days: 30 })}
              >
                Request 30-day exception
              </Button>
            </>
          )}
        </div>
      )}
      <h3 className="font-medium">Review history</h3>
      {detail.data?.history.map((e) => (
        <p className={muted} key={e.id}>
          {at(e.createdAt)} · {pretty(e.event)}
        </p>
      ))}
    </div>
  );
}
export default function Security({ workspaceId, role, section, navigate }: Props) {
  const base = '/api/workspaces/' + encodeURIComponent(workspaceId) + '/security',
    client = useQueryClient();
  const [provider, setProvider] = useState(''),
    [selected, setSelected] = useState(''),
    [scenario, setScenario] = useState('mixed'),
    [expanded, setExpanded] = useState(''),
    [selectedRun, setSelectedRun] = useState('');
  const [severity, setSeverity] = useState(''),
    [status, setStatus] = useState(''),
    [kind, setKind] = useState(''),
    [pages, setPages] = useState<Record<string, number>>({});
  const page = pages[section] ?? 1;
  const setPage = (n: number) => setPages({ ...pages, [section]: n });
  const reset = () => {
    setPages({});
    setExpanded('');
    setSelectedRun('');
  };
  const accounts = useQuery({
    queryKey: [base, 'accounts'],
    queryFn: () => apiRequest<{ items: Account[] }>(base + '/capabilities?size=100'),
    retry: false,
  });
  const list = accounts.data?.items ?? [];
  const choices = list.filter((a) => !provider || a.provider === provider);
  const account = choices.find((a) => a.id === selected) ?? choices[0];
  const accountId = account?.id ?? '',
    q = '?accountId=' + encodeURIComponent(accountId),
    paging = '&page=' + page + '&size=25';
  const get = <T,>(path: string, enabled: boolean, interval = 0) => ({
    queryKey: [base, path],
    queryFn: () => apiRequest<T>(base + '/' + path),
    enabled: !!account && enabled,
    refetchInterval: interval || (false as const),
    retry: false,
  });
  const overview = useQuery(get<Overview>('overview' + q, true, 3000)),
    o = overview.data,
    r = o?.latest;
  const filter = new URLSearchParams();
  if (severity) filter.set('severity', severity);
  if (status) filter.set('status', status);
  if (kind) filter.set('kind', kind);
  if (provider) filter.set('provider', provider);
  const results = useQuery(
    get<{ items: Finding[] }>('findings' + q + paging + '&' + filter, section === 'findings', 5000),
  );
  const history = useQuery(
    get<{ items: Run[] }>('assessments' + q + paging, section === 'assessments', 3000),
  );
  const controls = useQuery(
    get<ControlPage>(
      'controls' + q + paging + '&runId=' + r?.id,
      section === 'compliance' && !!r?.finishedAt,
    ),
  );
  const credentials = useQuery(get<Credentials>('credentials' + q, section === 'credentials'));
  const exceptions = useQuery(
    get<{ items: Exception[] }>(
      'exceptions' + q + '&size=100',
      section === 'securityPolicy' || section === 'compliance',
    ),
  );
  const action = useMutation({
    mutationFn: ({ path, data }: { path: string; data: unknown }) => submit(base + '/' + path, data),
    onSuccess: () => client.invalidateQueries({ queryKey: [base] }),
  });
  const send = (path: string, data: unknown = {}) => action.mutate({ path, data });
  const busy = action.isPending,
    manage = hasPermission(role, 'security:manage'),
    review = hasPermission(role, 'security:review');
  const active = r && ['running', 'queued'].includes(r.state);
  const err =
    accounts.error ??
    overview.error ??
    results.error ??
    history.error ??
    controls.error ??
    credentials.error ??
    exceptions.error ??
    action.error;
  const c = credentials.data;
  const content =
    section === 'findings'
      ? results
      : section === 'assessments'
        ? history
        : section === 'compliance'
          ? controls
          : null;
  return (
    <div className="space-y-5">
      <div className={row}>
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{securityPages[section]}</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Read-only configuration review · No automated changes
          </p>
        </div>
        {account?.supported && account.provider === 'mock' && (
          <Badge tone="warning">Simulated · Mock Cloud</Badge>
        )}
        {account?.assessmentSupport === 'fixture_only' && (
          <Badge tone="warning">Cloudflare · Fixture-tested only</Badge>
        )}
      </div>
      <Feedback error={err} />
      {accounts.isPending ? (
        <p>Loading accounts…</p>
      ) : !list.length && !accounts.error ? (
        <p className={panel}>Connect and sync a Mock Cloud account to assess its configuration.</p>
      ) : (
        <>
          <div className={grid + ' items-end'}>
            <Select
              title="Provider"
              options={[...new Set(list.map((a) => a.provider))]}
              all
              value={provider}
              change={(v) => {
                setProvider(v);
                setSelected('');
                reset();
              }}
            />
            <label className={label}>
              Cloud account
              <select
                className={field}
                value={accountId}
                onChange={(e) => {
                  setSelected(e.target.value);
                  reset();
                }}
              >
                {choices.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} · {a.provider}
                  </option>
                ))}
              </select>
            </label>
            {account?.supported && hasPermission(role, 'security:assess') && (
              <>
                <Select
                  title="Assessment fixture"
                  options={assessmentScenarios}
                  value={scenario}
                  change={setScenario}
                />
                <Button
                  disabled={busy || !!active || account.status !== 'connected'}
                  onClick={() => send('assessments', { accountId, scenario })}
                >
                  <ShieldCheck className="size-4" />
                  {active ? 'Assessing…' : 'Run assessment'}
                </Button>
              </>
            )}
          </div>
          {account && !account.supported && (
            <p className={panel}>
              {account.assessmentSupport === 'fixture_only'
                ? 'Cloudflare live assessments are disabled. Five zone controls have been tested with fixtures only. No security token is requested.'
                : 'Security assessment unsupported for this provider. No cloud request will be sent.'}
            </p>
          )}
          {account?.status !== 'connected' && account && (
            <p role="status">
              {account.status === 'permission_denied'
                ? 'Permission denied'
                : 'Account ' + pretty(account.status)}
            </p>
          )}
          {account && overview.isPending && <p>Loading security posture…</p>}
          {o && account && (
            <>
              {o.stale && (
                <p className={panel}>
                  Stale assessment. Check the inventory sync and current policy, then reassess.
                </p>
              )}
              {r && (
                <div className={row}>
                  <div className="flex flex-wrap items-center gap-2">
                    <State state={r.state} />
                    <span className={muted}>
                      {runLabel(r)} · Policy v{r.policyVersion} · {at(r.finishedAt ?? r.createdAt)}
                      {r.origin && ' · ' + r.origin.providerId + ' catalog v' + r.origin.catalogVersion}
                    </span>
                  </div>
                  {r.reason && <span className="text-sm">{pretty(r.reason)}</span>}
                  {r.state === 'partial' && (
                    <p>Partial coverage. Prior findings are retained and no score is published.</p>
                  )}
                </div>
              )}
              {section === 'security' && (
                <>
                  {!r && account.supported && (
                    <p className={panel}>
                      No assessments yet. Run an assessment to evaluate the synced inventory.
                    </p>
                  )}
                  <div className={grid}>
                    {[
                      ['Posture score', o.summary.score == null ? 'Unavailable' : o.summary.score + '/100'],
                      [
                        'Assessment coverage',
                        o.summary.coverage == null ? 'Unknown' : o.summary.coverage + '%',
                      ],
                      ['Passed controls', r?.finishedAt ? o.summary.passed : '—'],
                      ['Failed controls', r?.finishedAt ? o.summary.failed : '—'],
                    ].map(([title, n]) => (
                      <div key={title} className={panel}>
                        <span className={muted}>{title}</span>
                        <p className="mt-2 text-xl font-semibold tabular-nums">{n}</p>
                      </div>
                    ))}
                  </div>
                  <section className={panel + ' space-y-3'}>
                    <div className={row}>
                      <h2 className="font-semibold">Control coverage</h2>
                      <Button size="sm" variant="outline" onClick={() => navigate('findings')}>
                        View findings <ArrowRight className="size-3.5" />
                      </Button>
                    </div>
                    {r?.finishedAt && (
                      <>
                        <div className="flex h-3 overflow-hidden rounded-sm bg-secondary">
                          {(['passed', 'failed', 'unknown', 'not_evaluated'] as const).map((k, i) => (
                            <span
                              key={k}
                              className={['bg-emerald-600', 'bg-rose-600', 'bg-amber-500', 'bg-slate-400'][i]}
                              style={{
                                width: (o.summary[k] * 100) / Math.max(1, o.summary.applicable) + '%',
                              }}
                            />
                          ))}
                        </div>
                        <p>
                          {o.summary.evaluated} of {o.summary.applicable} applicable · {o.summary.unknown}{' '}
                          unknown · {o.summary.not_evaluated} unevaluated · {o.summary.not_applicable}{' '}
                          excluded
                        </p>
                      </>
                    )}
                    <p className={muted}>
                      Score = weighted passes ÷ weighted evaluated controls. Critical 10, high 7, medium 4,
                      low 2, informational 1. A fresh successful run and at least 80% coverage are required.
                      This score cannot guarantee security.
                    </p>
                  </section>
                  <section className={panel + ' space-y-3'}>
                    <h2 className="font-semibold">Security notifications</h2>
                    {!o.notifications.length && <p className={muted}>No notifications yet.</p>}
                    <div className="max-h-80 space-y-3 overflow-y-auto pr-1">
                      {o.notifications.map((n) => (
                        <div className={row + ' border-t pt-2'} key={n.id}>
                          <div>
                            <p>
                              {n.severity && <State state={n.severity} />} {n.title ?? pretty(n.event)}
                              {n.findingId ? ' · ' + (n.resource ?? 'Account identities') : ''}
                            </p>
                            <p className={muted}>
                              {pretty(n.event)} · {at(n.createdAt)}
                            </p>
                          </div>
                          {n.readAt ? (
                            <span className={muted}>Read</span>
                          ) : review ? (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={busy}
                              onClick={() => send('notifications/' + n.id + '/read')}
                            >
                              Mark read
                            </Button>
                          ) : (
                            'Unread'
                          )}
                        </div>
                      ))}
                    </div>
                  </section>
                </>
              )}
              {section === 'findings' && (
                <>
                  <div className={grid}>
                    <Select
                      title="Severity"
                      options={severities}
                      value={severity}
                      all
                      change={(v) => {
                        setSeverity(v);
                        reset();
                      }}
                    />
                    <Select
                      title="Resource type"
                      options={securityKinds}
                      value={kind}
                      all
                      change={(v) => {
                        setKind(v);
                        reset();
                      }}
                    />
                    <Select
                      title="Finding status"
                      options={findingStates}
                      value={status}
                      all
                      change={(v) => {
                        setStatus(v);
                        reset();
                      }}
                    />
                  </div>
                  {results.data?.items.map((f) => (
                    <article key={f.id} className={panel + ' space-y-3'}>
                      <div className={row}>
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <State state={f.severity} />
                            <h2 className="font-semibold">{f.check.title}</h2>
                            <State state={f.status} />
                          </div>
                          <p className="my-1 break-words">
                            {nameOf(f)} · {f.account} · {f.provider} · {sourceLabel(f.check.origin)}
                          </p>
                          <p className={muted}>
                            {f.id.slice(0, 8)} · {f.check.ruleId} v{f.check.version} · Last evaluated{' '}
                            {at(f.evaluatedAt)}
                          </p>
                        </div>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setExpanded(expanded === f.id ? '' : f.id)}
                        >
                          {expanded === f.id ? 'Hide details' : 'Review finding'}
                        </Button>
                      </div>
                      {expanded === f.id && (
                        <Detail
                          base={base}
                          workspaceId={workspaceId}
                          f={f}
                          role={role}
                          send={send}
                          busy={busy}
                        />
                      )}
                    </article>
                  ))}
                </>
              )}
              {section === 'assessments' && (
                <section className={panel + ' space-y-3'}>
                  <h2 className="font-semibold">Assessment runs</h2>
                  {history.data?.items.map((h) => (
                    <article key={h.id} className="border-t pt-3">
                      <div className={row}>
                        <div>
                          <p>
                            {runLabel(h)} · {h.trigger} · Policy v{h.policyVersion}
                            {h.origin && ' · Catalog v' + h.origin.catalogVersion}
                          </p>
                          <p className={muted}>
                            {at(h.createdAt)} ·{' '}
                            {h.reason
                              ? pretty(h.reason)
                              : h.finishedAt
                                ? 'Finished ' + at(h.finishedAt)
                                : 'Awaiting completion'}
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <State state={h.state} />
                          {h.finishedAt && (
                            <Button
                              size="sm"
                              variant="outline"
                              aria-expanded={selectedRun === h.id}
                              onClick={() => setSelectedRun(selectedRun === h.id ? '' : h.id)}
                            >
                              {selectedRun === h.id ? 'Hide controls' : 'View controls'}
                            </Button>
                          )}
                        </div>
                      </div>
                      {selectedRun === h.id && (
                        <HistoricalControls base={base} accountId={accountId} runId={h.id} />
                      )}
                    </article>
                  ))}
                </section>
              )}
              {section === 'securityPolicy' &&
                (manage ? (
                  <>
                    <PolicyForm
                      current={o.policy}
                      key={o.policy.version}
                      busy={busy}
                      save={(v) => send('policies', v)}
                    />
                    {account.supported && (
                      <form
                        key={[accountId, account.hours, account.scenario].join('/')}
                        className={panel + ' space-y-3'}
                        onSubmit={(e) => {
                          e.preventDefault();
                          const form = new FormData(e.currentTarget);
                          send('schedule', {
                            accountId,
                            hours: Number(form.get('hours')),
                            scenario: form.get('scheduledFixture'),
                          });
                        }}
                      >
                        <h2 className="font-semibold">Scheduled assessments</h2>
                        <p className={muted}>
                          Enter 0 to disable.{' '}
                          {account.nextAt ? 'Next run ' + at(account.nextAt) : 'Currently disabled.'}
                        </p>
                        <label className={label}>
                          Scheduled fixture
                          <select
                            className={field}
                            name="scheduledFixture"
                            defaultValue={account.scenario ?? 'mixed'}
                          >
                            {assessmentScenarios.map((s) => (
                              <option key={s}>{s}</option>
                            ))}
                          </select>
                        </label>
                        <label className={label}>
                          Interval in hours
                          <Input
                            type="number"
                            name="hours"
                            min="0"
                            max="168"
                            required
                            defaultValue={account.hours ?? 0}
                          />
                        </label>
                        <Button type="submit" disabled={busy}>
                          Save schedule
                        </Button>
                      </form>
                    )}
                  </>
                ) : (
                  <p className={panel}>
                    Policy v{o.policy.version} · Only owners and administrators can change policy.
                  </p>
                ))}
              {section === 'compliance' && (
                <section className={panel + ' space-y-3'}>
                  <h2 className="font-semibold">{framework}</h2>
                  <p>
                    Manual review required for ownership, access approvals and restore evidence. Technical
                    results do not establish certification.
                  </p>
                  {controls.data && <ControlRows data={controls.data} />}
                </section>
              )}
              {['securityPolicy', 'compliance'].includes(section) && (
                <section className={panel + ' space-y-3'}>
                  <h2 className="font-semibold">Risk exceptions</h2>
                  {!exceptions.data?.items.length && <p className={muted}>No exceptions recorded.</p>}
                  {exceptions.data?.items.map((x) => (
                    <div className={row + ' border-t pt-2'} key={x.id}>
                      <p>
                        {x.findingId.slice(0, 8)} · {pretty(x.reason)} · {x.status} · Expires{' '}
                        {at(x.expiresAt)}
                      </p>
                      {manage && x.status === 'pending' && (
                        <div className="flex gap-2">
                          {[true, false].map((approve) => (
                            <Button
                              key={String(approve)}
                              disabled={busy}
                              size="sm"
                              variant="outline"
                              onClick={() => send('exceptions/' + x.id + '/decision', { approve })}
                            >
                              {approve ? 'Approve' : 'Reject'}
                            </Button>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </section>
              )}
              {section === 'credentials' && c && (
                <>
                  <section className={panel + ' space-y-3'}>
                    <h2 className="font-semibold">Connection metadata</h2>
                    {account.provider === 'cloudflare' && (
                      <p>Inventory access only. No Cloudflare security credential is connected.</p>
                    )}
                    <p>
                      {c.type} · {c.scope} · Reference {c.reference}
                    </p>
                    <p className={muted}>
                      Linked references do not verify vault contents. Credential creation and expiration are
                      unknown.
                    </p>
                    <div className={grid}>
                      {[
                        ['Connected', at(c.connectedAt)],
                        ['Last validation', at(c.lastValidation)],
                        ['Last rotation', at(c.lastRotation)],
                        ['Revocation', c.revocation],
                      ].map(([k, v]) => (
                        <div key={k}>
                          <p className={muted}>{k}</p>
                          <p>{v}</p>
                        </div>
                      ))}
                    </div>
                    {c.management && (
                      <p>
                        Management grant · {c.management.enabled ? 'Enabled' : 'Disabled'} · Expires{' '}
                        {at(c.management.expiresAt)}
                      </p>
                    )}
                  </section>
                  {account.provider === 'mock' && (
                    <section className={panel + ' space-y-3'}>
                      <h2 className="font-semibold">Simulated identities and roles</h2>
                      <p className={muted}>
                        Mock metadata describes reported grants only. Effective permissions may differ.
                      </p>
                      {!r?.identities.length && <p>No identity evidence available.</p>}
                      {r?.identities.map((i) => (
                        <div key={i.name} className="space-y-1 border-t pt-3">
                          <p>
                            {i.name} · {i.role} · {pretty(i.permissions)} ·{' '}
                            {i.privileged ? 'Privileged' : 'Restricted'}
                          </p>
                          <p>
                            MFA {i.mfa == null ? 'unknown' : i.mfa ? 'enabled' : 'disabled'} · Last used{' '}
                            {i.lastUsedDays ?? 'unknown'} days ago · Age {i.ageDays ?? 'unknown'} days ·
                            Expires in {i.expiresDays ?? 'unknown'} days
                          </p>
                          {i.expiresDays != null && i.expiresDays <= o.policy.policy.expiryDays && (
                            <Badge tone="warning">Expiration warning · Review rotation</Badge>
                          )}
                        </div>
                      ))}
                    </section>
                  )}
                </>
              )}
              {content && (
                <>
                  {content.isFetching && !content.data ? (
                    <p>Loading results…</p>
                  ) : !content.data?.items.length && !content.error ? (
                    <p className={panel}>No matching results.</p>
                  ) : null}
                  <Pager page={page} set={setPage} more={content.data?.items.length === 25} />
                </>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
