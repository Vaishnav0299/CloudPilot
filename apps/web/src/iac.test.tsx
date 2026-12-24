import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import IaC from '@/components/IaC';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderIaC(section: 'iac' | 'iacStacks' | 'iacPlans' | 'iacDrift' | 'iacPolicies' | 'iacApprovals', role: 'viewer' | 'owner' = 'viewer', pending: unknown[] = []) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/overview')) {
        return Response.json({
          mode: 'plan_only',
          applyEnabled: false,
          destroyEnabled: false,
          totalStacks: 2,
          succeededPlans: 3,
          failedPlans: 1,
          cancelledPlans: 0,
          activePlans: 0,
          driftedStacks: 1,
          pendingApprovals: 1,
          activeLocks: 0,
          recentRuns: [],
        });
      }
      if (url.endsWith('/health')) {
        return Response.json({
          runner: { mode: 'simulated_plan_only', containerRuntimeAvailable: false, reason: 'Offline' },
          stateBackend: {
            status: 'degraded',
            reasons: ['KEY_VERIFICATION_FAILED'],
            storage: 'postgresql_aes256_gcm',
          },
          opa: { available: false, mode: 'builtin-rego-compat', reason: 'Unconfigured' },
          queue: { queued: 0, running: 0, staleRuns: 0 },
          locks: { active: 0, stale: 0 },
        });
      }
      if (url.endsWith('/approvals')) {
        return Response.json({ pending, history: [] });
      }
      return Response.json({ items: [] });
    }),
  );

  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <IaC workspaceId="ws-1" role={role} section={section} navigate={vi.fn()} />
    </QueryClientProvider>,
  );
}

describe('IaC Console UI', () => {
  it('renders overview metrics, health status, and plan-only badges', async () => {
    renderIaC('iac', 'viewer');
    expect(screen.getByRole('heading', { name: 'IaC Overview' })).toBeInTheDocument();
    expect(screen.getByText('Plan-only mode')).toBeInTheDocument();
    expect(screen.getByText('Apply disabled')).toBeInTheDocument();
    expect(await screen.findByText('Operational Health')).toBeInTheDocument();
    expect(screen.getByText('degraded')).toBeInTheDocument();
    expect(screen.getByText('KEY_VERIFICATION_FAILED')).toBeInTheDocument();
  });

  it('enforces RBAC by hiding stack creation from viewers and showing it to owners', async () => {
    renderIaC('iacStacks', 'viewer');
    expect(screen.queryByText('Create IaC Stack')).not.toBeInTheDocument();
    cleanup();
    renderIaC('iacStacks', 'owner');
    expect(await screen.findByText('Create IaC Stack')).toBeInTheDocument();
  });

  it('labels unevaluated, failed, and passed plans distinctly and only allows approving passed ones', async () => {
    const plan = (runId: string, policyEvaluated: boolean, policyPassed: boolean, blockingCount: number) => ({
      runId,
      stackId: 'stack-1',
      engine: 'opentofu',
      planDigest: 'a'.repeat(64),
      hasDestructiveChanges: false,
      policyEvaluated,
      policyPassed,
      blockingCount,
      createdAt: '2026-12-24T00:00:00.000Z',
    });
    for (const [item, label, approvable] of [
      [plan('run-miss', false, false, 0), 'Not evaluated', false],
      [plan('run-fail', true, false, 2), '2 blocking', false],
      [plan('run-pass', true, true, 0), 'Policy passed', true],
    ] as const) {
      renderIaC('iacApprovals', 'owner', [item]);
      expect(await screen.findByText(label)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Approve' }).hasAttribute('disabled')).toBe(!approvable);
      expect(screen.getByRole('button', { name: 'Reject' })).toBeEnabled();
      cleanup();
    }
  });

  it('renders plans, drift, policies, and approvals screens cleanly', async () => {
    for (const s of ['iacPlans', 'iacDrift', 'iacPolicies', 'iacApprovals'] as const) {
      renderIaC(s, 'owner');
      expect(screen.getByText('Apply disabled')).toBeInTheDocument();
      cleanup();
    }
  });
});
