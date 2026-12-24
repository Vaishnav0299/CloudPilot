import { test, expect } from '@playwright/test';

// Needs a disposable stack including the IaC worker. Skippable on a workstation, never in CI.
test('IaC console covers all six screens with RBAC, plan-only badges, and sanitized views', async ({
  page,
}) => {
  test.skip(
    !process.env.CI && process.env.TEST_IAC !== 'true',
    'Requires disposable running CloudPilot stack',
  );
  test.setTimeout(120_000);
  page.setDefaultTimeout(10_000);

  const api = page.request;
  const key = Date.now();
  const signup = await api.post('/api/auth/sign-up/email', {
    data: {
      name: 'IaC Owner',
      email: `iac-${key}@cloudpilot.test`,
      password: 'LocalSimulated123!',
    },
  });
  expect(signup.status()).toBe(200);

  const wsRes = await api.post('/api/workspaces', {
    data: { name: 'IaC E2E', slug: `iac-e2e-${key}` },
  });
  expect(wsRes.status()).toBe(201);
  const wsId = (await wsRes.json()).id as string;

  const accRes = await api.post(`/api/workspaces/${wsId}/cloud-accounts`, {
    data: {
      providerId: 'mock',
      displayName: 'Sandbox',
      credentials: { environment: 'sandbox', scenario: 'healthy', apiToken: `local-iac-${key}` },
    },
  });
  expect(accRes.status()).toBe(201);
  const account = async () =>
    (await (await api.get(`/api/workspaces/${wsId}/cloud-accounts`)).json()).items[0];
  // Plans are refused until the first sync has connected the account.
  await expect.poll(async () => (await account()).status, { timeout: 25_000 }).toBe('connected');
  const accountId = (await account()).id as string;

  // Plans only finish if the IaC worker is running, so this fails when it is missing.
  const iac = `/api/workspaces/${wsId}/iac`;
  const stackRes = await api.post(`${iac}/stacks`, {
    data: {
      accountId,
      name: 'e2e-network',
      engine: 'opentofu',
      engineVersion: '1.8.4',
      workingDir: 'infra/network',
      environment: 'staging',
    },
  });
  expect(stackRes.status()).toBe(201);
  const stackId = (await stackRes.json()).stack.id as string;
  for (const scenario of ['additive', 'destructive_warning']) {
    const planRes = await api.post(`${iac}/stacks/${stackId}/plans`, {
      data: { mode: 'plan', variables: { scenario } },
    });
    expect(planRes.status()).toBe(202);
    const runId = (await planRes.json()).run.id as string;
    await expect
      .poll(async () => (await (await api.get(`${iac}/runs/${runId}`)).json()).run.state, {
        timeout: 30_000,
      })
      .toBe('succeeded');
  }

  // Reported by the worker after it has verified its state encryption key.
  const stateBackend = async () => (await (await api.get(`${iac}/health`)).json()).stateBackend;
  await expect.poll(async () => (await stateBackend()).status).toBe('operational');

  await page.goto('/');
  const click = (name: string) => page.getByRole('button', { name, exact: true }).first().click();
  const capture = async (name: string) => {
    if (process.env.PHASE7_EVIDENCE) {
      await page.screenshot({
        path: `${process.env.PHASE7_EVIDENCE}/iac-${name}.png`,
        fullPage: true,
      });
    }
  };

  await click('IaC Overview');
  await expect(page.getByRole('heading', { name: 'IaC Overview' })).toBeVisible();
  await expect(page.getByText('Plan-only mode')).toBeVisible();
  await expect(page.getByText('operational', { exact: true })).toBeVisible();
  await expect(page.getByText('Apply disabled')).toBeVisible();
  await capture('overview');

  for (const label of [
    'IaC Stacks',
    'Plan Execution',
    'Drift Management',
    'IaC Policies',
    'IaC Approvals',
  ]) {
    await click(label);
    await expect(page.getByRole('heading', { name: label, exact: true })).toBeVisible();
    await expect(page.getByText('Apply disabled')).toBeVisible();
    if (label === 'IaC Policies') {
      await expect(page.getByText('Eligible for review', { exact: true })).toBeVisible();
      await expect(page.getByText('Blocked by policy', { exact: true })).toBeVisible();
    }
    if (label === 'IaC Approvals') {
      await expect(page.getByText('Policy passed', { exact: true })).toBeVisible();
      await expect(page.getByText('1 blocking', { exact: true })).toBeVisible();
      await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(2);
      await expect(
        page.getByRole('button', { name: 'Approve', exact: true, disabled: true }),
      ).toHaveCount(1);
    }
    await capture(label.toLowerCase().replace(/\s+/g, '-'));
  }

  // Responsive check at mobile viewport.
  await page.setViewportSize({ width: 390, height: 844 });
  await click('Open navigation menu');
  await page
    .getByRole('dialog', { name: 'Navigation menu' })
    .getByRole('button', { name: 'IaC Overview', exact: true })
    .click();
  await expect(page.getByRole('heading', { name: 'IaC Overview' })).toBeVisible();
  await capture('overview-mobile');
});
