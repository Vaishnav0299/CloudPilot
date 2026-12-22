import { test, expect } from '@playwright/test';

test('simulated posture, findings, IAM review, controls, policy and recovery', async ({ page }) => {
  test.skip(process.env.TEST_SECURITY !== 'true', 'Requires disposable mock security worker');
  test.setTimeout(120000);
  page.setDefaultTimeout(10000);
  const api = page.request,
    key = Date.now();
  const user = await api.post('/api/auth/sign-up/email', {
    data: {
      name: 'Security owner',
      email: 'posture-' + key + '@cloudpilot.test',
      password: 'LocalSimulated123!',
    },
  });
  expect(user.status()).toBe(200);
  const ws = await api.post('/api/workspaces', {
    data: { name: 'Security lab', slug: 'security-' + key },
  });
  expect(ws.status()).toBe(201);
  const root = '/api/workspaces/' + (await ws.json()).id;
  const account = await api.post(root + '/cloud-accounts', {
    data: {
      providerId: 'mock',
      displayName: 'Sandbox',
      credentials: { environment: 'sandbox', scenario: 'healthy', apiToken: 'local-fixture-' + key },
    },
  });
  expect(account.status()).toBe(201);
  await expect
    .poll(async () => (await (await api.get(root + '/resources')).json()).totalCount, { timeout: 25000 })
    .toBe(6);
  const click = (name: string) => page.getByRole('button', { name, exact: true }).first().click();
  const visible = (text: string) =>
    expect(page.getByText(text, { exact: true }).first()).toBeVisible({ timeout: 20000 });
  const capture = async (name: string) => {
    if (process.env.PHASE6_EVIDENCE)
      await page.screenshot({
        path: process.env.PHASE6_EVIDENCE + '/security-' + name + '.png',

        fullPage: true,
      });
  };
  // Inject only the disabled account presentation. All six mock workflows use the isolated application.
  await page.route('**/security/capabilities?*', async (route) => {
    const response = await route.fetch(),
      body = await response.json();
    body.items.push({
      id: 'cf-fixture',
      name: 'Test zone',
      provider: 'cloudflare',
      status: 'connected',
      supported: false,
      assessmentSupport: 'fixture_only',
      catalogVersion: 1,
    });
    await route.fulfill({ response, json: body });
  });
  await page.route('**/security/overview?accountId=cf-fixture', async (route) => {
    await route.fulfill({
      json: {
        latest: null,
        stale: false,
        notifications: [],
        supported: false,
        summary: { score: null, coverage: null },
      },
    });
  });
  await page.goto('/');
  await click('Security Overview');
  await expect(page.getByText(/No assessments yet/)).toBeVisible();
  await click('Run assessment');
  await visible('succeeded');
  await visible('Simulated · Mock Cloud');
  await expect(page.getByText(/mock catalog v1/)).toBeVisible();
  await capture('overview');
  const provider = page.getByRole('combobox', { name: 'Provider', exact: true });
  await provider.selectOption('cloudflare');
  await visible('Cloudflare · Fixture-tested only');
  await expect(page.getByText(/Cloudflare live assessments are disabled/)).toBeVisible();
  await visible('Unavailable');
  await expect(page.getByRole('button', { name: 'Run assessment' })).toHaveCount(0);
  await expect(page.getByText(/Simulated · Mock Cloud/)).toHaveCount(0);
  await capture('cloudflare-disabled');
  await provider.selectOption('mock');
  await visible('Simulated · Mock Cloud');
  await click('Mark read');
  await visible('Read');
  await click('View findings');
  await page.getByRole('combobox', { name: 'Severity' }).selectOption('critical');
  await click('Review finding');
  await visible('Advisory remediation');
  await click('Acknowledge');
  await expect(page.getByRole('article').getByText('acknowledged', { exact: true }).first()).toBeVisible();
  await capture('findings');
  await click('Security Assessment History');
  await visible('Assessment runs');
  await expect(page.getByText(/Simulated · mixed · manual/)).toBeVisible();
  await click('Compliance Controls');
  await visible('CloudPilot technical controls 1.0');
  await expect(page.getByText(/CP1-AGE/)).toBeVisible();
  await capture('controls');
  await click('Credential Security');
  await visible('Simulated identities and roles');
  await expect(page.getByText(/sandbox-operator/)).toBeVisible();
  await capture('credentials');
  await click('Security Policies');
  await page.getByLabel('Expiration warning (days)').fill('21');
  await click('Save policy');
  await visible('Workspace policy · v2');
  await page.getByLabel('Scheduled fixture').selectOption('denied');
  await page.getByLabel('Interval in hours').fill('24');
  await click('Save schedule');
  await expect(page.getByText(/Next run /)).toBeVisible();
  const scheduledAt = (await (await api.get(root + '/security/capabilities')).json()).items[0].nextAt;
  expect(scheduledAt).toBeTruthy();
  await capture('policy');
  await click('Security Overview');
  await expect(page.getByText(/Stale assessment/)).toBeVisible();
  await page.getByRole('combobox', { name: 'Assessment fixture' }).selectOption('compliant');
  const capabilities = async () => (await (await api.get(root + '/security/capabilities')).json()).items[0];
  const accountId = (await capabilities()).id;
  const readyForRun = async () => {
    await expect
      .poll(
        async () => {
          const response = await api.get(root + '/security/overview?accountId=' + accountId);
          return Date.now() - Date.parse((await response.json()).latest.createdAt);
        },
        { timeout: 12000 },
      )
      .toBeGreaterThan(5500);
  };
  await readyForRun();
  await click('Run assessment');
  await expect(page.getByText(/Simulated · compliant · Policy v2/)).toBeVisible({ timeout: 20000 });
  await visible('succeeded');
  await visible('100/100');
  await click('Security Findings');
  await page.getByRole('combobox', { name: 'Finding status' }).selectOption('resolved');
  await expect(page.getByRole('article').getByText('resolved', { exact: true }).first()).toBeVisible();
  expect(await (await api.get(root + '/security/findings')).text()).not.toMatch(
    /local-fixture-|secretRef|openbao:|credentialVersion/,
  );
  await click('Security Policies');
  await expect(page.getByLabel('Scheduled fixture')).toHaveValue('denied');
  expect((await capabilities()).nextAt).toBe(scheduledAt);
  await page.getByLabel('Interval in hours').fill('0');
  await click('Save schedule');
  await expect.poll(capabilities).toMatchObject({ scenario: 'denied', hours: 0, nextAt: null });
  await click('Security Overview');
  await page.getByRole('combobox', { name: 'Assessment fixture' }).selectOption('failure');
  await readyForRun();
  await click('Run assessment');
  await visible('collection failed');
  await visible('Unavailable');
  await click('Security Assessment History');
  const previous = page.getByRole('article').filter({ hasText: 'mixed · manual' });
  await previous.getByRole('button', { name: 'View controls' }).click();
  await expect(previous.getByText(/94% coverage · 32 of 34 applicable/)).toBeVisible();
  await expect(previous.getByText(/CP1-AGE/)).toBeVisible();
  await capture('history');
  await previous.getByRole('button', { name: 'Next' }).click();
  await expect(previous.getByText('Page 2')).toBeVisible();
  await expect(previous.getByText(/94% coverage · 32 of 34 applicable/)).toBeVisible();
  const failed = page.getByRole('article').filter({ hasText: 'failure · manual' });
  await failed.getByRole('button', { name: 'View controls' }).click();
  await expect(failed.getByText('No control results recorded for this run.')).toBeVisible();
  await expect(previous.getByText(/CP1-/).first()).toHaveCount(0);
  await page.setViewportSize({ width: 375, height: 812 });
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
    .toBe(true);
});
