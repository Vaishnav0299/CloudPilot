# CloudPilot setup

## Install and configure

Use Node.js 22 or newer, pnpm 10.0.0 from the root package manifest and Docker Compose. The local hardened scripts also require the Docker Compose plugin and OpenSSL in PATH or Git for Windows. Run commands in the repository root. Keep the existing pnpm lockfile.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
pnpm install --frozen-lockfile
if ($LASTEXITCODE) { throw 'Install failed' }
pnpm build
if ($LASTEXITCODE) { throw 'Build failed' }
```

Review `.env` locally. Keep secrets out of version control. The local template points PostgreSQL at `127.0.0.1:5433`, Redis at `127.0.0.1:6379` and the test OpenBao service at `127.0.0.1:8200`. Change the sample passwords and generate a random `BETTER_AUTH_SECRET` of at least 32 characters for any shared installation.

Choose one configuration below. The API and worker must use the same PostgreSQL database, Redis queue and OpenBao instance. Use a separate database and queue for test data. Changing vaults leaves previously saved credential references pointing at a different store.

## Mock Cloud development

```powershell
docker compose up -d --wait
if ($LASTEXITCODE) { throw 'Core services unavailable' }
```

A fresh disposable development stack uses seven migrations through `0006_assessment_provenance.sql`. The migration CLI ignores generic dotenv files. Set both URLs explicitly in the shell. These defaults are only for the new local example. Check the application configuration separately and stop on any mismatch. Back up existing databases and review the journal before upgrades. Read [migration safeguards](security/MIGRATION_SAFEGUARDS.md) and the [hosted incident](testing/PHASE_6_REPORT.md#hosted-migration-incident).

```powershell
$env:DATABASE_URL = 'postgresql://cloudpilot:cloudpilot_dev_password@127.0.0.1:5433/cloudpilot'
$env:DIRECT_DATABASE_URL = $env:DATABASE_URL
pnpm --filter @cloudpilot/db db:migrate --target=local
if ($LASTEXITCODE) { throw 'Migration failed' }
pnpm dev
```

[Open the console](http://127.0.0.1:5173). Registration creates a user. Create a workspace, then choose **Cloud Accounts → Connect cloud account → Mock Cloud**. Enter a name and a dummy token of at least eight characters, choose a scenario, review and connect. Never enter a real token in this mode. The test vault is ephemeral. Reconnect mock accounts after it loses its data.

## Cloudflare with hardened OpenBao

Use an isolated database and queue or your intended hardened installation. Start only the dependencies you need locally. For a new local database, run the migration step above once.

```powershell
docker compose up -d --wait postgres redis
if ($LASTEXITCODE) { throw 'Core services unavailable' }
```

For a **new** persistent store, follow the [bootstrap and key custody instructions](security/OPENBAO_HARDENING.md), then run the following command once.

```powershell
node infra/openbao/scripts/bootstrap.mjs
```

For an **existing** store, verify the original Raft volume, configuration and certificate mounts first. Start the existing service with its original project name. After a restart use `node infra/openbao/scripts/unseal.mjs`. Never initialize a replacement over missing data. The [recovery guide](security/OPENBAO_HARDENING.md) describes how to check a missing mount.

Start both services from one PowerShell session. This flag is a shell variable passed through Turbo. The API loads `infra/openbao/secrets/api.env` and the worker loads `infra/openbao/secrets/worker.env` before root defaults. Start with a clean shell so inherited `OPENBAO_*` settings cannot override the role files.

```powershell
$env:CLOUDPILOT_USE_APPROLE = 'true'
pnpm dev
```

For deployments, inject each service's own `OPENBAO_ADDR`, `OPENBAO_SECURITY_MODE=hardened`, absolute `OPENBAO_CACERT` path, `OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` directly into its process. Leave the flag unset in this configuration. Do not share runtime role files or supply an operator token to either service. To switch back to local mock mode, stop the development processes and unset the flag in the shell.

In another PowerShell session check the API.

```powershell
(Invoke-RestMethod http://127.0.0.1:3001/health).dependencies
```

Expect `postgres`, `redisQueue` and `secrets` to report `ok`. For Cloudflare also check `secretsMode=hardened`, `secretsTls=True` and the provider's readiness in **Cloud Accounts**. Follow the [account and token instructions](providers/CLOUDFLARE.md). The first sync starts automatically.

## Mock management

Use separate local PostgreSQL and Redis instances for the simulator. Run the following from the repository root after verifying that both database URLs point to the intended **disposable local database**. Ensure `.env` exists and dependencies are installed as described above.

```powershell
docker compose up -d --wait postgres redis
if ($LASTEXITCODE) { throw 'Core services unavailable' }
pnpm build
if ($LASTEXITCODE) { throw 'Build failed' }
$env:DATABASE_URL = 'postgresql://cloudpilot:cloudpilot_dev_password@127.0.0.1:5433/cloudpilot'
$env:DIRECT_DATABASE_URL = $env:DATABASE_URL
pnpm --filter @cloudpilot/db db:migrate --target=local
if ($LASTEXITCODE) { throw 'Migration failed' }
```

For a fresh isolated installation only, use `node infra/openbao/scripts/bootstrap.mjs` to create the three local roles. On an existing installation, follow [the role upgrade and mount guidance](security/OPENBAO_HARDENING.md). An older two-role configuration lacks management access. Do not bootstrap over missing storage.

In the first PowerShell session start the console, API and inventory worker.

```powershell
$env:CLOUDPILOT_USE_APPROLE = 'true'
pnpm dev
```

In a second clean PowerShell session run the dedicated operations worker.

```powershell
$env:CLOUDPILOT_USE_APPROLE = 'true'
pnpm operations
```

The second process uses `operations.env`. For an installed build with isolated process credentials, run `node apps/worker/dist/operations.js` with the operations role and the same database and Redis connection. The inventory process remains independent. Keep these secrets out of Vite configuration.

1. Sign in to a test workspace. Create a **Mock Cloud** sandbox account with a dummy inventory token and wait for a successful sync.
2. Under **Management access**, choose **Enable access**. The simulator issues a separate one-hour credential. It needs no real cloud permissions.
3. Open **Compute → Inspect → Stop server** on an active server. Preview and confirm the simulation. A single owner must have signed in within five minutes and must confirm again in **Approval requests**. For multiple members, use a different owner or admin.
4. Review the events in **Operations history**. Inspect the stopped instance to simulate a start. The interrupted scenario lets you test reconciliation. [Operations guide](RESOURCE_ACTIONS.md)

## FinOps simulator

Use a disposable test configuration. Inspect `DATABASE_URL` and `DIRECT_DATABASE_URL` privately before migrating. Both must point at the intended local test database. The migrator requires matching direct connections. Do not use a hosted configuration for browser tests.

```powershell
pnpm install --frozen-lockfile
if ($LASTEXITCODE) { throw 'Install failed' }
docker compose up -d --wait
if ($LASTEXITCODE) { throw 'Core services unavailable' }
pnpm build
if ($LASTEXITCODE) { throw 'Build failed' }
$env:DATABASE_URL = 'postgresql://cloudpilot:cloudpilot_dev_password@127.0.0.1:5433/cloudpilot'
$env:DIRECT_DATABASE_URL = $env:DATABASE_URL
pnpm --filter @cloudpilot/db db:migrate --target=local
if ($LASTEXITCODE) { throw 'Migration failed' }
pnpm dev
```

In a second terminal at the repository root run `pnpm billing`. Use the same PostgreSQL and Redis configuration. Billing uses no inventory or operation credentials. The dedicated operations worker and hardened roles are required only for the separate management flow.

1. Sign in as owner or admin. Optionally connect one or more Mock Cloud inventory accounts.
2. Open **FinOps → Billing Accounts**. Use a unique synthetic payer ID, select its source currency, choose a refresh interval of 12–24 hours and select any associated mock accounts. Each connection can belong to one payer.
3. Check the run history for success. Use **Sync now** to request another import. A queued run needs the separate billing worker. Stale and incomplete imports retain the last published charges.
4. Open **FinOps overview** and **Cost Explorer**. For another reporting currency supply dated rates under **Billing Accounts**. Open **Budgets** to record advisory thresholds and see shared in-app alerts.

See [billing permissions and capabilities](finops/PROVIDER_CAPABILITIES.md). For existing installations, review the [rollout and rollback notes](testing/PHASE_4_REPORT.md#rollback) before applying migrations.

## Monitoring

Use a **fresh disposable checkout or an approved installation**. Check both `DATABASE_URL` and `DIRECT_DATABASE_URL` privately. Use identical explicit migration URLs and check the application URL separately. Do not run a migrator against an unapproved hosted target. Read [migration readiness](testing/PHASE_4_1_READINESS.md) and confirm a protected backup before any upgrade. The script applies every pending migration, including 0002 and 0003 on older installations.

For a new local environment, use the example configuration with PostgreSQL on 5433, Redis on 6379 and development OpenBao for mock accounts. Leave existing local environments and keys intact. On the verified empty target, start the core stack, build and apply migrations. Confirm `0004_observability_foundation.sql` is included.

```powershell
docker compose up -d --wait
if ($LASTEXITCODE) { throw 'Core services unavailable' }
pnpm build
if ($LASTEXITCODE) { throw 'Build failed' }
$env:DATABASE_URL = 'postgresql://cloudpilot:cloudpilot_dev_password@127.0.0.1:5433/cloudpilot'
$env:DIRECT_DATABASE_URL = $env:DATABASE_URL
pnpm --filter @cloudpilot/db db:migrate --target=local
if ($LASTEXITCODE) { throw 'Migration failed' }
```

Set the following in the local root `.env` for the API and workers. Leave the origins empty unless a deployment operator has authorized specific endpoints.

```dotenv
MONITORING_ENABLED=true
MONITORING_RETENTION_DAYS=7
MONITORING_UPTIME_ORIGINS={}
PROMETHEUS_RETENTION=24h
```

1. Run `pnpm dev` and `pnpm monitoring` in separate shells. The API and monitoring worker must share the database and Redis instance. The flag enables service snapshots and the independent API watcher for worker failure and queue rules. Starting the worker explicitly enables collection.
2. As owner or admin, sync a Mock Cloud connection in **Cloud Accounts**. In **Resource Monitoring** select a compute instance, choose the normal scenario and start monitoring. Confirm a simulated sample in **Monitoring Overview** and view history in **Infrastructure Metrics**. Queued work needs the separate monitoring process.
3. In **Alert Rules** select High CPU, 90% and one consecutive check. Switch to high in **Monitoring Settings**. Verify a firing notice in **Alerts**. Return to normal for a recovery notice. Configuration changes trigger another run after the minimum five-second gap. **Collect now** is also available to operators.
4. Follow [approved uptime setup](monitoring/UPTIME.md) for endpoint checks. The [private Prometheus profile](monitoring/PROMETHEUS.md) is optional. To stop collection, pause targets, then stop the monitoring process. See [rollback](testing/PHASE_5_REPORT.md#rollback).

## Security assessments

The [hosted migration incident](testing/PHASE_6_REPORT.md#hosted-migration-incident) changed the hosted database through migration 0004. Stop and review that record before any deployment. The commands below are **only for a separate fresh local checkout with disposable core services**, a local example configuration and no existing data. Verify the PostgreSQL instance on 5433 and Redis on 6379 are the intended development services. Never point the browser suite at your regular console.

```powershell
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath .env) { throw 'Use a fresh local checkout and verify the local service ports first' }
Copy-Item -LiteralPath .env.example -Destination .env
pnpm install --frozen-lockfile
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
docker compose up -d --wait
if ($LASTEXITCODE -ne 0) { throw 'Core services unavailable' }
$env:DATABASE_URL = 'postgresql://cloudpilot:cloudpilot_dev_password@127.0.0.1:5433/cloudpilot'
$env:DIRECT_DATABASE_URL = $env:DATABASE_URL
pnpm build
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
pnpm --filter @cloudpilot/db db:migrate --target=local
if ($LASTEXITCODE -ne 0) { throw 'Migration failed' }
pnpm dev
```

Use the [migration checks](security/MIGRATION_SAFEGUARDS.md) for all targets. Hosted deployment requires a separate approved operator procedure. The previous migration incident is still open. Keep migrations 0005 and 0006 off that installation.

Start the security worker in a separate shell at the checkout root. For the local defaults above use these values.

```powershell
$env:SECURITY_DATABASE_URL = 'postgresql://cloudpilot:cloudpilot_dev_password@127.0.0.1:5433/cloudpilot'
$env:REDIS_HOST = '127.0.0.1'
$env:REDIS_PORT = '6379'
pnpm security
```

The development API and inventory worker read the local `.env` under Turbo. Confirm its database and cache settings match the security worker. The security worker accepts `SECURITY_DATABASE_URL` or an explicitly inherited `DATABASE_URL`. It skips dotenv and rejects inherited OpenBao credentials. Supply a restricted role and a clean process environment outside disposable development. No new service container or monitoring profile is required.

1. Sign in, create a workspace and connect Mock Cloud with a synthetic token. Wait for a successful, complete inventory sync with six resources. A failed or partial sync must be corrected and retried before assessment.
2. Under **Security Overview** choose the mixed fixture and select **Run assessment**. Check the simulation label, timestamps, coverage and notifications.
3. Open **Security Findings**, filter by severity and expand a finding. Acknowledge it, request a time-limited exception or review remediation. A different owner or admin must decide any exception.
4. In **Security Policies**, set **Scheduled fixture** and an interval of 1–168 hours. Manual runs keep the saved fixture and next scheduled time. Zero disables scheduling. Run a new assessment after changing policy. Allow five seconds between new requests. The compliant fixture can demonstrate resolution. Returning to mixed demonstrates recurrence.
5. In **Security Assessment History** choose **View controls** on a finished run. Compare its coverage with a later assessment. A failed collection can have no recorded evidence. If the overview is stale, verify inventory and policy, complete a successful sync and reassess.
6. **Credential Security** shows metadata only. **Compliance Controls** reports technical evidence for a custom framework. See [scope](security/PROVIDER_CAPABILITIES.md) and [rollback](testing/PHASE_6_REPORT.md#rollback).

Select a provider and account to see the assessment source. Cloudflare shows a disabled, fixture-only notice. The API cannot schedule or start those assessments. No additional token is needed. To test the five zone rules after building, run `pnpm --filter @cloudpilot/providers-cloudflare test`. See [Cloudflare scope](security/CLOUDFLARE_ASSESSMENTS.md).

For optional offline analysis, put an authorized vulnerability-only Trivy JSON report from this checkout, its dependencies or an approved image at `build/security/trivy.json` and run `pnpm security:report` after build. The file must be local, no larger than 2 MiB. The helper prints validated advisory fields. It never launches a scanner or modifies dependencies.

## Operation and troubleshooting

- Open [the Vite console](http://127.0.0.1:5173) and stay on one host while signing in. In development, the API accepts `localhost` and `127.0.0.1` on the same configured loopback port. For an invalid origin, check `WEB_ORIGIN`, `BETTER_AUTH_URL` and `VITE_API_URL`, then restart the services.
- If the worker cannot query `cloud_accounts`, check database reachability, schema access and the migration journal in the target database. A query error alone does not prove a missing table. Avoid schema resets.
- Set `SYNC_INTERVAL_MINUTES` in the root `.env` for periodic discovery. The default is 15 minutes. Set it to 0 to disable periodic discovery while retaining queue recovery. `WORKER_CONCURRENCY` defaults to 4. `SYNC_STALE_AFTER_MINUTES` controls API warnings and defaults to 15.
- **Sync Runs** shows account history. Check the affected service's permissions under **Cloud Accounts** for a partial result. Reconnect after token expiry and use **Sync** for a manual refresh.

## Release verification

Use a clean test shell with no inherited application, hosted database, PostgreSQL, vault, Cloudflare, queue or dotenv overrides. Read the [release gates](PHASE_6_2_CHECKLIST.md) and [acceptance plan](security/RELEASE_ACCEPTANCE.md). Run the following only with authorization for new disposable test databases. The embedded tests execute the repository SQL in isolated PGlite databases. Their outcome provides no hosted upgrade or recovery evidence.

```powershell
$ErrorActionPreference = 'Stop'
pnpm install --frozen-lockfile
if ($LASTEXITCODE) { throw 'Frozen install failed' }
pnpm exec turbo run lint check-types build test --concurrency=1 --force --output-logs=errors-only
if ($LASTEXITCODE) { throw 'Release tests failed' }
```

Migration files use LF endings to keep Drizzle digests stable across Windows and CI. Investigate any journal mismatch with the database owner. Never rewrite applied SQL or journal entries to suppress a failure.

## Tests

```powershell
pnpm exec turbo run lint check-types build test --concurrency=1 --force
pnpm --filter @cloudpilot/web exec playwright install chromium
```

The API and worker suites each start embedded PostgreSQL databases. Their pnpm scripts cap Vitest at two workers. Run one Turbo task at a time on a 12 GB machine, then run the browser tests separately.

All browser tests require a disposable stack. Only run migrations against newly created and verified test services for this review. Use the [CI service configuration](../.github/workflows/ci.yml) as a reference.

1. In the dedicated test shell set `$env:CLOUDPILOT_E2E_ID = [guid]::NewGuid().ToString()` before startup. Never set this on the regular development API. Label the disposable PostgreSQL container with the same marker.
2. Verify database, cache, vault, project and ports. Set both matching loopback URLs for `cloudpilot_test`, the full container ID and project as described in [migration safeguards](security/MIGRATION_SAFEGUARDS.md). Run `pnpm --filter @cloudpilot/db db:migrate --target=test`. Stop on a nonzero exit.
3. Pass the same marker to the disposable API and Playwright. Set `PLAYWRIGHT_BASE_URL` to the test console if its port differs from 5173. Use an absolute `CLOUDPILOT_SCREENSHOT_DIR` for console evidence. The preflight verifies the marker through the web proxy before creating users, workspaces, synthetic credentials or inventory. Tests use Mock Cloud and intercepted Cloudflare responses.

```powershell
pnpm --filter @cloudpilot/web test:e2e
```

To include the management flow, set `$env:TEST_MANAGEMENT = 'true'` in the test shell only when all three roles and both workers are running against disposable services. Use `PHASE3_EVIDENCE` for an optional absolute screenshot path. Run `pnpm --filter @cloudpilot/web test:e2e --workers=1`.

For FinOps tests use the same marker, start `pnpm billing` and set `$env:TEST_FINOPS = 'true'`. Optionally set `PHASE4_EVIDENCE` to an absolute screenshot directory.

For the monitoring test set `$env:TEST_MONITORING = 'true'` on the disposable API, monitoring worker and Playwright, with the same test identifier. Start `pnpm monitoring` and use `pnpm --filter @cloudpilot/web test:e2e --workers=1`. The flag selects a reserved simulated HTTP origin. Optionally set `PHASE5_EVIDENCE` to an absolute screenshot directory. Remove test-only variables when leaving the disposable shell.

To include security, start `pnpm security` on the same disposable PostgreSQL and Redis, and set `$env:TEST_SECURITY = 'true'` in the guarded Playwright shell. Optionally set `PHASE6_EVIDENCE` to an absolute directory. Existing test flags and the matching `CLOUDPILOT_E2E_ID` are still required for the full suite.

To include IaC, start `pnpm iac` with a state keyring (see below) on the same disposable PostgreSQL and Redis, and set `$env:TEST_IAC = 'true'` in the Playwright shell.

### IaC state keyring

The IaC worker refuses every plan until `IAC_STATE_KEYRING_FILE` points to a keyring file. Keep the file out of the repository and readable only by the worker. Losing a key makes the state encrypted with it unreadable.

```json
{ "active": "k1", "keys": { "k1": "<base64 of 32 random bytes>" } }
```

- **Rotate:** add the new key, make it `active`, keep the old key, and restart the worker. It re-encrypts up to 25 versions every 30 seconds. Backups can need the old key for longer than the database does, so remove it only when `pnpm --filter @cloudpilot/worker iac:key-usage` says it may be removed.
- **Import existing state:** `pnpm --filter @cloudpilot/worker iac:import-state --workspace <id> --account <id> --stack <id> --file -` reads state JSON from standard input. Do this before the first plan of a stack that already has infrastructure, or its resources are shown as new.

### IaC source code

Plans run a source version that was uploaded for the stack. Each upload becomes a new, unchangeable version, and a plan is tied to one version when it is requested (the newest, unless it names a `sourceId`).

Send a `.tar.gz` to `POST /api/workspaces/<id>/iac/stacks/<id>/sources`, with its SHA-256 digest in the `X-Content-SHA256` header. The stack's working directory must contain the code and `.terraform.lock.hcl`. Links, state files, `.git` and `.terraform` are refused. Limits are 5 MB packed, 20 MB unpacked and 1000 files.

### Temporary cloud access for plans

A plan gets a cloud session that lasts at most 15 minutes. The worker signs a token with a key that stays in OpenBao, and the cloud exchanges it. No long-lived cloud secret is stored. The worker does not use this yet, because the real runner is not connected.

1. In OpenBao, enable `transit` and create the key `cloudpilot-iac-identity` with type `rsa-2048`. Give the worker the policy in [iac-plan-policy.hcl](../infra/openbao/policies/iac-plan-policy.hcl).
2. Run `pnpm --filter @cloudpilot/worker iac:identity-documents` with `IAC_IDENTITY_ISSUER` set to an HTTPS address you control. Serve the two documents it prints at the paths shown. Repeat this directly after each key rotation: the new key is used at once, and clouds refuse its tokens until the document is updated.
3. In the cloud account, trust that issuer for exactly this subject: `workspace:<id>:account:<id>:stack:<id>:phase:plan`. Give the role read access only to what the stack needs. On Azure the assigned role is the only limit, so it must be `Reader` or narrower.
4. Save the role with `PUT /api/workspaces/<id>/iac/accounts/<id>/identity`. It holds names only.

Cloudflare and DigitalOcean offer only long-lived tokens here, so their plans are refused.

### Retiring IaC state

Disconnecting an account deletes its credentials but keeps its saved state. Reconnecting makes the state usable again. State is deleted only by a purge:

1. Disconnect the account.
2. An owner, or an admin that an owner named in `purgeAdmins`, sends `POST .../iac/stacks/<id>/state/purge` with a reason and the confirmation `<account name>/<stack name>`.
3. A second authorized person approves it with `POST .../iac/retirements/<id>/decision`.
4. The worker deletes the state after the retention period.

Owners set the periods and a legal hold with `PUT .../iac/retention`. The defaults are 30 days before deletion and 35 days for backups. Set `backupRetentionDays` to at least the real lifetime of your database backups and replicas: CloudPilot does not delete those, and uses the value to decide how long keys are needed.

### Database tests on PostgreSQL 17

Set `CLOUDPILOT_TEST_PG_URL` to a disposable server on `127.0.0.1`. The `db`, `worker` and `api` tests then use it instead of the embedded database, and the migration chain tests run. Each test file creates and drops its own database.

The [CI workflow](../.github/workflows/ci.yml) shows the test services and commands for a clean runner. The OpenBao verification script restarts the hardened service. Run it only in an isolated environment or an authorized maintenance window.
