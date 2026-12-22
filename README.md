# CloudPilot

CloudPilot is a self-hosted console for cloud inventory, simulated resource management, mock billing, monitoring and simulated security reviews. Each workspace owns its cloud accounts. A background worker discovers resources through each connection. Mock Cloud runs locally. Cloudflare requires hardened OpenBao.

See the [Phase 6.2 checklist](docs/PHASE_6_2_CHECKLIST.md), [verification results](docs/testing/PHASE_6_2_REPORT.md) and [operator acceptance plan](docs/security/RELEASE_ACCEPTANCE.md) before considering a release. Local checks, reviewed PR checks and production approval are separate decisions. The five Cloudflare zone checks run only in transport fixtures. Cloudflare inventory remains read-only and live acceptance is pending.

## Start a fresh local workspace

Use Node.js 22 or later, pnpm 10.0.0 and Docker Compose. Keep an existing `.env` intact. Use the following commands only with clean, disposable local services. For the existing hosted installation, [review the migration incident](docs/testing/PHASE_6_REPORT.md#hosted-migration-incident) before any deployment. The [setup guide](docs/SETUP.md) covers both local modes.

```powershell
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath .env) { throw 'Use the setup guide for an existing checkout' }
Copy-Item -LiteralPath .env.example -Destination .env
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

Open [the console](http://127.0.0.1:5173), register and create a workspace. Under **Cloud Accounts → Connect cloud account**, choose **Mock Cloud**, enter a display name and a made-up test token, then review and connect. Watch **Sync Runs** and open **Resource Inventory**. The healthy simulator produces six resources. New cloud resources appear after a sync. CloudPilot has no infrastructure creation or deletion controls.

To use a real account, follow the [OpenBao guide](docs/security/OPENBAO_HARDENING.md) and [Cloudflare guide](docs/providers/CLOUDFLARE.md). Use a scoped read-only token for the account you select.

## Try the management workflow

This milestone enables **Mock Cloud simulations only**. Cloudflare stays read-only. Production protection is on by default. Provisioning and destructive operations are blocked.

On a disposable installation with migration `0002` and the three hardened OpenBao roles, run `pnpm dev` and `pnpm operations` in separate shells with `CLOUDPILOT_USE_APPROLE=true`. See [setup](docs/SETUP.md#mock-management) for exact commands. Use **Management access** to issue an expiring mock grant, then **Compute → Inspect** to preview an action. Follow pending decisions in **Approval requests** and verified outcomes in **Operations history**.

## Try FinOps

Use a migrated local test database, Redis and the normal console. In another terminal run `pnpm billing`. Under **FinOps → Billing Accounts**, add a unique mock payer, choose USD or INR and optionally link several Mock Cloud connections. After synchronization, review **FinOps overview**, **Cost Explorer**, **Usage and Credits** and **Budgets**. All amounts come from synchronized simulation data. No provider token is needed.

See [local setup](docs/SETUP.md#finops-simulator), [billing calculations](docs/finops/BILLING_MODEL.md) and [Phase 4 test evidence and rollback](docs/testing/PHASE_4_REPORT.md).

## Try monitoring

On a local installation migrated through `0004`, set `MONITORING_ENABLED=true` before starting `pnpm dev`. In another terminal run `pnpm monitoring`. Sync a Mock Cloud account, open **Resource Monitoring**, choose a compute instance and select **Start monitoring**. Use **Alert Rules** to add a high CPU rule. Change the simulated scenario in **Monitoring Settings**, then follow firing and recovery in **Alerts**.

The seven monitoring views use workspace data stored in PostgreSQL. The optional [private Prometheus profile](docs/monitoring/PROMETHEUS.md) collects only installation metrics. HTTP checks require operator-approved origins. See [setup](docs/SETUP.md#monitoring), [capabilities](docs/monitoring/PROVIDER_CAPABILITIES.md) and [test results and rollback](docs/testing/PHASE_5_REPORT.md). Existing installations should review [migration readiness](docs/testing/PHASE_4_1_READINESS.md) first.

## Try Security and Compliance

Use [the security setup guide](docs/SETUP.md#security-assessments) on a local database migrated through `0006`. Start the console, inventory process and `pnpm security`. Connect and sync Mock Cloud. In **Security Overview**, select a connected account and run the mixed fixture. Open **Security Findings** to review evidence and **Compliance Controls** to inspect coverage. A successful assessment can still have failed checks. In **Security Assessment History**, choose **View controls** to inspect a prior run. Changing inventory or rule versions requires reassessment before the overview can display a current score.

Only the simulator is enabled. The security worker has no OpenBao role, external provider client or execution permission. The optional `pnpm security:report` command normalizes a local dependency report. Read the [incident and verification report](docs/testing/PHASE_6_REPORT.md) before planning any deployment.

## Development

The pnpm workspace uses Turborepo and ESLint 10. React, Vite, Tailwind CSS v4, shadcn/ui and TanStack Query power the console. Hono, Better Auth, Zod and Drizzle run on Node.js. The worker uses BullMQ and Redis. PostgreSQL stores inventory, and OpenBao KV v2 holds credentials.

```powershell
pnpm lint
pnpm check-types
pnpm build
pnpm test
```

Playwright writes test workspaces and accounts. Use an isolated running stack as described in [Setup](docs/SETUP.md).

## Documentation

- [Management, policies and recovery](docs/RESOURCE_ACTIONS.md)
- [Phase 3 checklist](docs/PHASE_3_CHECKLIST.md)
- [Phase 3 results, screenshots and rollback](docs/testing/PHASE_3_REPORT.md)

- [Architecture and data flow](docs/ARCHITECTURE.md)
- [Phase 2 checklist and provider matrix](docs/IMPLEMENTATION_PLAN.md)
- [Console design](docs/DESIGN.md)
- [Setup and troubleshooting](docs/SETUP.md)
- [OpenBao hardening, backup and recovery](docs/security/OPENBAO_HARDENING.md)
- [Cloudflare permissions, endpoints and operations](docs/providers/CLOUDFLARE.md)
- [Milestone results and screenshots](docs/testing/PHASE_2_REPORT.md)
