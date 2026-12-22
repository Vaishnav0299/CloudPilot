# CloudPilot Architecture

CloudPilot is a self-hosted, multi-tenant cloud infrastructure control plane structured as a modular monolith paired with independent background workers.

## System Topology

```mermaid
flowchart LR
  Web["apps/web (React + Vite + TanStack Query)"] -->|HTTP / Cookies| Api["apps/api (Hono + Better Auth + Zod)"]
  Api -->|Drizzle ORM| Pg[("PostgreSQL 17")]
  Api -->|TLS KV v2 + AppRole| Bao[("OpenBao (Raft + TLS)")]
  Api -->|Enqueue job IDs only| Redis[("Redis 7 + BullMQ")]
  Worker["apps/worker (BullMQ Worker + Scheduler)"] -->|Consume job| Redis
  Worker -->|Read secretRef / scoped reconcile| Pg
  Worker -->|Read-only AppRole token| Bao
  Api -->|Atomic request and outbox| Pg
  Ops["Dedicated operation worker"] -->|Read outbox and commit events| Pg
  Ops -->|resource-operations queue| Redis
  Ops -->|Management AppRole| Bao
  Ops -->|Simulated actions only| MockAdapter
  Worker -->|CloudProviderAdapter| MockAdapter["packages/providers-mock"]
  Security["Security assessment worker"] -->|Scoped runs and findings| Pg
  Security -->|Identifier-only assessment queue| Redis
  Security -->|Configuration fixtures| MockAdapter
  Monitor["Monitoring worker"] -->|ID-only deliveries| Redis
  Monitor -->|Claims, samples and alerts| Pg
  Monitor -->|Simulated readings| MockAdapter
  Monitor -->|Restricted HEAD| Origin["Approved origin"]
  Prom["Optional private Prometheus"] -->|Static scrape| Bridge["Aggregate service snapshots"]
  Worker -->|CloudProviderAdapter| CfAdapter["packages/providers-cloudflare (Read-Only API v4)"]
```

## Workspace Monorepo Layout

- `apps/web`: React 19, Vite, Tailwind CSS v4, shadcn/ui primitives, TanStack Query, and Better Auth React client.
- `apps/api`: Hono HTTP API running on Node.js (`@hono/node-server`), Better Auth authentication and workspace membership management, RBAC enforcement, hardened secret posture checks, audit logging, and BullMQ job enqueueing.
- `apps/worker`: Standalone BullMQ worker process executing synchronization jobs and configurable periodic scans outside HTTP request lifetimes.
- `packages/shared`: Cross-cutting Zod validation schemas, RBAC policy matrix, structured error definitions, strict queue job payload schema, pagination cursors, and recursive secret/string/header redaction utilities.
- `packages/db`: PostgreSQL schema, Drizzle ORM client, Better Auth tables, workspace/account/resource/sync/audit/idempotency tables, and additive SQL migrations (`0000_broken_jack_power.sql`, `0001_lovely_makkari.sql`).
- `packages/secrets`: `SecretStore` contract, `OpenBaoSecretStore` (KV v2 API with TLS CA verification, AppRole authentication, and runtime root-token prohibition), env config loader, opaque `SecretRef` URI parsing, and test-only `InMemorySecretStore`.
- `packages/provider-core`: Provider adapter contract (`CloudProviderAdapter`), `ProviderRegistry`, capability descriptors, scoped discovery types, normalized inventory model, rate-limited retry with backoff & jitter, and scope-aware reconciliation engine.
- `packages/providers-mock`: Deterministic read-only mock provider adapter for simulation and regression tests.
- `packages/providers-cloudflare`: Read-only Cloudflare API v4 adapter supporting user-owned and account-owned scoped tokens, per-service capability probing, offset & cursor pagination, per-account concurrency limits, `Retry-After` backoff, allowlisted metadata normalization, and secret redaction.

## Account and resource structure

```text
Workspace
├─ Members and roles
├─ Cloud account (provider + external account ID)
│  ├─ OpenBao reference and credential version
│  ├─ Capabilities and service access results
│  ├─ Sync runs and their service results
│  └─ Resources (external ID, category, region, status, tags and metadata)
│     └─ Optional parent reference, e.g. DNS record → zone
└─ Audit history
```

A workspace can have multiple accounts from one provider. The unique index on `(workspace_id, provider_id, external_account_id)` prevents duplicate connections. The resource index on `(cloud_account_id, external_id)` makes rediscovery idempotent. A Cloudflare ID includes the upstream account and service, such as `cf:<account>:dns:<zone>:<record>`. Credential rotation leaves those identifiers intact.

Cloudflare metadata belongs to the account. The nine inventory scopes cover zones, DNS records, Workers, Pages, R2, D1, KV, tunnels and queues. The [service matrix](providers/CLOUDFLARE.md) lists the read permissions, endpoints and supported metadata. Only Mock Cloud and Cloudflare have registered adapters.

Each resource carries workspace, account, provider and internal IDs, service type, normalized kind and status, name, region or scope, tags, sanitized metadata, first/last seen dates and optional deletion date. The API derives read-only capabilities, provider status where available, supported console links and the last successful observation from the row. A failed scope leaves its previous timestamp intact. Unknown health remains `unknown`. The UI gets grouped counts over all visible rows from `GET /api/workspaces/:workspaceId/inventory-summary`.

## Authorization and credentials

Better Auth sessions identify users. The Hono middleware checks membership and permissions in the requested workspace. Owners and admins manage accounts, members and audits. Operators can also validate accounts, start syncs and inspect inventory. Viewers can read accounts, resources and runs. All resource joins match account, workspace and provider.

The connection form holds the token locally during submission. The API validates provider-specific input and account identity, checks secure storage readiness and saves credentials under `secret/data/workspaces/<workspaceId>/accounts/<accountId>`. PostgreSQL holds an opaque reference. The API and worker check that the reference belongs to the selected account. Hardened runtimes require TLS and their assigned policy. The API manages credentials and the worker has read access. [OpenBao operations](security/OPENBAO_HARDENING.md) covers deployment and failure modes.

Cloudflare accepts only scoped bearer-token input. Requests use GET, a fixed HTTPS API origin and disabled redirects. Account IDs and upstream parent identifiers are checked. Response validation and per-resource allowlists discard raw payloads, including DNS values. The API hides legacy previews on reads. The provider's read-only capability describes the adapter's operations. Token grants still require operator review.

## Sync lifecycle

1. Connect, reconnect, manual sync and scheduled discovery create durable runs. BullMQ uses the run ID as job ID. A strict payload carries run, workspace, account, correlation and trigger identifiers plus the credential version.
2. A worker locks the account and verifies run ownership and credential version. Concurrent claims and older jobs cannot replace a newer successful result. The worker releases the lock during provider calls and checks its claim, start time and credential version again when committing.
3. The Cloudflare client paces requests per client, enforces request timeouts through body reads and retries transient failures with exponential backoff, jitter and bounded Retry-After delays. The page collector rejects inconsistent pagination, duplicate IDs, repeated cursors and safety-limit exhaustion.
4. Each completed service can create, update or mark absent resources as deleted upstream. DNS requires a complete zone list and successful record discovery across visible zones. Denied, unsupported and incomplete scopes retain prior inventory. Partial results use `PARTIAL_SYNC` and record per-service outcomes. Permission probes preserve earlier inventory counts and timestamps.
5. Rotation verifies the same account, increments its credential version and supersedes pending and running jobs. Explicit disconnect purges the local credential and connection records. Upstream resources remain untouched. The operator revokes the old token with the provider.
6. The scheduler checks every minute for unpublished runs and interrupted jobs. It republishes missing queued work using the original ID and releases stranded claims when the queue reports a missing or terminal job. A configured interval of zero disables periodic discovery only. Shutdown drains the scheduler and worker before closing connections.

PostgreSQL and OpenBao have separate commit boundaries. After a process interruption during rotation or disconnect, check the vault reference and account status, then validate or reconnect the same account before resuming syncs.

## Resource management

The [management foundation](RESOURCE_ACTIONS.md) adds optional action definitions to provider-core. Only the simulator registers them. Shared schemas describe requests, previews, approval decisions, operation views and strict queue messages. The API and independent operation process calculate the same preview against current database state.

The discovery worker reads inventory credentials. The operation worker has a different policy and reads only management credentials. The API can issue or purge a management credential without reading it back. Tokens never travel with the operation. Database rows hold references, identity bindings and versions.

Migration `0002_operation_foundation` adds 11 tables. Composite foreign keys bind account, resource and operation references to their workspace. Workspace transactions serialize management decisions with policy and grant changes. Resource locks also enforce one outstanding operation per account. The worker releases locks after definitive outcomes and retains them for unknown outcomes. Discovery retains previously verified simulator state across scans.

## Billing and cost analysis

The [FinOps service](finops/ARCHITECTURE.md) has its own payer identity, queue and background process. Discovery mappings are optional. Daily revision pointers restrict reads to verified imports. A failed page leaves existing published totals intact. The billing worker never invokes infrastructure operations. The [cost model](finops/BILLING_MODEL.md) defines currency and missing-data behavior.

## Local boundaries

Docker publishes PostgreSQL 5433, Redis 6379, test OpenBao 8200 and TLS OpenBao 8202 on loopback only. The Vite console on port 5173 proxies API calls and health checks to port 3001. The [setup guide](SETUP.md) covers the local origin alias and isolated test services.

## Monitoring boundary

The [monitoring worker](monitoring/ARCHITECTURE.md) runs separately from inventory, billing and operations. It needs PostgreSQL and Redis. The API authorizes workspace reads, refreshes and administration separately and watches for overdue work. PostgreSQL stores a bounded history and alert transitions. In-app delivery shares the existing notification channel and audit log. The optional Docker profile scrapes fixed process totals from a private, read-only bridge. No tenant data passes through Prometheus. See [network restrictions](monitoring/UPTIME.md) and the [deployment guide](monitoring/PROMETHEUS.md).

## Security and compliance

[Phase 6 architecture](security/ARCHITECTURE.md) adds an independent assessment worker registered only for Mock Cloud at runtime and workspace routes under `/security`. It reads inventory identifiers and credential revisions. Security evaluation uses versioned metadata contracts. The worker has no provider connection, OpenBao role or operation execution path. Findings carry normalized evidence and an advisory recommendation. The existing management router owns all operation previews and approval requirements. See the [rule catalog](security/RULE_ENGINE.md) and [incident record](testing/PHASE_6_REPORT.md#hosted-migration-incident).

The API and worker use the same inventory query. The worker requires a successful, complete sync and checks it again before committing findings. The overview compares each expected resource, kind, rule and version with the latest results before publishing a score. History retains separately scoped evidence and coverage for previous runs. Manual requests preserve the configured schedule and fixture.

The [assessment contract](security/ASSESSMENT_PROVENANCE.md) pins provider, mode, catalog and credential revision on the run. Migration 0006 adds one nullable column. The [Cloudflare adapter](security/CLOUDFLARE_ASSESSMENTS.md) accepts synthetic transport only in Vitest. The console distinguishes fixture coverage from real account posture. [Migration preflight](security/MIGRATION_SAFEGUARDS.md) checks the exact service, PostgreSQL identity and journal in a read-only session before enabling writes.
