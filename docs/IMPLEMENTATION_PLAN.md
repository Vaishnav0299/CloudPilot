# Phase 2 implementation checklist

Phase 1 supplies the authenticated workspace console, Drizzle schema, isolated roles, BullMQ worker and Mock Cloud. The initial audit found two applied migrations, TLS and AppRole scripts, and five Cloudflare inventory services. The worker could accept mismatched run IDs and the pagination loops could silently report success after a safety limit.

## 2.0 • Workspace verification

- [x] Retain the pinned pnpm workspace, existing lockfile, Node runtime and Vitest.
- [x] Run lint, type checks, builds and regression tests for all nine workspaces before expanding discovery.

## 2.1 • Platform safeguards

- [x] Check workspace and account permissions, credential storage, secret references, revocation and worker readiness.
- [x] Verify separate OpenBao roles, TLS, sealed state, restart persistence and snapshots using isolated Raft storage.
- [x] Cover duplicate deliveries, recovery, failed scopes, rotation and stale writes while preserving existing data.
- [x] Verify credential isolation in logs, responses, metadata and queue jobs. Document setup and recovery.

## 2.2 • Cloudflare

- [x] Check v4 routes, token scope, fields and pagination against official documentation. Exercise the original services first.
- [x] Add D1, KV namespaces, tunnels and queues. Verify identity, statuses, allowlists and safe reconciliation.
- [x] Complete the connection flow, account overview, inventory filters, sorting, inspection and workspace navigation.
- [x] Run Vitest and Playwright, record evidence and submit the milestone for review before starting 2.3.

The [verification report](testing/PHASE_2_REPORT.md) separates local integration tests, Cloudflare fixture coverage and pending live checks. The next step is milestone review. Supabase is disabled.

## Provider capability matrix

The table covers inventory. For other features see [security](security/PROVIDER_CAPABILITIES.md), [billing](finops/PROVIDER_CAPABILITIES.md) and [monitoring](monitoring/PROVIDER_CAPABILITIES.md). All real provider security adapters remain incomplete.

| Milestone | Provider     | Access and inventory                                                                                            | Availability              |
| --------- | ------------ | --------------------------------------------------------------------------------------------------------------- | ------------------------- |
| 1         | Mock Cloud   | Simulator, compute, database, storage, networking, DNS                                                          | Test only                 |
| 2.2       | Cloudflare   | Scoped user or account token, account metadata, zones, DNS, Workers, Pages, R2, D1, KV, tunnels and queues      | Requires hardened OpenBao |
| 2.3       | Supabase     | Management API PAT or OAuth, organizations, projects, regions, database and Edge Function metadata              | Planned                   |
| 2.4       | AWS          | STS assumed roles, regions, EC2, EBS, S3, RDS, VPCs, subnets, security groups, EIPs and Lambda                  | Planned                   |
| 2.5       | DigitalOcean | Scoped tokens, Droplets, volumes, databases, VPCs, firewalls, load balancers, domains, Kubernetes and apps      | Planned                   |
| 2.6       | Vercel       | Account and team tokens, teams, projects, deployments, domains, frameworks and regions                          | Planned                   |
| 2.7       | Azure        | Federated identity and ARM, subscriptions, resource groups, VMs, disks, storage, networking, databases and apps | Planned                   |
| 2.8       | Google Cloud | Workload identity, projects, zones, compute, disks, buckets, SQL, VPCs, Cloud Run and GKE                       | Planned                   |
| 2.9       | Oracle Cloud | Tenancy, compartments, compute, volumes, networks, subnets and databases                                        | Planned                   |
| 2.9       | Hetzner      | Project tokens, servers, volumes, networks, firewalls, floating IPs and load balancers                          | Planned                   |

Each subsequent adapter needs its own package, documented permissions, transport fixtures, identity and pagination tests, safe reconciliation tests and console verification before registration. Live cloud checks require separate authorization.

## Phase 3 management foundation

See the [audit and implementation checklist](PHASE_3_CHECKLIST.md), [provider action matrix](RESOURCE_ACTIONS.md#capability-matrix) and [verification evidence](testing/PHASE_3_REPORT.md). The mock workflow runs independently of incomplete inventory adapters. Management credentials are optional and gated on secure storage.

1. Review the tested foundation, including approvals, failure recovery, tenant boundaries and mock credential isolation.
2. Evaluate Cloudflare DNS management separately after inventory acceptance. Verify current API contracts, zone-specific credentials, conflict detection and record read-back. Keep DNS deletion disabled.
3. Complete provider-specific inventory and security acceptance before introducing AWS EC2 or DigitalOcean Droplet actions. Provisioning, destructive actions and live tests require independent approval.
4. Defer other management areas until their adapters and protections have been reviewed. The remaining Phase 2 inventory milestones remain open.

## Phase 4 billing foundation

The [implementation checklist](PHASE_4_CHECKLIST.md) and [verification report](testing/PHASE_4_REPORT.md) cover the first FinOps milestone. Only the local simulator is enabled. Review the [capability matrix](finops/PROVIDER_CAPABILITIES.md) before each subsequent adapter. AWS billing comes first, then DigitalOcean and Cloudflare. Paid access, live tests, delivery integrations and exports require separate authorization and acceptance. Infrastructure permissions remain independent.

## Unfinished work at the Phase 5 boundary

- **Phase 2** — Live Cloudflare inventory acceptance and integrations for Supabase, AWS, DigitalOcean, Azure, Google Cloud, Vercel, Oracle Cloud and Hetzner remain open.
- **Phase 3** — Real Cloudflare DNS, AWS and DigitalOcean compute, storage and database management, networking and provisioning remain disabled.
- **Phase 4** — AWS, DigitalOcean, Cloudflare and subsequent real billing adapters, dedicated billing credential policies, forecasting, anomaly detection, optimization, allocation, invoice imports, financial exports and outbound notifications remain open. Before any real adapter, require an explicit provider assertion for confirmed zero-charge periods. A missing partition cannot stand for zero. The existing mock source still requires full daily coverage.
- **Later observability** — Defer Loki, Tempo, Mimir, full OpenTelemetry pipelines, Kubernetes and large-scale retention. No live provider testing or automatic infrastructure response is enabled.

[Stabilization and migration readiness](testing/PHASE_4_1_READINESS.md) records the verified baseline and isolated service boundary.

## Phase 5 observability

The [checklist](PHASE_5_CHECKLIST.md) and [verification report](testing/PHASE_5_REPORT.md) cover simulated compute measurements, approved HTTP checks, in-app alert transitions and private process monitoring. These capabilities do not enable a new live provider. Retain the existing provider and FinOps gates above.

Next, run the change through pull-request CI and rehearse the full deployment in a separately approved staging environment. Confirm backup recovery, review permissions and approve specific uptime destinations before external testing. Leave live adapter work for a separate scope.

## Phase 6 security foundation

[Security checklist](PHASE_6_CHECKLIST.md) and [implementation report](testing/PHASE_6_REPORT.md) cover the initial simulated assessment workflow. Both Phase 5 jobs and both [Phase 6 foundation CI jobs](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49281226223) passed. The acceptance revision adds inventory validation, historical control review and independent scheduling. [PR #2](https://github.com/Vaishnav0299/CloudPilot/pull/2) merged after both acceptance jobs passed. The [hosted migration incident](testing/PHASE_6_REPORT.md#hosted-migration-incident) changes the earlier deployment assumptions for 0002–0004. Keep 0005 local until the database owner completes a review and explicitly authorizes deployment.

## Phase 6.1 release stabilization

The [checklist](PHASE_6_1_CHECKLIST.md) and [report](testing/PHASE_6_1_REPORT.md) cover target verification, recovery rehearsal, assessment provenance and five Cloudflare fixture rules. The runtime still accepts only Mock Cloud assessments. The review branch passed implementation CI. Independent review is pending. Resolve the incident with the database owner, verify original backups and operations credentials under separate approvals, then obtain account-specific read-only inventory acceptance. Keep live security assessment, all real management actions and Phase 7 disabled. The earlier inventory, management, billing and monitoring backlog remains open.

## Phase 6.2 release readiness

The [source and test record](testing/PHASE_6_2_REPORT.md) covers the file-identical fast-forward to the Phase 6 merge, the review patch and the current verification evidence. [PR #3](https://github.com/Vaishnav0299/CloudPilot/pull/3) passed [both jobs](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49969764234) on implementation head `aff6d42`. Check the latest head and [release gates](PHASE_6_2_CHECKLIST.md) before any merge decision.

The [operator plan](security/RELEASE_ACCEPTANCE.md) separates the incident inspection, protected backup and isolated restore, staging impact measurement, migration approval, original Raft recovery and role verification. The [provider matrix](security/PROVIDER_CAPABILITIES.md) keeps inventory acceptance separate from live security control acceptance. Live work requires a named scope. No production rollout, automated remediation or Phase 7 work is part of this review.
