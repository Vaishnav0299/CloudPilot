# Provider security capabilities

| Source | Available evidence | Status |
| --- | --- | --- |
| Mock Cloud compute, object storage, database and network | Typed configuration fields after a complete inventory sync | Implemented and mock-tested |
| Mock Cloud identity | Two synthetic role profiles, privilege classification, permission summaries, age, expiry, MFA and last-used days | Implemented and mock-tested |
| Mock Cloud DNS | Unsupported configuration recorded as unevaluated | Deliberately unavailable |
| Cloudflare | Read-only inventory and five [zone controls](PROVIDER_RULE_CATALOG.md) | Inventory acceptance pending. Security fixtures only, runtime disabled |
| AWS, Supabase, DigitalOcean, Azure, Google Cloud, Vercel, Oracle Cloud and Hetzner | No security adapter | Incomplete and disabled |
| Local dependency reports | Vulnerability-only JSON normalization | Optional, fixture-tested |

The default mixed scenario includes public and private configurations, unrestricted ingress, missing database backup evidence, excessive grants, disabled logging and a credential near expiry. The compliant fixture supplies passing evidence for supported controls. Other fixtures model missing evidence, partial discovery, permission denial and total failure. Every result and finding is simulated. The mock provider never contacts a cloud endpoint. Missing or partial inventory snapshots block publication. Earlier control results remain available through assessment history.

The [fixture adapter](CLOUDFLARE_ASSESSMENTS.md) has no live registration. Inventory acceptance and a separate scoped security review both need explicit authorization. Firewall, storage, audit logs, credential findings and all live zone checks remain incomplete. No paid products or broader inventory permissions are required for testing.

## Release capability matrix

[Both jobs passed](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49969764234) on implementation head `aff6d42` in [PR #3](https://github.com/Vaishnav0299/CloudPilot/pull/3). Evidence applies to the exact source revision in the [Phase 6.2 report](../testing/PHASE_6_2_REPORT.md). Implemented means a code path exists. Mock-tested covers simulated behavior. Fixture-tested uses controlled transport responses. Locally integrated covers a repository service boundary. CI-verified requires passing jobs for that revision. Live verification requires an approved account, retained evidence and a separate decision for writes.

| Capability | Implementation and local evidence | CI-verified | Live read-only verified | Live management verified | Release state |
| --- | --- | --- | --- | --- | --- |
| Mock Cloud inventory and simulated actions | Implemented, mock-tested, locally integrated | Yes, simulated | N/A | N/A | Simulation only |
| Mock Cloud security and compliance | Implemented, mock-tested, locally integrated | Yes, simulated | N/A | N/A | Simulated scores only |
| Cloudflare inventory | Implemented, fixture-tested, locally integrated through sync and intercepted browser responses | Yes, fixtures | No | No | Read-only adapter, live acceptance pending authorization |
| Cloudflare zone security | Implemented, fixture-tested, locally integrated with an injected test registry | Yes, fixtures | No | No | Runtime disabled, pending authorization |
| Cloudflare infrastructure operations, firewall, audit and storage controls | Incomplete | No | No | No | Disabled |
| Other real providers | Incomplete | No | No | No | Disabled |
| Autonomous remediation and intrusive scanning | Outside scope | N/A | No | No | Disabled |

No live read or write capability is approved by a green fixture test. The [operator checklist](RELEASE_ACCEPTANCE.md#cloudflare-live-acceptance-record) specifies the independent evidence needed.

## Optional local reports

The [Trivy reporting format](https://trivy.dev/docs/latest/configuration/reporting/) is the input for an offline normalizer. Only use reports from CloudPilot, approved dependencies, local development environments or authorized images. The command reads one fixed path, excludes scanner descriptions, source and secret matches, and validates package names, installed versions, advisory IDs, severity and available fixes. The normalizer supports a bounded subset of identifiers and version syntax. Unsupported input fails closed. No binary is installed, no scan is launched and no upgrades are performed. See [setup](../SETUP.md#security-assessments).
