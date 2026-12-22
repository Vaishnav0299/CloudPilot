# Security rule engine

The [rule catalog and evaluator](../../packages/provider-core/src/security.ts) are deterministic TypeScript. All initial rules use version 1 and provider Mock Cloud. Each stores its title, description, field, applicability, severity, evaluation method, corrective guidance and custom control ID. Zod rejects additional fields and invalid types. Policies contain only typed values. No scripts or expressions are evaluated.

| Rule | Scope | Passing evidence | Severity |
| --- | --- | --- | --- |
| EXPOSURE | Compute, storage, database | Private access | Critical |
| PROTECTION | Compute | Resource protection enabled | High |
| ENCRYPTION | Compute, storage, database | Encryption enabled | High |
| BACKUP | Compute, database | Backup configured | High |
| MONITOR | Compute | Monitoring configured | Medium |
| VERSIONING | Storage | Object versioning enabled | Medium |
| RETENTION | Storage | Retention configured | Low |
| INGRESS | Network, database | Restricted ingress | Critical |
| FIREWALL | Network | Firewall configured | High |
| ADMIN | Network | Private administrative interface | Critical |
| DEPENDENCIES | Network | Network dependencies documented | Low |
| IAM-SCOPE | Identity | Reported permissions limited | High |
| IAM-DOC | Identity | Permission information documented | Informational |
| MFA | Identity | MFA reported enabled | High |
| AGE | Identity | Age at most 90 days | Medium |
| EXPIRY | Identity | Remaining days exceed the workspace warning period | High |
| AUDIT | Identity | Audit logging enabled | High |
| ENVIRONMENT | Resources | Environment classified | Low |

The worker evaluates only relevant kinds. Disabled requirements and mismatched kinds are not applicable. Incomplete, denied or unsupported discovery yields not evaluated and discards the observed value even if one was supplied. Elapsed age and last-used days cannot be negative. Negative days remaining indicate expiration. For a complete response a missing field yields unknown. A correctly typed value determines pass or fail. A transport failure does not invent control observations. The mock DNS resource has unsupported configuration. Expiration warnings default to 30 days and accept 1–90 days.

## Scoring

Weights are critical 10, high 7, medium 4, low 2 and informational 1. The score is the integer floor of 100 times the weight of passed checks divided by the total weight of passes and failures. Coverage is the integer floor of 100 times evaluated checks divided by applicable checks. Applicable includes unknown and unevaluated checks. Not-applicable checks are excluded. Exceptions, acknowledgements and false-positive labels never turn failures into passes.

There is no score for missing evidence below 80% coverage, no evaluated weight, a failed or partial run, stale results, changed policy or credential revision, a disconnected account, an incomplete inventory sync, or a mismatch between the inventory, active rule versions and recorded controls. Results become stale after 24 hours. A 100 score describes the eligible subset only. Always inspect coverage and manual review requirements.

## Provider boundaries

The 18 existing rules belong to Mock Cloud. Five separate [zone rules](PROVIDER_RULE_CATALOG.md) run only against Cloudflare fixtures. A pending DNSSEC state or missing setting leaves the assessment incomplete. A passing result from that run cannot close a previous finding. The [provenance checks](ASSESSMENT_PROVENANCE.md) keep fixture evidence out of current scores.
