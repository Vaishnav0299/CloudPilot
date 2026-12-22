# Phase 6.1 release gates

Reviewed on 15 December 2026. The [verification report](testing/PHASE_6_1_REPORT.md) records the exact revisions, commands and evidence.

## Acceptance and local verification

- [x] Compare the 30 acceptance changes from local main to efd4493. Verify the already-merged [PR #2](https://github.com/Vaishnav0299/CloudPilot/pull/2), [acceptance CI](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286143662) and [merge CI](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49286178256).
- [x] Require an explicit migration target, matched URLs, Docker and database identity, read-only preflight and journal verification. Exercise [negative paths](security/MIGRATION_SAFEGUARDS.md) with isolated fixtures.
- [x] Preserve the original incident record and prepare the [database owner review](security/HOSTED_INCIDENT_REVIEW.md).
- [x] Verify disposable TLS and runtime AppRoles. Restore a synthetic snapshot into a separate disposable instance. Document the [remaining recovery work](security/OPENBAO_RELEASE_READINESS.md).
- [x] Review the read-only inventory client. Test [five zone settings](security/CLOUDFLARE_ASSESSMENTS.md) with injected transport.
- [x] Validate [provenance](security/ASSESSMENT_PROVENANCE.md), rule versions, bounded collection, tenant isolation, account binding, rotation, coverage, reconciliation and recurrence.
- [x] Keep the 18 Mock Cloud rules, withhold uncertain scores and expose the [provider-specific controls](security/PROVIDER_RULE_CATALOG.md) as fixture-only.
- [x] Pass 36 uncached tasks and 161 Vitest tests.
- [x] Pass all six isolated Playwright workflows, verify stored provenance and retain browser evidence. Remove disposable services and temporary keys.

## Phase 6.2 handoff

The [next checklist](PHASE_6_2_CHECKLIST.md) tracks the reviewed patch based on the Phase 6 merge. Use the [current report](testing/PHASE_6_2_REPORT.md) for publication and CI status. This checklist records the earlier local acceptance.

## Open release dependencies

- [x] Submitted the reviewed Phase 6.1 changes in [PR #3](https://github.com/Vaishnav0299/CloudPilot/pull/3) after authorization. [Both implementation jobs](https://github.com/Vaishnav0299/CloudPilot/actions/runs/49969764234) passed.
- [ ] Obtain database owner approval for an exact inspection. Review incident impact, RLS, grants and recovery points. Require separate decisions for any hosted schema changes, restoration or cutover. Keep 0005 and 0006 pending.
- [ ] Confirm custody and recoverability of an original Raft backup. Separately authorize and verify the missing operations AppRole and any credential rotation.
- [ ] Authorize a named account and scope for read-only live inventory validation. Separately review security credential isolation, visibility, plan-specific behavior and quotas before considering a live adapter.
- [ ] Keep real provider management, live assessment, automated remediation, intrusive scanning and Phase 7 outside this milestone.
