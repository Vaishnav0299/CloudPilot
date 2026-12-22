# Security assessment architecture

## Boundaries

The Hono router authenticates Better Auth sessions, checks workspace membership in PostgreSQL and enforces a separate security permission for each write. Writes require JSON and validate the supplied Origin. Responses use no-store. The worker accepts only workspace, cloud account and run IDs from BullMQ. It has no connection to the OpenBao service. Its runtime provider registry contains only Mock Cloud. A test registry can inject the [Cloudflare fixture adapter](CLOUDFLARE_ASSESSMENTS.md). The assessment path never calls a tenant-selected destination.

| Role | Allowed actions |
| --- | --- |
| Viewer | Read security results, policies, metadata and advisory guidance |
| Operator | Also request an assessment, acknowledge, review, request an exception and mark a notice read |
| Admin or owner | Also configure scheduling and policies, classify false positives, decide another user's exception and link a verified operation |

Infrastructure permissions remain separate. Application membership checks and tenant predicates are required even when the server database role can bypass RLS. The local test installation uses a trusted server connection. A production deployment needs a dedicated database role and process isolation. The security process needs no access to provider secret storage, raw credentials or provider APIs.

## Job lifecycle

The API serializes changes with the existing short workspace transaction. A durable run pins the policy and credential versions. A partial unique index allows only one active run for a workspace and account pair. Another limits running claims to one per workspace. Identical active requests coalesce. A different active scenario conflicts. New requests have a five-second cooldown.

The worker polls every two seconds, selecting up to 30 scheduled sources, 50 expired claims and 100 queued runs, publishing at most one queued job per workspace per pass. The queue uses the run ID for deduplication. Two processors share a limit of five starts per second. Mock collection has up to three attempts, each bounded to four seconds. A Cloudflare test run has one four-second collection attempt with bounded internal retries. A claim older than 60 seconds can be recovered up to three total claims. Exhaustion records a failure. Settings accept integer intervals of 1–168 hours or zero to disable. Disconnected scheduled sources are deferred for an hour. The stored fixture and due time survive manual requests. A scheduled request advances the due time by the configured interval.

A claim takes a fresh inventory snapshot including resource identifiers and kinds. After collection the transaction checks the claim token, policy, account revision and resource identities again. Changed or invalid scope prevents publication. A complete inventory of 1–100 active resources is required. A missing successful sync timestamp, failed sync or partial scope prevents collection or publication. The same inventory query drives the overview. The API checks every recorded resource ID, resource kind, rule ID and version against the current expected set. An extra, missing or superseded result invalidates the current score. Unknown kinds become unsupported. Configuration is validated against a closed schema. Evidence is projected into boolean, numeric or null fields. A run publishes results and related events atomically.

## Historical evidence

The controls endpoint applies the same workspace, account and run predicates to its results and summary. It computes coverage over the full bounded result set before paginating details. Only the overview can publish a current score. The history view continues to show earlier normalized evidence when a later attempt fails. A collection failure without control results has unknown coverage.

## Storage

[Migration 0005](../../packages/db/drizzle/0005_security_foundation.sql) adds a trusted versioned rule catalog, assessment sources and runs, policies, control results, findings, events and exceptions. All eight tables enable RLS and have no browser policies. Composite keys include workspace and account on dependent rows. The rule catalog has no tenant configuration. Finding events also supply the in-app feed through the existing channel and shared read acknowledgement helper. There is no automatic pruning of assessment history in this milestone.

[Migration 0006](../../packages/db/drizzle/0006_assessment_provenance.sql) adds nullable run provenance. Existing rows remain untouched. New writes use the [assessment source and revision checks](ASSESSMENT_PROVENANCE.md).

See [rules](RULE_ENGINE.md), [finding lifecycle](FINDINGS.md), [credential metadata](CREDENTIAL_LIFECYCLE.md) and [setup](../SETUP.md#security-assessments).
