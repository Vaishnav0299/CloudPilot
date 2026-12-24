# CloudPilot OPA/Rego Sidecar Policy Bundle

`iac_plan.rego` implements the same policy decisions as `evaluateIacPolicy`, in the format consumed by `evaluateWithOpaHttp` in `packages/provider-core/src/iac-policy.ts`.

## Local Sidecar Command (when Docker or `opa` CLI is available)

```sh
opa run --server --addr 127.0.0.1:8181 infra/opa/iac_plan.rego
```

Query endpoint:

```
POST http://127.0.0.1:8181/v1/data/cloudpilot/iac
```

Expected response shape:

```json
{
  "result": {
    "violations": [],
    "skippedRules": ["IAC-POL-005:no_reliable_cost_data"]
  }
}
```

## Policy Tests

```sh
opa test infra/opa -v
```

`iac_parity_cases.json` holds the cases that both this policy and the TypeScript evaluator must satisfy. Add a case there whenever a rule changes.

To compare full decisions, start the server above and run:

```sh
CLOUDPILOT_OPA_TEST_URL=http://127.0.0.1:8181/v1/data/cloudpilot/iac \
  pnpm --filter @cloudpilot/provider-core exec vitest run src/iac-policy-parity.test.ts
```

The `opa-policy` CI job runs both with a pinned OPA version.

## Status

Verified locally with OPA 1.23.3 on 24 December 2026. The CI job has not run yet, no sidecar is deployed, and the worker still uses the built-in TypeScript evaluator.
