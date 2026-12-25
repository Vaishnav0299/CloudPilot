# CloudPilot OPA/Rego Sidecar Policy Bundle

`iac_plan.rego` implements the same policy decisions as `evaluateIacPolicy`, in the format consumed by `evaluateWithOpaHttp` in `packages/provider-core/src/iac-policy.ts`.

## Resource Inspection

The worker reads the planned configuration of each created or updated resource and passes only findings to the policy, never values. Each finding has a `rule`, an `outcome` (`fail` or `unknown`), and an attribute name.

- `IAC-POL-002` and `IAC-POL-003` block public exposure and missing encryption, from findings as well as from plan text.
- `IAC-POL-007` blocks a resource whose configuration is missing, not supported, or only known after apply. Only the simulator (`"simulated": true`) is exempt, because its resources have no configuration.
- `IAC-POL-008` blocks restricted settings, such as administrator rights or `force_destroy`.

A resource type is supported once it has an entry in `packages/provider-core/src/iac-inspect.ts`. Types without one are blocked.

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

Verified locally with OPA 1.23.3 on 25 December 2026. The CI job passed on `main` (`8a83f9b`) on 24 December with the Phase 7.6 rules; the current rules have only run locally. No sidecar is deployed, and the worker still uses the built-in TypeScript evaluator.
