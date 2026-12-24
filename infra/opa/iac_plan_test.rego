package cloudpilot.iac_test

import data.cloudpilot.iac
import rego.v1

# Direct IAC-POL-006 cases. Cross-engine parity cases are in iac_parity_cases.json.

plan(environment, extra) := {
  "environment": environment,
  "summary": {"resourceChanges": [object.union(
    {"address": "mock_vm.web", "type": "mock_vm", "provider": "mock", "action": "update"},
    extra,
  )]},
}

warns(doc) if {
  some v in iac.violations with input as doc
  v.ruleId == "IAC-POL-006"
  v.blocking == false
}

test_pol_006_missing_reason_warns if {
  warns(plan("production", {}))
}

test_pol_006_empty_reason_warns if {
  warns(plan("production", {"reason": ""}))
}

test_pol_006_whitespace_only_reason_warns if {
  warns(plan("production", {"reason": " \t\n "}))
}

test_pol_006_valid_reason_does_not_warn if {
  not warns(plan("production", {"reason": "Resize for Q1 load"}))
}

test_pol_006_ignores_non_production if {
  not warns(plan("staging", {}))
}

# Shared with packages/provider-core/src/iac-policy-parity.test.ts so both engines meet one expectation.
key(v) := concat("|", [v.ruleId, object.get(v, "address", ""), mode(v)])

mode(v) := "blocking" if v.blocking
mode(v) := "warning" if not v.blocking

mismatched contains c.name if {
  some c in data.iac_parity.cases
  actual := {
    "violations": sort([key(v) | some v in iac.violations]),
    "skippedRules": sort([r | some r in iac.skippedRules]),
  } with input as c.input
  actual != c.expected
}

test_parity_cases_loaded if {
  count(data.iac_parity.cases) > 0
}

test_parity_with_typescript if {
  mismatched == set()
}
