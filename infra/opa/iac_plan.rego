package cloudpilot.iac

import rego.v1

# Custom settings replace the defaults; absent or null settings fall back to them.
restricted_types := {t | some t in input.restrictedResourceTypes} if {
  is_array(input.restrictedResourceTypes)
} else := {"aws_iam_user_policy", "null_resource"}

max_prod_cost_delta_usd := input.maxProductionCostDeltaUsd if {
  is_number(input.maxProductionCostDeltaUsd)
} else := 500

# IAC-POL-001: Destructive changes are blocking in Phase 7.x plan-only approval governance.
violations contains v if {
  some change in input.summary.resourceChanges
  change.action == "delete"
  v := {
    "ruleId": "IAC-POL-001",
    "title": "Destructive resource change detected",
    "severity": "high",
    "blocking": true,
    "address": change.address,
    "reason": "Planned deletion requires explicit override/exception outside standard approval",
  }
}

# IAC-POL-002: Public network or storage exposure is blocked.
violations contains v if {
  some change in input.summary.resourceChanges
  change.action != "delete"
  text := concat(" ", [change.address, change.type, object.get(change, "reason", "")])
  regex.match("(?i)(public_access|public_ingress|0\\.0\\.0\\.0/0|world_readable|unrestricted)", text)
  v := {
    "ruleId": "IAC-POL-002",
    "title": "Public network or storage exposure detected",
    "severity": "critical",
    "blocking": true,
    "address": change.address,
    "reason": "Resource configuration indicates public or unrestricted exposure",
  }
}

# IAC-POL-003: Encryption disabled is blocked.
violations contains v if {
  some change in input.summary.resourceChanges
  change.action != "delete"
  text := concat(" ", [change.address, change.type, object.get(change, "reason", "")])
  regex.match("(?i)(unencrypted|encryption_disabled|no_encryption|plaintext_storage)", text)
  v := {
    "ruleId": "IAC-POL-003",
    "title": "Encryption requirement violated",
    "severity": "high",
    "blocking": true,
    "address": change.address,
    "reason": "Resource metadata indicates disabled encryption",
  }
}

# IAC-POL-004: Restricted resource types block in production and warn elsewhere.
violations contains v if {
  some change in input.summary.resourceChanges
  change.action == "create"
  change.type in restricted_types
  v := {
    "ruleId": "IAC-POL-004",
    "title": "Restricted resource type",
    "severity": "medium",
    "blocking": input.environment == "production",
    "address": change.address,
    "reason": sprintf("Resource type '%s' is restricted in %s", [change.type, input.environment]),
  }
}

# IAC-POL-005: Cost threshold evaluated only when reliable pricing data is present.
violations contains v if {
  input.environment == "production"
  is_number(input.estimatedMonthlyCostDeltaUsd)
  input.estimatedMonthlyCostDeltaUsd > max_prod_cost_delta_usd
  v := {
    "ruleId": "IAC-POL-005",
    "title": "Production cost threshold exceeded",
    "severity": "medium",
    "blocking": false,
    "reason": sprintf("Estimated monthly delta ($%v) exceeds $%v", [input.estimatedMonthlyCostDeltaUsd, max_prod_cost_delta_usd]),
  }
}

# An empty string is truthy in Rego, so the reason must be compared explicitly.
has_reason(change) if {
  is_string(change.reason)
  trim_space(change.reason) != ""
}

# IAC-POL-006: Production updates require an explicit, non-blank change reason.
violations contains v if {
  input.environment == "production"
  some change in input.summary.resourceChanges
  change.action == "update"
  not has_reason(change)
  v := {
    "ruleId": "IAC-POL-006",
    "title": "Production change reason missing",
    "severity": "low",
    "blocking": false,
    "address": change.address,
    "reason": "Production updates must document a change reason",
  }
}

skippedRules contains "IAC-POL-005:no_reliable_cost_data" if {
  not is_number(object.get(input, "estimatedMonthlyCostDeltaUsd", null))
}
