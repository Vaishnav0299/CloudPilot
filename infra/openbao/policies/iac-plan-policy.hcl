# Draft least-privilege policy for a future live Phase 7.2 IaC plan-only worker.
# Phase 7.1 runs simulated executors only and grants no OpenBao role.
# Do NOT provision this policy on the original vault without separate approval.

path "secret/data/iac-plan/*" {
  capabilities = ["read"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}
