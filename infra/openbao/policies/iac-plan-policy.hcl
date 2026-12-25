# Draft least-privilege policy for a future live Phase 7.2 IaC plan-only worker.
# Phase 7.1 runs simulated executors only and grants no OpenBao role.
# Do NOT provision this policy on the original vault without separate approval.

path "secret/data/iac-plan/*" {
  capabilities = ["read"]
}

# Workload identity tokens: the worker may ask for signatures, but can never read the private key.
path "transit/sign/cloudpilot-iac-identity/sha2-256" {
  capabilities = ["update"]
}

path "transit/keys/cloudpilot-iac-identity" {
  capabilities = ["read"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}
