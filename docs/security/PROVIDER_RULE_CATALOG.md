# Provider rule catalogs

Mock Cloud catalog 1 contains the [18 simulated rules](RULE_ENGINE.md). Cloudflare catalog 1 contains five separate version 1 controls, each applicable only to a bound `dns_zone`. Each technical control uses `CP1-` followed by its rule ID. The [catalog and evaluator](../../packages/providers-cloudflare/src/security.ts) carry guidance, references and limitations. These controls describe configuration, without certifying compliance or testing traffic.

| Rule | Default | Required evidence and pass criterion | Advisory review and limit |
| --- | --- | --- | --- |
| CF-TLS | High | [Minimum TLS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/) `min_tls_version` is 1.2 or 1.3 | Check legacy client requirements. Zone defaults miss hostname overrides and Pages. |
| CF-SSL | High | [Encryption mode](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/) `ssl` is `strict` or `origin_pull` | Verify origin certificate trust before a change. No origin connection is attempted. |
| CF-HTTPS | Medium | [Always Use HTTPS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/) `always_use_https` is `on` | Review certificates and redirect interactions. A separate redirect rule can have a similar effect. |
| CF-HSTS | Low | [HSTS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/http-strict-transport-security/) `security_header.strict_transport_security` has enabled true and positive max_age | Check HTTPS readiness and rollback plans. Preload and subdomain coverage are outside this rule. |
| CF-DNSSEC | Medium | [DNSSEC status](https://developers.cloudflare.com/dns/dnssec/) is active | Review registrar and delegation records. No resolver probe is performed. |

An explicit negative is failed. DNSSEC disabled is negative, while pending, pending-disabled and error are unknown. Missing values are unknown. Malformed, denied, unsupported, plan-restricted, rate-limited or unavailable evidence is unevaluated. The workspace encryption gate can make the first four rules not applicable. Authorized policy managers may set per-rule severity using the five allowlisted IDs under Security Policies. Unset values use the catalog default. Each change advances the workspace policy version. The global alert threshold still applies.

Only Mock Cloud can publish a simulated posture score. Cloudflare evidence stays in isolated fixtures. A future corrective operation must go through the Phase 3 policy, preview and approval system. No Cloudflare operation is proposed or executed.
