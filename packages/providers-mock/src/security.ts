import type { SecurityAdapter, AssessmentResult, SecurityConfiguration } from '@cloudpilot/provider-core';
import { mockOrigin, type SecurityIdentity } from '@cloudpilot/shared';
export const mockSecurity = {
  capabilities: {
    ...mockOrigin,
    readOnly: true,
    simulated: true,
    identity: true,
    kinds: ['compute_instance', 'database', 'network', 'object_storage', 'identity'],
  },
  async assess({ assets, scenario }, signal) {
    signal.throwIfAborted();
    if (scenario === 'failure') throw Error('Simulated service unavailable');
    const unknown = scenario === 'missing',
      good = scenario === 'compliant' || scenario === 'partial';
    const results = assets.map(({ id, kind, externalId }): AssessmentResult => {
      if (kind === 'dns_zone') throw Error('Unsupported mock scope');
      const supported = kind !== 'unsupported';
      const ok = good || externalId.endsWith('-vm-worker-01');
      const discovery = !supported
        ? 'unsupported'
        : scenario === 'denied'
          ? 'denied'
          : scenario === 'partial' && (kind === 'database' || kind === 'identity')
            ? 'partial'
            : 'complete';
      const fields: SecurityConfiguration =
        unknown || discovery !== 'complete'
          ? {}
          : {
              private: ok,
              protected: ok,
              encrypted: ok,
              backedUp: ok ? true : kind === 'database' ? undefined : false,
              monitored: ok,
              versioning: ok,
              retained: true,
              restricted: ok,
              firewall: true,
              adminPrivate: ok,
              dependencies: ok,
              limited: ok,
              mfa: ok,
              audited: ok,
              documented: true,
              classified: true,
              ageDays: ok ? 10 : 104,
              expiresDays: ok ? 150 : 7,
            };
      return { id, kind, discovery, fields };
    });
    const reader: SecurityIdentity = {
      name: 'sandbox-reader',
      role: 'reader',
      permissions: 'read_inventory',
      privileged: false,
      mfa: true,
      lastUsedDays: 2,
      ageDays: 10,
      expiresDays: 150,
    };
    const identities: SecurityIdentity[] =
      scenario === 'denied' || unknown
        ? []
        : good
          ? [reader]
          : [
              reader,
              {
                name: 'sandbox-operator',
                role: 'administrator',
                permissions: 'all_mock_actions',
                privileged: true,
                mfa: false,
                lastUsedDays: 40,
                ageDays: 104,
                expiresDays: 7,
              },
            ];
    return { ...mockOrigin, simulated: true as const, assets: results, identities };
  },
} satisfies SecurityAdapter;
