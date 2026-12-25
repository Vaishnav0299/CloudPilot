import { managementTransaction, readIacPlanIdentity, recordIacAudit, type Database } from '@cloudpilot/db';
import {
  IacCredentialError,
  buildDiscoveryDocuments,
  type ContainerIacExecutorOptions,
  type IacCredentialBroker,
  type WorkloadTokenSigner,
} from '@cloudpilot/provider-core';
import type { OpenBaoSecretStore } from '@cloudpilot/secrets';

type TransitStore = Pick<OpenBaoSecretStore, 'readTransitKeys' | 'signWithTransit'>;

export const IAC_IDENTITY_KEY = 'cloudpilot-iac-identity';

/** The key stays in the vault. Key ids carry its version, so rotation does not break issued tokens. */
export function createVaultSigner(store: TransitStore, keyName = IAC_IDENTITY_KEY): WorkloadTokenSigner {
  return {
    currentKeyId: async () => `${keyName}-v${(await store.readTransitKeys(keyName)).latest}`,
    sign: (keyId, input) => {
      const version = Number(keyId.slice(`${keyName}-v`.length));
      if (keyId !== `${keyName}-v${version}`) throw new Error('Unknown workload identity key');
      return store.signWithTransit(keyName, version, input);
    },
  };
}

/** What must be served under the issuer URL. Contains public keys only. */
export async function readDiscoveryDocuments(store: TransitStore, issuer: string, keyName = IAC_IDENTITY_KEY) {
  const { publicKeys } = await store.readTransitKeys(keyName);
  return buildDiscoveryDocuments(
    issuer,
    Object.entries(publicKeys).map(([version, pem]) => ({ keyId: `${keyName}-v${version}`, pem })),
  );
}

/** Gives a run its own temporary cloud access, and records that without the values. */
export function createPlanCredentialResolver(
  db: Database,
  broker: IacCredentialBroker | undefined,
): NonNullable<ContainerIacExecutorOptions['resolveCredentials']> {
  return async (ctx) => {
    if (ctx.providerId === 'mock') return undefined;
    const audit = (outcome: 'success' | 'failure', metadata: Record<string, unknown>) =>
      managementTransaction(db, ctx.workspaceId, (tx) =>
        recordIacAudit(tx, {
          workspaceId: ctx.workspaceId,
          actorUserId: null,
          actorRole: 'iac-worker',
          action: outcome === 'success' ? 'access.issued' : 'access.refused',
          targetType: 'iac_plan_run',
          targetId: ctx.runId,
          outcome,
          metadata: { stackId: ctx.stackId, accountId: ctx.accountId, provider: ctx.providerId, ...metadata },
        }),
      );
    try {
      if (ctx.providerId !== 'aws' && ctx.providerId !== 'gcp' && ctx.providerId !== 'azure') {
        // These only offer long-lived tokens, which must never enter a runner.
        throw new IacCredentialError('CREDENTIALS_UNSUPPORTED', 'This provider has no short-lived plan credentials');
      }
      const identity = await readIacPlanIdentity(db, ctx.workspaceId, ctx.accountId);
      if (!broker || identity?.providerId !== ctx.providerId) {
        throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'No plan identity is configured for this account');
      }
      const issued = await broker.issue(identity, ctx, ctx.signal);
      await audit('success', { subject: issued.subject, expiresAt: issued.expiresAt.toISOString() });
      return issued.credentials;
    } catch (error) {
      if (error instanceof IacCredentialError) await audit('failure', { errorCode: error.code });
      throw error;
    }
  };
}
