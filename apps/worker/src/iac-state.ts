import { readFileSync } from 'node:fs';
import {
  PostgresEncryptedStateBackend,
  markIacStateUnconfigured,
  parseIacState,
  parseIacStateKeyring,
  purgeDueIacState,
  touchIacStateKeys,
  type Database,
  type DbStateScope,
  type DbStateVersionSummary,
} from '@cloudpilot/db';

/** Keys come from a mounted file, not the environment, so they do not leak into process listings. */
export function createStateStore(
  db: Database,
  keyringFile = process.env.IAC_STATE_KEYRING_FILE,
): PostgresEncryptedStateBackend | undefined {
  if (!keyringFile) return undefined;
  const { activeKeyId, keys } = parseIacStateKeyring(readFileSync(keyringFile, 'utf8'));
  return new PostgresEncryptedStateBackend(db, activeKeyId, keys);
}

/**
 * One maintenance pass: carry out approved purges that are due, record evidence that the keys work,
 * then move some versions off retired keys. Versions are only re-encrypted while every key verifies.
 */
export async function maintainState(
  db: Database,
  store: PostgresEncryptedStateBackend | undefined,
): Promise<void> {
  try {
    if (!store) {
      await markIacStateUnconfigured(db);
      return;
    }
    if (await store.verifyKeys()) await store.reencryptRetired();
    await touchIacStateKeys(db);
  } finally {
    // Needs no key, and must not wait for a key problem to be solved.
    await purgeDueIacState(db);
  }
}

/**
 * Operator import of a stack's existing state, e.g. from `terraform state pull`. Without it, plans for
 * a stack that already has infrastructure would report every resource as new. The normal write rules
 * apply: the scope must match a stack, and newer or unrelated state is never replaced.
 */
export async function importState(
  store: PostgresEncryptedStateBackend,
  scope: DbStateScope,
  content: string,
): Promise<DbStateVersionSummary> {
  const { serial, lineage } = parseIacState(content);
  return store.putVersion(scope, { plaintextState: content, serial, lineage });
}
