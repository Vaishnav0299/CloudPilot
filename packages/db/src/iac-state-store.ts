import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { and, desc, eq, inArray, isNull, ne, or, sql } from 'drizzle-orm';
import type { Database } from './client.js';
import { recordIacAudit } from './iac.js';
import { managementTransaction, type Transaction } from './operations.js';
import { iacStateKeys, iacStateMetadata, iacStateVersions } from './schema.js';

export interface DbStateScope {
  workspaceId: string;
  accountId: string;
  stackId: string;
}

export interface DbStateVersionSummary {
  workspaceId: string;
  accountId: string;
  stackId: string;
  serial: number;
  lineage: string;
  schemaVersion: number;
  keyId: string;
  plaintextSha256: string;
  ciphertextSha256: string;
  createdAt: string;
}

export interface DbStateLockRecord {
  workspaceId: string;
  stackId: string;
  runId: string;
  lockedAt: string;
}

export type IacStateErrorCode =
  | 'STATE_INVALID'
  | 'STATE_CONFLICT'
  | 'STATE_LOCKED'
  | 'STATE_MISSING'
  | 'STATE_UNREADABLE';

export class IacStateError extends Error {
  constructor(
    readonly code: IacStateErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'IacStateError';
  }
}

export interface IacStateDocument {
  /** Exact Terraform/OpenTofu state JSON. Sensitive: never log it or put it in audit metadata. */
  content: string;
  serial: number;
  lineage: string;
}

const MAX_STATE_BYTES = 16 * 1024 * 1024;

export function parseIacState(content: string): IacStateDocument {
  let doc: { version?: unknown; serial?: unknown; lineage?: unknown } | null = null;
  try {
    if (Buffer.byteLength(content, 'utf8') <= MAX_STATE_BYTES) doc = JSON.parse(content);
  } catch {
    // Reported below without the parser message, which can quote state content.
  }
  if (
    !doc ||
    doc.version !== 4 ||
    !Number.isInteger(doc.serial) ||
    (doc.serial as number) < 1 ||
    typeof doc.lineage !== 'string' ||
    !doc.lineage ||
    doc.lineage.length > 128
  ) {
    throw new IacStateError('STATE_INVALID', 'State is not a valid version 4 state document');
  }
  return { content, serial: doc.serial as number, lineage: doc.lineage };
}

export interface IacStateKeyring {
  activeKeyId: string;
  keys: Record<string, Buffer>;
}

/** Parses `{"active":"k2","keys":{"k1":"<base64 32 bytes>","k2":"..."}}`. */
export function parseIacStateKeyring(raw: string): IacStateKeyring {
  let parsed: { active?: unknown; keys?: unknown } | null = null;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Reported below without the parser message, which can quote key material.
  }
  const keys: Record<string, Buffer> = {};
  for (const [id, value] of Object.entries((parsed?.keys ?? {}) as Record<string, unknown>)) {
    const key = typeof value === 'string' ? Buffer.from(value, 'base64') : Buffer.alloc(0);
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id) || key.length !== 32) {
      throw new Error('State keyring entries need a simple id and a base64-encoded 32-byte key');
    }
    keys[id] = key;
  }
  const active = parsed?.active;
  if (typeof active !== 'string' || !Object.hasOwn(keys, active)) {
    throw new Error('State keyring must name an active key that it contains');
  }
  return { activeKeyId: active, keys };
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function buildAad(scope: DbStateScope, serial: number, schemaVersion: number): Buffer {
  return Buffer.from(
    `${scope.workspaceId}:${scope.accountId}:${scope.stackId}:${serial}:${schemaVersion}`,
    'utf8',
  );
}

const metadataKey = (scope: DbStateScope) =>
  and(
    eq(iacStateMetadata.workspaceId, scope.workspaceId),
    eq(iacStateMetadata.accountId, scope.accountId),
    eq(iacStateMetadata.stackId, scope.stackId),
  );

const versionKey = (scope: DbStateScope) =>
  and(
    eq(iacStateVersions.workspaceId, scope.workspaceId),
    eq(iacStateVersions.accountId, scope.accountId),
    eq(iacStateVersions.stackId, scope.stackId),
  );

const canaryAad = (keyId: string) => Buffer.from(`iac-state-key-canary:${keyId}`, 'utf8');

function assertKey(key: Buffer | undefined): asserts key is Buffer {
  if (!key || !Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('AES-256-GCM state encryption requires a 32-byte key');
  }
}

function sealState(
  scope: DbStateScope,
  serial: number,
  schemaVersion: number,
  plaintextState: string,
  keyId: string,
  key: Buffer,
) {
  assertKey(key);
  const iv = randomBytes(12);
  const aad = buildAad(scope, serial, schemaVersion);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([
    cipher.update(plaintextState, 'utf8'),
    cipher.final(),
  ]).toString('base64');
  return {
    keyId,
    iv: iv.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
    ciphertext,
    aadHash: sha256(aad.toString('utf8')),
    plaintextSha256: sha256(plaintextState),
    ciphertextSha256: sha256(ciphertext),
  };
}

function openState(
  row: typeof iacStateVersions.$inferSelect,
  expectedScope: DbStateScope,
  keys: Record<string, Buffer>,
): string {
  if (
    row.workspaceId !== expectedScope.workspaceId ||
    row.accountId !== expectedScope.accountId ||
    row.stackId !== expectedScope.stackId
  ) {
    throw new Error('Cross-tenant state envelope access denied');
  }
  if (sha256(row.ciphertext) !== row.ciphertextSha256) {
    throw new Error('State ciphertext integrity check failed');
  }
  const key = keys[row.keyId];
  assertKey(key);
  const aad = buildAad(expectedScope, row.serial, row.schemaVersion);
  if (sha256(aad.toString('utf8')) !== row.aadHash) {
    throw new Error('State AAD binding mismatch');
  }
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(row.iv, 'base64'));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(row.authTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(row.ciphertext, 'base64')),
    decipher.final(),
  ]).toString('utf8');
  if (sha256(plaintext) !== row.plaintextSha256) {
    throw new Error('State plaintext checksum mismatch');
  }
  return plaintext;
}

/**
 * Durable PostgreSQL encrypted state backend (structurally compatible with
 * provider-core's EncryptedStateBackend without reversing package dependencies).
 */
export class PostgresEncryptedStateBackend {
  constructor(
    private readonly db: Database,
    private activeKeyId: string,
    private readonly keys: Record<string, Buffer>,
  ) {
    assertKey(keys[activeKeyId]);
  }

  registerKey(keyId: string, key: Buffer, makeActive = false): void {
    assertKey(key);
    this.keys[keyId] = key;
    if (makeActive) this.activeKeyId = keyId;
  }

  async putVersion(
    scope: DbStateScope,
    input: {
      plaintextState: string;
      lineage: string;
      serial: number;
      schemaVersion?: number;
      runId?: string | null;
      actorUserId?: string | null;
    },
  ): Promise<DbStateVersionSummary> {
    return managementTransaction(this.db, scope.workspaceId, (tx) =>
      this.writeVersion(tx, scope, input),
    );
  }

  /**
   * The only way a version is written. The serial must advance on the same lineage, and a lock held
   * by another run refuses the write, so concurrent or stale writers cannot replace newer state.
   */
  private async writeVersion(
    tx: Transaction,
    scope: DbStateScope,
    input: {
      plaintextState: string;
      lineage: string;
      serial: number;
      schemaVersion?: number;
      runId?: string | null;
      actorUserId?: string | null;
    },
  ): Promise<DbStateVersionSummary> {
    const [meta] = await tx.select().from(iacStateMetadata).where(metadataKey(scope)).for('update');
    if (!meta) throw new IacStateError('STATE_MISSING', 'Stack has no state record in this scope');
    if (meta.lockedByRunId && meta.lockedByRunId !== input.runId) {
      throw new IacStateError('STATE_LOCKED', 'State is locked by another run');
    }
    if (meta.serial > 0 && (input.lineage !== meta.lineage || input.serial <= meta.serial)) {
      throw new IacStateError('STATE_CONFLICT', 'State does not follow the current version');
    }

    const key = this.keys[this.activeKeyId];
    assertKey(key);
    const schemaVersion = input.schemaVersion ?? 1;
    const sealed = sealState(scope, input.serial, schemaVersion, input.plaintextState, this.activeKeyId, key);
    const [inserted] = await tx
      .insert(iacStateVersions)
      .values({
        id: randomUUID(),
        workspaceId: scope.workspaceId,
        accountId: scope.accountId,
        stackId: scope.stackId,
        runId: input.runId ?? null,
        serial: input.serial,
        lineage: input.lineage,
        schemaVersion,
        ...sealed,
      })
      .returning();

    await tx
      .update(iacStateMetadata)
      .set({
        serial: input.serial,
        lineage: input.lineage,
        schemaVersion,
        checksumSha256: sealed.plaintextSha256,
        purgedAt: null,
        updatedAt: new Date(),
      })
      .where(metadataKey(scope));

    await recordIacAudit(tx, {
      workspaceId: scope.workspaceId,
      actorUserId: input.actorUserId ?? null,
      actorRole: input.actorUserId ? null : 'iac-state-store',
      action: 'state.written',
      targetType: 'iac_stack',
      targetId: scope.stackId,
      outcome: 'success',
      metadata: {
        serial: input.serial,
        keyId: sealed.keyId,
        ciphertextSha256: sealed.ciphertextSha256,
      },
    });

    return {
      workspaceId: scope.workspaceId,
      accountId: scope.accountId,
      stackId: scope.stackId,
      serial: inserted!.serial,
      lineage: inserted!.lineage,
      schemaVersion: inserted!.schemaVersion,
      keyId: inserted!.keyId,
      plaintextSha256: inserted!.plaintextSha256,
      ciphertextSha256: inserted!.ciphertextSha256,
      createdAt: inserted!.createdAt.toISOString(),
    };
  }

  /**
   * Current state for a run, or null when the stack verifiably has none. Anything in between
   * (recorded but missing, undecryptable, or inconsistent) throws, because planning without the
   * real state would report existing resources as new.
   */
  async readCurrent(
    tx: Transaction,
    scope: DbStateScope,
    runId: string,
  ): Promise<IacStateDocument | null> {
    const [meta] = await tx.select().from(iacStateMetadata).where(metadataKey(scope));
    if (!meta) throw new IacStateError('STATE_MISSING', 'Stack has no state record in this scope');
    const [row] = await tx
      .select()
      .from(iacStateVersions)
      .where(versionKey(scope))
      .orderBy(desc(iacStateVersions.serial))
      .limit(1);
    if (meta.purgedAt && !row) {
      throw new IacStateError('STATE_MISSING', 'State was purged; import the current state before planning');
    }
    if (meta.serial === 0 && !row) return null;
    if (!row || row.serial !== meta.serial) {
      throw new IacStateError('STATE_MISSING', 'Recorded state version is not in the store');
    }
    let doc: IacStateDocument;
    try {
      doc = parseIacState(openState(row, scope, this.keys));
    } catch {
      throw new IacStateError('STATE_UNREADABLE', 'Current state cannot be decrypted and verified');
    }
    if (doc.serial !== row.serial || doc.lineage !== row.lineage || row.lineage !== meta.lineage) {
      throw new IacStateError('STATE_UNREADABLE', 'Current state does not match its record');
    }
    await recordIacAudit(tx, {
      workspaceId: scope.workspaceId,
      actorUserId: null,
      actorRole: 'iac-worker',
      action: 'state.read',
      targetType: 'iac_stack',
      targetId: scope.stackId,
      outcome: 'success',
      metadata: { serial: doc.serial, keyId: row.keyId, runId },
    });
    return doc;
  }

  /** Saves state returned by a run in the caller's transaction. Returns null if nothing changed. */
  async saveFromRun(
    tx: Transaction,
    scope: DbStateScope,
    runId: string,
    content: string,
  ): Promise<DbStateVersionSummary | null> {
    const next = parseIacState(content);
    const [current] = await tx
      .select({
        serial: iacStateVersions.serial,
        lineage: iacStateVersions.lineage,
        plaintextSha256: iacStateVersions.plaintextSha256,
      })
      .from(iacStateVersions)
      .where(versionKey(scope))
      .orderBy(desc(iacStateVersions.serial))
      .limit(1);
    if (
      current?.serial === next.serial &&
      current.lineage === next.lineage &&
      current.plaintextSha256 === sha256(content)
    ) {
      return null;
    }
    return this.writeVersion(tx, scope, {
      plaintextState: content,
      serial: next.serial,
      lineage: next.lineage,
      runId,
    });
  }

  /** Proves that every key in the keyring still decrypts what it encrypted, and records the result. */
  async verifyKeys(now = new Date()): Promise<boolean> {
    const ids = Object.keys(this.keys);
    let allVerified = true;
    for (const keyId of ids) {
      const key = this.keys[keyId];
      assertKey(key);
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(canaryAad(keyId));
      const ciphertext = Buffer.concat([cipher.update(randomBytes(32)), cipher.final()]);
      // An existing canary is kept, so a different key reusing the same id is detected.
      await this.db
        .insert(iacStateKeys)
        .values({
          keyId,
          active: keyId === this.activeKeyId,
          iv: iv.toString('base64'),
          authTag: cipher.getAuthTag().toString('base64'),
          ciphertext: ciphertext.toString('base64'),
          verified: false,
          checkedAt: now,
        })
        .onConflictDoNothing();
      const [row] = await this.db.select().from(iacStateKeys).where(eq(iacStateKeys.keyId, keyId));
      let verified = false;
      try {
        const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(row!.iv, 'base64'));
        decipher.setAAD(canaryAad(keyId));
        decipher.setAuthTag(Buffer.from(row!.authTag, 'base64'));
        decipher.update(Buffer.from(row!.ciphertext, 'base64'));
        decipher.final();
        verified = true;
      } catch {
        allVerified = false;
      }
      await this.db
        .update(iacStateKeys)
        .set({ verified, active: keyId === this.activeKeyId, checkedAt: now })
        .where(eq(iacStateKeys.keyId, keyId));
    }
    await this.db
      .update(iacStateKeys)
      .set({ active: false })
      .where(and(ne(iacStateKeys.keyId, this.activeKeyId), eq(iacStateKeys.active, true)));
    return allVerified;
  }

  /** Moves versions still using a retired key onto the active one. Safe to interrupt and rerun. */
  async reencryptRetired(limit = 25): Promise<number> {
    const retired = Object.keys(this.keys).filter((id) => id !== this.activeKeyId);
    if (retired.length === 0) return 0;
    const rows = await this.db
      .select({
        workspaceId: iacStateVersions.workspaceId,
        accountId: iacStateVersions.accountId,
        stackId: iacStateVersions.stackId,
        serial: iacStateVersions.serial,
      })
      .from(iacStateVersions)
      .where(inArray(iacStateVersions.keyId, retired))
      .limit(limit);
    for (const { serial, ...scope } of rows) {
      await this.reencryptVersion(scope, serial, this.activeKeyId);
    }
    return rows.length;
  }

  async getVersion(
    scope: DbStateScope,
    serial: number,
    actorUserId: string | null = null,
  ): Promise<string> {
    const [row] = await this.db
      .select()
      .from(iacStateVersions)
      .where(
        and(
          eq(iacStateVersions.workspaceId, scope.workspaceId),
          eq(iacStateVersions.accountId, scope.accountId),
          eq(iacStateVersions.stackId, scope.stackId),
          eq(iacStateVersions.serial, serial),
        ),
      );
    if (!row) throw new Error('State version not found');

    const plaintext = openState(row, scope, this.keys);

    await managementTransaction(this.db, scope.workspaceId, (tx) =>
      recordIacAudit(tx, {
        workspaceId: scope.workspaceId,
        actorUserId,
        actorRole: actorUserId ? null : 'iac-state-store',
        action: 'state.read',
        targetType: 'iac_stack',
        targetId: scope.stackId,
        outcome: 'success',
        metadata: { serial, keyId: row.keyId },
      }),
    );

    return plaintext;
  }

  async listVersions(scope: DbStateScope): Promise<DbStateVersionSummary[]> {
    const rows = await this.db
      .select({
        workspaceId: iacStateVersions.workspaceId,
        accountId: iacStateVersions.accountId,
        stackId: iacStateVersions.stackId,
        serial: iacStateVersions.serial,
        lineage: iacStateVersions.lineage,
        schemaVersion: iacStateVersions.schemaVersion,
        keyId: iacStateVersions.keyId,
        plaintextSha256: iacStateVersions.plaintextSha256,
        ciphertextSha256: iacStateVersions.ciphertextSha256,
        createdAt: iacStateVersions.createdAt,
      })
      .from(iacStateVersions)
      .where(
        and(
          eq(iacStateVersions.workspaceId, scope.workspaceId),
          eq(iacStateVersions.accountId, scope.accountId),
          eq(iacStateVersions.stackId, scope.stackId),
        ),
      )
      .orderBy(desc(iacStateVersions.serial));

    return rows.map((r) => ({ ...r, createdAt: r.createdAt.toISOString() }));
  }

  async verifyIntegrity(scope: DbStateScope, serial: number): Promise<boolean> {
    try {
      await this.getVersion(scope, serial);
      return true;
    } catch {
      return false;
    }
  }

  async reencryptVersion(
    scope: DbStateScope,
    serial: number,
    targetKeyId: string,
    actorUserId: string | null = null,
  ): Promise<DbStateVersionSummary> {
    const newKey = this.keys[targetKeyId];
    assertKey(newKey);

    return managementTransaction(this.db, scope.workspaceId, async (tx) => {
      const [row] = await tx
        .select()
        .from(iacStateVersions)
        .where(
          and(
            eq(iacStateVersions.workspaceId, scope.workspaceId),
            eq(iacStateVersions.accountId, scope.accountId),
            eq(iacStateVersions.stackId, scope.stackId),
            eq(iacStateVersions.serial, serial),
          ),
        )
        .for('update');
      if (!row) throw new Error('State version not found for key rotation');

      const plaintext = openState(row, scope, this.keys);
      const sealed = sealState(scope, row.serial, row.schemaVersion, plaintext, targetKeyId, newKey);

      const [updated] = await tx
        .update(iacStateVersions)
        .set(sealed)
        .where(eq(iacStateVersions.id, row.id))
        .returning();
      // Backups still hold the version under the old key.
      await tx.update(iacStateKeys).set({ lastReferencedAt: new Date() }).where(eq(iacStateKeys.keyId, row.keyId));

      await recordIacAudit(tx, {
        workspaceId: scope.workspaceId,
        actorUserId,
        actorRole: actorUserId ? null : 'iac-state-store',
        action: 'state.key_rotated',
        targetType: 'iac_stack',
        targetId: scope.stackId,
        outcome: 'success',
        metadata: { serial, fromKeyId: row.keyId, toKeyId: targetKeyId },
      });

      return {
        workspaceId: scope.workspaceId,
        accountId: scope.accountId,
        stackId: scope.stackId,
        serial: updated!.serial,
        lineage: updated!.lineage,
        schemaVersion: updated!.schemaVersion,
        keyId: updated!.keyId,
        plaintextSha256: updated!.plaintextSha256,
        ciphertextSha256: updated!.ciphertextSha256,
        createdAt: updated!.createdAt.toISOString(),
      };
    });
  }

  async acquireLock(scope: DbStateScope, runId: string, now = new Date()): Promise<boolean> {
    return managementTransaction(this.db, scope.workspaceId, async (tx) => {
      const updated = await tx
        .update(iacStateMetadata)
        .set({ lockedByRunId: runId, lockedAt: now, updatedAt: now })
        .where(
          and(
            eq(iacStateMetadata.workspaceId, scope.workspaceId),
            eq(iacStateMetadata.accountId, scope.accountId),
            eq(iacStateMetadata.stackId, scope.stackId),
            or(isNull(iacStateMetadata.lockedByRunId), eq(iacStateMetadata.lockedByRunId, runId)),
          ),
        )
        .returning({ stackId: iacStateMetadata.stackId });

      if (updated.length === 1) {
        await recordIacAudit(tx, {
          workspaceId: scope.workspaceId,
          actorUserId: null,
          actorRole: 'iac-state-store',
          action: 'state.lock_acquired',
          targetType: 'iac_stack',
          targetId: scope.stackId,
          outcome: 'success',
          metadata: { runId },
        });
        return true;
      }
      return false;
    });
  }

  async releaseLock(scope: DbStateScope, runId: string): Promise<void> {
    await managementTransaction(this.db, scope.workspaceId, async (tx) => {
      const updated = await tx
        .update(iacStateMetadata)
        .set({ lockedByRunId: null, lockedAt: null, updatedAt: new Date() })
        .where(
          and(
            eq(iacStateMetadata.workspaceId, scope.workspaceId),
            eq(iacStateMetadata.accountId, scope.accountId),
            eq(iacStateMetadata.stackId, scope.stackId),
            eq(iacStateMetadata.lockedByRunId, runId),
          ),
        )
        .returning({ stackId: iacStateMetadata.stackId });

      if (updated.length === 1) {
        await recordIacAudit(tx, {
          workspaceId: scope.workspaceId,
          actorUserId: null,
          actorRole: 'iac-state-store',
          action: 'state.lock_released',
          targetType: 'iac_stack',
          targetId: scope.stackId,
          outcome: 'success',
          metadata: { runId },
        });
      }
    });
  }

  async recoverStaleLock(scope: DbStateScope, maxAgeMs: number, now = new Date()): Promise<boolean> {
    return managementTransaction(this.db, scope.workspaceId, async (tx) => {
      const [row] = await tx
        .select({
          lockedByRunId: iacStateMetadata.lockedByRunId,
          lockedAt: iacStateMetadata.lockedAt,
        })
        .from(iacStateMetadata)
        .where(
          and(
            eq(iacStateMetadata.workspaceId, scope.workspaceId),
            eq(iacStateMetadata.accountId, scope.accountId),
            eq(iacStateMetadata.stackId, scope.stackId),
          ),
        )
        .for('update');

      if (!row?.lockedByRunId || !row.lockedAt) return false;
      if (now.getTime() - row.lockedAt.getTime() <= maxAgeMs) return false;

      await tx
        .update(iacStateMetadata)
        .set({ lockedByRunId: null, lockedAt: null, updatedAt: now })
        .where(
          and(
            eq(iacStateMetadata.workspaceId, scope.workspaceId),
            eq(iacStateMetadata.accountId, scope.accountId),
            eq(iacStateMetadata.stackId, scope.stackId),
          ),
        );

      await recordIacAudit(tx, {
        workspaceId: scope.workspaceId,
        actorUserId: null,
        actorRole: 'iac-state-store',
        action: 'state.lock_recovered',
        targetType: 'iac_stack',
        targetId: scope.stackId,
        outcome: 'success',
        metadata: { previousRunId: row.lockedByRunId, maxAgeMs },
      });
      return true;
    });
  }

  async getLock(scope: DbStateScope): Promise<DbStateLockRecord | null> {
    const [row] = await this.db
      .select({
        workspaceId: iacStateMetadata.workspaceId,
        stackId: iacStateMetadata.stackId,
        lockedByRunId: iacStateMetadata.lockedByRunId,
        lockedAt: iacStateMetadata.lockedAt,
      })
      .from(iacStateMetadata)
      .where(
        and(
          eq(iacStateMetadata.workspaceId, scope.workspaceId),
          eq(iacStateMetadata.accountId, scope.accountId),
          eq(iacStateMetadata.stackId, scope.stackId),
        ),
      );
    if (!row?.lockedByRunId || !row.lockedAt) return null;
    return {
      workspaceId: row.workspaceId,
      stackId: row.stackId,
      runId: row.lockedByRunId,
      lockedAt: row.lockedAt.toISOString(),
    };
  }
}

/** The worker checks its keys more often than this; older evidence no longer counts. */
export const STATE_HEALTH_MAX_AGE_MS = 90_000;

export type IacStateBackendStatus = 'not_configured' | 'unavailable' | 'degraded' | 'operational';

export interface IacStateBackendHealth {
  status: IacStateBackendStatus;
  /** A worker has registered an active key. This alone does not mean the backend works. */
  configured: boolean;
  /** A worker with that key has reported recently. */
  available: boolean;
  /** Recent proof that keys decrypt, and no known problem with this workspace's state. */
  operational: boolean;
  reasons: string[];
  lastCheckedAt: string | null;
}

/** Marks every key inactive. Called by a worker that starts without a keyring. */
export async function markIacStateUnconfigured(db: Database): Promise<void> {
  await db.update(iacStateKeys).set({ active: false }).where(eq(iacStateKeys.active, true));
}

export async function readIacStateHealth(
  db: Database,
  workspaceId: string,
  now = new Date(),
): Promise<IacStateBackendHealth> {
  const cutoff = new Date(now.getTime() - STATE_HEALTH_MAX_AGE_MS);
  const keys = await db.select().from(iacStateKeys);
  const active = keys.find((k) => k.active);
  const configured = Boolean(active);
  const available = Boolean(active && active.checkedAt >= cutoff);
  const reasons: string[] = [];
  if (!configured) reasons.push('NO_ACTIVE_KEY');
  else if (!available) reasons.push('WORKER_NOT_REPORTING');
  else {
    if (!active!.verified) reasons.push('KEY_VERIFICATION_FAILED');
    const usable = new Set(
      keys.filter((k) => k.verified && k.checkedAt >= cutoff).map((k) => k.keyId),
    );
    const used = await db
      .selectDistinct({ keyId: iacStateVersions.keyId })
      .from(iacStateVersions)
      .where(eq(iacStateVersions.workspaceId, workspaceId));
    if (used.some((u) => u.keyId !== active!.keyId && !usable.has(u.keyId))) {
      reasons.push('STATE_KEY_UNAVAILABLE');
    }
    const [missing] = await db
      .select({ stackId: iacStateMetadata.stackId })
      .from(iacStateMetadata)
      .where(
        and(
          eq(iacStateMetadata.workspaceId, workspaceId),
          sql`${iacStateMetadata.serial} > 0`,
          sql`not exists (select 1 from ${iacStateVersions} v where v.workspace_id = ${iacStateMetadata.workspaceId} and v.stack_id = ${iacStateMetadata.stackId} and v.serial = ${iacStateMetadata.serial})`,
        ),
      )
      .limit(1);
    if (missing) reasons.push('STATE_VERSION_MISSING');
  }
  const status: IacStateBackendStatus = !configured
    ? 'not_configured'
    : !available
      ? 'unavailable'
      : reasons.length > 0
        ? 'degraded'
        : 'operational';
  return {
    status,
    configured,
    available,
    operational: status === 'operational',
    reasons,
    lastCheckedAt: active?.checkedAt.toISOString() ?? null,
  };
}
