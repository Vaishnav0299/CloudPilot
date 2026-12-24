import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

export interface StateScope {
  workspaceId: string;
  accountId: string;
  stackId: string;
}

export interface EncryptedStateEnvelope {
  workspaceId: string;
  accountId: string;
  stackId: string;
  serial: number;
  lineage: string;
  schemaVersion: number;
  keyId: string;
  iv: string;
  authTag: string;
  ciphertext: string;
  aadHash: string;
  plaintextSha256: string;
  ciphertextSha256: string;
  createdAt: string;
}

export interface StateVersionSummary {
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

export interface StateLockRecord {
  workspaceId: string;
  stackId: string;
  runId: string;
  lockedAt: string;
}

export interface EncryptedStateBackend {
  putVersion(
    scope: StateScope,
    input: { plaintextState: string; lineage: string; serial: number; schemaVersion?: number },
  ): Promise<StateVersionSummary>;
  getVersion(scope: StateScope, serial: number): Promise<string>;
  listVersions(scope: StateScope): Promise<StateVersionSummary[]>;
  verifyIntegrity(scope: StateScope, serial: number): Promise<boolean>;
  acquireLock(scope: StateScope, runId: string, now?: Date): Promise<boolean>;
  releaseLock(scope: StateScope, runId: string): Promise<void>;
  recoverStaleLock(scope: StateScope, maxAgeMs: number, now?: Date): Promise<boolean>;
  getLock(scope: StateScope): Promise<StateLockRecord | null>;
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function buildAad(scope: StateScope, serial: number, schemaVersion: number): Buffer {
  return Buffer.from(
    `${scope.workspaceId}:${scope.accountId}:${scope.stackId}:${serial}:${schemaVersion}`,
    'utf8',
  );
}

function assertKey(key: Buffer): void {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('AES-256-GCM state encryption requires a 32-byte key');
  }
}

export function encryptStateEnvelope(input: {
  scope: StateScope;
  serial: number;
  lineage: string;
  schemaVersion?: number;
  plaintextState: string;
  keyId: string;
  key: Buffer;
  now?: Date;
}): EncryptedStateEnvelope {
  assertKey(input.key);
  const schemaVersion = input.schemaVersion ?? 1;
  const iv = randomBytes(12);
  const aad = buildAad(input.scope, input.serial, schemaVersion);
  const cipher = createCipheriv('aes-256-gcm', input.key, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(input.plaintextState, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const ciphertext = encrypted.toString('base64');

  return {
    workspaceId: input.scope.workspaceId,
    accountId: input.scope.accountId,
    stackId: input.scope.stackId,
    serial: input.serial,
    lineage: input.lineage,
    schemaVersion,
    keyId: input.keyId,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext,
    aadHash: sha256(aad.toString('utf8')),
    plaintextSha256: sha256(input.plaintextState),
    ciphertextSha256: sha256(ciphertext),
    createdAt: (input.now ?? new Date()).toISOString(),
  };
}

export function decryptStateEnvelope(input: {
  envelope: EncryptedStateEnvelope;
  expectedScope: StateScope;
  keys: Record<string, Buffer>;
}): string {
  const { envelope, expectedScope } = input;
  if (
    envelope.workspaceId !== expectedScope.workspaceId ||
    envelope.accountId !== expectedScope.accountId ||
    envelope.stackId !== expectedScope.stackId
  ) {
    throw new Error('Cross-tenant state envelope access denied');
  }
  if (sha256(envelope.ciphertext) !== envelope.ciphertextSha256) {
    throw new Error('State ciphertext integrity check failed');
  }
  const key = input.keys[envelope.keyId];
  if (!key) {
    throw new Error(`State encryption key unavailable for keyId: ${envelope.keyId}`);
  }
  assertKey(key);

  const aad = buildAad(expectedScope, envelope.serial, envelope.schemaVersion);
  if (sha256(aad.toString('utf8')) !== envelope.aadHash) {
    throw new Error('State AAD binding mismatch');
  }

  const decipher = createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(envelope.iv, 'base64'),
  );
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.authTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]).toString('utf8');

  if (sha256(plaintext) !== envelope.plaintextSha256) {
    throw new Error('State plaintext checksum mismatch');
  }
  return plaintext;
}

export function toStateVersionSummary(envelope: EncryptedStateEnvelope): StateVersionSummary {
  return {
    workspaceId: envelope.workspaceId,
    accountId: envelope.accountId,
    stackId: envelope.stackId,
    serial: envelope.serial,
    lineage: envelope.lineage,
    schemaVersion: envelope.schemaVersion,
    keyId: envelope.keyId,
    plaintextSha256: envelope.plaintextSha256,
    ciphertextSha256: envelope.ciphertextSha256,
    createdAt: envelope.createdAt,
  };
}

/**
 * In-memory AES-256-GCM encrypted versioned backend for local tests and dry-runs.
 * Supports key rotation via key map + activeKeyId.
 */
export class InMemoryEncryptedStateBackend implements EncryptedStateBackend {
  private readonly envelopes = new Map<string, EncryptedStateEnvelope[]>();
  private readonly locks = new Map<string, StateLockRecord>();

  constructor(
    private activeKeyId: string,
    private readonly keys: Record<string, Buffer>,
  ) {
    assertKey(keys[activeKeyId]!);
  }

  rotateActiveKey(keyId: string, key: Buffer): void {
    assertKey(key);
    this.keys[keyId] = key;
    this.activeKeyId = keyId;
  }

  private bucket(scope: StateScope): string {
    return `${scope.workspaceId}/${scope.accountId}/${scope.stackId}`;
  }

  async putVersion(
    scope: StateScope,
    input: { plaintextState: string; lineage: string; serial: number; schemaVersion?: number },
  ): Promise<StateVersionSummary> {
    const key = this.keys[this.activeKeyId]!;
    const envelope = encryptStateEnvelope({
      scope,
      serial: input.serial,
      lineage: input.lineage,
      schemaVersion: input.schemaVersion,
      plaintextState: input.plaintextState,
      keyId: this.activeKeyId,
      key,
    });
    const list = this.envelopes.get(this.bucket(scope)) ?? [];
    if (list.some((e) => e.serial === input.serial)) {
      throw new Error(`State version serial ${input.serial} already exists`);
    }
    list.push(envelope);
    this.envelopes.set(this.bucket(scope), list);
    return toStateVersionSummary(envelope);
  }

  async getVersion(scope: StateScope, serial: number): Promise<string> {
    const envelope = this.envelopes.get(this.bucket(scope))?.find((e) => e.serial === serial);
    if (!envelope) throw new Error('State version not found');
    return decryptStateEnvelope({ envelope, expectedScope: scope, keys: this.keys });
  }

  async listVersions(scope: StateScope): Promise<StateVersionSummary[]> {
    return (this.envelopes.get(this.bucket(scope)) ?? []).map(toStateVersionSummary);
  }

  async verifyIntegrity(scope: StateScope, serial: number): Promise<boolean> {
    try {
      await this.getVersion(scope, serial);
      return true;
    } catch {
      return false;
    }
  }

  async acquireLock(scope: StateScope, runId: string, now = new Date()): Promise<boolean> {
    const key = this.bucket(scope);
    const existing = this.locks.get(key);
    if (existing && existing.runId !== runId) return false;
    this.locks.set(key, {
      workspaceId: scope.workspaceId,
      stackId: scope.stackId,
      runId,
      lockedAt: now.toISOString(),
    });
    return true;
  }

  async releaseLock(scope: StateScope, runId: string): Promise<void> {
    const key = this.bucket(scope);
    if (this.locks.get(key)?.runId === runId) {
      this.locks.delete(key);
    }
  }

  async recoverStaleLock(scope: StateScope, maxAgeMs: number, now = new Date()): Promise<boolean> {
    const key = this.bucket(scope);
    const existing = this.locks.get(key);
    if (!existing) return false;
    if (now.getTime() - Date.parse(existing.lockedAt) > maxAgeMs) {
      this.locks.delete(key);
      return true;
    }
    return false;
  }

  async getLock(scope: StateScope): Promise<StateLockRecord | null> {
    return this.locks.get(this.bucket(scope)) ?? null;
  }
}
