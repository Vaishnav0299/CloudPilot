import {
  accountCredentialRefs, cancelIacStatePurges, iacPlanRuns, iacStateVersions, managementTransaction, resourceLocks,
} from '@cloudpilot/db';
import { managementRef } from '@cloudpilot/secrets';
import { createHash, randomUUID } from 'node:crypto';
import { and, count, desc, eq, inArray, isNull, cloudAccounts, cloudResources, syncRuns } from '@cloudpilot/db';
import { ProviderError, type CloudProviderAdapter } from '@cloudpilot/provider-core';
import { assertAccountSecretRef, buildSecretRef, type SecretStore } from '@cloudpilot/secrets';
import {
  AppError,
  decodeOffsetCursor,
  encodeOffsetCursor,
  onboardCloudAccountSchema,
  paginationQuerySchema,
  reconnectCloudAccountSchema,
  redactString,
  sanitizeMetadata,
  type CloudAccountDto,
  type ServiceScopeSummary,
  type SyncRunDto,
} from '@cloudpilot/shared';
import { zValidator } from '@hono/zod-validator';
import { Hono } from 'hono';
import { recordAuditLog } from '../audit.js';
import type { AppDeps, AppEnv } from '../context.js';
import { getClientMeta, requireAuth, requireWorkspacePermission } from '../middleware/auth-rbac.js';
import { executeIdempotent } from '../middleware/idempotency.js';

async function ensureSecureSecretsForProvider(
  secretStore: SecretStore,
  adapter: CloudProviderAdapter,
): Promise<void> {
  if (!adapter.requiresSecureSecretStore) {
    return;
  }
  const readiness = await secretStore.getRealProviderReadiness();
  if (!readiness.ready) {
    throw new AppError({
      code: 'SECURE_SECRETS_REQUIRED',
      statusCode: 503,
      message:
        readiness.reason ??
        `Real provider '${adapter.providerId}' requires hardened OpenBao with TLS and non-root runtime authentication`,
    });
  }
}

export function mapProviderErrorToAppError(err: unknown): AppError {
  if (err instanceof AppError) {
    return err;
  }
  if (err instanceof ProviderError) {
    switch (err.code) {
      case 'AUTH_FAILED':
        return new AppError({
          code: 'PROVIDER_AUTH_FAILED',
          statusCode: 400,
          message: err.message,
          retryable: false,
          details: err.details,
          cause: err,
        });
      case 'PERMISSION_DENIED':
        return new AppError({
          code: 'PROVIDER_PERMISSION_DENIED',
          statusCode: 403,
          message: err.message,
          retryable: false,
          details: err.details,
          cause: err,
        });
      case 'RATE_LIMITED':
        return new AppError({
          code: 'PROVIDER_RATE_LIMITED',
          statusCode: 429,
          message: err.message,
          retryable: true,
          details: err.details,
          cause: err,
        });
      case 'INVALID_CONFIG':
        return new AppError({
          code: 'VALIDATION_ERROR',
          statusCode: 400,
          message: err.message,
          retryable: false,
          details: err.details,
          cause: err,
        });
      default:
        return new AppError({
          code: 'PROVIDER_UNAVAILABLE',
          statusCode: 502,
          message: err.message,
          retryable: err.retryable,
          details: err.details,
          cause: err,
        });
    }
  }
  return new AppError({
    code: 'INTERNAL_ERROR',
    statusCode: 500,
    message: 'Unexpected provider integration failure',
    cause: err,
  });
}

export function isAccountStale(
  row: { lastSyncedAt: Date | null; lastSyncStatus: 'succeeded' | 'failed' | null },
  staleAfterMinutes: number,
): boolean {
  if (row.lastSyncStatus === 'failed') {
    return true;
  }
  if (!row.lastSyncedAt) {
    return false;
  }
  return Date.now() - row.lastSyncedAt.getTime() > staleAfterMinutes * 60_000;
}

function extractScopeStatuses(
  metadata: Record<string, unknown>,
  previous: ServiceScopeSummary[] = [],
): ServiceScopeSummary[] {
  if (!Array.isArray(metadata.scopeStatuses)) return previous;
  const prior = new Map(previous.map((scope) => [scope.scopeKey, scope]));
  // A probe can read a single item or zone. Only discovery can refresh inventory.
  return (metadata.scopeStatuses as ServiceScopeSummary[]).map((probe) => {
    if (probe.scopeKey === 'account') return probe;
    const existing = prior.get(probe.scopeKey);
    return {
      ...probe,
      resourceCount: existing?.resourceCount ?? 0,
      lastSyncedAt: existing?.lastSyncedAt ?? null,
      stale: Boolean(existing?.stale || (existing?.lastSyncedAt && probe.status !== 'authorized')),
    };
  });
}

export function toCloudAccountDto(
  row: typeof cloudAccounts.$inferSelect,
  staleAfterMinutes: number,
  resourceCount = 0,
): CloudAccountDto {
  const scopeStatuses = row.scopeStatuses ?? [];
  const hasPartialSync =
    row.lastErrorCode === 'PARTIAL_SYNC' ||
    scopeStatuses.some(
      (s) => s.status === 'permission_denied' || s.status === 'temporarily_unavailable',
    );
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    providerId: row.providerId,
    displayName: row.displayName,
    externalAccountId: row.externalAccountId,
    status: row.status,
    hasSecretRef: Boolean(row.secretRef),
    capabilities: row.capabilities,
    metadata: sanitizeMetadata(row.metadata),
    lastSyncedAt: row.lastSyncedAt ? row.lastSyncedAt.toISOString() : null,
    lastSyncStatus: row.lastSyncStatus,
    lastErrorCode: row.lastErrorCode,
    lastErrorMessage: row.lastErrorMessage,
    isStale: isAccountStale(row, staleAfterMinutes),
    resourceCount,
    credentialVersion: row.credentialVersion,
    scopeStatuses,
    hasPartialSync,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

function toSyncRunDto(
  row: typeof syncRuns.$inferSelect,
  account: { displayName: string; providerId: CloudAccountDto['providerId'] },
): SyncRunDto {
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    cloudAccountId: row.cloudAccountId,
    cloudAccountName: account.displayName,
    providerId: account.providerId,
    jobId: row.jobId,
    trigger: row.trigger,
    status: row.status,
    discoveredCount: row.discoveredCount,
    createdCount: row.createdCount,
    updatedCount: row.updatedCount,
    deletedCount: row.deletedCount,
    errorCode: row.errorCode,
    errorMessage: row.errorMessage,
    correlationId: row.correlationId,
    credentialVersion: row.credentialVersion,
    serviceResults: row.serviceResults ?? [],
    startedAt: row.startedAt ? row.startedAt.toISOString() : null,
    finishedAt: row.finishedAt ? row.finishedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export function createCloudAccountsRouter(deps: AppDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.use('*', requireAuth(deps));

  router.get(
    '/:workspaceId/cloud-accounts',
    requireWorkspacePermission(deps, 'cloud_account:read'),
    zValidator('query', paginationQuerySchema, (result) => {
      if (!result.success) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          statusCode: 400,
          message: 'Invalid pagination query parameters',
        });
      }
    }),
    async (c) => {
      const ws = c.get('workspace');
      const query = c.req.valid('query');
      const offset = decodeOffsetCursor(query.cursor);

      const [totalRow] = await deps.db
        .select({ total: count() })
        .from(cloudAccounts)
        .where(eq(cloudAccounts.workspaceId, ws.workspaceId));

      const rows = await deps.db
        .select()
        .from(cloudAccounts)
        .where(eq(cloudAccounts.workspaceId, ws.workspaceId))
        .orderBy(desc(cloudAccounts.createdAt), desc(cloudAccounts.id))
        .limit(query.limit)
        .offset(offset);

      const totalCount = totalRow?.total ?? 0;
      const nextOffset = offset + rows.length;
      const nextCursor = nextOffset < totalCount ? encodeOffsetCursor(nextOffset) : null;

      const countMap = new Map<string, number>();
      if (rows.length > 0) {
        const counts = await deps.db
          .select({
            cloudAccountId: cloudResources.cloudAccountId,
            total: count(),
          })
          .from(cloudResources)
          .where(
            and(
              eq(cloudResources.workspaceId, ws.workspaceId),
              inArray(
                cloudResources.cloudAccountId,
                rows.map((r) => r.id),
              ),
              isNull(cloudResources.deletedAt),
            ),
          )
          .groupBy(cloudResources.cloudAccountId);
        for (const cRow of counts) {
          countMap.set(cRow.cloudAccountId, cRow.total);
        }
      }

      return c.json({
        items: rows.map((row) =>
          toCloudAccountDto(row, deps.config.SYNC_STALE_AFTER_MINUTES, countMap.get(row.id) ?? 0),
        ),
        nextCursor,
        totalCount,
      });
    },
  );

  router.post(
    '/:workspaceId/cloud-accounts',
    requireWorkspacePermission(deps, 'cloud_account:onboard'),
    zValidator('json', onboardCloudAccountSchema, (result) => {
      if (!result.success) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          statusCode: 400,
          message: result.error.issues[0]?.message ?? 'Invalid onboarding payload',
        });
      }
    }),
    async (c) => {
      const ws = c.get('workspace');
      const authUser = c.get('authUser');
      const correlationId = c.get('correlationId');
      const input = c.req.valid('json');
      const meta = getClientMeta(c.req.raw.headers);

      // Hash non-secret metadata plus a one-way digest of credentials without storing secrets.
      const credentialsDigest = createHash('sha256')
        .update(JSON.stringify(input.credentials))
        .digest('hex');
      const idempotencyBasis = {
        providerId: input.providerId,
        displayName: input.displayName,
        config: input.config ?? null,
        credentialsDigest,
      };

      return executeIdempotent({
        db: deps.db,
        c,
        workspaceId: ws.workspaceId,
        rawBody: idempotencyBasis,
        statusCode: 201,
        run: async () => {
          const adapter = deps.registry.get(input.providerId);
          await ensureSecureSecretsForProvider(deps.secretStore, adapter);

          const submittedToken = input.credentials.apiToken;
          if (typeof submittedToken === 'string' && submittedToken.trim() &&
              input.displayName.includes(submittedToken.trim())) {
            throw new AppError({ code: 'VALIDATION_ERROR', statusCode: 400,
              message: 'Use a display name that does not contain credentials' });
          }
          let validated;
          try {
            validated = await adapter.validateCredentials(input.credentials, input.config);
          } catch (err) {
            await recordAuditLog(deps.db, {
              workspaceId: ws.workspaceId,
              actorUserId: authUser.id,
              actorRole: ws.role,
              action: 'cloud_account.onboard_failed',
              targetType: 'cloud_account',
              outcome: 'failure',
              ipAddress: meta.ipAddress,
              userAgent: meta.userAgent,
              metadata: {
                providerId: input.providerId,
                displayName: input.displayName,
                reason: err instanceof Error ? redactString(err.message) : 'Validation failed',
              },
            });
            throw mapProviderErrorToAppError(err);
          }

          const duplicate = await deps.db
            .select({ id: cloudAccounts.id })
            .from(cloudAccounts)
            .where(
              and(
                eq(cloudAccounts.workspaceId, ws.workspaceId),
                eq(cloudAccounts.providerId, input.providerId),
                eq(cloudAccounts.externalAccountId, validated.externalAccountId),
              ),
            )
            .limit(1);

          if (duplicate[0]) {
            throw new AppError({
              code: 'CONFLICT',
              statusCode: 409,
              message: `Cloud account '${validated.externalAccountId}' is already connected to this workspace`,
            });
          }

          const accountId = randomUUID();
          const syncRunId = randomUUID();
          const secretRef = buildSecretRef({
            mount: deps.config.OPENBAO_MOUNT,
            workspaceId: ws.workspaceId,
            accountId,
          });

          // Store credentials only in OpenBao before inserting DB row with opaque secretRef.
          await deps.secretStore.putSecret(secretRef, adapter.credentialSchema.parse(input.credentials));

          let insertedAccount: typeof cloudAccounts.$inferSelect | undefined;
          let insertedSyncRun: typeof syncRuns.$inferSelect | undefined;

          try {
            const txResult = await deps.db.transaction(async (tx) => {
              const initialScopes = extractScopeStatuses(validated.metadata);
              const [acc] = await tx
                .insert(cloudAccounts)
                .values({
                  id: accountId,
                  workspaceId: ws.workspaceId,
                  providerId: input.providerId,
                  displayName: input.displayName,
                  externalAccountId: validated.externalAccountId,
                  status: 'syncing',
                  secretRef,
                  capabilities: validated.capabilities,
                  metadata: sanitizeMetadata(validated.metadata),
                  credentialVersion: 1,
                  scopeStatuses: initialScopes,
                  createdBy: authUser.id,
                })
                .returning();

              const [run] = await tx
                .insert(syncRuns)
                .values({
                  id: syncRunId,
                  workspaceId: ws.workspaceId,
                  cloudAccountId: accountId,
                  trigger: 'onboarding',
                  status: 'queued',
                  credentialVersion: 1,
                  correlationId,
                  triggeredBy: authUser.id,
                })
                .returning();

              return { acc, run };
            });

            insertedAccount = txResult.acc;
            insertedSyncRun = txResult.run;
          } catch (dbErr) {
            await deps.secretStore.deleteSecret(secretRef).catch(() => {});
            throw dbErr;
          }

          if (!insertedAccount || !insertedSyncRun) {
            await deps.secretStore.deleteSecret(secretRef).catch(() => {});
            throw new AppError({
              code: 'INTERNAL_ERROR',
              statusCode: 500,
              message: 'Failed to persist cloud account onboarding records',
            });
          }

          try {
            const jobId = await deps.syncQueue.enqueueSync({
              syncRunId,
              workspaceId: ws.workspaceId,
              cloudAccountId: accountId,
              correlationId,
              trigger: 'onboarding',
              credentialVersion: 1,
            });
            const [updatedRun] = await deps.db
              .update(syncRuns)
              .set({ jobId })
              .where(eq(syncRuns.id, syncRunId))
              .returning();
            if (updatedRun) {
              insertedSyncRun = updatedRun;
            }
          } catch {
            // The scheduler republishes committed rows lacking a BullMQ job ID.
            console.warn('[api] Initial sync publication deferred', { syncRunId });
          }

          await recordAuditLog(deps.db, {
            workspaceId: ws.workspaceId,
            actorUserId: authUser.id,
            actorRole: ws.role,
            action: 'cloud_account.onboarded',
            targetType: 'cloud_account',
            targetId: accountId,
            outcome: 'success',
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
            metadata: {
              providerId: input.providerId,
              externalAccountId: validated.externalAccountId,
              displayName: input.displayName,
              syncRunId,
            },
          });

          return {
            account: toCloudAccountDto(insertedAccount, deps.config.SYNC_STALE_AFTER_MINUTES),
            syncRun: toSyncRunDto(insertedSyncRun, {
              displayName: insertedAccount.displayName,
              providerId: insertedAccount.providerId,
            }),
          };
        },
      });
    },
  );

  router.post(
    '/:workspaceId/cloud-accounts/:accountId/validate',
    requireWorkspacePermission(deps, 'cloud_account:validate'),
    async (c) => {
      const ws = c.get('workspace');
      const authUser = c.get('authUser');
      const accountId = c.req.param('accountId');
      const meta = getClientMeta(c.req.raw.headers);

      const rows = await deps.db
        .select()
        .from(cloudAccounts)
        .where(and(eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId)))
        .limit(1);

      const account = rows[0];
      if (!account) {
        throw new AppError({
          code: 'NOT_FOUND',
          statusCode: 404,
          message: 'Cloud account not found in this workspace',
        });
      }

      if (account.detachedAt) {
        throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Reconnect this account first.' });
      }

      const adapter = deps.registry.get(account.providerId);
      await ensureSecureSecretsForProvider(deps.secretStore, adapter);
      assertAccountSecretRef(account);
      const credentials = await deps.secretStore.getSecret(account.secretRef);
      const health = await adapter.healthCheck(credentials);

      let refreshedCapabilities = account.capabilities;
      let refreshedMetadata = account.metadata;
      let refreshedScopes = account.scopeStatuses ?? [];
      if (health.healthy) {
        const validated = await adapter.validateCredentials(credentials);
        if (validated.externalAccountId !== account.externalAccountId) {
          throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Account identity changed' });
        }
        refreshedCapabilities = validated.capabilities;
        refreshedMetadata = sanitizeMetadata(validated.metadata);
        refreshedScopes = extractScopeStatuses(validated.metadata, refreshedScopes);
      }

      const [updated] = await deps.db
        .update(cloudAccounts)
        .set({
          status: account.status === 'syncing' ? 'syncing' : health.status,
          capabilities: refreshedCapabilities,
          metadata: refreshedMetadata,
          scopeStatuses: refreshedScopes,
          lastErrorCode: health.healthy ? null : health.status.toUpperCase(),
          lastErrorMessage: health.healthy ? null : (health.message ?? 'Health check failed'),
          updatedAt: new Date(),
        })
        .where(and(
          eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId),
          eq(cloudAccounts.credentialVersion, account.credentialVersion),
          eq(cloudAccounts.status, account.status),
          account.lastSyncedAt ? eq(cloudAccounts.lastSyncedAt, account.lastSyncedAt) : isNull(cloudAccounts.lastSyncedAt),
        ))
        .returning();
      if (!updated) {
        throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Account changed during validation. Refresh and retry.' });
      }

      const [countRow] = await deps.db
        .select({ total: count() })
        .from(cloudResources)
        .where(and(eq(cloudResources.cloudAccountId, accountId), isNull(cloudResources.deletedAt)));

      await recordAuditLog(deps.db, {
        workspaceId: ws.workspaceId,
        actorUserId: authUser.id,
        actorRole: ws.role,
        action: 'cloud_account.validated',
        targetType: 'cloud_account',
        targetId: accountId,
        outcome: health.healthy ? 'success' : 'failure',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: { status: health.status },
      });

      return c.json({
        account: toCloudAccountDto(
          updated ?? account,
          deps.config.SYNC_STALE_AFTER_MINUTES,
          countRow?.total ?? 0,
        ),
      });
    },
  );

  router.post(
    '/:workspaceId/cloud-accounts/:accountId/reconnect',
    requireWorkspacePermission(deps, 'cloud_account:onboard'),
    zValidator('json', reconnectCloudAccountSchema, (result) => {
      if (!result.success) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          statusCode: 400,
          message: result.error.issues[0]?.message ?? 'Invalid credential payload',
        });
      }
    }),
    async (c) => {
      const ws = c.get('workspace');
      const authUser = c.get('authUser');
      const correlationId = c.get('correlationId');
      const accountId = c.req.param('accountId');
      const input = c.req.valid('json');
      const meta = getClientMeta(c.req.raw.headers);

      const rows = await deps.db
        .select()
        .from(cloudAccounts)
        .where(and(eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId)))
        .limit(1);

      const account = rows[0];
      if (!account) {
        throw new AppError({
          code: 'NOT_FOUND',
          statusCode: 404,
          message: 'Cloud account not found in this workspace',
        });
      }

      const adapter = deps.registry.get(account.providerId);
      await ensureSecureSecretsForProvider(deps.secretStore, adapter);
      let validated;
      try {
        validated = await adapter.validateCredentials(input.credentials, input.config);
      } catch (err) {
        throw mapProviderErrorToAppError(err);
      }

      if (validated.externalAccountId !== account.externalAccountId) {
        throw new AppError({
          code: 'CONFLICT',
          statusCode: 409,
          message: 'Updated credentials belong to a different upstream external account ID',
        });
      }

      assertAccountSecretRef(account);

      const nextCredentialVersion = account.credentialVersion + 1;
      const syncRunId = randomUUID();
      const now = new Date();

      const { updated, run } = await deps.db.transaction(async (tx) => {
        const [locked] = await tx.select().from(cloudAccounts).where(and(
          eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId),
          eq(cloudAccounts.credentialVersion, account.credentialVersion),
        )).for('update');
        if (!locked) throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Account changed during rotation' });
        await tx
          .update(syncRuns)
          .set({
            status: 'failed',
            errorCode: 'SUPERSEDED_BY_ROTATION',
            errorMessage: 'Superseded by credential rotation',
            finishedAt: now,
          })
          .where(and(eq(syncRuns.cloudAccountId, accountId), inArray(syncRuns.status, ['queued', 'running'])));

        const [updatedAcc] = await tx
          .update(cloudAccounts)
          .set({
            status: 'syncing',
            capabilities: validated.capabilities,
            metadata: sanitizeMetadata(validated.metadata),
            credentialVersion: nextCredentialVersion,
            detachedAt: null,
            scopeStatuses: extractScopeStatuses(validated.metadata, locked.scopeStatuses ?? []),
            lastErrorCode: null,
            lastErrorMessage: null,
            updatedAt: now,
          })
          .where(and(eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId)))
          .returning();

        const [createdRun] = await tx
          .insert(syncRuns)
          .values({
            id: syncRunId,
            workspaceId: ws.workspaceId,
            cloudAccountId: accountId,
            trigger: 'manual',
            status: 'queued',
            credentialVersion: nextCredentialVersion,
            correlationId,
            triggeredBy: authUser.id,
          })
          .returning();

        await cancelIacStatePurges(tx, ws.workspaceId, accountId, authUser.id, ws.role, now);
        await deps.secretStore.putSecret(account.secretRef, adapter.credentialSchema.parse(input.credentials));
        return { updated: updatedAcc, run: createdRun };
      });

      if (!run) {
        throw new AppError({
          code: 'INTERNAL_ERROR',
          statusCode: 500,
          message: 'Failed to persist reconnect sync run',
        });
      }

      const jobId = await deps.syncQueue.enqueueSync({
        syncRunId,
        workspaceId: ws.workspaceId,
        cloudAccountId: accountId,
        correlationId,
        trigger: 'manual',
        credentialVersion: nextCredentialVersion,
      }).catch(() => null);

      if (jobId) await deps.db.update(syncRuns).set({ jobId }).where(eq(syncRuns.id, syncRunId));

      await recordAuditLog(deps.db, {
        workspaceId: ws.workspaceId,
        actorUserId: authUser.id,
        actorRole: ws.role,
        action: 'cloud_account.reconnected',
        targetType: 'cloud_account',
        targetId: accountId,
        outcome: 'success',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: { syncRunId },
      });

      return c.json({
        account: toCloudAccountDto(updated ?? account, deps.config.SYNC_STALE_AFTER_MINUTES),
        syncRun: toSyncRunDto(
          { ...run, jobId },
          { displayName: account.displayName, providerId: account.providerId },
        ),
      });
    },
  );

  router.post(
    '/:workspaceId/cloud-accounts/:accountId/sync',
    requireWorkspacePermission(deps, 'cloud_account:sync'),
    async (c) => {
      const ws = c.get('workspace');
      const authUser = c.get('authUser');
      const correlationId = c.get('correlationId');
      const accountId = c.req.param('accountId');
      const meta = getClientMeta(c.req.raw.headers);

      return executeIdempotent({
        db: deps.db,
        c,
        workspaceId: ws.workspaceId,
        rawBody: { accountId },
        statusCode: 202,
        run: async () => {
          const rows = await deps.db
            .select()
            .from(cloudAccounts)
            .where(
              and(eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId)),
            )
            .limit(1);

          const account = rows[0];
          if (!account) {
            throw new AppError({
              code: 'NOT_FOUND',
              statusCode: 404,
              message: 'Cloud account not found in this workspace',
            });
          }

          await ensureSecureSecretsForProvider(deps.secretStore, deps.registry.get(account.providerId));
          const syncRunId = randomUUID();
          const run = await deps.db.transaction(async (tx) => {
            const [locked] = await tx.select().from(cloudAccounts).where(and(
              eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId),
              eq(cloudAccounts.credentialVersion, account.credentialVersion),
            )).for('update');
            if (!locked) throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Account changed before sync' });
            if (locked.detachedAt) throw new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Reconnect this account first.' });
            const [busy] = await tx.select().from(syncRuns).where(and(
              eq(syncRuns.cloudAccountId, accountId),
              inArray(syncRuns.status, ['queued', 'running']),
            )).limit(1);
            if (busy) return busy;
            await tx.update(cloudAccounts).set({ status: 'syncing', updatedAt: new Date() })
              .where(eq(cloudAccounts.id, accountId));
            const [created] = await tx.insert(syncRuns)
              .values({
                id: syncRunId,
                workspaceId: ws.workspaceId,
                cloudAccountId: accountId,
                trigger: 'manual',
                status: 'queued',
                credentialVersion: account.credentialVersion,
                correlationId,
                triggeredBy: authUser.id,
              })
              .returning();

            return created;
          });
          if (!run) throw new AppError({ code: 'INTERNAL_ERROR', statusCode: 500, message: 'Cannot queue sync' });
          if (run.id !== syncRunId) return { syncRun: toSyncRunDto(run, account) };

          const jobId = await deps.syncQueue.enqueueSync({
            syncRunId,
            workspaceId: ws.workspaceId,
            cloudAccountId: accountId,
            correlationId,
            trigger: 'manual',
            credentialVersion: account.credentialVersion,
          }).catch(() => null);

          const [updatedRun] = await deps.db
            .update(syncRuns)
            .set({ jobId })
            .where(eq(syncRuns.id, syncRunId))
            .returning();

          await recordAuditLog(deps.db, {
            workspaceId: ws.workspaceId,
            actorUserId: authUser.id,
            actorRole: ws.role,
            action: 'cloud_account.sync_requested',
            targetType: 'cloud_account',
            targetId: accountId,
            outcome: 'success',
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
            metadata: { syncRunId },
          });

          return {
            syncRun: toSyncRunDto(updatedRun ?? run, {
              displayName: account.displayName,
              providerId: account.providerId,
            }),
          };
        },
      });
    },
  );

  router.delete(
    '/:workspaceId/cloud-accounts/:accountId',
    requireWorkspacePermission(deps, 'cloud_account:disconnect'),
    async (c) => {
      const ws = c.get('workspace');
      const authUser = c.get('authUser');
      const accountId = c.req.param('accountId');
      const meta = getClientMeta(c.req.raw.headers);

      const rows = await deps.db
        .select()
        .from(cloudAccounts)
        .where(and(eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId)))
        .limit(1);

      const account = rows[0];
      if (!account) {
        throw new AppError({
          code: 'NOT_FOUND',
          statusCode: 404,
          message: 'Cloud account not found in this workspace',
        });
      }

      await ensureSecureSecretsForProvider(deps.secretStore, deps.registry.get(account.providerId));
      assertAccountSecretRef(account);
      const changed = () =>
        new AppError({ code: 'CONFLICT', statusCode: 409, message: 'Account changed during disconnect' });
      const conflict = (message: string) => new AppError({ code: 'CONFLICT', statusCode: 409, message });
      // Holds the workspace, so no plan, state write, or purge can start while this decides.
      const detached = await managementTransaction(deps.db, ws.workspaceId, async (tx) => {
        const owner = and(
          eq(cloudAccounts.id, accountId), eq(cloudAccounts.workspaceId, ws.workspaceId),
          eq(cloudAccounts.credentialVersion, account.credentialVersion),
        );
        const [current] = await tx.select().from(cloudAccounts).where(owner).for('update');
        if (!current) throw changed();
        const [locked] = await tx.select().from(resourceLocks).where(and(
          eq(resourceLocks.workspaceId, ws.workspaceId), eq(resourceLocks.accountId, accountId)));
        if (locked) throw conflict('Resolve the pending operation before disconnecting.');
        const [plan] = await tx.select({ id: iacPlanRuns.id }).from(iacPlanRuns).where(and(
          eq(iacPlanRuns.workspaceId, ws.workspaceId), eq(iacPlanRuns.accountId, accountId),
          inArray(iacPlanRuns.state, ['queued', 'running']))).limit(1);
        if (plan) throw conflict('Cancel the active IaC plan before disconnecting.');
        const [state] = await tx.select({ id: iacStateVersions.id }).from(iacStateVersions).where(and(
          eq(iacStateVersions.workspaceId, ws.workspaceId), eq(iacStateVersions.accountId, accountId))).limit(1);
        if (state && current.detachedAt) {
          throw conflict('This account is already disconnected. Purge its saved IaC state before removing it.');
        }
        const now = new Date();
        const [access] = await tx.select().from(accountCredentialRefs).where(and(
          eq(accountCredentialRefs.workspaceId, ws.workspaceId), eq(accountCredentialRefs.accountId, accountId)));
        if (access?.secretRef) {
          const readiness = await deps.secretStore.getRealProviderReadiness();
          if (!readiness.ready) throw new AppError({ code: 'SECURE_SECRETS_REQUIRED', statusCode: 503, message: 'Restore hardened OpenBao before disconnecting.' });
        }
        if (state) {
          // Deleting the account would delete its state history, so it is kept without credentials.
          await tx.update(syncRuns).set({
            status: 'failed', errorCode: 'ACCOUNT_DISCONNECTED', errorMessage: 'The account was disconnected', finishedAt: now,
          }).where(and(eq(syncRuns.cloudAccountId, accountId), inArray(syncRuns.status, ['queued', 'running'])));
          await tx.update(accountCredentialRefs).set({ secretRef: null, enabled: false, expiresAt: now }).where(and(
            eq(accountCredentialRefs.workspaceId, ws.workspaceId), eq(accountCredentialRefs.accountId, accountId)));
          await tx.update(cloudAccounts).set({
            status: 'disconnected', detachedAt: now, updatedAt: now,
            // Work that still holds the old version can no longer record results.
            credentialVersion: account.credentialVersion + 1,
          }).where(owner);
        } else {
          await tx.delete(cloudAccounts).where(owner);
        }
        // Last, so that a failure here undoes everything above and the request can be repeated.
        if (access?.secretRef) await deps.secretStore.deleteSecret(managementRef(ws.workspaceId, accountId));
        await deps.secretStore.deleteSecret(account.secretRef);
        return Boolean(state);
      });

      await recordAuditLog(deps.db, {
        workspaceId: ws.workspaceId,
        actorUserId: authUser.id,
        actorRole: ws.role,
        action: detached ? 'cloud_account.detached' : 'cloud_account.disconnected',
        targetType: 'cloud_account',
        targetId: accountId,
        outcome: 'success',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: {
          providerId: account.providerId,
          displayName: account.displayName,
          externalAccountId: account.externalAccountId,
          stateRetained: detached,
        },
      });

      return c.json({ deleted: !detached, stateRetained: detached });
    },
  );

  return router;
}
