import { createSecurityRouter } from './routes/security.js';
import { createIacRouter } from './routes/iac.js';
import {observeRequest} from './telemetry.js';
import { createMonitoringRouter } from './routes/monitoring.js';
import { createFinOpsRouter } from './routes/finops.js';
import { createOperationsRouter } from './routes/operations.js';
import { randomUUID } from 'node:crypto';
import { sql } from '@cloudpilot/db';
import { AppError, isAppError, redactSensitive, redactString, toErrorPayload } from '@cloudpilot/shared';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import type { AppDeps, AppEnv } from './context.js';
import { createCloudAccountsRouter } from './routes/cloud-accounts.js';
import { createInventoryRouter } from './routes/inventory.js';
import { createProvidersRouter } from './routes/providers.js';
import { createWorkspacesRouter } from './routes/workspaces.js';

export function createApp(deps: AppDeps): Hono<AppEnv> {
  const app = new Hono<AppEnv>();
  app.use('*', observeRequest);

  app.use('*', async (c, next) => {
    const requestId = c.req.header('x-correlation-id')?.trim();
    const correlationId = requestId && /^[\w.-]{1,128}$/.test(requestId) && redactString(requestId) === requestId
      ? requestId : randomUUID();
    c.set('correlationId', correlationId);
    c.header('x-correlation-id', correlationId);
    await next();
  });

  app.use(
    '*',
    cors({
      origin: deps.config.webOrigins,
      allowHeaders: ['Content-Type', 'Authorization', 'Idempotency-Key', 'x-correlation-id', 'X-Content-SHA256'],
      allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      credentials: true,
    }),
  );

  app.get('/health', async (c) => {
    let dbHealthy: boolean;
    try {
      await deps.db.execute(sql`SELECT 1`);
      dbHealthy = true;
    } catch {
      dbHealthy = false;
    }

    const [secretsHealth, queueHealth] = await Promise.all([
      deps.secretStore.healthCheck(),
      deps.syncQueue.healthCheck(),
    ]);

    const healthy = dbHealthy && secretsHealth.healthy && queueHealth.healthy;
    return c.json(
      {
        ...(process.env.CLOUDPILOT_E2E_ID && c.req.header('x-cloudpilot-test') === process.env.CLOUDPILOT_E2E_ID
          ? { testStack: true } : {}),
        status: healthy ? 'ok' : 'degraded',
        dependencies: {
          postgres: dbHealthy ? 'ok' : 'unavailable',
          secrets: secretsHealth.healthy ? 'ok' : 'unavailable',
          secretsMode: secretsHealth.mode ?? 'dev',
          secretsTls: Boolean(secretsHealth.tlsEnabled),
          redisQueue: queueHealth.healthy ? 'ok' : 'unavailable',
        },
      },
      healthy ? 200 : 503,
    );
  });

  app.all('/api/auth/*', (c) => deps.auth.handler(c.req.raw));

  app.route('/api/workspaces/:workspaceId/finops', createFinOpsRouter(deps));
  app.route('/api/workspaces/:workspaceId/security', createSecurityRouter(deps));
  app.route('/api/workspaces/:workspaceId/iac', createIacRouter(deps));
  app.route('/api/workspaces/:workspaceId/monitoring', createMonitoringRouter(deps));
  app.route('/api/providers', createProvidersRouter(deps));
  app.route('/api/workspaces/:workspaceId/management', createOperationsRouter(deps));
  app.route('/api/workspaces', createWorkspacesRouter(deps));
  app.route('/api/workspaces', createCloudAccountsRouter(deps));
  app.route('/api/workspaces', createInventoryRouter(deps));

  app.notFound((c) => {
    return c.json(
      toErrorPayload(
        new AppError({
          code: 'NOT_FOUND',
          statusCode: 404,
          message: 'Route not found',
        }),
      ),
      404,
    );
  });

  app.onError((err, c) => {
    if (isAppError(err)) {
      const safeError = new AppError({
        code: err.code,
        statusCode: err.statusCode,
        message: redactString(err.message),
        retryable: err.retryable,
        details: err.details
          ? (redactSensitive(err.details) as Record<string, unknown>)
          : undefined,
      });
      return c.json(toErrorPayload(safeError), err.statusCode as ContentfulStatusCode);
    }

    console.error('[api:error]', {
      correlationId: c.get('correlationId'),
      path: c.req.path,
      error: err.name,
    });

    return c.json(
      toErrorPayload(
        new AppError({
          code: 'INTERNAL_ERROR',
          statusCode: 500,
          message: 'Internal server error',
        }),
      ),
      500,
    );
  });

  return app;
}
