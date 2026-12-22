import { ProviderError, withRateLimitRetry } from '@cloudpilot/provider-core';
import { z } from 'zod';
import {
  cloudflareAccountResultSchema,
  cloudflareD1Schema,
  cloudflareNamespaceSchema,
  cloudflareTunnelSchema,
  cloudflareQueueSchema,
  cloudflareDnsRecordSchema,
  cloudflarePagesProjectSchema,
  cloudflareR2BucketsResultSchema,
  cloudflareWorkerScriptSchema,
  cloudflareZoneSchema,
  createCloudflareEnvelopeSchema,
  tokenVerifyResultSchema,
  type CloudflareApiErrorItem,
  type CloudflareDnsRecord,
  type CloudflarePagesProject,
  type CloudflareR2Bucket,
  type CloudflareWorkerScript,
  type CloudflareZone,
} from './schemas.js';

export const CLOUDFLARE_API_BASE_URL = 'https://api.cloudflare.com/client/v4';
const MAX_PAGINATION_PAGES = 500;
const DEFAULT_PAGES_PER_PAGE = 10;

interface PageInfo {
  page?: number;
  per_page?: number;
  total_pages?: number;
  total_count?: number;
  count?: number;
  cursor?: string;
}

export type CloudflareHttpTransport = (url: string, init: RequestInit) => Promise<Response>;

export interface CloudflareClientOptions {
  apiToken: string;
  timeoutMs?: number;
  maxConcurrent?: number;
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  jitterRatio?: number;
  transport?: CloudflareHttpTransport;
  sleep?: (ms: number) => Promise<void>;
  logger?: (level: 'info' | 'warn' | 'error', message: string, meta?: Record<string, unknown>) => void;
}

class ConcurrencySemaphore {
  private active = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(private readonly maxConcurrent: number) {}

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= this.maxConcurrent) {
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve);
      });
    }
    this.active += 1;
    try {
      return await fn();
    } finally {
      this.active -= 1;
      const next = this.waiters.shift();
      if (next) {
        next();
      }
    }
  }
}

export function parseRetryAfterMs(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(300_000, Math.round(seconds * 1000));
  }
  const timestamp = Date.parse(trimmed);
  if (!Number.isNaN(timestamp)) {
    return Math.min(300_000, Math.max(0, timestamp - Date.now()));
  }
  return undefined;
}

export function isCloudflareUnsupportedServiceError(
  httpStatus: number,
  errors: readonly CloudflareApiErrorItem[],
): boolean {
  if (httpStatus !== 400 && httpStatus !== 403 && httpStatus !== 404) {
    return false;
  }
  return errors.some(
    (item) =>
      item.code === 10002 ||
      item.code === 10042 ||
      /enable r2|not enabled|subscription required|not entangled|plan does not support/i.test(item.message),
  );
}

async function boundedText(response: Response, limit: number) {
  const reader = response.body?.getReader();
  if (!reader) throw Error('Empty response');
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let bytes = 0,
    body = '';
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) return body + decoder.decode();
      bytes += chunk.value.byteLength;
      if (bytes > limit) {
        await reader.cancel();
        throw Error('Response too large');
      }
      body += decoder.decode(chunk.value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

export class CloudflareApiClient {
  private nextRequestAt = 0;
  private readonly apiToken: string;
  private readonly timeoutMs: number;
  private readonly maxAttempts: number;
  private readonly baseDelayMs: number;
  private readonly maxDelayMs: number;
  private readonly jitterRatio: number;
  private readonly transport: CloudflareHttpTransport;
  private readonly sleep?: (ms: number) => Promise<void>;
  private readonly semaphore: ConcurrencySemaphore;
  private readonly logger?: CloudflareClientOptions['logger'];

  constructor(options: CloudflareClientOptions) {
    this.apiToken = options.apiToken;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxAttempts = options.maxAttempts ?? 3;
    this.baseDelayMs = options.baseDelayMs ?? 200;
    this.maxDelayMs = options.maxDelayMs ?? 10_000;
    this.jitterRatio = options.jitterRatio ?? 0.2;
    this.transport = options.transport ?? fetch;
    this.sleep = options.sleep;
    this.semaphore = new ConcurrencySemaphore(Math.max(1, options.maxConcurrent ?? 3));
    this.logger = options.logger;
  }

  private makeError(
    options: Omit<ConstructorParameters<typeof ProviderError>[0], 'providerId'>,
  ): ProviderError {
    return new ProviderError({
      providerId: 'cloudflare',
      ...options,
    });
  }

  private buildSafeUrl(path: string, query?: Record<string, string | number | undefined>): string {
    if (!path.startsWith('/')) {
      throw this.makeError({
        code: 'INVALID_CONFIG',
        message: 'Cloudflare API path must start with /',
      });
    }
    const url = new URL(`${CLOUDFLARE_API_BASE_URL}${path}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== '') {
          url.searchParams.set(key, String(value));
        }
      }
    }
    const finalUrl = url.toString();
    if (!finalUrl.startsWith(`${CLOUDFLARE_API_BASE_URL}/`)) {
      throw this.makeError({
        code: 'INVALID_CONFIG',
        message: 'Resolved URL escaped fixed Cloudflare API origin',
      });
    }
    return finalUrl;
  }

  private mapError(status: number, errors: CloudflareApiErrorItem[], retryAfterMs?: number): ProviderError {
    const primaryCode = errors[0]?.code;
    const message = 'Cloudflare API returned HTTP ' + status;
    const details = {
      httpStatus: status,
      cfCodes: errors.map((e) => e.code),
      unsupported: isCloudflareUnsupportedServiceError(status, errors),
    };

    if (status === 401 || (primaryCode === 10000 && status !== 403)) {
      return this.makeError({
        code: 'AUTH_FAILED',
        message: 'Cloudflare API token is invalid or expired',
        retryable: false,
        details,
      });
    }

    if (status === 403 || primaryCode === 9109) {
      return this.makeError({
        code: 'PERMISSION_DENIED',
        message: `Cloudflare denied access: ${message}`,
        retryable: false,
        details,
      });
    }

    if (status === 429) {
      return this.makeError({
        code: 'RATE_LIMITED',
        message: 'Cloudflare API rate limit exceeded',
        retryable: true,
        retryAfterMs,
        details,
      });
    }

    if (status === 400 || status === 404 || primaryCode === 1003 || primaryCode === 7003) {
      return this.makeError({
        code: 'INVALID_CONFIG',
        message,
        retryable: false,
        details,
      });
    }

    if (status >= 500) {
      return this.makeError({
        code: 'UNAVAILABLE',
        message: `Cloudflare API upstream error (HTTP ${status})`,
        retryable: true,
        retryAfterMs,
        details,
      });
    }

    return this.makeError({
      code: 'UNAVAILABLE',
      message,
      retryable: false,
      details,
    });
  }

  private async request<TSchema extends z.ZodTypeAny>(
    path: string,
    resultSchema: TSchema,
    query?: Record<string, string | number | undefined>,
  ): Promise<{
    result: z.infer<TSchema>;
    resultInfo?: PageInfo;
  }> {
    const url = this.buildSafeUrl(path, query);
    const envelopeSchema = createCloudflareEnvelopeSchema(resultSchema);

    return this.semaphore.run(() =>
      withRateLimitRetry(
        async () => {
          if (this.transport === fetch) {
            const now = Date.now();
            const startAt = Math.max(this.nextRequestAt, now);
            this.nextRequestAt = startAt + 260;
            if (startAt > now) await new Promise((resolve) => setTimeout(resolve, startAt - now));
          }
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), this.timeoutMs);

          let response: Response;
          try {
            response = await this.transport(url, {
              method: 'GET',
              redirect: 'error',
              headers: {
                Authorization: `Bearer ${this.apiToken}`,
                Accept: 'application/json',
              },
              signal: controller.signal,
            });
          } catch (err) {
            clearTimeout(timer);
            const isAbort =
              err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError');
            this.logger?.('warn', 'Cloudflare API request failed', { timeout: isAbort });
            throw this.makeError({
              code: 'UNAVAILABLE',
              message: isAbort
                ? `Cloudflare API request timed out after ${this.timeoutMs}ms`
                : 'Unable to reach Cloudflare API',
              retryable: true,
            });
          }

          const retryAfterMs = parseRetryAfterMs(response.headers.get('Retry-After'));

          let rawJson: unknown;
          try {
            const body = await boundedText(
              response,
              path.includes('/settings/') || path.endsWith('/dnssec') ? 65536 : 4194304,
            );
            rawJson = JSON.parse(body, (_key, value) =>
              typeof value === 'string' ? value.replaceAll(this.apiToken, '[REDACTED]') : value,
            );
          } catch {
            if (controller.signal.aborted) {
              throw this.makeError({ code: 'UNAVAILABLE', message: 'Cloudflare response timed out' });
            }
            if (!response.ok) {
              throw this.mapError(response.status, [], retryAfterMs);
            }
            throw this.makeError({
              code: 'UNAVAILABLE',
              message: `Malformed non-JSON response returned by Cloudflare API (HTTP ${response.status})`,
              retryable: false,
            });
          } finally {
            clearTimeout(timer);
          }

          const parsedEnvelope = envelopeSchema.safeParse(rawJson);
          if (!parsedEnvelope.success) {
            // Even when result fails strict schema, extract errors[] cleanly if upstream returned an error envelope.
            const rawErrors =
              typeof rawJson === 'object' &&
              rawJson !== null &&
              'errors' in rawJson &&
              Array.isArray((rawJson as { errors?: unknown }).errors)
                ? ((rawJson as { errors: CloudflareApiErrorItem[] }).errors.filter(
                    (e) => typeof e?.code === 'number' && typeof e?.message === 'string',
                  ) ?? [])
                : [];

            if (!response.ok && rawErrors.length > 0) {
              throw this.mapError(response.status, rawErrors, retryAfterMs);
            }
            if (
              response.status >= 500 ||
              response.status === 429 ||
              response.status === 401 ||
              response.status === 403
            ) {
              throw this.mapError(response.status, rawErrors, retryAfterMs);
            }
            throw this.makeError({
              code: 'UNAVAILABLE',
              message: 'Unexpected payload structure returned by Cloudflare API',
              retryable: false,
            });
          }

          const envelope = parsedEnvelope.data;
          if (
            !response.ok ||
            !envelope.success ||
            envelope.result === null ||
            envelope.result === undefined
          ) {
            throw this.mapError(response.status, envelope.errors, retryAfterMs);
          }

          return {
            result: envelope.result as z.infer<TSchema>,
            resultInfo: envelope.result_info,
          };
        },
        {
          maxAttempts: this.maxAttempts,
          baseDelayMs: this.baseDelayMs,
          maxDelayMs: this.maxDelayMs,
          jitterRatio: this.jitterRatio,
          sleep: this.sleep,
        },
      ),
    );
  }

  async verifyToken(accountId: string, tokenType: 'user' | 'account') {
    const path = tokenType === 'account' ? `/accounts/${accountId}/tokens/verify` : '/user/tokens/verify';
    const { result } = await this.request(path, tokenVerifyResultSchema);
    if (result.status !== 'active') {
      throw this.makeError({
        code: 'AUTH_FAILED',
        message: 'Cloudflare API token is not active',
      });
    }
    if (result.not_before && Date.parse(result.not_before) > Date.now()) {
      throw this.makeError({ code: 'AUTH_FAILED', message: 'Cloudflare token is not yet valid' });
    }
    if (result.expires_on) {
      const expiresMs = Date.parse(result.expires_on);
      if (!Number.isNaN(expiresMs) && expiresMs <= Date.now()) {
        throw this.makeError({
          code: 'AUTH_FAILED',
          message: 'Cloudflare API token has expired',
        });
      }
    }
    return result;
  }

  async getAccount(accountId: string) {
    const { result } = await this.request(`/accounts/${accountId}`, cloudflareAccountResultSchema);
    if (result.id.toLowerCase() !== accountId.toLowerCase()) {
      throw this.makeError({ code: 'PERMISSION_DENIED', message: 'Cloudflare returned a different account' });
    }
    return result;
  }

  private incompletePage(): never {
    throw this.makeError({
      code: 'UNAVAILABLE',
      message: 'Incomplete Cloudflare pagination',
      retryable: false,
    });
  }

  private async collectPages<T>(
    load: (page: number) => Promise<{ result: T[]; resultInfo?: PageInfo }>,
    pageSize: number,
    identity: (item: T) => string,
  ): Promise<T[]> {
    const items: T[] = [];
    const seen = new Set<string>();
    let expected: number | undefined;
    let pages: number | undefined;
    for (let page = 1; page <= MAX_PAGINATION_PAGES; page++) {
      const { result, resultInfo: info } = await load(page);
      if (info?.cursor || result.length > (info?.per_page ?? pageSize)) this.incompletePage();
      expected ??= info?.total_count;
      pages ??= info?.total_pages;
      if (
        (info?.page !== undefined && info.page !== page) ||
        (info?.count !== undefined && info.count !== result.length) ||
        (info?.total_count !== undefined && info.total_count !== expected) ||
        (info?.total_pages !== undefined && info.total_pages !== pages)
      )
        this.incompletePage();

      for (const item of result) {
        const id = identity(item);
        if (seen.has(id)) this.incompletePage();
        seen.add(id);
        items.push(item);
      }
      if (pages !== undefined && page >= pages) {
        if ((!result.length && page > 1) || (pages === 0 && result.length)) this.incompletePage();
        if (expected !== undefined && items.length !== expected) this.incompletePage();
        return items;
      }
      if (pages === undefined) {
        if (expected !== undefined && items.length === expected) return items;
        if (expected === undefined && result.length < (info?.per_page ?? pageSize)) return items;
      }
      if (!result.length || (expected !== undefined && items.length >= expected)) this.incompletePage();
    }
    return this.incompletePage();
  }

  async listZonesPage(accountId: string, page = 1, perPage = 50) {
    const response = await this.request('/zones', cloudflareZoneSchema.array(), {
      'account.id': accountId,
      page,
      per_page: Math.min(50, Math.max(1, perPage)),
    });
    if (response.result.some((z) => z.account && z.account.id.toLowerCase() !== accountId)) {
      throw this.makeError({ code: 'PERMISSION_DENIED', message: 'Zone belongs to another account' });
    }
    return response;
  }

  async listAllZones(accountId: string, strictScope = false): Promise<CloudflareZone[]> {
    return this.collectPages(
      async (page) => {
        const result = await this.listZonesPage(accountId, page);
        if (strictScope) {
          const info = result.resultInfo;
          if (
            info?.page !== page ||
            info.total_count === undefined ||
            info.total_pages === undefined ||
            info.total_pages > 4 ||
            info.total_count > 200 ||
            result.result.some((zone) => zone.account?.id !== accountId || !/^[a-f0-9]{32}$/.test(zone.id))
          )
            this.incompletePage();
        }
        return result;
      },
      50,
      (zone) => zone.id,
    );
  }

  async readZoneSetting(
    zoneId: string,
    key: 'min_tls_version' | 'ssl' | 'always_use_https' | 'security_header' | 'dnssec',
  ) {
    if (!/^[a-f0-9]{32}$/.test(zoneId))
      throw this.makeError({ code: 'INVALID_CONFIG', message: 'Invalid zone scope' });
    const path = '/zones/' + zoneId;
    if (key === 'dnssec') {
      const { result } = await this.request(
        path + '/dnssec',
        z.object({
          status: z.enum(['active', 'pending', 'disabled', 'pending-disabled', 'error']).nullish(),
        }),
      );
      return result.status;
    }
    const settings = {
      min_tls_version: z.enum(['1.0', '1.1', '1.2', '1.3']),
      ssl: z.enum(['off', 'flexible', 'full', 'strict', 'origin_pull']),
      always_use_https: z.enum(['on', 'off']),
      security_header: z.object({
        strict_transport_security: z
          .object({ enabled: z.boolean(), max_age: z.number().int().nonnegative() })
          .nullish(),
      }),
    };
    if (!Object.hasOwn(settings, key))
      throw this.makeError({ code: 'INVALID_CONFIG', message: 'Invalid setting' });
    const { result } = await this.request(
      path + '/settings/' + key,
      z.object({ id: z.literal(key), value: settings[key].nullish() }),
    );
    if (typeof result.value === 'object' && result.value) {
      const hsts = result.value.strict_transport_security;
      return hsts ? hsts.enabled && hsts.max_age > 0 : null;
    }
    return result.value;
  }

  async listDnsRecordsPage(zoneId: string, page = 1, perPage = 100) {
    const response = await this.request(`/zones/${zoneId}/dns_records`, cloudflareDnsRecordSchema.array(), {
      page,
      per_page: Math.min(100, Math.max(1, perPage)),
    });
    if (response.result.some((r) => r.zone_id && r.zone_id !== zoneId)) {
      throw this.makeError({ code: 'PERMISSION_DENIED', message: 'DNS record belongs to another zone' });
    }
    return response;
  }

  async listAllDnsRecordsForZone(zoneId: string): Promise<CloudflareDnsRecord[]> {
    return this.collectPages(
      (page) => this.listDnsRecordsPage(zoneId, page),
      100,
      (record) => record.id,
    );
  }

  async listWorkersScripts(accountId: string): Promise<CloudflareWorkerScript[]> {
    const { result } = await this.request(
      `/accounts/${accountId}/workers/scripts`,
      cloudflareWorkerScriptSchema.array(),
    );
    return result;
  }

  async listPagesProjectsPage(accountId: string, page = 1, perPage = DEFAULT_PAGES_PER_PAGE) {
    return this.request(`/accounts/${accountId}/pages/projects`, cloudflarePagesProjectSchema.array(), {
      page,
      // Cloudflare Pages Projects API rejects per_page > 10 with error code 8000024.
      per_page: Math.min(DEFAULT_PAGES_PER_PAGE, Math.max(1, perPage)),
    });
  }

  async listAllPagesProjects(accountId: string): Promise<CloudflarePagesProject[]> {
    return this.collectPages(
      (page) => this.listPagesProjectsPage(accountId, page),
      DEFAULT_PAGES_PER_PAGE,
      (project) => project.id ?? project.name,
    );
  }

  async listR2BucketsPage(accountId: string, cursor?: string, perPage = 50) {
    return this.request(`/accounts/${accountId}/r2/buckets`, cloudflareR2BucketsResultSchema, {
      per_page: Math.min(100, Math.max(1, perPage)),
      cursor,
    });
  }

  async listAllR2Buckets(accountId: string): Promise<CloudflareR2Bucket[]> {
    const collected: CloudflareR2Bucket[] = [];
    const seenCursors = new Set<string>();
    const names = new Set<string>();
    let total: number | undefined;
    let cursor: string | undefined;

    for (let page = 1; page <= MAX_PAGINATION_PAGES; page += 1) {
      const { result, resultInfo } = await this.listR2BucketsPage(accountId, cursor, 50);
      total ??= resultInfo?.total_count;
      if (resultInfo?.total_count !== undefined && resultInfo.total_count !== total) this.incompletePage();
      for (const bucket of result.buckets) {
        if (names.has(bucket.name)) this.incompletePage();
        names.add(bucket.name);
        collected.push(bucket);
      }
      if (resultInfo?.count !== undefined && resultInfo.count !== result.buckets.length)
        this.incompletePage();
      const nextCursor = resultInfo?.cursor?.trim();
      if (!nextCursor) {
        if (total !== undefined && collected.length !== total) this.incompletePage();
        return collected;
      }
      if (seenCursors.has(nextCursor) || !result.buckets.length) this.incompletePage();
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
    return this.incompletePage();
  }

  private listAccountItems<T extends z.ZodTypeAny>(
    path: string,
    schema: T,
    identity: (item: z.output<T>) => string,
    probe: boolean,
    filters: Record<string, string> = {},
  ): Promise<z.output<T>[]> {
    const perPage = probe ? 1 : 20;
    const load = (page: number) =>
      this.request(path, schema.array(), { ...filters, page, per_page: perPage });
    return probe ? load(1).then((response) => response.result) : this.collectPages(load, perPage, identity);
  }

  listDatabases(accountId: string, probe = false) {
    return this.listAccountItems(
      `/accounts/${accountId}/d1/database`,
      cloudflareD1Schema,
      (d) => d.uuid,
      probe,
    );
  }

  listNamespaces(accountId: string, probe = false) {
    return this.listAccountItems(
      `/accounts/${accountId}/storage/kv/namespaces`,
      cloudflareNamespaceSchema,
      (ns) => ns.id,
      probe,
    );
  }

  async listTunnels(accountId: string, probe = false) {
    const tunnels = await this.listAccountItems(
      `/accounts/${accountId}/cfd_tunnel`,
      cloudflareTunnelSchema,
      (t) => t.id,
      probe,
      { is_deleted: 'false' },
    );
    if (tunnels.some((t) => t.account_tag && t.account_tag !== accountId)) {
      throw this.makeError({ code: 'PERMISSION_DENIED', message: 'Tunnel belongs to another account' });
    }
    return tunnels.filter((t) => !t.deleted_at);
  }

  listQueues(accountId: string, probe = false) {
    return this.listAccountItems(
      `/accounts/${accountId}/queues`,
      cloudflareQueueSchema,
      (q) => q.queue_id,
      probe,
    );
  }
}
