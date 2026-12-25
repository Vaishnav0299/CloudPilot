import { readFileSync } from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import { AppError, redactString } from '@cloudpilot/shared';
import { parseSecretRef } from './ref.js';
import type {
  RealProviderReadiness,
  SecretStore,
  SecretStoreHealth,
  SecretStoreSecurityMode,
} from './types.js';

const DEV_ONLY_TOKENS = new Set(['cloudpilot-dev-root-token', 'dev-only-root-token']);

export interface OpenBaoConfig {
  address: string;
  expectedPolicy?: 'cloudpilot-api' | 'cloudpilot-worker' | 'cloudpilot-operations' | 'cloudpilot-iac-plan';
  token?: string;
  roleId?: string;
  secretId?: string;
  securityMode?: Exclude<SecretStoreSecurityMode, 'memory'>;
  caCertPath?: string;
  caCertPem?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

interface HttpResult {
  status: number;
  ok: boolean;
  json(): Promise<unknown>;
}

async function sendWithNodeTls(
  url: string,
  options: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    caCertPem: string;
    timeoutMs: number;
  },
): Promise<HttpResult> {
  const target = new URL(url);
  const isHttps = target.protocol === 'https:';
  const transport = isHttps ? https : http;

  return new Promise<HttpResult>((resolve, reject) => {
    const req = transport.request(
      target,
      {
        method: options.method,
        headers: options.headers,
        timeout: options.timeoutMs,
        ...(isHttps
          ? {
              ca: options.caCertPem,
              rejectUnauthorized: true,
            }
          : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const status = res.statusCode ?? 500;
          resolve({
            status,
            ok: status >= 200 && status < 300,
            async json() {
              return text ? (JSON.parse(text) as unknown) : null;
            },
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`OpenBao request timed out after ${options.timeoutMs}ms`));
    });
    req.on('error', (err) => {
      reject(err);
    });

    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

export class OpenBaoSecretStore implements SecretStore {
  private readonly address: string;
  private readonly expectedPolicy?: OpenBaoConfig['expectedPolicy'];
  private readonly staticToken?: string;
  private readonly roleId?: string;
  private readonly secretId?: string;
  private readonly securityMode: Exclude<SecretStoreSecurityMode, 'memory'>;
  private readonly caCertPem?: string;
  private readonly timeoutMs: number;
  private readonly fetchFn?: typeof fetch;

  private cachedToken?: string;
  private tokenExpiresAtMs = 0;
  private loginInFlight?: Promise<string>;

  constructor(config: OpenBaoConfig) {
    this.address = config.address.replace(/\/+$/, '');
    this.expectedPolicy = config.expectedPolicy;
    this.staticToken = config.token?.trim() || undefined;
    this.roleId = config.roleId?.trim() || undefined;
    this.secretId = config.secretId?.trim() || undefined;
    this.securityMode = config.securityMode ?? 'dev';
    this.timeoutMs = config.timeoutMs ?? 5000;
    this.fetchFn = config.fetchFn;

    if (config.caCertPem?.trim()) {
      this.caCertPem = config.caCertPem;
    } else if (config.caCertPath?.trim()) {
      this.caCertPem = readFileSync(config.caCertPath.trim(), 'utf8');
    }

    if (!this.staticToken && !(this.roleId && this.secretId)) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 500,
        message: 'OpenBao requires either AppRole credentials (roleId + secretId) or a scoped token',
      });
    }
  }

  private get tlsEnabled(): boolean {
    return this.address.startsWith('https://');
  }

  async putSecret(secretRef: string, payload: Record<string, unknown>): Promise<void> {
    const parsed = parseSecretRef(secretRef);
    const url = `${this.address}/v1/${parsed.mount}/data/${parsed.keyPath}`;

    const response = await this.authedRequest(url, {
      method: 'POST',
      body: JSON.stringify({ data: payload }),
    });

    if (response.status === 403) {
      throw new AppError({
        code: 'SECRET_PERMISSION_DENIED',
        statusCode: 403,
        message: 'OpenBao denied write access to the requested workspace secret path',
      });
    }

    if (!response.ok) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        retryable: response.status >= 500,
        message: `Failed to store credential in OpenBao (HTTP ${response.status})`,
      });
    }
  }

  async getSecret(secretRef: string): Promise<Record<string, unknown>> {
    const parsed = parseSecretRef(secretRef);
    const url = `${this.address}/v1/${parsed.mount}/data/${parsed.keyPath}`;

    const response = await this.authedRequest(url, { method: 'GET' });
    if (response.status === 403) {
      throw new AppError({
        code: 'SECRET_PERMISSION_DENIED',
        statusCode: 403,
        message: 'OpenBao denied read access to the requested workspace secret path',
      });
    }
    if (response.status === 404) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 404,
        message: 'Referenced credential was not found in OpenBao',
      });
    }
    if (!response.ok) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        retryable: response.status >= 500,
        message: `Failed to retrieve credential from OpenBao (HTTP ${response.status})`,
      });
    }

    const body = (await response.json()) as unknown;
    if (
      typeof body !== 'object' ||
      body === null ||
      !('data' in body) ||
      typeof (body as { data?: unknown }).data !== 'object' ||
      (body as { data?: unknown }).data === null ||
      !('data' in (body as { data: { data?: unknown } }).data)
    ) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        message: 'Unexpected KV v2 payload structure returned by OpenBao',
      });
    }

    const secretData = (body as { data: { data: unknown } }).data.data;
    if (typeof secretData !== 'object' || secretData === null || Array.isArray(secretData)) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        message: 'OpenBao secret payload is not a JSON object',
      });
    }

    return secretData as Record<string, unknown>;
  }

  async deleteSecret(secretRef: string): Promise<void> {
    const parsed = parseSecretRef(secretRef);
    const url = `${this.address}/v1/${parsed.mount}/metadata/${parsed.keyPath}`;

    const response = await this.authedRequest(url, { method: 'DELETE' });
    if (response.status === 403) {
      throw new AppError({
        code: 'SECRET_PERMISSION_DENIED',
        statusCode: 403,
        message: 'OpenBao denied delete access to the requested workspace secret metadata path',
      });
    }
    if (!response.ok && response.status !== 404) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        retryable: response.status >= 500,
        message: `Failed to delete credential metadata from OpenBao (HTTP ${response.status})`,
      });
    }
  }

  /**
   * Signs with a key held by the transit engine; the private key cannot be read by anyone.
   * Versions are explicit, because the caller names the key inside the text that is signed.
   */
  async readTransitKeys(keyName: string): Promise<{ latest: number; publicKeys: Record<string, string> }> {
    const response = await this.authedRequest(this.transitUrl('keys', keyName), { method: 'GET' });
    const body = (response.ok ? await response.json() : null) as {
      data?: { latest_version?: number; keys?: Record<string, { public_key?: string }> };
    } | null;
    const latest = body?.data?.latest_version;
    const publicKeys = Object.fromEntries(
      Object.entries(body?.data?.keys ?? {}).flatMap(([v, k]) => (k.public_key ? [[v, k.public_key]] : [])),
    );
    if (!latest || !publicKeys[latest]) throw this.transitError(response.status);
    return { latest, publicKeys };
  }

  async signWithTransit(keyName: string, version: number, input: string): Promise<Buffer> {
    const response = await this.authedRequest(`${this.transitUrl('sign', keyName)}/sha2-256`, {
      method: 'POST',
      body: JSON.stringify({
        input: Buffer.from(input, 'utf8').toString('base64'),
        key_version: version,
        signature_algorithm: 'pkcs1v15',
      }),
    });
    const body = (response.ok ? await response.json() : null) as { data?: { signature?: string } } | null;
    const match = /^[a-z]+:v(\d+):([A-Za-z0-9+/=]+)$/.exec(body?.data?.signature ?? '');
    if (!match || Number(match[1]) !== version) throw this.transitError(response.status);
    return Buffer.from(match[2]!, 'base64');
  }

  private transitUrl(operation: 'keys' | 'sign', keyName: string): string {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(keyName)) throw new Error('Invalid transit key name');
    return `${this.address}/v1/transit/${operation}/${keyName}`;
  }

  private transitError(status: number): AppError {
    return new AppError({
      code: status === 403 ? 'SECRET_PERMISSION_DENIED' : 'SECRET_STORE_ERROR',
      statusCode: status === 403 ? 403 : 502,
      message: `OpenBao could not use the workload identity key (HTTP ${status})`,
    });
  }

  async healthCheck(): Promise<SecretStoreHealth> {
    try {
      const response = await this.rawRequest(`${this.address}/v1/sys/health?standbyok=true`, {
        method: 'GET',
      });
      const body = (await response.json().catch(() => null)) as {
        initialized?: boolean;
        sealed?: boolean;
      } | null;

      return {
        healthy: response.ok,
        initialized: body?.initialized,
        sealed: body?.sealed,
        backend: 'openbao',
        mode: this.securityMode,
        tlsEnabled: this.tlsEnabled,
      };
    } catch {
      return {
        healthy: false,
        backend: 'openbao',
        mode: this.securityMode,
        tlsEnabled: this.tlsEnabled,
      };
    }
  }

  async getRealProviderReadiness(): Promise<RealProviderReadiness> {
    if (this.securityMode !== 'hardened') {
      return {
        ready: false,
        mode: this.securityMode,
        tlsEnabled: this.tlsEnabled,
        rootTokenProhibitedOk: false,
        reason:
          'Real cloud providers require hardened OpenBao mode with TLS and least-privilege non-root authentication',
      };
    }

    if (!this.tlsEnabled) {
      return {
        ready: false,
        mode: this.securityMode,
        tlsEnabled: false,
        rootTokenProhibitedOk: false,
        reason: 'Hardened OpenBao requires an HTTPS TLS endpoint',
      };
    }

    if (this.staticToken && DEV_ONLY_TOKENS.has(this.staticToken)) {
      return {
        ready: false,
        mode: this.securityMode,
        tlsEnabled: true,
        rootTokenProhibitedOk: false,
        reason: 'Development-only OpenBao root token cannot be used in hardened runtime mode',
      };
    }

    const health = await this.healthCheck();
    if (!health.healthy || health.initialized !== true || health.sealed !== false) {
      return {
        ready: false,
        mode: this.securityMode,
        tlsEnabled: true,
        rootTokenProhibitedOk: false,
        reason: 'Hardened OpenBao is sealed, uninitialized, or unreachable',
      };
    }

    try {
      const policies = await this.lookupSelfPolicies();
      if (policies.includes('root')) {
        return {
          ready: false,
          mode: this.securityMode,
          tlsEnabled: true,
          rootTokenProhibitedOk: false,
          reason:
            'Runtime use of the OpenBao root token is prohibited; configure AppRole or a scoped non-root policy token',
        };
      }
      return {
        ready: true,
        mode: 'hardened',
        tlsEnabled: true,
        rootTokenProhibitedOk: true,
      };
    } catch (err) {
      return {
        ready: false,
        mode: this.securityMode,
        tlsEnabled: true,
        rootTokenProhibitedOk: false,
        reason: redactString(
          err instanceof Error ? err.message : 'Unable to verify OpenBao runtime authentication posture',
          this.secretValues(),
        ),
      };
    }
  }

  async assertRuntimePolicy(): Promise<void> {
    if (this.securityMode !== 'hardened') {
      return;
    }

    if (!this.tlsEnabled) {
      throw new AppError({
        code: 'SECURE_SECRETS_REQUIRED',
        statusCode: 503,
        message: 'Hardened OpenBao mode requires TLS (https://) OPENBAO_ADDR',
      });
    }

    if (this.staticToken && DEV_ONLY_TOKENS.has(this.staticToken)) {
      throw new AppError({
        code: 'SECURE_SECRETS_REQUIRED',
        statusCode: 503,
        message: 'OpenBao root/dev token is forbidden when OPENBAO_SECURITY_MODE=hardened',
      });
    }

    const policies = await this.lookupSelfPolicies();
    if (policies.includes('root')) {
      throw new AppError({
        code: 'SECURE_SECRETS_REQUIRED',
        statusCode: 503,
        message: 'Runtime applications must never use the OpenBao root token',
      });
    }
  }

  private secretValues(): string[] {
    return [this.staticToken, this.secretId, this.cachedToken].filter(
      (value): value is string => Boolean(value),
    );
  }

  private async lookupSelfPolicies(): Promise<string[]> {
    const response = await this.authedRequest(`${this.address}/v1/auth/token/lookup-self`, {
      method: 'GET',
    });
    if (!response.ok) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: response.status === 403 ? 403 : 502,
        message: `OpenBao token verification failed (HTTP ${response.status})`,
      });
    }
    const body = (await response.json()) as {
      data?: { policies?: unknown };
    } | null;
    if (!body?.data || !Array.isArray(body.data.policies)) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        message: 'Unexpected response returned by OpenBao lookup-self endpoint',
      });
    }
    const policies = body.data.policies.filter((p): p is string => typeof p === 'string');
    if (policies.includes('root')) return policies;
    if (policies.length === 0 || (this.expectedPolicy && (
      !policies.includes(this.expectedPolicy) ||
      policies.some((policy) => policy !== 'default' && policy !== this.expectedPolicy)
    ))) {
      throw new AppError({
        code: 'SECURE_SECRETS_REQUIRED',
        statusCode: 503,
        message: 'OpenBao runtime policies do not match the service role',
      });
    }
    return policies;
  }

  private async resolveToken(forceRefresh = false): Promise<string> {
    if (this.roleId && this.secretId) {
      const now = Date.now();
      if (!forceRefresh && this.cachedToken && now < this.tokenExpiresAtMs - 30_000) {
        return this.cachedToken;
      }
      if (!this.loginInFlight) {
        this.loginInFlight = this.loginWithAppRole().finally(() => {
          this.loginInFlight = undefined;
        });
      }
      return this.loginInFlight;
    }

    if (!this.staticToken) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 500,
        message: 'OpenBao runtime credentials are missing',
      });
    }
    return this.staticToken;
  }

  private async loginWithAppRole(): Promise<string> {
    const response = await this.rawRequest(`${this.address}/v1/auth/approle/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        role_id: this.roleId,
        secret_id: this.secretId,
      }),
    });

    if (!response.ok) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: response.status === 403 || response.status === 400 ? 403 : 502,
        message: `OpenBao AppRole authentication failed (HTTP ${response.status})`,
      });
    }

    const body = (await response.json()) as {
      auth?: { client_token?: unknown; lease_duration?: unknown };
    } | null;

    const clientToken = body?.auth?.client_token;
    if (typeof clientToken !== 'string' || !clientToken) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 502,
        message: 'OpenBao AppRole login did not return a valid client token',
      });
    }

    const leaseSeconds =
      typeof body?.auth?.lease_duration === 'number' && body.auth.lease_duration > 0
        ? body.auth.lease_duration
        : 3600;

    this.cachedToken = clientToken;
    this.tokenExpiresAtMs = Date.now() + leaseSeconds * 1000;
    return clientToken;
  }

  private async authedRequest(
    url: string,
    init: { method: string; body?: string },
  ): Promise<HttpResult> {
    const token = await this.resolveToken(false);
    const response = await this.rawRequest(url, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        'X-Vault-Token': token,
      },
    });

    // Retry once if cached AppRole token expired or was rotated server-side.
    if (response.status === 403 && this.roleId && this.secretId && this.cachedToken) {
      const freshToken = await this.resolveToken(true);
      if (freshToken !== token) {
        return this.rawRequest(url, {
          ...init,
          headers: {
            'Content-Type': 'application/json',
            'X-Vault-Token': freshToken,
          },
        });
      }
    }

    return response;
  }

  private async rawRequest(
    url: string,
    init: { method: string; headers?: Record<string, string>; body?: string },
  ): Promise<HttpResult> {
    try {
      if (this.caCertPem && !this.fetchFn) {
        return await sendWithNodeTls(url, {
          method: init.method,
          headers: init.headers ?? {},
          body: init.body,
          caCertPem: this.caCertPem,
          timeoutMs: this.timeoutMs,
        });
      }

      const fetchImpl = this.fetchFn ?? fetch;
      const response = await fetchImpl(url, {
        method: init.method,
        headers: init.headers,
        redirect: 'error',
        body: init.body,
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      return {
        status: response.status,
        ok: response.ok,
        json: () => response.json(),
      };
    } catch (err) {
      throw new AppError({
        code: 'SECRET_STORE_ERROR',
        statusCode: 503,
        retryable: true,
        message: 'Unable to reach OpenBao secret store',
        cause: redactString(
          err instanceof Error ? err.message : 'OpenBao network request failed',
          this.secretValues(),
        ),
      });
    }
  }
}
