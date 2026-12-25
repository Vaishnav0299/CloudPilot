import { AppError } from '@cloudpilot/shared';
import { describe, expect, it } from 'vitest';
import {
  InMemorySecretStore,
  OpenBaoSecretStore,
  assertIacPlanSecretRef,
  buildSecretRef,
  iacPlanRef,
  parseSecretRef,
} from './index.js';

describe('secret reference and secret store', () => {
  it('builds and parses opaque OpenBao secret references safely', () => {
    const ref = buildSecretRef({
      mount: 'secret',
      workspaceId: 'ws_123',
      accountId: 'acc_456',
    });
    expect(ref).toBe('openbao://secret/workspaces/ws_123/accounts/acc_456');
    expect(parseSecretRef(ref)).toEqual({
      scheme: 'openbao',
      mount: 'secret',
      workspaceId: 'ws_123',
      accountId: 'acc_456',
      keyPath: 'workspaces/ws_123/accounts/acc_456',
    });
  });

  it('rejects path traversal in workspace or account identifiers', () => {
    expect(() =>
      buildSecretRef({
        workspaceId: '../admin',
        accountId: 'acc_1',
      }),
    ).toThrow();
    expect(() => parseSecretRef('openbao://secret/workspaces/a/b/c')).toThrow();
  });

  it('stores secrets in memory test store and disables real providers on insecure backends', async () => {
    const store = new InMemorySecretStore();
    const ref = buildSecretRef({ workspaceId: 'ws_1', accountId: 'acc_1' });
    await store.putSecret(ref, { apiToken: 'tok_test_123456' });
    await expect(store.getSecret(ref)).resolves.toEqual({ apiToken: 'tok_test_123456' });
    await store.deleteSecret(ref);
    await expect(store.getSecret(ref)).rejects.toThrow();

    await expect(store.getRealProviderReadiness()).resolves.toMatchObject({
      ready: false,
      mode: 'memory',
      tlsEnabled: false,
      rootTokenProhibitedOk: false,
    });
  });

  it('posts and reads KV v2 secret payloads from OpenBao HTTP API', async () => {
    const originalFetch = globalThis.fetch;
    const calls: Array<{ url: string; method: string; token: string | null }> = [];

    globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        method: init?.method ?? 'GET',
        token: headers.get('X-Vault-Token'),
      });
      if (init?.method === 'POST') {
        return new Response(JSON.stringify({ data: { version: 1 } }), { status: 200 });
      }
      if (init?.method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      return new Response(
        JSON.stringify({ data: { data: { apiToken: 'mock-secret-value' } } }),
        { status: 200 },
      );
    }) as typeof fetch;

    try {
      const store = new OpenBaoSecretStore({
        address: 'http://127.0.0.1:8200',
        token: 'dev-root-token',
      });
      const ref = buildSecretRef({ workspaceId: 'ws_1', accountId: 'acc_1' });
      await store.putSecret(ref, { apiToken: 'mock-secret-value' });
      const loaded = await store.getSecret(ref);
      await store.deleteSecret(ref);

      expect(loaded).toEqual({ apiToken: 'mock-secret-value' });
      expect(calls).toEqual([
        {
          url: 'http://127.0.0.1:8200/v1/secret/data/workspaces/ws_1/accounts/acc_1',
          method: 'POST',
          token: 'dev-root-token',
        },
        {
          url: 'http://127.0.0.1:8200/v1/secret/data/workspaces/ws_1/accounts/acc_1',
          method: 'GET',
          token: 'dev-root-token',
        },
        {
          url: 'http://127.0.0.1:8200/v1/secret/metadata/workspaces/ws_1/accounts/acc_1',
          method: 'DELETE',
          token: 'dev-root-token',
        },
      ]);
      await expect(store.getRealProviderReadiness()).resolves.toMatchObject({
        ready: false,
        mode: 'dev',
      });
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('authenticates via AppRole, verifies non-root hardened TLS posture, and maps 403 denied', async () => {
    const store = new OpenBaoSecretStore({
      address: 'https://127.0.0.1:8202',
      roleId: 'role-api-123',
      secretId: 'secret-id-super-sensitive-999',
      securityMode: 'hardened',
      fetchFn: (async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        if (url.endsWith('/v1/auth/approle/login')) {
          return new Response(
            JSON.stringify({
              auth: {
                client_token: 'hvs.least-privilege-session-token',
                lease_duration: 3600,
              },
            }),
            { status: 200 },
          );
        }
        if (url.includes('/v1/sys/health')) {
          return new Response(JSON.stringify({ initialized: true, sealed: false }), { status: 200 });
        }
        if (url.endsWith('/v1/auth/token/lookup-self')) {
          expect(headers.get('X-Vault-Token')).toBe('hvs.least-privilege-session-token');
          return new Response(
            JSON.stringify({ data: { policies: ['default', 'cloudpilot-api'] } }),
            { status: 200 },
          );
        }
        if (init?.method === 'POST' && url.includes('/v1/secret/data/')) {
          return new Response(JSON.stringify({ errors: ['permission denied'] }), { status: 403 });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }) as typeof fetch,
    });

    await expect(store.assertRuntimePolicy()).resolves.toBeUndefined();
    await expect(store.getRealProviderReadiness()).resolves.toEqual({
      ready: true,
      mode: 'hardened',
      tlsEnabled: true,
      rootTokenProhibitedOk: true,
    });

    const ref = buildSecretRef({ workspaceId: 'ws_1', accountId: 'acc_denied' });
    await expect(store.putSecret(ref, { apiToken: 'cf_tok' })).rejects.toMatchObject({
      code: 'SECRET_PERMISSION_DENIED',
      statusCode: 403,
    });
  });

  it('signs with a transit key by version and never repeats the input when it fails', async () => {
    const replies: Response[] = [];
    const calls: Array<{ url: string; body: string }> = [];
    const store = new OpenBaoSecretStore({
      address: 'http://127.0.0.1:8200',
      token: 'scoped',
      securityMode: 'dev',
      fetchFn: (async (url, init) => {
        calls.push({ url: String(url), body: String(init?.body) });
        return replies.shift()!;
      }) as typeof fetch,
    });
    const signature = (value: string) => Response.json({ data: { signature: value } });
    replies.push(signature('vault:v2:c2ln'));
    expect((await store.signWithTransit('plan-key', 2, 'token-input')).toString()).toBe('sig');
    expect(calls[0]!.url).toBe('http://127.0.0.1:8200/v1/transit/sign/plan-key/sha2-256');
    expect(JSON.parse(calls[0]!.body)).toEqual({
      input: Buffer.from('token-input').toString('base64'),
      key_version: 2,
      signature_algorithm: 'pkcs1v15',
    });
    // Another version than requested, a malformed answer, and a refusal.
    for (const reply of [signature('vault:v1:c2ln'), signature('nonsense'), new Response('token-input', { status: 403 })]) {
      replies.push(reply);
      const error = await store.signWithTransit('plan-key', 2, 'token-input').catch((e) => e);
      expect(error).toBeInstanceOf(Error);
      expect(String(error)).not.toContain('token-input');
    }
    await expect(store.signWithTransit('../sys/seal', 1, 'x')).rejects.toThrow('Invalid transit key name');
  });

  it('refuses switched service roles and incomplete seal information', async () => {
    const store = new OpenBaoSecretStore({
      address: 'https://127.0.0.1:8202',
      token: 'service-token',
      expectedPolicy: 'cloudpilot-worker',
      securityMode: 'hardened',
      fetchFn: async (url) => Response.json(String(url).includes('/sys/health')
        ? { initialized: true }
        : { data: { policies: ['default', 'cloudpilot-api'] } }),
    });
    await expect(store.assertRuntimePolicy()).rejects.toMatchObject({ code: 'SECURE_SECRETS_REQUIRED' });
    await expect(store.getRealProviderReadiness()).resolves.toMatchObject({ ready: false });
  });

  it('rejects root tokens and non-TLS endpoints in hardened runtime mode', async () => {
    const rootTokenStore = new OpenBaoSecretStore({
      address: 'https://127.0.0.1:8202',
      token: 'hvs.simulated-root-token',
      securityMode: 'hardened',
      fetchFn: (async (input) => {
        const url = String(input);
        if (url.includes('/v1/sys/health')) {
          return new Response(JSON.stringify({ initialized: true, sealed: false }), { status: 200 });
        }
        return new Response(JSON.stringify({ data: { policies: ['root'] } }), { status: 200 });
      }) as typeof fetch,
    });

    await expect(rootTokenStore.assertRuntimePolicy()).rejects.toBeInstanceOf(AppError);
    await expect(rootTokenStore.getRealProviderReadiness()).resolves.toMatchObject({
      ready: false,
      rootTokenProhibitedOk: false,
    });

    const plainHttpStore = new OpenBaoSecretStore({
      address: 'http://127.0.0.1:8200',
      token: 'scoped-non-root',
      securityMode: 'hardened',
    });
    await expect(plainHttpStore.getRealProviderReadiness()).resolves.toMatchObject({
      ready: false,
      tlsEnabled: false,
    });
  });

  it('builds, parses, and enforces tenant isolation on iac-plan secret references', () => {
    const ref = iacPlanRef('ws_1', 'acc_2');
    expect(ref).toBe('openbao://secret/iac-plan/ws_1/accounts/acc_2');
    expect(parseSecretRef(ref)).toEqual({
      scheme: 'openbao',
      mount: 'secret',
      workspaceId: 'ws_1',
      accountId: 'acc_2',
      keyPath: 'iac-plan/ws_1/accounts/acc_2',
    });
    expect(() =>
      assertIacPlanSecretRef({ workspaceId: 'ws_1', id: 'acc_2', secretRef: ref }),
    ).not.toThrow();
    expect(() =>
      assertIacPlanSecretRef({ workspaceId: 'ws_other', id: 'acc_2', secretRef: ref }),
    ).toThrow();
    expect(() =>
      assertIacPlanSecretRef({
        workspaceId: 'ws_1',
        id: 'acc_2',
        secretRef: buildSecretRef({ workspaceId: 'ws_1', accountId: 'acc_2' }),
      }),
    ).toThrow();
    expect(() => iacPlanRef('../admin', 'acc_2')).toThrow();
  });

  it('enforces cloudpilot-iac-plan policy binding when configured', async () => {
    const store = new OpenBaoSecretStore({
      address: 'https://127.0.0.1:8202',
      token: 'scoped-iac-token',
      expectedPolicy: 'cloudpilot-iac-plan',
      securityMode: 'hardened',
      fetchFn: async (url) =>
        Response.json(
          String(url).includes('/sys/health')
            ? { initialized: true, sealed: false }
            : { data: { policies: ['default', 'cloudpilot-iac-plan'] } },
        ),
    });
    await expect(store.assertRuntimePolicy()).resolves.toBeUndefined();
    await expect(store.getRealProviderReadiness()).resolves.toMatchObject({ ready: true });
  });
});
