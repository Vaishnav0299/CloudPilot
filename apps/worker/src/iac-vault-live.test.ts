import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { issueWorkloadToken } from '@cloudpilot/provider-core';
import { OpenBaoSecretStore } from '@cloudpilot/secrets';
import { IAC_IDENTITY_KEY, createVaultSigner, readDiscoveryDocuments } from './iac-credentials.js';

// Needs a disposable OpenBao in development mode on this machine, because it uses its root token:
// CLOUDPILOT_TEST_BAO_ADDR=http://127.0.0.1:<port> and CLOUDPILOT_TEST_BAO_ROOT.
const address = process.env.CLOUDPILOT_TEST_BAO_ADDR;
const ISSUER = 'https://identity.example.test';

describe.runIf(address)('workload identity with a real vault', () => {
  let token: string;
  let store: OpenBaoSecretStore;

  async function call(method: string, path: string, body?: unknown, as = process.env.CLOUDPILOT_TEST_BAO_ROOT!) {
    const res = await fetch(`${address}/v1/${path}`, {
      method,
      headers: { 'X-Vault-Token': as, 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
  }
  const setup = async (...args: [string, string, unknown?]) => {
    const res = await call(...args);
    expect(res.status, `${args[1]}: ${JSON.stringify(res.body)}`).toBeLessThan(300);
    return res.body;
  };

  beforeAll(async () => {
    if (new URL(address!).hostname !== '127.0.0.1') throw new Error('The test vault must be on 127.0.0.1');
    await setup('POST', 'sys/mounts/transit', { type: 'transit' });
    await setup('POST', `transit/keys/${IAC_IDENTITY_KEY}`, { type: 'rsa-2048' });
    await setup('POST', 'transit/keys/another-key', { type: 'rsa-2048' });
    // The policy file from the repository, exactly as an operator would load it.
    const policy = readFileSync(new URL('../../../infra/openbao/policies/iac-plan-policy.hcl', import.meta.url), 'utf8');
    await setup('PUT', 'sys/policies/acl/cloudpilot-iac-plan', { policy });
    const created = await setup('POST', 'auth/token/create', { policies: ['cloudpilot-iac-plan'], ttl: '5m' });
    token = created.auth.client_token;
    store = new OpenBaoSecretStore({ address: address!, token, securityMode: 'dev' });
  }, 30_000);

  async function verifies(jwt: string): Promise<boolean> {
    const { jwks } = await readDiscoveryDocuments(store, ISSUER);
    const [head, body, signature] = jwt.split('.') as [string, string, string];
    const { kid } = JSON.parse(Buffer.from(head, 'base64url').toString());
    const jwk = jwks.keys.find((k) => k.kid === kid);
    if (!jwk) return false;
    const key = createPublicKey({ key: { kty: jwk.kty, n: jwk.n!, e: jwk.e! }, format: 'jwk' });
    return verify('sha256', Buffer.from(`${head}.${body}`), key, Buffer.from(signature, 'base64url'));
  }
  const issue = () =>
    issueWorkloadToken(
      { issuer: ISSUER, signer: createVaultSigner(store) },
      { workspaceId: 'w', accountId: 'a', stackId: 's', runId: 'r' },
      'sts.amazonaws.com',
    );

  it('issues tokens that verify against the published keys, before and after a key rotation', async () => {
    const before = await issue();
    expect(await verifies(before)).toBe(true);
    await setup('POST', `transit/keys/${IAC_IDENTITY_KEY}/rotate`);
    const after = await issue();
    const kid = (jwt: string) => JSON.parse(Buffer.from(jwt.split('.')[0]!, 'base64url').toString()).kid;
    expect([kid(before), kid(after)]).toEqual([`${IAC_IDENTITY_KEY}-v1`, `${IAC_IDENTITY_KEY}-v2`]);
    expect([await verifies(before), await verifies(after)]).toEqual([true, true]);
  });

  it('gives the worker no way to the private key, other keys, or account credentials', async () => {
    const asWorker = async (method: string, path: string, body?: unknown) => (await call(method, path, body, token)).status;
    expect(await asWorker('GET', `transit/export/signing-key/${IAC_IDENTITY_KEY}`)).toBe(403);
    expect(await asWorker('POST', `transit/keys/${IAC_IDENTITY_KEY}/config`, { exportable: true })).toBe(403);
    expect(await asWorker('POST', `transit/keys/${IAC_IDENTITY_KEY}/rotate`)).toBe(403);
    expect(await asWorker('DELETE', `transit/keys/${IAC_IDENTITY_KEY}`)).toBe(403);
    expect(await asWorker('GET', 'secret/data/workspaces/w/accounts/a')).toBe(403);
    await expect(store.signWithTransit('another-key', 1, 'x')).rejects.toMatchObject({ code: 'SECRET_PERMISSION_DENIED' });
  });
});
