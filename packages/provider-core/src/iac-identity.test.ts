import { createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { iacPlanIdentitySchema } from '@cloudpilot/shared';
import { IacCredentialBroker, buildDiscoveryDocuments, type WorkloadTokenSigner } from './index.js';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const signer: WorkloadTokenSigner = {
  currentKeyId: async () => 'key-v1',
  sign: async (_id, input) => sign('sha256', Buffer.from(input), privateKey),
};
const issuer = 'https://identity.example.test/plans';
const scope = { workspaceId: 'ws1', accountId: 'acc1', stackId: 'stk1', runId: 'run_1' };
const NOW = new Date('2027-01-01T00:00:00Z');
const aws = {
  providerId: 'aws' as const,
  accountId: '111122223333',
  roleArn: 'arn:aws:iam::111122223333:role/plans/cloudpilot-plan',
  region: 'eu-west-1',
};
const gcp = {
  providerId: 'gcp' as const,
  projectId: 'my-project',
  workloadIdentityProvider: 'projects/123/locations/global/workloadIdentityPools/pool/providers/cloudpilot',
  serviceAccountEmail: 'plan@my-project.iam.gserviceaccount.com',
};
const uuid = '00000000-0000-4000-8000-000000000001';
const azure = { providerId: 'azure' as const, tenantId: uuid, subscriptionId: uuid, clientId: uuid };

/** Verifies the token the way a cloud does: with the published key only. */
function claims(token: string) {
  const { jwks } = buildDiscoveryDocuments(issuer, [
    { keyId: 'key-v1', pem: publicKey.export({ type: 'spki', format: 'pem' }).toString() },
  ]);
  const [head, body, signature] = token.split('.') as [string, string, string];
  const { kid, alg } = JSON.parse(Buffer.from(head, 'base64url').toString());
  const jwk = jwks.keys.find((k) => k.kid === kid)!;
  expect(alg).toBe('RS256');
  const key = createPublicKey({ key: { kty: jwk.kty, n: jwk.n!, e: jwk.e! }, format: 'jwk' });
  expect(verify('sha256', Buffer.from(`${head}.${body}`), key, Buffer.from(signature, 'base64url'))).toBe(true);
  return JSON.parse(Buffer.from(body, 'base64url').toString());
}
function broker(...responses: Array<Response | Error>) {
  const calls: Array<{ url: string; body: string; headers: Record<string, string> }> = [];
  const fetchFn = (async (url: string, init: { body: string; headers: Record<string, string> }) => {
    calls.push({ url, body: init.body, headers: init.headers });
    const next = responses.shift()!;
    if (next instanceof Error) throw next;
    return next;
  }) as unknown as typeof fetch;
  return { calls, broker: new IacCredentialBroker({ issuer, signer, fetchFn }) };
}
const signal = new AbortController().signal;
const awsResponse = (role = 'cloudpilot-plan', lifetime = 900, session: string | null = 'session') =>
  Response.json({
    AssumeRoleWithWebIdentityResponse: {
      AssumeRoleWithWebIdentityResult: {
        AssumedRoleUser: { Arn: `arn:aws:sts::111122223333:assumed-role/${role}/cloudpilot-plan-x` },
        Credentials: {
          AccessKeyId: 'ASIAEXAMPLE',
          SecretAccessKey: 'temporary-secret',
          SessionToken: session,
          Expiration: NOW.getTime() / 1000 + lifetime,
        },
      },
    },
  });

describe('IacCredentialBroker', () => {
  it('exchanges a token bound to tenant, stack, and read-only phase for a capped AWS session', async () => {
    const { calls, broker: b } = broker(awsResponse());
    const issued = await b.issue(aws, scope, signal, NOW);
    expect(issued).toEqual({
      credentials: {
        providerId: 'aws',
        env: {
          AWS_ACCESS_KEY_ID: 'ASIAEXAMPLE',
          AWS_SECRET_ACCESS_KEY: 'temporary-secret',
          AWS_SESSION_TOKEN: 'session',
          AWS_REGION: 'eu-west-1',
        },
      },
      expiresAt: new Date(NOW.getTime() + 900_000),
      subject: 'workspace:ws1:account:acc1:stack:stk1:phase:plan',
    });
    expect(calls[0]!.url).toBe('https://sts.eu-west-1.amazonaws.com/');
    const form = new URLSearchParams(calls[0]!.body);
    expect(form.get('RoleArn')).toBe(aws.roleArn);
    expect(form.get('DurationSeconds')).toBe('900');
    expect(form.get('PolicyArns.member.1.arn')).toBe('arn:aws:iam::aws:policy/ReadOnlyAccess');
    const token = claims(form.get('WebIdentityToken')!);
    expect(token).toMatchObject({ iss: issuer, sub: issued.subject, aud: 'sts.amazonaws.com' });
    expect(token.exp - token.iat).toBe(300);
  });

  it('impersonates a Google service account with a read-only scope', async () => {
    const { calls, broker: b } = broker(
      Response.json({ access_token: 'federated' }),
      Response.json({ accessToken: 'ya29.short', expireTime: new Date(NOW.getTime() + 900_000).toISOString() }),
    );
    const issued = await b.issue(gcp, scope, signal, NOW);
    expect(issued.credentials.env).toEqual({ GOOGLE_OAUTH_ACCESS_TOKEN: 'ya29.short', GOOGLE_PROJECT: 'my-project' });
    const exchange = JSON.parse(calls[0]!.body);
    expect(claims(exchange.subjectToken).aud).toBe(`https://iam.googleapis.com/${gcp.workloadIdentityProvider}`);
    expect(calls[1]!.headers.Authorization).toBe('Bearer federated');
    expect(JSON.parse(calls[1]!.body)).toEqual({
      scope: ['https://www.googleapis.com/auth/cloud-platform.read-only'],
      lifetime: '900s',
    });
  });

  it('gives Azure the token itself, without calling anything', async () => {
    const { calls, broker: b } = broker();
    const { credentials } = await b.issue(azure, scope, signal, NOW);
    expect(claims(credentials.env.ARM_OIDC_TOKEN!).aud).toBe('api://AzureADTokenExchange');
    expect(calls).toEqual([]);
  });

  it.each<[string, Response | Error]>([
    ['a refusal', new Response('InvalidIdentityToken eyJhbGciOi.secret', { status: 400 })],
    ['a network error', new Error('connect failed eyJhbGciOi.secret')],
    ['another role', awsResponse('someone-else')],
    ['a longer lifetime than allowed', awsResponse('cloudpilot-plan', 43_200)],
    ['an expired session', awsResponse('cloudpilot-plan', -1)],
    ['a missing session token', awsResponse('cloudpilot-plan', 900, null)],
  ])('fails without details on %s', async (_name, response) => {
    const error = await broker(response).broker.issue(aws, scope, signal, NOW).catch((e) => e);
    expect(error).toMatchObject({ code: 'CREDENTIALS_UNAVAILABLE' });
    expect(String(error)).not.toMatch(/eyJ|temporary-secret/);
  });

  it('accepts only an HTTPS issuer', () => {
    for (const bad of ['http://x.test', 'https://x.test/', 'https://u@x.test', 'https://x.test?a=1']) {
      expect(() => new IacCredentialBroker({ issuer: bad, signer }), bad).toThrow('HTTPS');
    }
  });
});

describe('plan identity settings', () => {
  it('accepts names and refuses other accounts, unknown fields, and anything secret', () => {
    for (const good of [aws, gcp, azure]) expect(iacPlanIdentitySchema.safeParse(good).success).toBe(true);
    for (const bad of [
      { ...aws, accountId: '999999999999' },
      { ...aws, secretAccessKey: 'x' },
      { ...aws, region: 'evil.example.com/' },
      { ...gcp, serviceAccountEmail: 'x@evil.test/../' },
      { providerId: 'cloudflare', token: 'x' },
    ]) {
      expect(iacPlanIdentitySchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });
});
