import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import type { IacPlanIdentity } from '@cloudpilot/shared';
import type { RunnerExecutionRequest } from './iac-runner.js';

export class IacCredentialError extends Error {
  constructor(
    readonly code: 'CREDENTIALS_UNAVAILABLE' | 'CREDENTIALS_UNSUPPORTED',
    message: string,
  ) {
    super(message);
    this.name = 'IacCredentialError';
  }
}

/** Signs with a key that never leaves the vault. */
export interface WorkloadTokenSigner {
  currentKeyId(): Promise<string>;
  /** RSASSA-PKCS1-v1_5 with SHA-256. */
  sign(keyId: string, input: string): Promise<Buffer>;
}

export interface WorkloadScope {
  workspaceId: string;
  accountId: string;
  stackId: string;
  runId: string;
}

const TOKEN_TTL_SECONDS = 300;
const CREDENTIAL_TTL_SECONDS = 900;
const MAX_CREDENTIAL_TTL_MS = 3_600_000;

/**
 * The cloud's trust policy must match this exact subject. It names the tenant and the read-only phase,
 * so a token for one workspace is worthless for another, and a future apply cannot reuse this trust.
 */
export const workloadSubject = (s: Omit<WorkloadScope, 'runId'>) =>
  `workspace:${s.workspaceId}:account:${s.accountId}:stack:${s.stackId}:phase:plan`;

export async function issueWorkloadToken(
  options: { issuer: string; signer: WorkloadTokenSigner },
  scope: WorkloadScope,
  audience: string,
  now = new Date(),
): Promise<string> {
  const issued = Math.floor(now.getTime() / 1000);
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const kid = await options.signer.currentKeyId();
  const input = `${part({ alg: 'RS256', typ: 'JWT', kid })}.${part({
    iss: options.issuer,
    sub: workloadSubject(scope),
    aud: audience,
    iat: issued,
    nbf: issued,
    exp: issued + TOKEN_TTL_SECONDS,
    jti: randomUUID(),
    cloudpilot_run_id: scope.runId,
  })}`;
  return `${input}.${(await options.signer.sign(kid, input)).toString('base64url')}`;
}

/** The two public documents a cloud reads from the issuer URL to verify tokens. */
export function buildDiscoveryDocuments(issuer: string, publicKeys: ReadonlyArray<{ keyId: string; pem: string }>) {
  return {
    configuration: {
      issuer,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ['id_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
    },
    jwks: {
      keys: publicKeys.map(({ keyId, pem }) => {
        const { kty, n, e } = createPublicKey(pem).export({ format: 'jwk' });
        if (kty !== 'RSA') throw new Error('Workload identity requires an RSA key');
        return { kty, n, e, kid: keyId, use: 'sig', alg: 'RS256' };
      }),
    },
  };
}

export interface IssuedCredentials {
  credentials: NonNullable<RunnerExecutionRequest['credentials']>;
  expiresAt: Date;
  subject: string;
}

/** Exchanges a workload token for temporary, read-only access. It has no long-lived cloud secret. */
export class IacCredentialBroker {
  private readonly fetchFn: typeof fetch;
  private readonly issuer: string;

  constructor(private readonly options: { issuer: string; signer: WorkloadTokenSigner; fetchFn?: typeof fetch }) {
    const url = new URL(options.issuer);
    if (url.protocol !== 'https:' || url.search || url.hash || url.username || options.issuer.endsWith('/')) {
      throw new Error('Workload identity issuer must be a plain HTTPS URL without a trailing slash');
    }
    this.issuer = options.issuer;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async issue(
    identity: IacPlanIdentity,
    scope: WorkloadScope,
    signal: AbortSignal,
    now = new Date(),
  ): Promise<IssuedCredentials> {
    const token = (audience: string) =>
      issueWorkloadToken({ issuer: this.issuer, signer: this.options.signer }, scope, audience, now);
    let env: Record<string, string>;
    let expiresAt: Date;
    switch (identity.providerId) {
      case 'aws':
        ({ env, expiresAt } = await this.aws(identity, scope, await token('sts.amazonaws.com'), signal));
        break;
      case 'gcp':
        ({ env, expiresAt } = await this.gcp(
          identity,
          await token(`https://iam.googleapis.com/${identity.workloadIdentityProvider}`),
          signal,
        ));
        break;
      case 'azure':
        // The provider exchanges the token itself. Read-only access comes only from the assigned role.
        env = {
          ARM_USE_OIDC: 'true',
          ARM_OIDC_TOKEN: await token('api://AzureADTokenExchange'),
          ARM_CLIENT_ID: identity.clientId,
          ARM_TENANT_ID: identity.tenantId,
          ARM_SUBSCRIPTION_ID: identity.subscriptionId,
        };
        expiresAt = new Date(now.getTime() + TOKEN_TTL_SECONDS * 1000);
        break;
    }
    const lifetime = expiresAt.getTime() - now.getTime();
    if (!(lifetime > 60_000 && lifetime <= MAX_CREDENTIAL_TTL_MS)) {
      throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'The cloud returned credentials with an unexpected lifetime');
    }
    return { credentials: { providerId: identity.providerId, env }, expiresAt, subject: workloadSubject(scope) };
  }

  /** Failures report only the status: response bodies can repeat tokens. */
  private async post(url: string, init: { headers: Record<string, string>; body: string }, signal: AbortSignal) {
    try {
      const res = await this.fetchFn(url, {
        method: 'POST',
        ...init,
        redirect: 'error',
        signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      });
      if (!res.ok) throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', `The cloud refused the exchange (HTTP ${res.status})`);
      return (await res.json()) as Record<string, unknown>;
    } catch (error) {
      if (error instanceof IacCredentialError) throw error;
      throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'The cloud identity service could not be reached');
    }
  }

  private async aws(
    identity: Extract<IacPlanIdentity, { providerId: 'aws' }>,
    scope: WorkloadScope,
    token: string,
    signal: AbortSignal,
  ) {
    const body = await this.post(
      `https://sts.${identity.region}.amazonaws.com/`,
      {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: new URLSearchParams({
          Action: 'AssumeRoleWithWebIdentity',
          Version: '2011-06-15',
          RoleArn: identity.roleArn,
          RoleSessionName: `cloudpilot-plan-${createHash('sha256').update(scope.runId).digest('hex').slice(0, 16)}`,
          WebIdentityToken: token,
          DurationSeconds: String(CREDENTIAL_TTL_SECONDS),
          // Caps the session at read-only, even if the role itself allows more.
          'PolicyArns.member.1.arn': 'arn:aws:iam::aws:policy/ReadOnlyAccess',
        }).toString(),
      },
      signal,
    );
    const result = (body as {
      AssumeRoleWithWebIdentityResponse?: {
        AssumeRoleWithWebIdentityResult?: {
          Credentials?: { AccessKeyId?: string; SecretAccessKey?: string; SessionToken?: string; Expiration?: number };
          AssumedRoleUser?: { Arn?: string };
        };
      };
    }).AssumeRoleWithWebIdentityResponse?.AssumeRoleWithWebIdentityResult;
    const c = result?.Credentials;
    const role = identity.roleArn.split('/').at(-1);
    const expected = `arn:aws:sts::${identity.accountId}:assumed-role/${role}/`;
    if (!c?.AccessKeyId || !c.SecretAccessKey || !c.SessionToken || !result?.AssumedRoleUser?.Arn?.startsWith(expected)) {
      throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'The cloud returned credentials for another identity');
    }
    return {
      env: {
        AWS_ACCESS_KEY_ID: c.AccessKeyId,
        AWS_SECRET_ACCESS_KEY: c.SecretAccessKey,
        AWS_SESSION_TOKEN: c.SessionToken,
        AWS_REGION: identity.region,
      },
      expiresAt: new Date(Number(c.Expiration) * 1000),
    };
  }

  private async gcp(identity: Extract<IacPlanIdentity, { providerId: 'gcp' }>, token: string, signal: AbortSignal) {
    const headers = { 'Content-Type': 'application/json' };
    const federated = await this.post(
      'https://sts.googleapis.com/v1/token',
      {
        headers,
        body: JSON.stringify({
          grantType: 'urn:ietf:params:oauth:grant-type:token-exchange',
          requestedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
          subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
          audience: `//iam.googleapis.com/${identity.workloadIdentityProvider}`,
          scope: 'https://www.googleapis.com/auth/cloud-platform',
          subjectToken: token,
        }),
      },
      signal,
    );
    if (typeof federated.access_token !== 'string') {
      throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'The cloud returned no federated token');
    }
    const issued = await this.post(
      `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${identity.serviceAccountEmail}:generateAccessToken`,
      {
        headers: { ...headers, Authorization: `Bearer ${federated.access_token}` },
        body: JSON.stringify({
          scope: ['https://www.googleapis.com/auth/cloud-platform.read-only'],
          lifetime: `${CREDENTIAL_TTL_SECONDS}s`,
        }),
      },
      signal,
    );
    if (typeof issued.accessToken !== 'string') {
      throw new IacCredentialError('CREDENTIALS_UNAVAILABLE', 'The cloud returned no access token');
    }
    return {
      env: { GOOGLE_OAUTH_ACCESS_TOKEN: issued.accessToken, GOOGLE_PROJECT: identity.projectId },
      expiresAt: new Date(String(issued.expireTime)),
    };
  }
}
