import { OpenBaoSecretStore, openBaoConfigFromEnv } from '@cloudpilot/secrets';
import { readDiscoveryDocuments } from './iac-credentials.js';

// Prints the public documents to serve under IAC_IDENTITY_ISSUER, so clouds can verify plan tokens.
const issuer = process.env.IAC_IDENTITY_ISSUER;
if (!issuer) throw new Error('IAC_IDENTITY_ISSUER is required');
const documents = await readDiscoveryDocuments(new OpenBaoSecretStore(openBaoConfigFromEnv()), issuer);
console.log(
  JSON.stringify(
    {
      '/.well-known/openid-configuration': documents.configuration,
      '/.well-known/jwks.json': documents.jwks,
    },
    null,
    2,
  ),
);
