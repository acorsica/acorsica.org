import { betterAuth } from 'better-auth';
import { getMigrations } from 'better-auth/db/migration';
import { jwt } from 'better-auth/plugins';
import { oauthProvider } from '@better-auth/oauth-provider';
import { cimd } from '@better-auth/cimd';
import { fetchClientMetadataResource } from '@better-auth/cimd/node';

// Identity provider only. Protected-resource metadata belongs to the resource server.
// A client and a resource are distinct; an OAuth consent never grants a COP mandate.
export async function createIdentity({ origin, database, secret, resources, metadataFetch = fetchClientMetadataResource, migrate = false }) {
  const u = new URL(origin);
  const local = u.protocol === 'http:' && ['localhost','127.0.0.1'].includes(u.hostname);
  if (u.origin !== origin || (!local && u.protocol !== 'https:')) throw Error('Canonical HTTPS origin required (HTTP loopback for tests only)');
  if (typeof secret !== 'string' || secret.length < 32) throw Error('Instance secret required');
  if (!Array.isArray(resources) || !resources.length || new Set(resources).size !== resources.length) throw Error('Configure explicit resource identifiers');
  for (const resource of resources) {const r = new URL(resource); if (r.protocol !== 'https:' || r.username || r.password || r.hash || r.search) throw Error('Invalid HTTPS resource identifier');}
  const options = {
    database, baseURL: origin, secret, trustedOrigins:[origin],
    advanced:{useSecureCookies:!local,database:{generateId:'uuid'}},
    // C2 will introduce a proof-bound inbound enrollment/recovery path.
    // Until then only already verified accounts may sign in.
    disabledPaths:['/sign-up/email','/request-password-reset','/reset-password','/verify-email','/send-verification-email','/change-email'],
    emailAndPassword:{enabled:true, disableSignUp:true, requireEmailVerification:true, revokeSessionsOnPasswordReset:true},
    emailVerification:{sendOnSignUp:false,sendOnSignIn:false,autoSignInAfterVerification:false},
    plugins:[jwt({jwks:{keyPairConfig:{alg:'ES256'}}}),oauthProvider({loginPage:'/login',consentPage:'/consent',scopes:['openid','profile','email','offline_access','mcp.read'],grantTypes:['authorization_code','refresh_token'],resources,clientRegistrationDefaultResources:resources,allowDynamicClientRegistration:false,refreshTokenReuseInterval:0,accessTokenExpiresIn:300}),cimd({metadataProfile:'mcp-2026-07-28',fetchClientMetadataResource:metadataFetch})],
    logger:{level:'error'},rateLimit:{enabled:true},
  };
  if (migrate) {
    await (await getMigrations(options)).runMigrations();
  }
  return betterAuth(options);
}
