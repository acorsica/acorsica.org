import { betterAuth } from 'better-auth';
import { getMigrations } from 'better-auth/db/migration';
import { jwt } from 'better-auth/plugins';
import { oauthProvider } from '@better-auth/oauth-provider';
import { cimd } from '@better-auth/cimd';
import { fetchClientMetadataResource } from '@better-auth/cimd/node';
import { migratePersonalCodes } from './personal-codes.mjs';

// Identity provider only. Protected-resource metadata belongs to the resource server.
// A client and a resource are distinct; an OAuth consent never grants a COP mandate.
export async function createIdentity({ origin, database, secret, resources, sendMail, metadataFetch = fetchClientMetadataResource, migrate = false }) {
  const u = new URL(origin);
  const local = u.protocol === 'http:' && ['localhost','127.0.0.1'].includes(u.hostname);
  if (u.origin !== origin || (!local && u.protocol !== 'https:')) throw Error('Canonical HTTPS origin required (HTTP loopback for tests only)');
  if (typeof secret !== 'string' || secret.length < 32 || typeof sendMail !== 'function') throw Error('Instance secret and mail transport required');
  if (!Array.isArray(resources) || !resources.length || new Set(resources).size !== resources.length) throw Error('Configure explicit resource identifiers');
  for (const resource of resources) {const r = new URL(resource); if (r.protocol !== 'https:' || r.username || r.password || r.hash || r.search) throw Error('Invalid HTTPS resource identifier');}
  const options = {
    database, baseURL: origin, secret, trustedOrigins:[origin],
    advanced:{useSecureCookies:!local},
    emailAndPassword:{enabled:true, requireEmailVerification:true, revokeSessionsOnPasswordReset:true, sendResetPassword:async ({user,url})=>sendMail({to:user.email,kind:'recovery',url})},
    emailVerification:{sendOnSignUp:true,autoSignInAfterVerification:false,sendVerificationEmail:async ({user,url})=>sendMail({to:user.email,kind:'verification',url})},
    plugins:[jwt({jwks:{keyPairConfig:{alg:'ES256'}}}),oauthProvider({loginPage:'/login',consentPage:'/consent',scopes:['openid','profile','email','offline_access','mcp.read'],grantTypes:['authorization_code','refresh_token'],resources,clientRegistrationDefaultResources:resources,allowDynamicClientRegistration:false,refreshTokenReuseInterval:0,accessTokenExpiresIn:300}),cimd({metadataProfile:'mcp-2026-07-28',fetchClientMetadataResource:metadataFetch})],
    logger:{level:'error'},rateLimit:{enabled:true},
  };
  if (migrate) {
    await (await getMigrations(options)).runMigrations();
    migratePersonalCodes(database);
  }
  return betterAuth(options);
}
