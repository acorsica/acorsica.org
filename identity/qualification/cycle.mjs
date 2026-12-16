import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, createLocalJWKSet } from 'jose';
import { Provider } from 'oidc-provider';

// Synthetic fixture only. No public listener, no real users or credentials.
const clientId = 'https://client.example.invalid/client.json';
const callback = 'https://client.example.invalid/callback';
const resource = 'https://resource.example.invalid/mcp';
const subject = 'fixture-user';
const key = await generateKeyPair('ES256');
const publicJwk = { ...await exportJWK(key.publicKey), kid: 'fixture', alg: 'ES256', use: 'sig' };
const document = { client_id: clientId, client_name: 'Synthetic MCP client', redirect_uris: [callback], grant_types: ['authorization_code','refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_methods_supported: ['none','private_key_jwt'], jwks: { keys: [publicJwk] } };
let metadataFetches = 0;
const server = createServer();
server.listen(0, '127.0.0.1'); await once(server, 'listening');
const issuer = `http://127.0.0.1:${server.address().port}`;
function pass(test, details = {}) { console.log(JSON.stringify({test, pass: true, ...details})); }
try {
  const p = new Provider(issuer, {
    clients: [], clientAuthMethods: ['none','private_key_jwt'],
    // Exact fixture URL only; never fetch arbitrary destinations during this test.
    fetch: async (url) => { assert.equal(String(url), clientId); metadataFetches++; return Response.json(document); },
    features: {
      clientIdMetadataDocument: { enabled: true, ack: 'draft-03' }, rpMetadataChoices: { enabled: true },
      resourceIndicators: { enabled: true, async getResourceServerInfo(ctx, indicator) {
        if (indicator !== resource) { const { errors } = await import('oidc-provider'); throw new errors.InvalidTarget(); }
        return { scope: 'mcp.read', audience: resource, accessTokenFormat: 'opaque', accessTokenTTL: 300 };
      }, useGrantedResource: async () => true },
      introspection: { enabled: true, allowedPolicy: async (_ctx, client, token) => client.clientId === token.clientId },
      revocation: { enabled: true, allowedPolicy: async (_ctx, client, token) => client.clientId === token.clientId },
    },
    pkce: { required: () => true },
    async findAccount(_ctx, sub) { if (sub !== subject) return undefined; return { accountId: sub, claims: async () => ({ sub }) }; },
    issueRefreshToken: async (_ctx, client) => client.grantTypeAllowed('refresh_token'),
  });
  server.on('request', p.callback());
  const discovery = await fetch(issuer + '/.well-known/openid-configuration').then(r=>r.json());
  assert.equal(discovery.client_id_metadata_document_supported, true); assert.equal(discovery.registration_endpoint, undefined);
  pass('discovery advertises CIMD without DCR');
  const cookies = new Map();
  async function local(path, params) {
    const url = new URL(path, issuer); assert.equal(url.origin, issuer);
    const headers = {cookie: [...cookies].map(([k,v])=>`${k}=${v}`).join('; ')};
    if(params) headers['content-type'] = 'application/x-www-form-urlencoded';
    const r = await fetch(url, {method:params?'POST':'GET',headers,body:params?new URLSearchParams(params):undefined,redirect:'manual'});
    for (const c of r.headers.getSetCookie()) { const [pair] = c.split(';'); const i = pair.indexOf('='); cookies.set(pair.slice(0,i),pair.slice(i+1)); }
    return r;
  }
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const state = randomUUID(), nonce = randomUUID();
  const auth = new URL(discovery.authorization_endpoint);
  auth.search = new URLSearchParams({client_id:clientId,redirect_uri:callback,response_type:'code',scope:'openid mcp.read',resource,state,nonce,code_challenge:challenge,code_challenge_method:'S256'});
  let r = await local(auth); let loggedIn = false, consented = false, code;
  for(let i=0;i<12;i++) {
    const location = r.headers.get('location');
    if(location) { const u = new URL(location, issuer); if (u.origin !== issuer) { assert.equal(u.origin+u.pathname, callback); assert.equal(u.searchParams.get('state'),state); assert.equal(u.searchParams.get('error'),null, u.search); code = u.searchParams.get('code'); break; } r = await local(u); continue; }
    const html = await r.text(); assert.equal(r.status,200,html.slice(0,300));
    const form = html.match(/<form[^>]+action="([^"]+)"[^>]*>/); assert.ok(form, 'expected fixture interaction form');
    if(html.includes('name="prompt" value="login"')) { assert.equal(loggedIn,false); loggedIn=true; r=await local(form[1], {prompt:'login',login:subject,password:'fixture-only'}); }
    else if(html.includes('name="prompt" value="consent"')) { assert.equal(consented,false); consented=true; r=await local(form[1], {prompt:'consent'}); }
    else assert.fail('unexpected interaction');
  }
  assert.ok(code && loggedIn && consented && metadataFetches); pass('CIMD discovery + fixture login + consent + authorization code');
  const type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
  async function assertion(signingKey=key.privateKey) { return new SignJWT({}).setProtectedHeader({alg:'ES256',kid:'fixture'}).setIssuer(clientId).setSubject(clientId).setAudience(issuer).setIssuedAt().setExpirationTime('60s').setJti(randomUUID()).sign(signingKey); }
  async function post(url, params, jwt) { const token=jwt??await assertion(); const rr=await local(url,{client_id:clientId,client_assertion_type:type,client_assertion:token,...params}); const txt=await rr.text(); let data;try{data=JSON.parse(txt);}catch{data={};} return {status:rr.status,...data}; }
  const codeParams={grant_type:'authorization_code',code,redirect_uri:callback,code_verifier:verifier,resource};
  const wrongKey=await generateKeyPair('ES256');
  const rejected=await post(discovery.token_endpoint,codeParams,await assertion(wrongKey.privateKey)); assert.equal(rejected.error,'invalid_client',JSON.stringify(rejected)); pass('wrong client signing key rejected');
  const wrongVerifier=await post(discovery.token_endpoint,{...codeParams,code_verifier:randomBytes(32).toString('base64url')}); assert.equal(wrongVerifier.error,'invalid_grant',JSON.stringify(wrongVerifier)); pass('wrong PKCE verifier rejected');
  const signed=await assertion(); const token=await post(discovery.token_endpoint,codeParams,signed); assert.equal(token.status,200,JSON.stringify({status:token.status,error:token.error,description:token.error_description})); assert.ok(token.access_token&&token.id_token&&token.refresh_token); pass('token issuance with private_key_jwt + PKCE');
  const jwks=await fetch(discovery.jwks_uri).then(r=>r.json());
  const verified=await jwtVerify(token.id_token,createLocalJWKSet(jwks),{issuer,audience:clientId}); assert.equal(verified.payload.sub,subject); assert.equal(verified.payload.nonce,nonce); pass('ID token signature, issuer, audience, subject and nonce');
  const active=await post(discovery.introspection_endpoint,{token:token.access_token}); assert.equal(active.active,true,JSON.stringify(active)); assert.equal(active.aud,resource); assert.equal(active.sub,subject); assert.equal(active.scope,'mcp.read'); assert.ok(!('mandate' in active)); pass('access token introspection with exact resource audience and scope');
  const replay=await post(discovery.introspection_endpoint,{token:token.access_token},signed); assert.equal(replay.error,'invalid_client',JSON.stringify(replay)); pass('client assertion replay rejected');
  const refreshed=await post(discovery.token_endpoint,{grant_type:'refresh_token',refresh_token:token.refresh_token,resource}); assert.equal(refreshed.status,200,JSON.stringify({status:refreshed.status,error:refreshed.error,description:refreshed.error_description})); assert.ok(refreshed.access_token); pass('refresh token exchange');
  const revoke=await post(discovery.revocation_endpoint,{token:refreshed.refresh_token??token.refresh_token,token_type_hint:'refresh_token'}); assert.equal(revoke.status,200); const inactive=await post(discovery.introspection_endpoint,{token:refreshed.access_token}); assert.equal(inactive.active,false,JSON.stringify(inactive)); pass('revocation followed by inactive access token');
  const denied=await post(discovery.token_endpoint,{grant_type:'refresh_token',refresh_token:refreshed.refresh_token??token.refresh_token,resource}); assert.equal(denied.error,'invalid_grant',JSON.stringify(denied)); pass('revoked refresh token cannot issue access');
  // Code replay can revoke a grant, so test after revocation, with a fresh assertion.
  const codeReplay=await post(discovery.token_endpoint,codeParams); assert.equal(codeReplay.error,'invalid_grant',JSON.stringify(codeReplay)); pass('authorization code replay rejected');
} finally {server.closeAllConnections();server.close();}
