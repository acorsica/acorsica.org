import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, createLocalJWKSet } from 'jose';
import { createIdentity } from './provider.mjs';
import { identityServer } from './http.mjs';
import { fixtureAccount } from './test-fixtures.mjs';
const reserve=createServer();reserve.listen(0,'127.0.0.1');await once(reserve,'listening');const port=reserve.address().port;await new Promise(r=>reserve.close(r));
const origin=`http://127.0.0.1:${port}`,resource='https://resource.example.invalid/mcp',clientId='https://client.example.invalid/client.json',callback='https://client.example.invalid/callback';
const secret=randomBytes(48).toString('base64url'),dir=mkdtempSync(join(tmpdir(),'identity-service-test-')),path=join(dir,'identity.sqlite');
const key=await generateKeyPair('ES256'),jwk={...await exportJWK(key.publicKey),alg:'ES256',kid:'test',use:'sig'};
const doc={client_id:clientId,client_name:'Synthetic client',redirect_uris:[callback],grant_types:['authorization_code','refresh_token'],response_types:['code'],token_endpoint_auth_method:'private_key_jwt',jwks:{keys:[jwk]}};
let db,server,auth,fixtureRecordId=null;const registryReads=[];const registry={ready:async()=>{},getIdentity:async id=>{registryReads.push(id);return id===fixtureRecordId?{recordId:id,issuer:origin,code:'1ABC-DEG-HJK'}:null;}};const jar=new Map();const pass=test=>console.log(JSON.stringify({test,pass:true}));
async function start(migrate){db=new DatabaseSync(path);db.exec('PRAGMA foreign_keys=ON');auth=await createIdentity({origin,database:db,secret,resources:[resource],migrate,metadataFetch:async url=>{assert.equal(String(url),clientId);return Response.json(doc);}});server=identityServer({auth,origin,secret,brand:'Identity fixture',registry});server.listen(port,'127.0.0.1');await once(server,'listening');}
async function stop(){if(server){server.closeAllConnections();await new Promise(r=>server.close(r));server=null;}if(db){db.close();db=null;}}
async function request(path,{body,form=false,cookies=jar,headers={}}={}){const url=new URL(path,origin);assert.equal(url.origin,origin);const h={origin,connection:'close',accept:'application/json',cookie:[...cookies].map(([k,v])=>`${k}=${v}`).join('; '),...headers};if(body)h['content-type']=form?'application/x-www-form-urlencoded':'application/json';const r=await fetch(url,{headers:h,method:body?'POST':'GET',body:body?(form?new URLSearchParams(body):JSON.stringify(body)):undefined,redirect:'manual'});for(const c of r.headers.getSetCookie()){const [pair]=c.split(';');const i=pair.indexOf('=');cookies.set(pair.slice(0,i),pair.slice(i+1));}const text=await r.text();let data;try{data=JSON.parse(text)}catch{}return {status:r.status,location:r.headers.get('location'),headers:r.headers,text,data};}
try{
 await start(true);
 assert.equal((await request('/health')).data.status,'ok');assert.equal((await request('/me')).status,401);assert.equal(registryReads.length,0);const home=await request('/');assert.equal(home.status,200);assert.ok(home.text.includes('Identity fixture'));assert.ok(home.headers.get('content-security-policy'));assert.equal((await request('/consent?client_id=bad')).status,400);assert.equal((await request('/login?sig=bad')).status,400);pass('HTTP health, UI and signed authorization page checks');
 const d=(await request('/.well-known/oauth-authorization-server/api/auth')).data;assert.equal(d.client_id_metadata_document_supported,true);assert.ok(!d.registration_endpoint);assert.equal(d.issuer,origin+'/api/auth');pass('actual HTTP authorization discovery CIMD, without DCR');
 const verifier=randomBytes(32).toString('base64url'),state=randomUUID(),nonce=randomUUID(),u=new URL(d.authorization_endpoint);u.search=new URLSearchParams({client_id:clientId,redirect_uri:callback,response_type:'code',scope:'openid offline_access mcp.read',resource,state,nonce,code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'});
 let r=await request(u,{headers:{accept:'text/html'}});assert.ok([200,302,303].includes(r.status));const login=new URL(r.location??r.data?.url,origin);assert.equal(login.pathname,'/login');const page=await request(login);assert.equal(page.status,200);assert.ok(page.text.includes('data-action="login"'));pass('unknown CIMD client enters real HTTP login page');
 const password=randomBytes(24).toString('base64url'),email='fixture@example.invalid';
 const unverified=await fixtureAccount(auth,{email:'unverified@example.invalid',password,name:'Unverified'});
 assert.equal(unverified.emailVerified,false);
 assert.equal((await request('/api/auth/sign-in/email',{body:{email:unverified.email,password},cookies:new Map()})).status,403);
 assert.equal((await request('/api/auth/sign-up/email',{body:{email,password,name:'Fixture',callbackURL:origin+'/login'}})).status,404);
 assert.equal(db.prepare('SELECT count(*) n FROM user WHERE email=?').get(email).n,0);
 const verified=await fixtureAccount(auth,{email,password,name:'Fixture',verified:true});
 assert.equal(verified.emailVerified,true);
 pass('SMTP-free provider blocks unverified login and signup, verified fixture provisioned internally');
 r=await request('/api/auth/sign-in/email',{body:{email,password,oauth_query:login.search.slice(1)}});assert.equal(r.status,200,JSON.stringify(r.data));assert.equal(r.data.redirect,true);const consent=new URL(r.data.url,origin);assert.equal(consent.pathname,'/consent');const consentPage=await request(consent);assert.equal(consentPage.status,200);assert.ok(consentPage.text.includes(clientId));r=await request('/api/auth/oauth2/consent',{body:{accept:true,oauth_query:consent.search.slice(1)}});assert.equal(r.status,200,JSON.stringify(r.data));const ret=new URL(r.data.url,origin);assert.equal(ret.origin+ret.pathname,callback);assert.equal(ret.searchParams.get('state'),state);assert.ok(ret.searchParams.get('code'));pass('signed login resumes original authorization and consent');
 const assertion=await new SignJWT({}).setProtectedHeader({alg:'ES256',kid:'test'}).setIssuer(clientId).setSubject(clientId).setAudience(d.token_endpoint).setIssuedAt().setExpirationTime('60s').setJti(randomUUID()).sign(key.privateKey);r=await request(d.token_endpoint,{form:true,cookies:new Map(),body:{client_id:clientId,client_assertion_type:'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',client_assertion:assertion,grant_type:'authorization_code',code:ret.searchParams.get('code'),redirect_uri:callback,code_verifier:verifier,resource}});assert.equal(r.status,200,JSON.stringify({error:r.data?.error,description:r.data?.error_description}));const token=r.data;assert.ok(token.refresh_token);const keys=(await request(d.jwks_uri)).data;const access=await jwtVerify(token.access_token,createLocalJWKSet(keys),{issuer:d.issuer,audience:resource});assert.equal(access.protectedHeader.alg,'ES256');const id=await jwtVerify(token.id_token,createLocalJWKSet(keys),{issuer:d.issuer,audience:clientId});assert.equal(id.payload.sub,access.payload.sub);assert.equal(id.payload.nonce,nonce);pass('HTTP token exchange PKCE/private_key_jwt and verified OIDC subject');
 assert.equal((await request('/me')).status,404);fixtureRecordId=id.payload.sub;const own=await request('/me?record_id=other');assert.equal(own.status,200);assert.deepEqual(own.data,{code:'1ABC-DEG-HJK',issuer:origin});assert.equal(registryReads.at(-1),id.payload.sub);assert.equal((await request('/me',{cookies:new Map()})).status,401);pass('private identity projection derives the record from the verified session, never URL input');
 // Exercise the configured resource boundary and recovery over HTTP.
 const badResource=new URL(u);badResource.searchParams.set('resource','https://unregistered.example.invalid/mcp');let bad=await request(badResource,{headers:{accept:'text/html'}});const badUrl=(bad.location??bad.data?.url)?new URL(bad.location??bad.data.url,origin):null;assert.ok(bad.status>=400||badUrl?.searchParams.get('error')==='invalid_target',JSON.stringify({status:bad.status,error:badUrl?.searchParams.get('error')}));pass('unregistered resource rejected');
 await stop();await start(false);const after=(await request('/api/auth/get-session')).data;assert.equal(after.user.id,id.payload.sub);assert.deepEqual((await request(d.jwks_uri)).data.keys.map(k=>k.kid),keys.keys.map(k=>k.kid));pass('HTTP service restart preserves identity, session and signing keys');
 // Retired outbound routes must not consume an old verification/recovery token or create a new one.
 for(const path of ['/signup','/recover','/reset'])assert.equal((await request(path)).status,503);
 for(const [path,body] of [
  ['/api/auth/request-password-reset',{email,redirectTo:origin+'/reset'}],
  ['/api/auth/reset-password',{newPassword:password,token:'retired'}],
  ['/api/auth/send-verification-email',{email}],
  ['/api/auth/change-email',{newEmail:'changed@example.invalid'}]
 ])assert.equal((await request(path,{body})).status,404,path);
 assert.equal((await request('/api/auth/verify-email?token=retired')).status,404);
 assert.equal((await request('/api/auth/reset-password/retired?callbackURL='+encodeURIComponent(origin+'/reset'))).status,404);
 assert.equal((await request('/api/auth/get-session')).data.user.id,id.payload.sub);
 pass('legacy verification, enrollment and recovery routes closed, authenticated session preserved');


}finally{await stop();rmSync(dir,{recursive:true,force:true});}
