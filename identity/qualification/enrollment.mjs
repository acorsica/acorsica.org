import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { betterAuth } from 'better-auth';
import { getMigrations } from 'better-auth/db/migration';

// Synthetic accounts; email delivery is an in-memory capture. No network listener.
const dir = mkdtempSync(join(tmpdir(), 'acorsica-enrollment-fixture-'));
const file = join(dir, 'accounts.sqlite');
const origin = 'https://identity.example.invalid';
const secret = randomBytes(48).toString('base64url');
const mail = new Map(), reset = new Map();
const alice = 'alice@example.invalid', bob = 'bob@example.invalid';
const password = randomBytes(24).toString('base64url'), replacement = randomBytes(24).toString('base64url');
let db = new DatabaseSync(file);
const config = () => ({database: db, baseURL:origin, secret, emailAndPassword:{enabled:true,requireEmailVerification:true,revokeSessionsOnPasswordReset:true,sendResetPassword:async ({user,url,token}) => reset.set(user.email,{url,token})},emailVerification:{sendOnSignUp:true,autoSignInAfterVerification:false,sendVerificationEmail:async ({user,url,token})=>mail.set(user.email,{url,token})}, logger:{level:'error'}});
let auth;
function pass(test){console.log(JSON.stringify({test,pass:true}));}
async function call(path, body, jar=new Map()) {
  const url = new URL(path, origin+'/api/auth/'); assert.equal(url.origin,origin);
  const headers = {origin,cookie:[...jar].map(([k,v])=>`${k}=${v}`).join('; ')};
  if(body)headers['content-type']='application/json';
  const r=await auth.handler(new Request(url,{method:body?'POST':'GET',headers,body:body?JSON.stringify(body):undefined,redirect:'manual'}));
  for(const c of r.headers.getSetCookie()){const [pair]=c.split(';');const i=pair.indexOf('=');jar.set(pair.slice(0,i),pair.slice(i+1));}
  const txt=await r.text(); let data=null;try{data=JSON.parse(txt);}catch{} return {status:r.status,data};
}
try {
  const {runMigrations}=await getMigrations(config());await runMigrations();auth=betterAuth(config());
  const a=new Map(),b=new Map();
  assert.equal((await call('get-session',undefined,a)).data,null);pass('anonymous has no session');
  let r=await call('sign-up/email',{email:alice,name:'Alice fixture',password},a);assert.equal(r.status,200);assert.ok(mail.has(alice));assert.equal((await call('get-session',undefined,a)).data,null);pass('self-service registration does not create verified session');
  r=await call('sign-in/email',{email:alice,password},a);assert.equal(r.status,403);pass('unverified address cannot sign in');
  r=await call(mail.get(alice).url,undefined,a);assert.ok([200,302,303].includes(r.status));
  r=await call('sign-in/email',{email:alice,password},a);assert.equal(r.status,200);const sa=(await call('get-session',undefined,a)).data;assert.ok(sa?.user?.emailVerified);assert.equal(sa.user.email,alice);assert.ok(sa.user.id);assert.ok(!('mandate' in sa.user));pass('verified user receives stable identity and session');
  r=await call('sign-up/email',{email:bob,name:'Bob fixture',password},b);assert.equal(r.status,200);await call(mail.get(bob).url,undefined,b);r=await call('sign-in/email',{email:bob,password},b);assert.equal(r.status,200);const sb=(await call('get-session',undefined,b)).data;assert.equal(sb.user.email,bob);assert.notEqual(sb.user.id,sa.user.id);assert.equal((await call('get-session',undefined,a)).data.user.id,sa.user.id);pass('two independent verified user identities');
  db.close();db=new DatabaseSync(file);auth=betterAuth(config());assert.equal((await call('get-session',undefined,a)).data.user.id,sa.user.id);assert.equal((await call('get-session',undefined,b)).data.user.id,sb.user.id);pass('identities and sessions persist across database reopen');
  r=await call('request-password-reset',{email:alice,redirectTo:origin+'/recover'});assert.equal(r.status,200);assert.ok(reset.has(alice));
  r=await call('reset-password',{newPassword:replacement,token:reset.get(alice).token});assert.equal(r.status,200);assert.equal((await call('get-session',undefined,a)).data,null);assert.equal((await call('get-session',undefined,b)).data.user.id,sb.user.id);pass('recovery revokes only the target user sessions');
  r=await call('reset-password',{newPassword:password,token:reset.get(alice).token});assert.ok(r.status>=400);pass('reset token cannot be replayed');
  r=await call('sign-in/email',{email:alice,password},a);assert.ok(r.status>=400);r=await call('sign-in/email',{email:alice,password:replacement},a);assert.equal(r.status,200);assert.equal((await call('get-session',undefined,a)).data.user.id,sa.user.id);pass('recovery preserves subject and rejects old password');
  r=await call('sign-out',{},a);assert.equal(r.status,200);assert.equal((await call('get-session',undefined,a)).data,null);pass('logout revokes session');
} finally {db.close();rmSync(dir,{recursive:true,force:true});}
