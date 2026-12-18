// Local TLS proxy fixture: no public DNS, certificate authority, or external mail.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createIdentity } from './provider.mjs';
import { identityServer } from './http.mjs';
const exec=promisify(execFile), dir=mkdtempSync(join(tmpdir(),'identity-tls-'));
const origin='https://id.acorsica.org', resource='https://cogentia.fractavolta.com/mcp';
const secret=randomBytes(48).toString('base64url'),db=new DatabaseSync(join(dir,'identity.sqlite'));
const mails=[];let server,proxy;
async function port(){const s=createServer();s.listen(0,'127.0.0.1');await once(s,'listening');const p=s.address().port;await new Promise(r=>s.close(r));return p;}
try{
 const backend=await port(), edge=await port();
 const cert=join(dir,'cert.pem'),key=join(dir,'key.pem');
 await exec('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=id.acorsica.org','-addext','subjectAltName=DNS:id.acorsica.org','-keyout',key,'-out',cert]);
 const auth=await createIdentity({origin,database:db,secret,resources:[resource],migrate:true,sendMail:async m=>mails.push(m)});
 server=identityServer({auth,origin,secret,brand:'Identity TLS fixture'});server.listen(backend,'127.0.0.1');await once(server,'listening');
 const config=join(dir,'Caddyfile');writeFileSync(config,`{\n admin off\n auto_https disable_redirects\n}\nhttps://id.acorsica.org:${edge} {\n bind 127.0.0.1\n tls ${cert} ${key}\n request_body {\n  max_size 64KB\n }\n reverse_proxy 127.0.0.1:${backend} {\n  header_up Host id.acorsica.org\n }\n}\n`);
 mkdirSync(join(dir,'data'));mkdirSync(join(dir,'config'));
 proxy=spawn('caddy',['run','--config',config,'--adapter','caddyfile'],{env:{...process.env,XDG_DATA_HOME:join(dir,'data'),XDG_CONFIG_HOME:join(dir,'config')},stdio:'ignore'});
 const cookies=join(dir,'cookies');
 async function request(path,body){const args=['--noproxy','*','--silent','--show-error','--max-time','5','--cacert',cert,'--connect-to',`id.acorsica.org:443:127.0.0.1:${edge}`,'--cookie',cookies,'--cookie-jar',cookies,'--header',`Origin: ${origin}`,'--write-out','\n%{http_code}','--dump-header',join(dir,'headers')];if(body)args.push('--header','Content-Type: application/json','--data',JSON.stringify(body));args.push(new URL(path,origin).href);const {stdout}=await exec('curl',args);const i=stdout.lastIndexOf('\n');const text=stdout.slice(0,i);let data;try{data=JSON.parse(text)}catch{}return {status:Number(stdout.slice(i+1)),data,text};}
 let health;for(let i=0;i<30&&!health;i++){try{health=await request('/health')}catch{await new Promise(r=>setTimeout(r,150));}}assert.equal(health?.data?.status,'ok');
 const discovery=await request('/.well-known/oauth-authorization-server/api/auth');assert.equal(discovery.status,200);assert.equal(discovery.data.issuer,origin+'/api/auth');assert.equal(discovery.data.client_id_metadata_document_supported,true);assert.ok(discovery.data.token_endpoint.startsWith(origin+'/'));console.log('PASS canonical HTTPS issuer and CIMD discovery behind Caddy');
 const oidc=await request('/api/auth/.well-known/openid-configuration');assert.equal(oidc.status,200);assert.equal(oidc.data.issuer,discovery.data.issuer);console.log('PASS OIDC metadata canonical origin');
 const email='tls-fixture@example.invalid',password=randomBytes(24).toString('base64url');assert.equal((await request('/api/auth/sign-up/email',{email,password,name:'TLS fixture',callbackURL:origin+'/login'})).status,200);assert.equal(mails.length,1);const mailURL=new URL(mails[0].url);assert.equal(mailURL.origin,origin);assert.ok([200,302,303].includes((await request(mailURL)).status));assert.equal((await request('/api/auth/sign-in/email',{email,password})).status,200);const {readFileSync}=await import('node:fs');const header=readFileSync(join(dir,'headers'),'utf8');assert.match(header,/set-cookie:.*secure/i);assert.match(header,/set-cookie:.*httponly/i);assert.ok((await request('/api/auth/get-session')).data.user.emailVerified);console.log('PASS HTTPS verification link and secure authenticated cookie through Caddy');
}finally{if(proxy&&proxy.exitCode===null){proxy.kill('SIGTERM');await once(proxy,'exit');}if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}db.close();rmSync(dir,{recursive:true,force:true});}
