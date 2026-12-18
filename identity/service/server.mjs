import { readFileSync,statSync } from 'node:fs';
import pg from 'pg';
import { PostgresDialect } from 'kysely';
import nodemailer from 'nodemailer';
import { createIdentity } from './provider.mjs';
import { identityServer } from './http.mjs';
import { postgresRegistry } from './postgres-registry.mjs';
process.umask(0o077);
function config(name){const v=process.env[name];if(!v)throw Error('Missing configuration: '+name);return v;}
function secretFile(name){const p=config(name);if((statSync(p).mode&0o077)!==0)throw Error('Secret file must not be group/world accessible: '+name);return readFileSync(p,'utf8').trim();}
function pgConfig(name){
  const u=new URL(secretFile(name));
  if(!['postgresql:','postgres:'].includes(u.protocol)||!u.hostname||!u.username)throw Error('Invalid PostgreSQL connection configuration: '+name);
  // Enforce verified TLS; URL options must not override this requirement.
  if(u.search||u.hash)throw Error('Unexpected PostgreSQL URL parameters: '+name);
  return {connectionString:u.href,ssl:{rejectUnauthorized:true},connectionTimeoutMillis:10000,query_timeout:15000,max:4};
}
const origin=config('IDENTITY_ORIGIN'),secret=secretFile('IDENTITY_SECRET_FILE'),resources=JSON.parse(config('IDENTITY_RESOURCES'));
const authConfig=pgConfig('IDENTITY_AUTH_DATABASE_URL_FILE'),registryConfig=pgConfig('IDENTITY_REGISTRY_DATABASE_URL_FILE');
let smtp;try{smtp=new URL(secretFile('IDENTITY_SMTP_URL_FILE'));}catch{throw Error('Invalid SMTP credential file');}if(!['smtps:','smtp:'].includes(smtp.protocol))throw Error('Invalid SMTP transport');
const mail=nodemailer.createTransport(smtp.href,{requireTLS:true,connectionTimeout:10000,greetingTimeout:10000,socketTimeout:20000});
const from=config('IDENTITY_MAIL_FROM'),brand=process.env.IDENTITY_BRAND||'Identity';
const authPool=new pg.Pool(authConfig),registryPool=new pg.Pool(registryConfig);
try {
  const registry=postgresRegistry(registryPool,origin);await registry.ready();
  // Explicit private namespace; never use Supabase's auth or public schemas.
  const database={dialect:new PostgresDialect({pool:authPool}),type:'postgres',schemaName:'identity_auth',transaction:true};
  const auth=await createIdentity({origin,database,secret,resources,migrate:true,sendMail:async ({to,kind,url})=>{await mail.sendMail({from,to,subject:kind==='verification'?'Vérification de votre identité':'Récupération de votre identité',text:`${brand}\n\n${url}\n\nSi vous n'êtes pas à l'origine de cette demande, ignorez ce message.`});}});
  await auth.$context;
  const server=identityServer({auth,origin,secret,brand,registry});const port=Number(process.env.IDENTITY_PORT||'8768');if(!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid port');
  server.listen(port,'127.0.0.1',()=>console.log('identity listening on loopback',port));
  const stop=()=>server.close(async()=>{await Promise.all([authPool.end(),registryPool.end()]);mail.close();});process.once('SIGINT',stop);process.once('SIGTERM',stop);
}catch(error){await Promise.all([authPool.end(),registryPool.end()]);mail.close();throw error;}
