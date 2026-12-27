import { readFileSync,statSync } from 'node:fs';
import pg from 'pg';
import { PostgresDialect } from 'kysely';
import { createIdentity } from './provider.mjs';
import { identityServer } from './http.mjs';
import { postgresRegistry } from './postgres-registry.mjs';
import { postgresConnectionConfig, postgresAuthConnectionConfig } from './postgres-config.mjs';
process.umask(0o077);
function config(name){const v=process.env[name];if(!v)throw Error('Missing configuration: '+name);return v;}
function secretFile(name){const p=config(name);if((statSync(p).mode&0o077)!==0)throw Error('Secret file must not be group/world accessible: '+name);return readFileSync(p,'utf8').trim();}
function pgConfig(name){
  return postgresConnectionConfig(secretFile(name),process.env.IDENTITY_POSTGRES_CA_FILE);
}
const origin=config('IDENTITY_ORIGIN'),secret=secretFile('IDENTITY_SECRET_FILE'),resources=JSON.parse(config('IDENTITY_RESOURCES'));
const authConfig=postgresAuthConnectionConfig(secretFile('IDENTITY_AUTH_DATABASE_URL_FILE'),process.env.IDENTITY_POSTGRES_CA_FILE),registryConfig=pgConfig('IDENTITY_REGISTRY_DATABASE_URL_FILE');
const brand=process.env.IDENTITY_BRAND||'Identity';
const authPool=new pg.Pool(authConfig),registryPool=new pg.Pool(registryConfig);
try {
  const registry=postgresRegistry(registryPool,origin);await registry.ready();
  // Every new auth pool session is pinned to the existing private identity_auth
  // schema. Omitting schemaName prevents Better Auth from attempting CREATE SCHEMA.
  const database={dialect:new PostgresDialect({pool:authPool}),type:'postgres',transaction:true};
  const auth=await createIdentity({origin,database,secret,resources,migrate:true});
  await auth.$context;
  const server=identityServer({auth,origin,secret,brand,registry});const port=Number(process.env.IDENTITY_PORT||'8768');if(!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid port');
  server.listen(port,'127.0.0.1',()=>console.log('identity listening on loopback',port));
  const stop=()=>server.close(async()=>{await Promise.all([authPool.end(),registryPool.end()]);});process.once('SIGINT',stop);process.once('SIGTERM',stop);
}catch(error){await Promise.all([authPool.end(),registryPool.end()]);throw error;}
