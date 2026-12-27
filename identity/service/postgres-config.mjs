import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';

// A deployment may supply its database CA without extending global TLS trust.
export function postgresConnectionConfig(connectionString, caFile) {
  const u = new URL(connectionString);
  if (!['postgresql:', 'postgres:'].includes(u.protocol) || !u.hostname || !u.username) throw Error('Invalid PostgreSQL connection configuration');
  if (u.search || u.hash) throw Error('Unexpected PostgreSQL URL parameters');
  const ssl = {rejectUnauthorized:true};
  if (caFile) {
    const ca = readFileSync(caFile, 'utf8');
    const cert = new X509Certificate(ca);
    if (!cert.ca) throw Error('PostgreSQL trust file must contain a CA certificate');
    ssl.ca = ca;
  }
  return {connectionString:u.href,ssl,connectionTimeoutMillis:10000,query_timeout:15000,max:4};
}


// Better Auth's explicit schemaName generates CREATE SCHEMA IF NOT EXISTS even
// for a pre-provisioned schema. Resolve the existing schema through search_path
// instead, on every new pg session, without granting database-level CREATE.
export async function pinIdentityAuthSchema(client) {
  await client.query('SET search_path TO identity_auth');
  const {rows:[row]} = await client.query('SELECT pg_catalog.current_schema() AS schema');
  if (row?.schema !== 'identity_auth') throw Error('Private identity_auth schema unavailable');
}

export function postgresAuthConnectionConfig(connectionString, caFile) {
  return {...postgresConnectionConfig(connectionString, caFile), onConnect:pinIdentityAuthSchema};
}
