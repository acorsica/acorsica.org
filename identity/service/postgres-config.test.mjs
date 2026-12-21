import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { postgresConnectionConfig } from './postgres-config.mjs';
const uri='postgresql://test:fixture@db.example.invalid:5432/postgres';
const dir=mkdtempSync(join(tmpdir(),'identity-pg-ca-'));
try {
  const ca=join(dir,'root.pem');
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Fixture CA','-addext','basicConstraints=critical,CA:TRUE','-keyout',join(dir,'key.pem'),'-out',ca],{stdio:'ignore'});
  assert.deepEqual(postgresConnectionConfig(uri).ssl,{rejectUnauthorized:true});
  const configured=postgresConnectionConfig(uri,ca);
  assert.equal(configured.ssl.rejectUnauthorized,true);
  assert.match(configured.ssl.ca,/BEGIN CERTIFICATE/);
  assert.throws(()=>postgresConnectionConfig(uri+'?sslmode=no-verify'),/Unexpected/);
  assert.throws(()=>postgresConnectionConfig(uri+'?sslrootcert=untrusted'),/Unexpected/);
  assert.throws(()=>postgresConnectionConfig(uri,join(dir,'missing')));
  const bad=join(dir,'bad.pem');writeFileSync(bad,'invalid');
  assert.throws(()=>postgresConnectionConfig(uri,bad));
  console.log('PASS PostgreSQL explicit CA, default TLS, and fail-closed configuration');
} finally {rmSync(dir,{recursive:true,force:true});}
