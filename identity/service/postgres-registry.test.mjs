import assert from 'node:assert/strict';
import {postgresRegistry} from './postgres-registry.mjs';
const issuer='https://identity.example.invalid',recordId='12345678-1234-4234-8234-123456789abc',code='1J8T0R1G7';
const calls=[];let rows=[];
const pool={async query(sql,params){calls.push({sql,params});return {rows};}};
const registry=postgresRegistry(pool,issuer);
const pass=test=>console.log(JSON.stringify({test,pass:true}));
assert.throws(()=>postgresRegistry(pool,'http://identity.example.invalid'),/canonical_registry_issuer_required/);
rows=[{admitted:true,schema_access:true,read_access:true,append_access:true,rewrite_access:false}];await registry.ready();assert.equal(calls.length,2);
rows=[{admitted:true,schema_access:true,read_access:true,append_access:true,rewrite_access:true}];await assert.rejects(registry.ready(),/scoped_registry_role_required/);
rows=[{admitted:false,schema_access:true,read_access:true,append_access:true,rewrite_access:false}];await assert.rejects(registry.ready(),/scoped_registry_role_required/);pass('PostgreSQL adapter requires scoped append-only capability');
rows=[{code,created:true}];assert.deepEqual(await registry.allocate(recordId,'a@example.invalid','fixture:proof'),{code:'1J8-T0R-1G7',created:true});assert.deepEqual(calls.at(-1).params,[recordId,issuer,'a@example.invalid','fixture:proof']);
rows=[{created:false}];assert.deepEqual(await registry.linkVerifiedEmail(recordId,'b@example.invalid','fixture:proof'),{created:false});assert.deepEqual(calls.at(-1).params,[recordId,'b@example.invalid','fixture:proof']);pass('allocation and link delegate to parameterized PostgreSQL atomic operations');
rows=[{record_id:recordId,issuer,code}];assert.deepEqual(await registry.resolveVerifiedEmail('a@example.invalid'),{recordId,issuer,code:'1J8-T0R-1G7'});assert.deepEqual(calls.at(-1).params,['a@example.invalid',issuer]);assert.deepEqual(await registry.getIdentity(recordId),{recordId,issuer,code:'1J8-T0R-1G7'});assert.deepEqual(calls.at(-1).params,[recordId,issuer]);rows=[];assert.equal(await registry.getIdentity(recordId),null);pass('private resolver scopes by issuer and stable record identifier');

// The two schema versions coexist during source-first migration; no private
// documentary reservation ID is returned as an authenticated account ID.
assert.match(calls.at(-1).sql,/WHERE record_id=/);
rows=[{admitted:true,schema_access:true,read_access:true,append_access:true,rewrite_access:false,account_ref_available:true}];await registry.ready();assert.match(calls.at(-1).sql,/SELECT account_ref FROM/);
rows=[{record_id:recordId,issuer,code}];assert.deepEqual(await registry.getIdentity(recordId),{recordId,issuer,code:'1J8-T0R-1G7'});assert.match(calls.at(-1).sql,/SELECT account_ref AS record_id/);assert.match(calls.at(-1).sql,/WHERE account_ref=/);assert.deepEqual(calls.at(-1).params,[recordId,issuer]);
rows=[];assert.equal(await registry.getIdentity(recordId),null);pass('additive account reference preserves authenticated API while separating reservation identity');
