import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
import {formatCode,normalizeCode,generateCode,ALPHABET} from './threecode.mjs';
import {allocatePersonalCode,migratePersonalCodes,linkVerifiedEmail,resolveVerifiedEmail,importConfirmedIdentity} from './personal-codes.mjs';
import {createIdentity} from './provider.mjs';

function open(path) {const db=new DatabaseSync(path);db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=10000;');return db;}
if (!isMainThread) {
  const db=open(workerData.path);
  try { const draws=[...workerData.draws];parentPort.postMessage(allocatePersonalCode(db,workerData.recordId,{draw:()=>{assert.ok(draws.length);return draws.shift();}})); }
  finally {db.close();}
} else {
  const pass=test=>console.log(JSON.stringify({test,pass:true}));
  const dir=mkdtempSync(join(tmpdir(),'identity-class1-')),path=join(dir,'identity.sqlite');
  let db=open(path);db.exec('PRAGMA journal_mode=WAL;');
  const origin='https://identity.example.invalid',mails=new Map();
  const options=()=>({origin,database:db,secret:randomBytes(48).toString('base64url'),resources:['https://resource.example.invalid/mcp'],migrate:true,sendMail:async ({to,url})=>mails.set(to,url)});
  try {
    assert.equal(ALPHABET.length,32);assert.equal(new Set(ALPHABET).size,32);
    assert.equal(normalizeCode('1k7-m4p-9tx'),'1K7M4P9TX');assert.equal(formatCode('l o7 m4p 9tx'),'107-M4P-9TX');assert.equal(formatCode('3K7M4P9TX'),'3K7-M4P-9TX');assert.equal(formatCode('2k7 m4p 9tx'),'2K7-M4P-9TX');
    for(const invalid of ['1K7-M4P-9TU','1K7-M4P-9T','4K7-M4P-9TX','1K7_M4P_9TX','1K7-M4P-9TXX',null])assert.throws(()=>normalizeCode(invalid));assert.throws(()=>generateCode('4'));
    for(const kind of ['1','2','3'])for(let i=0;i<1000;i++){const c=generateCode(kind);assert.equal(c[0],kind);assert.equal(formatCode(c),c);}
    pass('common class 1/2/3 format, normalization and random generator alphabet');
    const auth=await createIdentity(options());migratePersonalCodes(db);
    let fixtureIp=0;
    async function request(url,body){return auth.handler(new Request(new URL(url,origin),{method:body?'POST':'GET',headers:{origin,'content-type':'application/json','x-forwarded-for':`192.0.2.${++fixtureIp}`},body:body?JSON.stringify(body):undefined,redirect:'manual'}));}
    async function create(name,verify=true){const email=`${name}@example.invalid`,password=randomBytes(24).toString('base64url');const r=await request('/api/auth/sign-up/email',{name,email,password});assert.equal(r.status,200);const row=db.prepare('SELECT id,emailVerified FROM user WHERE email=?').get(email);assert.ok(row);assert.equal(row.emailVerified,0);if(verify){assert.ok(mails.has(email));await request(mails.get(email));assert.equal(db.prepare('SELECT emailVerified FROM user WHERE id=?').get(row.id).emailVerified,1);}return row.id;}
    const alice=await create('alice',false),bob=await create('bob'),carol=await create('carol'),dan=await create('dan'),eve=await create('eve');
    const count=table=>db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n;
    assert.throws(()=>allocatePersonalCode(db,alice),/verified_user_required/);assert.throws(()=>allocatePersonalCode(db,'not-a-user'),/verified_user_required/);assert.equal(count('personal_codes'),0);assert.equal(count('threecode_events'),0);await request(mails.get('alice@example.invalid'));
    pass('only an existing verified Better Auth user can receive a code');
    // Better Auth remains the single email directory; its SQL uniqueness is real.
    assert.throws(()=>db.prepare('UPDATE user SET email=? WHERE id=?').run('alice@example.invalid',bob),/UNIQUE/i);
    pass('one verified account per email in the actual identity schema');
    const codeA='1K7-M4P-9TX',codeB='1C2-D3E-4F5',codeC='1G6-H7J-8KM',codeD='1P2-Q3R-4S5',codeE='1T2-V3W-4XY';
    assert.deepEqual(allocatePersonalCode(db,alice,{draw:()=>codeA,proofRef:'fixture:verification'}),{code:codeA,created:true});
    let draws=0;assert.deepEqual(allocatePersonalCode(db,bob,{draw:()=>++draws===1?codeA:codeB}),{code:codeB,created:true});assert.equal(draws,2);
    assert.equal(count('personal_codes'),2);assert.equal(count('threecode_events'),2);pass('forced collision redraws and writes exactly one allocation event per identity');
    const noDraw=()=>{throw Error('must not draw again');};assert.deepEqual(allocatePersonalCode(db,alice,{draw:noDraw}),{code:codeA,created:false});assert.equal(count('threecode_events'),2);pass('repeated enrollment is idempotent');
    assert.throws(()=>allocatePersonalCode(db,carol,{draw:()=> '2G6-H7J-8KM'}),/invalid_personal_code_class/);assert.equal(count('personal_codes'),2);assert.equal(count('threecode_events'),2);pass('class 2 format does not authorize personal class 1 allocation');
    db.exec("CREATE TRIGGER fixture_fail_event BEFORE INSERT ON threecode_events BEGIN SELECT RAISE(ABORT,'fixture event failure'); END;");assert.throws(()=>allocatePersonalCode(db,carol,{draw:()=>codeC}),/fixture event failure/);assert.equal(count('personal_codes'),2);assert.equal(count('threecode_events'),2);db.exec('DROP TRIGGER fixture_fail_event');
    assert.throws(()=>allocatePersonalCode(db,carol,{draw:()=>codeA}),/3code_allocation_exhausted/);assert.equal(count('personal_codes'),2);assert.equal(count('threecode_events'),2);pass('failed journal write and exhausted draws leave no orphan reservation or event');
    function concurrent(recordId,draws){return new Promise((resolve,reject)=>{const w=new Worker(new URL(import.meta.url),{workerData:{path,recordId,draws}});w.once('message',resolve);w.once('error',reject);w.once('exit',code=>{if(code)reject(Error(`worker exit ${code}`));});});}
    const pair=await Promise.all([concurrent(carol,[codeC,codeD]),concurrent(dan,[codeC,codeD])]);assert.equal(new Set(pair.map(x=>x.code)).size,2);assert.ok(pair.every(x=>x.created));assert.equal(count('threecode_events'),4);pass('concurrent independent connections cannot allocate the same code');
    const repeat=await Promise.all([concurrent(eve,[codeE]),concurrent(eve,[codeE])]);assert.equal(repeat.filter(x=>x.created).length,1);assert.ok(repeat.every(x=>x.code===codeE));assert.equal(count('personal_codes'),5);assert.equal(count('threecode_events'),5);pass('concurrent enrollment of one identity produces one code and event');
    // Account deletion is a fixture only, not a feature added here. The allocation
    // is not cascaded from the authentication table and cannot be re-issued.
    db.prepare('DELETE FROM user WHERE id=?').run(bob);assert.equal(db.prepare('SELECT code FROM personal_codes WHERE record_id=?').get(bob).code,normalizeCode(codeB));assert.throws(()=>db.prepare('DELETE FROM personal_codes WHERE record_id=?').run(bob),/FOREIGN KEY/i);
    const frank=await create('frank');draws=0;const codeF='1Z2-345-678';assert.equal(allocatePersonalCode(db,frank,{draw:()=>++draws===1?codeB:codeF}).code,codeF);assert.equal(draws,2);pass('retained allocations prevent re-use after account deletion');
    // Fixture update only: no email-change endpoint introduced in C1.
    db.prepare('UPDATE user SET email=? WHERE id=?').run('alice-new@example.invalid',alice);assert.equal(allocatePersonalCode(db,alice,{draw:noDraw}).code,codeA);
    const events=db.prepare('SELECT * FROM threecode_events ORDER BY sequence').all();assert.equal(events.length,6);assert.ok(events.every(e=>e.event_type==='allocated'&&e.event_id&&Number.isFinite(Date.parse(e.occurred_at))));assert.equal(new Set(events.map(e=>e.event_id)).size,6);assert.equal(events[0].proof_ref,'fixture:verification');assert.ok(events.every(e=>!JSON.stringify(e).includes('@')));
    db.close();db=open(path);migratePersonalCodes(db);assert.equal(allocatePersonalCode(db,alice,{draw:noDraw}).code,codeA);assert.deepEqual(db.prepare('SELECT * FROM threecode_events ORDER BY sequence').all(),events);pass('code and private event history survive contact change and database restart');
    const other=open(':memory:');try{other.exec('CREATE TABLE user(id TEXT PRIMARY KEY,emailVerified INTEGER); INSERT INTO user VALUES (\'other\',1);');migratePersonalCodes(other);assert.equal(allocatePersonalCode(other,'other',{draw:()=>codeA}).code,codeA);assert.notEqual(new URL('/'+codeA,'https://identity.example.invalid').href,new URL('/'+codeA,'https://other.example.invalid').href);}finally{other.close();}pass('independent issuers may allocate the same short code with distinct qualified references');
    const alias='alice-other@example.invalid';const before=count('threecode_events');
    assert.deepEqual(linkVerifiedEmail(db,alice,alias,'fixture:verified-alias'),{created:true});
    assert.deepEqual(resolveVerifiedEmail(db,'ALICE-OTHER@example.invalid'),{recordId:alice,code:codeA});
    assert.deepEqual(resolveVerifiedEmail(db,'alice-new@example.invalid'),{recordId:alice,code:codeA});
    assert.deepEqual(linkVerifiedEmail(db,alice,alias,'fixture:verified-alias'),{created:false});assert.equal(count('threecode_events'),before+1);
    assert.throws(()=>linkVerifiedEmail(db,dan,alias,'fixture:other'),/email_already_linked/);assert.throws(()=>linkVerifiedEmail(db,dan,'alice-new@example.invalid','fixture:other'),/email_already_linked/);
    assert.throws(()=>db.prepare('UPDATE user SET email=? WHERE id=?').run(alias,dan),/email_already_linked/);
    assert.throws(()=>db.prepare('INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,?,?,?)').run('conflict','Fixture',alias,0,new Date().toISOString(),new Date().toISOString()),/email_already_linked/);
    assert.equal(resolveVerifiedEmail(db,'unknown@example.invalid'),null);assert.equal(count('threecode_events'),before+1);pass('two verified addresses resolve to one code; replay and cross-account alias conflicts rejected');
    const owner={recordId:'fixture-owner',name:'Fixture',email:'owner@example.invalid',proofRef:'fixture:external-subject',aliases:[{email:'owner-alias@example.invalid',proofRef:'fixture:external-alias'}]};
    const imp=importConfirmedIdentity(db,owner);assert.ok(imp.created);assert.deepEqual(importConfirmedIdentity(db,owner),{code:imp.code,created:false});
    assert.equal(resolveVerifiedEmail(db,owner.email).code,imp.code);assert.equal(resolveVerifiedEmail(db,owner.aliases[0].email).code,imp.code);
    assert.equal(db.prepare('SELECT count(*) n FROM account WHERE userId=?').get(owner.recordId).n,0);assert.equal(db.prepare('SELECT count(*) n FROM session WHERE userId=?').get(owner.recordId).n,0);
    assert.deepEqual(db.prepare('SELECT event_type FROM threecode_events WHERE record_id=? ORDER BY sequence').all(owner.recordId).map(x=>x.event_type),['allocated','email_linked']);
    assert.throws(()=>importConfirmedIdentity(db,{...owner,recordId:'conflicting-import',email:'another@example.invalid'}),/email_already_linked/);assert.equal(db.prepare('SELECT count(*) n FROM user WHERE id=?').get('conflicting-import').n,0);assert.equal(db.prepare('SELECT count(*) n FROM personal_codes WHERE record_id=?').get('conflicting-import').n,0);
    pass('offline verified identity import is atomic, idempotent and grants no login credentials or session');

  } finally {db.close();rmSync(dir,{recursive:true,force:true});}
}
