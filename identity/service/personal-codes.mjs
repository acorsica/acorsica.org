import {randomUUID} from 'node:crypto';
import {normalizeCode,formatCode,generateCode} from './threecode.mjs';

// The Better Auth user id is the stable local record identity. The email remains
// in Better Auth, whose user table enforces uniqueness. Additional verified
// contacts are indexed separately, not additional login credentials.
// A code reservation survives account deletion; there is deliberately no delete API.
export function migratePersonalCodes(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS personal_codes (
      record_id TEXT PRIMARY KEY NOT NULL,
      code TEXT NOT NULL UNIQUE CHECK(length(code)=9 AND substr(code,1,1)='1')
    );
    CREATE TABLE IF NOT EXISTS threecode_events (
      sequence INTEGER PRIMARY KEY,
      event_id TEXT NOT NULL UNIQUE,
      record_id TEXT NOT NULL REFERENCES personal_codes(record_id),
      event_type TEXT NOT NULL,
      occurred_at TEXT NOT NULL,
      proof_ref TEXT
    );
    CREATE INDEX IF NOT EXISTS threecode_events_record ON threecode_events(record_id, sequence);
    CREATE TABLE IF NOT EXISTS personal_email_aliases (
      email TEXT PRIMARY KEY COLLATE NOCASE NOT NULL,
      record_id TEXT NOT NULL REFERENCES personal_codes(record_id),
      proof_ref TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS personal_email_no_alias_signup BEFORE INSERT ON user
      WHEN EXISTS (SELECT 1 FROM personal_email_aliases WHERE email=NEW.email COLLATE NOCASE AND record_id<>NEW.id)
      BEGIN SELECT RAISE(ABORT,'email_already_linked'); END;
    CREATE TRIGGER IF NOT EXISTS personal_email_no_alias_change BEFORE UPDATE OF email ON user
      WHEN EXISTS (SELECT 1 FROM personal_email_aliases WHERE email=NEW.email COLLATE NOCASE AND record_id<>NEW.id)
      BEGIN SELECT RAISE(ABORT,'email_already_linked'); END;
    CREATE TRIGGER IF NOT EXISTS personal_email_no_primary_conflict BEFORE INSERT ON personal_email_aliases
      WHEN EXISTS (SELECT 1 FROM user WHERE lower(email)=lower(NEW.email) AND id<>NEW.record_id)
      BEGIN SELECT RAISE(ABORT,'email_already_linked'); END;
  `);
}

// Internal service operation, not a public endpoint. Its caller must resolve the
// authenticated user; an arbitrary email, code or user id received over HTTP is
// NOT an authorization. The persisted emailVerified flag is checked in the same
// transaction. Incoming mail proof and the browser binding belong to C2.
export function allocatePersonalCode(db, recordId, options = {}) {
  return transaction(db,()=>allocateInTransaction(db,recordId,options));
}
function transaction(db,operation){
  db.exec('BEGIN IMMEDIATE');
  try {const result=operation();db.exec('COMMIT');return result;}
  catch(error){db.exec('ROLLBACK');throw error;}
}
function allocateInTransaction(db, recordId, {draw = () => generateCode('1'), proofRef = null} = {}) {
  if (typeof recordId !== 'string' || !recordId) throw Error('invalid_record_id');
  if (proofRef !== null && (typeof proofRef !== 'string' || !/^[A-Za-z0-9:._-]{1,256}$/.test(proofRef))) throw Error('invalid_proof_ref');
  const user = db.prepare('SELECT emailVerified FROM user WHERE id = ?').get(recordId);
  if (!user || user.emailVerified !== 1) throw Error('verified_user_required');
  const previous = db.prepare('SELECT code FROM personal_codes WHERE record_id = ?').get(recordId);
  if (previous) return {code:formatCode(previous.code), created:false};
  const reserve = db.prepare('INSERT INTO personal_codes(record_id,code) VALUES (?,?) ON CONFLICT(code) DO NOTHING');
  // Bound a pathological random source, not a counter-based allocation scheme.
  for (let attempt=0; attempt<128; attempt++) {
    const code=normalizeCode(draw());
    if (code[0]!=='1') throw Error('invalid_personal_code_class');
    if (reserve.run(recordId,code).changes===0) continue;
    db.prepare('INSERT INTO threecode_events(event_id,record_id,event_type,occurred_at,proof_ref) VALUES (?,?,?,?,?)')
      .run(randomUUID(),recordId,'allocated',new Date().toISOString(),proofRef);
    return {code:formatCode(code),created:true};
  }
  throw Error('3code_allocation_exhausted');
}


function normalizeEmail(value){
  if(typeof value!=='string')throw Error('invalid_email');
  const email=value.trim().toLowerCase();
  if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))throw Error('invalid_email');
  return email;
}
function proof(ref){if(typeof ref!=='string'||!/^[A-Za-z0-9:._-]{1,256}$/.test(ref))throw Error('verified_proof_required');return ref;}
// Caller is a trusted service/owner import. Proof is a reference to previously
// verified evidence, not a way for a public request to assert verification.
function linkInTransaction(db,recordId,email,proofRef){
  email=normalizeEmail(email);proof(proofRef);
  const u=db.prepare('SELECT email,emailVerified FROM user WHERE id=?').get(recordId);
  if(!u||u.emailVerified!==1||!db.prepare('SELECT 1 FROM personal_codes WHERE record_id=?').get(recordId))throw Error('verified_identity_required');
  if(normalizeEmail(u.email)===email)return {created:false};
  const existing=db.prepare('SELECT record_id FROM personal_email_aliases WHERE email=?').get(email);
  if(existing){if(existing.record_id!==recordId)throw Error('email_already_linked');return {created:false};}
  db.prepare('INSERT INTO personal_email_aliases(email,record_id,proof_ref) VALUES (?,?,?)').run(email,recordId,proofRef);
  db.prepare('INSERT INTO threecode_events(event_id,record_id,event_type,occurred_at,proof_ref) VALUES (?,?,?,?,?)').run(randomUUID(),recordId,'email_linked',new Date().toISOString(),proofRef);
  return {created:true};
}
export function linkVerifiedEmail(db,recordId,email,proofRef){return transaction(db,()=>linkInTransaction(db,recordId,email,proofRef));}
// Private lookup for a trusted ingress AFTER verification of the received message.
// This neither authenticates the sender nor creates a session or a mandate.
export function resolveVerifiedEmail(db,value){
  const email=normalizeEmail(value);
  const r=db.prepare(`SELECT p.record_id,p.code FROM personal_codes p JOIN user u ON u.id=p.record_id
    WHERE u.emailVerified=1 AND (lower(u.email)=? OR EXISTS(SELECT 1 FROM personal_email_aliases a WHERE a.record_id=p.record_id AND a.email=?))`).all(email,email);
  if(r.length>1)throw Error('ambiguous_email_binding');
  return r.length?{recordId:r[0].record_id,code:formatCode(r[0].code)}:null;
}
// Offline, owner-authorized migration of a confirmed external subject. No
// credential, session or privilege is imported. This is intentionally not an HTTP API.
export function importConfirmedIdentity(db,{recordId,name,email,proofRef,aliases=[]}){
  proof(proofRef);email=normalizeEmail(email);
  if(typeof recordId!=='string'||!recordId||typeof name!=='string'||!name.trim())throw Error('invalid_identity_import');
  return transaction(db,()=>{
    const old=db.prepare('SELECT email,emailVerified FROM user WHERE id=?').get(recordId);
    if(old){if(normalizeEmail(old.email)!==email||old.emailVerified!==1)throw Error('identity_import_conflict');}
    else {
      const now=new Date().toISOString();
      db.prepare('INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,?,?)').run(recordId,name,email,now,now);
    }
    const result=allocateInTransaction(db,recordId,{proofRef});
    for(const alias of aliases)linkInTransaction(db,recordId,alias.email,alias.proofRef);
    return result;
  });
}
