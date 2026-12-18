import {randomUUID} from 'node:crypto';
import {normalizeCode,formatCode,generateCode} from './threecode.mjs';

// The Better Auth user id is the stable local record identity. The email remains
// in Better Auth, whose user table enforces uniqueness. No second email directory.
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
  `);
}

// Internal service operation, not a public endpoint. Its caller must resolve the
// authenticated user; an arbitrary email, code or user id received over HTTP is
// NOT an authorization. The persisted emailVerified flag is checked in the same
// transaction. Incoming mail proof and the browser binding belong to C2.
export function allocatePersonalCode(db, recordId, {draw = () => generateCode('1'), proofRef = null} = {}) {
  if (typeof recordId !== 'string' || !recordId) throw Error('invalid_record_id');
  if (proofRef !== null && (typeof proofRef !== 'string' || !/^[A-Za-z0-9:._-]{1,256}$/.test(proofRef))) throw Error('invalid_proof_ref');
  db.exec('BEGIN IMMEDIATE');
  try {
    const user = db.prepare('SELECT emailVerified FROM user WHERE id = ?').get(recordId);
    if (!user || user.emailVerified !== 1) throw Error('verified_user_required');
    const previous = db.prepare('SELECT code FROM personal_codes WHERE record_id = ?').get(recordId);
    if (previous) { db.exec('COMMIT'); return {code:formatCode(previous.code), created:false}; }
    const reserve = db.prepare('INSERT INTO personal_codes(record_id,code) VALUES (?,?) ON CONFLICT(code) DO NOTHING');
    // Bound a pathological random source, not a counter-based allocation scheme.
    for (let attempt=0; attempt<128; attempt++) {
      const code=normalizeCode(draw());
      if (code[0]!=='1') throw Error('invalid_personal_code_class');
      if (reserve.run(recordId,code).changes===0) continue;
      db.prepare('INSERT INTO threecode_events(event_id,record_id,event_type,occurred_at,proof_ref) VALUES (?,?,?,?,?)')
        .run(randomUUID(),recordId,'allocated',new Date().toISOString(),proofRef);
      db.exec('COMMIT');
      return {code:formatCode(code),created:true};
    }
    throw Error('3code_allocation_exhausted');
  } catch (error) { db.exec('ROLLBACK'); throw error; }
}
