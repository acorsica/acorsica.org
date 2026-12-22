import {formatCode} from './threecode.mjs';

// A server-side capability, never exposed directly to a client. Callers must
// establish the identity and the independent email proof before any write.
export function postgresRegistry(pool,issuer){
  const origin=new URL(issuer);
  if(origin.protocol!=='https:'||origin.origin!==issuer)throw Error('canonical_registry_issuer_required');
  // During the additive registry migration, the authenticated interface keeps
  // returning the account ID, never the independent reservation ID.
  let hasAccountRef=false;
  function resolved(row){return row?{recordId:row.record_id,issuer:row.issuer,code:formatCode(row.code)}:null;}
  return Object.freeze({
    async ready(){
      const {rows:[r]}=await pool.query(`SELECT pg_has_role(current_user,'identity_registry_worker','USAGE') AS admitted,
        has_schema_privilege(current_user,'identity_registry','USAGE') AS schema_access,
        has_table_privilege(current_user,'identity_registry.identities','SELECT') AS read_access,
        has_table_privilege(current_user,'identity_registry.events','INSERT') AS append_access,
        has_table_privilege(current_user,'identity_registry.events','UPDATE,DELETE') AS rewrite_access,
        EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='identity_registry.identities'::regclass
          AND attname='account_ref' AND NOT attisdropped) AS account_ref_available`);
      if(!r?.admitted||!r.schema_access||!r.read_access||!r.append_access||r.rewrite_access)throw Error('scoped_registry_role_required');
      const supported=r.account_ref_available===true;
      await pool.query(supported?'SELECT account_ref FROM identity_registry.identities LIMIT 0':'SELECT record_id FROM identity_registry.identities LIMIT 0');
      hasAccountRef=supported;
    },
    async allocate(recordId,email,proofRef){
      const {rows:[row]}=await pool.query('SELECT code,created FROM identity_registry.allocate($1::uuid,$2,$3,$4)',[recordId,issuer,email,proofRef]);
      if(!row)throw Error('allocation_missing_result');
      return {code:formatCode(row.code),created:row.created};
    },
    async linkVerifiedEmail(recordId,email,proofRef){
      const {rows:[row]}=await pool.query('SELECT identity_registry.link_email($1::uuid,$2,$3) AS created',[recordId,email,proofRef]);
      return {created:row.created};
    },
    async resolveVerifiedEmail(email){
      const {rows}=await pool.query('SELECT record_id,issuer,code FROM identity_registry.resolve_email($1) WHERE issuer=$2',[email,issuer]);
      if(rows.length>1)throw Error('ambiguous_email_binding');return resolved(rows[0]);
    },
    async getIdentity(recordId){
      const query=hasAccountRef
        ?'SELECT account_ref AS record_id,issuer,code FROM identity_registry.identities WHERE account_ref=$1::uuid AND issuer=$2'
        :'SELECT record_id,issuer,code FROM identity_registry.identities WHERE record_id=$1::uuid AND issuer=$2';
      const {rows:[row]}=await pool.query(query,[recordId,issuer]);return resolved(row);
    },
  });
}
