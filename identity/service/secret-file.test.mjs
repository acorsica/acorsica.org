import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readSecretFile } from './secret-file.mjs';
const dir = mkdtempSync(join(tmpdir(),'identity-credential-test-'));
try {
  const file = join(dir,'fixture');
  writeFileSync(file,'fixture\n',{mode:0o600});
  assert.equal(readSecretFile(file,'TEST',''),'fixture');
  chmodSync(file,0o440);
  assert.throws(()=>readSecretFile(file,'TEST',''),/must be private/);
  const other=join(dir,'other');
  mkdirSync(other,0o700);
  assert.throws(()=>readSecretFile(file,'TEST',other),/must be private/);
  if (process.getuid() !== 0) {
    assert.throws(()=>readSecretFile(file,'TEST',dir),/must be private/);
  }
  chmodSync(file,0o644);
  assert.throws(()=>readSecretFile(file,'TEST',dir),/must be private/);
  console.log('PASS ordinary secret file privacy and rejection of unprotected credential paths');
} finally {rmSync(dir,{recursive:true,force:true});}
