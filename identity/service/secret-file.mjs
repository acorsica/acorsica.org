import { lstatSync, readFileSync, statSync } from 'node:fs';
import { dirname } from 'node:path';

// Ordinary files remain private to their owner. systemd LoadCredential with
// DynamicUser presents root-owned read-only files via a private ACL-bearing
// directory (observed 0550 directory / 0440 file on systemd 255).
export function readSecretFile(path, name, credentialsDirectory = process.env.CREDENTIALS_DIRECTORY) {
  const file = statSync(path);
  const ordinary = file.isFile() && (file.mode & 0o077) === 0;
  let systemd = false;
  if (!ordinary && credentialsDirectory && dirname(path) === credentialsDirectory) {
    const dir = lstatSync(credentialsDirectory);
    const entry = lstatSync(path);
    systemd = dir.isDirectory() && dir.uid === 0 && dir.gid === 0 &&
      (dir.mode & 0o027) === 0 &&
      entry.isFile() && entry.uid === 0 && entry.gid === 0 &&
      (entry.mode & 0o777) === 0o440;
  }
  if (!ordinary && !systemd) throw Error('Secret file must be private or a protected systemd credential: '+name);
  return readFileSync(path,'utf8').trim();
}
