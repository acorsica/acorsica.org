import {randomBytes} from 'node:crypto';

// Common representation contract, for classes 1, 2 and 3. Five random bits per position.
export const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function normalizeCode(value) {
  if (typeof value !== 'string' || !/^[0-9A-Za-z\s-]+$/.test(value)) throw Error('invalid_3code');
  const code = value.replace(/[\s-]/g, '').toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1');
  if (!/^[123][0123456789ABCDEFGHJKMNPQRSTVWXYZ]{8}$/.test(code)) throw Error('invalid_3code');
  return code;
}
export function formatCode(value) {
  const c = normalizeCode(value);
  return `${c.slice(0,3)}-${c.slice(3,6)}-${c.slice(6)}`;
}
export function generateCode(kind = '1') {
  if (kind !== '1' && kind !== '2' && kind !== '3') throw Error('unsupported_3code_class');
  // 256 is divisible by 32: no modulo bias; exactly 40 independent random bits used.
  return formatCode(kind + Array.from(randomBytes(8), b => ALPHABET[b & 31]).join(''));
}
