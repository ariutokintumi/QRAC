// Seed files. The 24 words are the only secret of every QRAC account derived from them.
//
//   'seed-v1'      the site's plain file: { qrac: 'seed-v1', mnemonic, words: 24, bip39Passphrase: '', ... }
//   'seed-enc-v1'  the same words encrypted with a password: PBKDF2-HMAC-SHA256 (600,000 rounds by default) derives an
//                  AES-256-GCM key; the label, the rounds and the salt are authenticated with the ciphertext, so a
//                  changed header makes decryption fail. WebCrypto only: browsers, workers and Node 18+.
//
// The password is optional (the owner's decision): without one, keep the plain file somewhere safe.

import { mnemonicToEntropy, normalizeMnemonic } from './bip39.js';

export const PLAIN = 'seed-v1';
export const ENCRYPTED = 'seed-enc-v1';
export const DEFAULT_ROUNDS = 600_000;
const MIN_ROUNDS = 100_000;
const MAX_ROUNDS = 10_000_000;
const WARNING = 'SECRET. Whoever has this file and its password controls the QRAC.me accounts derived from it. Test networks only.';

const hex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
function unhex(s, bytes) {
  if (typeof s !== 'string' || !new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`).test(s)) throw new Error('malformed seed file');
  return Uint8Array.from(s.slice(2).match(/../g), (h) => parseInt(h, 16));
}
const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('WebCrypto is not available here');
  return s;
};

function associated(rounds, salt) {
  return new TextEncoder().encode(`QRAC seed file ${ENCRYPTED} PBKDF2-SHA256 ${rounds} ${hex(salt)}`);
}

async function keyFor(password, salt, rounds) {
  if (typeof password !== 'string' || password.length === 0) throw new Error('a password is required to encrypt or decrypt');
  const base = await subtle().importKey('raw', new TextEncoder().encode(password.normalize('NFKC')), 'PBKDF2', false,
    ['deriveKey']);
  return subtle().deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: rounds }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Check the 24 words (wordlist and checksum) and return them normalized. */
export function checkMnemonic(mnemonic) {
  const m = normalizeMnemonic(mnemonic);
  mnemonicToEntropy(m); // throws on a wrong word, count or checksum
  return m;
}

/** The site's plain seed file. */
export function plainSeedFile(mnemonic) {
  return { qrac: PLAIN, warning: WARNING.replace(' and its password', ''), mnemonic: checkMnemonic(mnemonic), words: 24,
    bip39Passphrase: '', createdAt: new Date().toISOString() };
}

/** Encrypt the 24 words with a password. Returns a JSON-safe object. */
export async function encryptSeed(mnemonic, password, { rounds = DEFAULT_ROUNDS } = {}) {
  if (!Number.isSafeInteger(rounds) || rounds < MIN_ROUNDS || rounds > MAX_ROUNDS) throw new Error('rounds out of range');
  const m = checkMnemonic(mnemonic);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await keyFor(password, salt, rounds);
  const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: associated(rounds, salt) }, key,
    new TextEncoder().encode(m)));
  return { qrac: ENCRYPTED, warning: WARNING, kdf: { name: 'PBKDF2', hash: 'SHA-256', rounds, salt: hex(salt) },
    cipher: { name: 'AES-GCM', iv: hex(iv) }, ciphertext: hex(ct), words: 24, createdAt: new Date().toISOString() };
}

/** The 24 words of a seed file: plain ('seed-v1') or encrypted ('seed-enc-v1', needs the password). */
export async function openSeedFile(file, password) {
  if (!file || typeof file !== 'object') throw new Error('not a QRAC.me seed file');
  if (file.qrac === PLAIN) {
    if (typeof file.mnemonic !== 'string') throw new Error('not a QRAC.me seed file');
    return checkMnemonic(file.mnemonic);
  }
  if (file.qrac !== ENCRYPTED) throw new Error('not a QRAC.me seed file');
  const { kdf, cipher } = file;
  if (!kdf || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' || !cipher || cipher.name !== 'AES-GCM') {
    throw new Error('unsupported seed file encryption');
  }
  if (!Number.isSafeInteger(kdf.rounds) || kdf.rounds < MIN_ROUNDS || kdf.rounds > MAX_ROUNDS) throw new Error('malformed seed file');
  const salt = unhex(kdf.salt, 16);
  const iv = unhex(cipher.iv, 12);
  if (typeof file.ciphertext !== 'string' || !/^0x([0-9a-fA-F]{2}){17,}$/.test(file.ciphertext)) throw new Error('malformed seed file');
  const ct = unhex(file.ciphertext, (file.ciphertext.length - 2) / 2);
  const key = await keyFor(password, salt, kdf.rounds);
  let plain;
  try {
    plain = await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: associated(kdf.rounds, salt) }, key, ct);
  } catch {
    throw new Error('wrong password, or the file was changed');
  }
  return checkMnemonic(new TextDecoder().decode(plain));
}
