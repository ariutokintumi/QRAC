// leanSPHINCS: the stateless hash-based signature scheme of EIP-8141's LEANSPHINCS_VERIFIER (0x81a3). A port of
// tools/qrac/leansphincs.py, itself a line-by-line port of formal/Scheme/Spec.lean in ethereum/lean-sphincs at e03316d
// (the commit EIP-8141 2a8d5a46 pins); both match that repository's known answers byte for byte.
//
// Keccak-256 and SHAKE256 only (keccak.js). N = 18; layers of heights 5, 5, 18; FORS K = 16 trees of height 10;
// WOTS+C with 36 chains of 16 positions and digit sum 340. Public key 36 bytes, messages 36 bytes, signatures 5,646.
// The standard profile keeps the first 2^10 leaves of the top tree: at most 340,000 signatures per key, which the
// signer must count (the protocol does not). Signing is deterministic: signing the same message again reveals nothing.
//
// QRAC derives the 32-byte seed from the 24 words: deriveSeed(bip39Seed, chainId, accountIndex, epoch), label
// "QRAC/v1/leansphincs-seed" (tools/qrac/derive.py derive_leansphincs_seed).

import { keccak256, shake256 } from './keccak.js';

export const N = 18;
export const LAYERS = [5, 5, 18];
export const K = 16;
export const A = 10;
export const V = 36;
export const W = 16;
export const T = 340;
export const MSG_LEN = 36;
export const PK_LEN = 2 * N;
export const SIG = N + K * (A + 1) * N + LAYERS.reduce((s, h) => s + 4 + V * N + h * N, 0); // 5,646
export const PROFILES = Object.freeze({ standard: { b: 10, limit: 340_000 }, automated: { b: 18, limit: 32_610_000 } });
const ATTEMPTS = 2 ** 32;

const utf8 = new TextEncoder();
const TAG = utf8.encode('leanSPHINCS');
const CONTEXT = utf8.encode('leanSPHINCS:n18:h5.5.18:k16a10w16v36T340');
const FRAME = concat([Uint8Array.of(0, CONTEXT.length), CONTEXT]);
const CHAIN = 0; const WOTS_PK = 1; const TREE = 2; const FORS_TREE = 3; const FORS_ROOTS = 4;
const WOTS_PRF = 5; const FORS_PRF = 6; const ENCODING = 7; const SURROGATE = 8; const KEYS = 9;

// ---- bytes ----------------------------------------------------------------------------------------------------------

export function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** Bytes as given: a Uint8Array, or an array of integers 0..255. A hex string is refused (Uint8Array.from would read
 *  each character as a number, and a seed would silently lose its entropy). */
function bytes(x) {
  if (x instanceof Uint8Array) return x;
  if (Array.isArray(x) && x.every((v) => Number.isInteger(v) && v >= 0 && v <= 255)) return Uint8Array.from(x);
  throw new Error('bytes expected (a Uint8Array or an array of 0..255); convert hex first');
}
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

function be(width, x) {
  const out = new Uint8Array(width);
  let v = BigInt(x);
  for (let i = width - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function toBig(b) {
  let n = 0n;
  for (const v of b) n = (n << 8n) | BigInt(v);
  return n;
}

function chunks(x, size) {
  const out = [];
  for (let i = 0; i < x.length; i += size) out.push(x.subarray(i, i + size));
  return out;
}

/** FIPS 205's compressed address, 22 bytes: layer (1), tree (8), type (1), key pair, two words (4 each). */
function adrsInto(out, off, layer, tree, typ, keypair, word2, word3) {
  out[off] = layer;
  const hi = Math.floor(tree / 2 ** 32);
  const lo = tree >>> 0;
  for (let i = 0; i < 4; i++) {
    out[off + 1 + i] = (hi >>> (24 - 8 * i)) & 0xff;
    out[off + 5 + i] = (lo >>> (24 - 8 * i)) & 0xff;
  }
  out[off + 9] = typ;
  for (let i = 0; i < 4; i++) {
    out[off + 10 + i] = (keypair >>> (24 - 8 * i)) & 0xff;
    out[off + 14 + i] = (word2 >>> (24 - 8 * i)) & 0xff;
    out[off + 18 + i] = (word3 >>> (24 - 8 * i)) & 0xff;
  }
}

function adrs(layer, tree, typ, keypair = 0, word2 = 0, word3 = 0) {
  const out = new Uint8Array(22);
  adrsInto(out, 0, layer, tree, typ, keypair, word2, word3);
  return out;
}

const th = (P, address, x) => keccak256(concat([P, address, x]), N);

function secrets(P, S, count, address) {
  return chunks(shake256(concat([P, address, S]), count * N), N);
}

function merkle(node, height, leaves) {
  const levels = [leaves];
  for (let z = 1; z <= height; z++) {
    const low = levels[levels.length - 1];
    const high = [];
    for (let i = 0; i < low.length / 2; i++) high.push(node(z, i, concat([low[2 * i], low[2 * i + 1]])));
    levels.push(high);
  }
  return levels;
}

function climb(node, value, index, path) {
  path.forEach((sibling, z) => {
    value = node(z + 1, Math.floor(index / 2 ** (z + 1)), Math.floor(index / 2 ** z) % 2 === 0 ? concat([value, sibling]) : concat([sibling, value]));
  });
  return value;
}

// ---- WOTS+C ---------------------------------------------------------------------------------------------------------

const chainBuf = new Uint8Array(N + 22 + N);

/** The hot loop: P || adrs(layer, tree, CHAIN, leaf, i, j) || value, hashed for j from start to stop. */
function chain(P, layer, tree, leaf, i, value, start, stop) {
  if (start >= stop) return Uint8Array.from(value);
  chainBuf.set(P, 0);
  adrsInto(chainBuf, N, layer, tree, CHAIN, leaf, i, 0);
  chainBuf.set(value, N + 22);
  for (let j = start; j < stop; j++) {
    chainBuf[N + 18] = (j >>> 24) & 0xff; chainBuf[N + 19] = (j >>> 16) & 0xff;
    chainBuf[N + 20] = (j >>> 8) & 0xff; chainBuf[N + 21] = j & 0xff;
    chainBuf.set(keccak256(chainBuf, N), N + 22);
  }
  return chainBuf.slice(N + 22);
}

function digitsOf(h) {
  const x = new Array(V);
  for (let i = 0; i < V; i++) x[i] = i % 2 === 0 ? h[i >> 1] >> 4 : h[i >> 1] & 15;
  return x;
}

function digits(P, layer, tree, leaf, M, counter) {
  return digitsOf(keccak256(concat([P, adrs(layer, tree, ENCODING, leaf), M, counter])));
}

const sum = (x) => x.reduce((s, v) => s + v, 0);

function wotsSecrets(P, S, layer, tree, leaf) {
  return secrets(P, S, V, adrs(layer, tree, WOTS_PRF, leaf));
}

function wotsPk(P, S, layer, tree, leaf) {
  const ends = wotsSecrets(P, S, layer, tree, leaf).map((x, i) => chain(P, layer, tree, leaf, i, x, 0, W - 1));
  return th(P, adrs(layer, tree, WOTS_PK, leaf), concat(ends));
}

function wotsCounter(P, layer, tree, leaf, M) {
  const buf = concat([P, adrs(layer, tree, ENCODING, leaf), M, new Uint8Array(4)]);
  const at = buf.length - 4;
  for (let c = 0; c < ATTEMPTS; c++) {
    buf[at] = (c >>> 24) & 0xff; buf[at + 1] = (c >>> 16) & 0xff; buf[at + 2] = (c >>> 8) & 0xff; buf[at + 3] = c & 0xff;
    const x = digitsOf(keccak256(buf));
    if (sum(x) === T) return { c, x };
  }
  return null;
}

function wotsSign(P, S, layer, tree, leaf, M) {
  const found = wotsCounter(P, layer, tree, leaf, M);
  if (!found) return null;
  const values = wotsSecrets(P, S, layer, tree, leaf).map((start, i) => chain(P, layer, tree, leaf, i, start, 0, found.x[i]));
  return concat([be(4, found.c), ...values]);
}

function wotsPkFromSig(P, layer, tree, leaf, M, sig) {
  const x = digits(P, layer, tree, leaf, M, sig.subarray(0, 4));
  if (sum(x) !== T) return null;
  const ends = chunks(sig.subarray(4), N).map((value, i) => chain(P, layer, tree, leaf, i, value, x[i], W - 1));
  return th(P, adrs(layer, tree, WOTS_PK, leaf), concat(ends));
}

const treeNode = (P, layer, tree) => (z, i, x) => th(P, adrs(layer, tree, TREE, 0, z, i), x);

// ---- FORS -----------------------------------------------------------------------------------------------------------

const forsNode = (P, tree, leaf, c) => (z, i, x) => th(P, adrs(0, tree, FORS_TREE, leaf, z, c * 2 ** (A - z) + i), x);

function forsSign(P, S, tree, leaf, indices) {
  const roots = [];
  const sig = [];
  indices.forEach((s, c) => {
    const node = forsNode(P, tree, leaf, c);
    const sk = secrets(P, S, 2 ** A, adrs(0, tree, FORS_PRF, leaf, 0, c * 2 ** A));
    const levels = merkle(node, A, sk.map((x, j) => node(0, j, x)));
    roots.push(levels[A][0]);
    sig.push(sk[s]);
    for (let z = 0; z < A; z++) sig.push(levels[z][Math.floor(s / 2 ** z) ^ 1]);
  });
  return { key: th(P, adrs(0, tree, FORS_ROOTS, leaf), concat(roots)), sig: concat(sig) };
}

function forsPkFromSig(P, tree, leaf, indices, sig) {
  const openings = chunks(sig, (A + 1) * N);
  const roots = indices.map((s, c) => {
    const node = forsNode(P, tree, leaf, c);
    const opening = openings[c];
    return climb(node, node(0, s, opening.subarray(0, N)), s, chunks(opening.subarray(N), N));
  });
  return th(P, adrs(0, tree, FORS_ROOTS, leaf), concat(roots));
}

// ---- digest and positions -------------------------------------------------------------------------------------------

function digest(R, P, root, m) {
  const d = keccak256(concat([R, P, root, FRAME, m]));
  const bits = toBig(d.subarray(0, 20));
  const index = (Number(toBig(d.subarray(20, 23))) % 2 ** 23) * 2 ** 5 + (d[23] % 2 ** 5);
  const indices = [];
  for (let c = 0; c < K; c++) indices.push(Number((bits >> BigInt(160 - A * (c + 1))) % BigInt(2 ** A)));
  return { index, indices };
}

function position(index, layer) {
  let below = 0;
  for (let i = 0; i < layer; i++) below += LAYERS[i];
  const e = Math.floor(index / 2 ** below);
  return { tree: Math.floor(e / 2 ** LAYERS[layer]), leaf: e % 2 ** LAYERS[layer] };
}

// ---- keys, signing, verification -------------------------------------------------------------------------------------

/**
 * The key of the 32-byte seed S whose signer keeps the first 2^b leaves of the top tree (b = 10: standard profile).
 * About 560,000 hashes for b = 10: a second or two; prefer a Web Worker in a page. onProgress(done, total) optional.
 */
export function keygen(S, b = PROFILES.standard.b, onProgress) {
  S = Uint8Array.from(bytes(S)); // a copy: the caller may wipe its own buffer
  if (S.length !== 32 || !Number.isInteger(b) || b < 0 || b > 18) throw new Error('a 32-byte seed and 0 <= b <= 18');
  const o = shake256(concat([TAG, new Uint8Array(6), be(1, b), adrs(0, 0, KEYS), S]), N + 32);
  const P = o.slice(0, N);
  const prf = o.slice(N);
  const node = treeNode(P, 2, 0);
  const leaves = [];
  for (let j = 0; j < 2 ** b; j++) {
    leaves.push(wotsPk(P, S, 2, 0, j));
    if (onProgress && (j + 1) % 64 === 0) onProgress(j + 1, 2 ** b);
  }
  const kept = merkle(node, b, leaves);
  const surrogates = b < 18 ? secrets(P, S, 18 - b, adrs(2, 0, SURROGATE)).map((x) => x.slice()) : [];
  let root = kept[b][0];
  surrogates.forEach((surrogate, j) => { root = node(b + j + 1, 0, concat([root, surrogate])); });
  return { S, P, prf, root, b, kept, surrogates, publicKey: concat([P, root]) };
}

function randomizer(sk, m, R) {
  const mod = 2n ** BigInt(8 * N);
  for (let a = 0; a < ATTEMPTS; a++) {
    const Rb = be(N, R);
    const { index, indices } = digest(Rb, sk.P, sk.root, m);
    if (position(index, 2).leaf < 2 ** sk.b) return { R: Rb, index, indices };
    R = (R + 1n) % mod;
  }
  return null;
}

function signLayer(sk, index, layer, M) {
  const { tree, leaf } = position(index, layer);
  const wots = wotsSign(sk.P, sk.S, layer, tree, leaf, M);
  if (!wots) return null;
  if (layer < 2) { // a lower tree is rebuilt
    const height = LAYERS[layer];
    const leaves = [];
    for (let j = 0; j < 2 ** height; j++) leaves.push(wotsPk(sk.P, sk.S, layer, tree, j));
    const levels = merkle(treeNode(sk.P, layer, tree), height, leaves);
    const path = [];
    for (let z = 0; z < height; z++) path.push(levels[z][Math.floor(leaf / 2 ** z) ^ 1]);
    return { sig: concat([wots, ...path]), root: levels[height][0] };
  }
  const path = [];
  for (let z = 0; z < sk.b; z++) path.push(sk.kept[z][Math.floor(leaf / 2 ** z) ^ 1]);
  return { sig: concat([wots, ...path, ...sk.surrogates]), root: sk.root };
}

/** Sign a 36-byte message. Returns the 5,646-byte signature, or null if a search ran out (never in practice). */
export function sign(sk, m) {
  m = bytes(m);
  if (m.length !== MSG_LEN) throw new Error(`leanSPHINCS signs ${MSG_LEN}-byte messages`);
  const o = keccak256(concat([sk.prf, sk.P, FRAME, m]));
  const found = randomizer(sk, m, toBig(o.subarray(0, N)));
  if (!found) return null;
  const { tree, leaf } = position(found.index, 0);
  const fors = forsSign(sk.P, sk.S, tree, leaf, found.indices);
  const parts = [found.R, fors.sig];
  let M = fors.key;
  for (let layer = 0; layer < 3; layer++) {
    const out = signLayer(sk, found.index, layer, M);
    if (!out) return null;
    parts.push(out.sig);
    M = out.root;
  }
  return concat(parts);
}

function verifyLayer(P, index, layer, M, sig) {
  const { tree, leaf } = position(index, layer);
  const pk = wotsPkFromSig(P, layer, tree, leaf, M, sig.subarray(0, 4 + V * N));
  if (!pk) return null;
  return climb(treeNode(P, layer, tree), pk, leaf, chunks(sig.subarray(4 + V * N), N));
}

/** Whether `sig` is a valid signature of the 36-byte message `m` under the 36-byte public key `pk`. */
export function verify(pk, m, sig) {
  pk = bytes(pk); m = bytes(m); sig = bytes(sig);
  if (pk.length !== PK_LEN || m.length !== MSG_LEN || sig.length !== SIG) return false;
  const P = pk.subarray(0, N);
  const root = pk.subarray(N);
  const { index, indices } = digest(sig.subarray(0, N), P, root, m);
  const { tree, leaf } = position(index, 0);
  const forsLen = K * (A + 1) * N;
  let M = forsPkFromSig(P, tree, leaf, indices, sig.subarray(N, N + forsLen));
  const rest = sig.subarray(N + forsLen);
  const low = 4 + V * N + 5 * N;
  const parts = [rest.subarray(0, low), rest.subarray(low, 2 * low), rest.subarray(2 * low)];
  for (let layer = 0; layer < 3; layer++) {
    M = verifyLayer(P, index, layer, M, parts[layer]);
    if (!M) return false;
  }
  return equal(M, root);
}

// ---- EIP-8141 and QRAC ----------------------------------------------------------------------------------------------

/** The key of a LEANSPHINCS_VERIFIER claim: keccak256 of the 36-byte public key. */
export function claimKey(publicKey) {
  return keccak256(bytes(publicKey));
}

/** Sign a 32-byte claim msg as LEANSPHINCS_VERIFIER checks it: over msg || four zero bytes. */
export function signClaimMessage(sk, msg32) {
  msg32 = bytes(msg32);
  if (msg32.length !== 32) throw new Error('a 32-byte msg');
  const sig = sign(sk, concat([msg32, new Uint8Array(4)]));
  if (!sig) throw new Error('no signature found');
  return sig;
}

/** EIP-8141's leansphincs_verifier on PROOF data key (32) || msg (32) || pk (36) || signature (5,646). */
export function verifier(data) {
  data = bytes(data);
  if (data.length !== 64 + PK_LEN + SIG) return false;
  const pk = data.subarray(64, 64 + PK_LEN);
  return equal(data.subarray(0, 32), claimKey(pk)) && verify(pk, concat([data.subarray(32, 64), new Uint8Array(4)]), data.subarray(64 + PK_LEN));
}

/** The 32-byte leanSPHINCS seed of (chain, account number, key epoch): HMAC-SHA256 under the BIP-39 seed. */
export async function deriveSeed(bip39Seed, chainId, accountIndex, epoch = 0) {
  const id = BigInt(chainId);
  if (id < 0n || id >= 2n ** 64n) throw new Error('chain id out of range');
  for (const [name, v] of [['account number', accountIndex], ['key epoch', epoch]]) {
    if (!Number.isSafeInteger(v) || v < 0 || v > 0xffffffff) throw new Error(`${name} must be a whole number from 0 to 4294967295`);
  }
  const msg = concat([utf8.encode('QRAC/v1/leansphincs-seed'), Uint8Array.of(0), be(8, id), be(4, accountIndex), be(4, epoch)]);
  const key = await crypto.subtle.importKey('raw', bytes(bip39Seed), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
}
