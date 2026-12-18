// leanSPHINCS, the 160-bit set leanSPHINCS:160-v1. A port of tools/qrac/leansphincs160.py, itself a line-by-line port
// of formal/Scheme/Spec.lean in ethereum/lean-sphincs at 27c690a, the set that the open EIPs PR 12932 proposes for
// EIP-8141's LEANSPHINCS_VERIFIER; both match that repository's known answers byte for byte. The set of
// hegota-devnet-0 (144 bits, 36-byte keys) is leansphincs.js and does not change.
//
// Keccak-256 and SHAKE256 only (keccak.js). N = 20; layers of heights 5, 5, 20; FORS K = 17 trees of height 10;
// WOTS+C with 40 chains of 16 positions and digit sum 375. Public key 40 bytes, messages 40 bytes, signatures 6,772.
// The standard profile keeps the first 2^10 leaves of the top tree: at most 130,687 signing requests per key, which
// the signer must count (the protocol does not). Signing is deterministic, but every request counts toward the limit,
// repeats and requests that return no signature included.
//
// QRAC derives the 32-byte seed from the 24 words under its own label: deriveSeed(bip39Seed, chainId, accountIndex,
// epoch), "QRAC/v1/leansphincs160-seed" (tools/qrac/derive.py derive_leansphincs160_seed): never the secret of a key of
// the 144-bit set. This label belongs to leanSPHINCS:160-v1 only: any later parameter set gets another label.

import { keccak256, shake256 } from './keccak.js';

export const N = 20;
export const LAYERS = [5, 5, 20];
export const K = 17;
export const A = 10;
export const V = 40;
export const W = 16;
export const T = 375;
export const MSG_LEN = 40;
export const PK_LEN = 2 * N;
export const SIG = N + K * (A + 1) * N + LAYERS.reduce((s, h) => s + 4 + V * N + h * N, 0); // 6,772
export const PROFILES = Object.freeze({ standard: { b: 10, limit: 130_687 }, automated: { b: 20, limit: 33_981_680 } });
const TOP = LAYERS[2];
const ATTEMPTS = 2 ** 32;

const utf8 = new TextEncoder();
const TAG = utf8.encode('leanSPHINCS');
const CONTEXT = utf8.encode('leanSPHINCS:160-v1');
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
  const bits = toBig(d.subarray(0, 22));
  const index = (Number(toBig(d.subarray(22, 26))) % 2 ** 25) * 2 ** 5 + (d[26] % 2 ** 5);
  const indices = [];
  for (let c = 0; c < K; c++) indices.push(Number((bits >> BigInt(176 - A * (c + 1))) % BigInt(2 ** A)));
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
 * About 617,000 hashes for b = 10: about 3 to 5 seconds; prefer a Web Worker in a page. onProgress(done, total) optional.
 */
export function keygen(S, b = PROFILES.standard.b, onProgress) {
  S = Uint8Array.from(bytes(S)); // a copy: the caller may wipe its own buffer
  if (S.length !== 32 || !Number.isInteger(b) || b < 0 || b > TOP) throw new Error('a 32-byte seed and 0 <= b <= 20');
  const o = shake256(concat([TAG, new Uint8Array(8), be(1, b), adrs(0, 0, KEYS), S]), N + 32);
  const P = o.slice(0, N);
  const prf = o.slice(N);
  const node = treeNode(P, 2, 0);
  const leaves = [];
  for (let j = 0; j < 2 ** b; j++) {
    leaves.push(wotsPk(P, S, 2, 0, j));
    if (onProgress && (j + 1) % 64 === 0) onProgress(j + 1, 2 ** b);
  }
  const kept = merkle(node, b, leaves);
  const surrogates = b < TOP ? secrets(P, S, TOP - b, adrs(2, 0, SURROGATE)).map((x) => x.slice()) : [];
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

/** Sign a 40-byte message. Returns the 6,772-byte signature, or null if a search ran out (never in practice). */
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

/** Whether `sig` is a valid signature of the 40-byte message `m` under the 40-byte public key `pk`. */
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

/** Sign a 40-byte claim msg as LEANSPHINCS_VERIFIER checks it (PR 12932): the message as it is, no padding. */
export function signClaimMessage(sk, msg40) {
  msg40 = bytes(msg40);
  if (msg40.length !== MSG_LEN) throw new Error('a 40-byte msg');
  const sig = sign(sk, msg40);
  if (!sig) throw new Error('no signature found');
  return sig;
}

/** EIP-8141's leansphincs_verifier (PR 12932) on a resolved claim and proof: 40 || 40 || pk (40) || msg (40) ||
 *  signature (6,772). The claim key is the public key itself. */
export function verifier(data) {
  data = bytes(data);
  if (data.length !== 2 + PK_LEN + MSG_LEN + SIG || data[0] !== PK_LEN || data[1] !== MSG_LEN) return false;
  return verify(data.subarray(2, 2 + PK_LEN), data.subarray(2 + PK_LEN, 2 + PK_LEN + MSG_LEN), data.subarray(2 + PK_LEN + MSG_LEN));
}

/** The 32-byte leanSPHINCS:160-v1 seed of (chain, account number, key epoch): HMAC-SHA256 under the BIP-39 seed. */
export async function deriveSeed(bip39Seed, chainId, accountIndex, epoch = 0) {
  const id = BigInt(chainId);
  if (id < 0n || id >= 2n ** 64n) throw new Error('chain id out of range');
  for (const [name, v] of [['account number', accountIndex], ['key epoch', epoch]]) {
    if (!Number.isSafeInteger(v) || v < 0 || v > 0xffffffff) throw new Error(`${name} must be a whole number from 0 to 4294967295`);
  }
  const msg = concat([utf8.encode('QRAC/v1/leansphincs160-seed'), Uint8Array.of(0), be(8, id), be(4, accountIndex), be(4, epoch)]);
  const key = await crypto.subtle.importKey('raw', bytes(bip39Seed), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
}
