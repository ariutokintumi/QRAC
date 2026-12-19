// EIP-8141 frame transactions with length-prefixed claims, as of EIPs master d2bd6d42 (18 Dec 2026: PRs 12931, 12954,
// 12958, 12966 and 12617 merged), the text planned for hegota-devnet-1. Port of the encoding, hashes and gas of
// tools/qrac/frametx_claim.py (its static check() stays in Python), checked against the EIP's 11 test vectors, PR
// 12932's mixed-signature vector (open) and cross-vectors from the Python reference. The hegota-devnet-0 profile is
// frametx-proof.js and does not change.
//
//   raw        = 0x06 || rlp([chainId, [], nonce, sender, frames, [maxFee, maxPriorityFee], blobHashes])
//   PROOF data = claim || proof, claim = k (1) || m (1) || key (k) || msg (m), 32 <= k, m <= 64, key not all zero;
//                a msg of exactly 32 or 40 zero bytes stands for the signature hash of that length
//   sigHash40  = shake256(0x06 || rlp(payload where each PROOF frame's data is [claim, len(proof)]), 40)
//   sigHash    = sigHash40[0:32]                                                   (not keccak of the preimage)
//   txHash     = keccak256(0x06 || rlp([sigHash, keccak256(keccak256(proof_1) || ...)]))   (EIPs master), or
//                sigHash itself if EIPs PR 12974 is merged (txHash(tx, 'sighash')), or keccak256(raw), which a local
//                run of ethpandaops/reth:hegota-devnet-1 (reth 2.12.1-8e77317) returned (txHash(tx, 'raw'))
//
// TXPARAM no longer gives the signature hash: code tests a claim over the transaction with HASCLAIM(verifier, offset,
// length) on a claim in memory whose msg is zero. FRAME_TX_INTRINSIC_COST is 9,000.

import { encodeRlp, decodeRlp, keccak256, toBeArray, toBeHex, getAddress, getBytes, concat, hexlify } from './eth.js';
import { shake256 } from './keccak.js';
import { MODE, SCOPE, FLAG_ATOMIC_BATCH, FRAME_TX_PER_FRAME_COST, STANDARD_TOKEN_COST, FLOOR_GAS_PER_BYTE, TX_VALUE_COST,
  MAX_VERIFY_GAS, MAX_VERIFY_STATE_GAS, SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER, EXPIRY_VERIFIER, EXPIRY_FRAME_GAS,
  SET_DELEGATE_SELECTOR, frame, expiryFrame, setDelegateData } from './frametx-proof.js';

export { MODE, SCOPE, FLAG_ATOMIC_BATCH, FRAME_TX_PER_FRAME_COST, STANDARD_TOKEN_COST, FLOOR_GAS_PER_BYTE, TX_VALUE_COST,
  MAX_VERIFY_GAS, MAX_VERIFY_STATE_GAS, SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER, EXPIRY_VERIFIER, EXPIRY_FRAME_GAS,
  SET_DELEGATE_SELECTOR, frame, expiryFrame, setDelegateData };

export const TX_TYPE = 0x06;
export const FRAME_TX_INTRINSIC_COST = 9_000n; // EIPs PR 12966
export const SIG_HASH_WIDE = 40;
export const CLAIM_MIN = 32;
export const CLAIM_MAX = 64;
export const HASCLAIM_MIN = 2 + 2 * CLAIM_MIN; // 66: HASCLAIM's slice lengths
export const HASCLAIM_MAX = 2 + 2 * CLAIM_MAX; // 130

const int = (n) => toBeArray(BigInt(n));
const hex = (b) => (b == null || b === '' ? '0x' : hexlify(b));
const bytes = (b) => getBytes(hex(b));

/** 2 + k + m of a proof frame's data (or a HASCLAIM slice); throws if it is not a valid claim. */
export function claimLength(data) {
  const d = bytes(data);
  if (d.length < 2) throw new Error('a claim starts with its two length bytes');
  const [k, m] = d;
  if (k < CLAIM_MIN || k > CLAIM_MAX || m < CLAIM_MIN || m > CLAIM_MAX) throw new Error('key and msg are 32 to 64 bytes');
  if (d.length < 2 + k + m || d.subarray(2, 2 + k).every((x) => x === 0)) throw new Error('claim shorter than its lengths, or a zero key');
  return 2 + k + m;
}

/** k || m || key || msg. The default zero msg (32 bytes) stands for the 32-byte signature hash; 40 zero bytes for the
 *  40-byte one. */
export function encodeClaim(key, msg = new Uint8Array(32)) {
  const k = bytes(key);
  const m = bytes(msg);
  if (k.length > CLAIM_MAX || m.length > CLAIM_MAX) throw new Error('key and msg are 32 to 64 bytes');
  const out = concat([Uint8Array.from([k.length, m.length]), k, m]);
  if (claimLength(out) !== getBytes(out).length) throw new Error('not a claim');
  return out;
}

/** The claim as a verifier and HASCLAIM see it: a zero msg of 32 or 40 bytes becomes the signature hash. */
export function resolveClaim(data, sigHash40) {
  const d = bytes(data);
  const end = claimLength(d);
  const start = 2 + d[0];
  const m = d[1];
  if ((m === 32 || m === 40) && d.subarray(start, end).every((x) => x === 0)) {
    return hexlify(concat([d.subarray(0, start), bytes(sigHash40).subarray(0, m)]));
  }
  return hexlify(d.subarray(0, end));
}

/** { key, msg, proof } of a proof frame's data, msg as encoded (not resolved). */
export function splitClaim(data) {
  const d = bytes(data);
  const end = claimLength(d);
  const start = 2 + d[0];
  return { key: hexlify(d.subarray(2, start)), msg: hexlify(d.subarray(start, end)), proof: hexlify(d.subarray(end)) };
}

function frameItems(f, elide) {
  const data = hex(f.data);
  let body = data;
  if (elide && f.mode === MODE.PROOF) {
    const d = bytes(data);
    const end = claimLength(d);
    body = [hexlify(d.subarray(0, end)), int(d.length - end)];
  }
  return [int(f.mode), int(f.flags || 0), f.target ? getAddress(f.target) : '0x',
    [int(f.execution || 0), int(f.state || 0)], int(f.value || 0), body];
}

function payload(tx, elide) {
  return [int(tx.chainId), [], int(tx.nonce || 0), getAddress(tx.sender), tx.frames.map((f) => frameItems(f, elide)),
    [int(tx.maxFee || 0), int(tx.maxPriorityFeePerGas || 0)], (tx.blobVersionedHashes || []).map(hex)];
}

export function raw(tx) {
  return concat([toBeHex(TX_TYPE, 1), encodeRlp(payload(tx, false))]);
}

/** The bytes the signature hash is taken over (the elided payload). */
export function signingPreimage(tx) {
  return concat([toBeHex(TX_TYPE, 1), encodeRlp(payload(tx, true))]);
}

/** compute_sig_hash_40: SHAKE256, 320 bits, over the elided payload. */
export function sigHash40(tx) {
  return hexlify(shake256(getBytes(signingPreimage(tx)), SIG_HASH_WIDE));
}

/** compute_sig_hash: the first 32 bytes of the 40-byte hash. */
export function sigHash(tx) {
  return '0x' + sigHash40(tx).slice(2, 66);
}

export function proofDigests(tx) {
  return tx.frames.filter((f) => f.mode === MODE.PROOF).map((f) => {
    const d = bytes(f.data);
    return keccak256(d.subarray(claimLength(d)));
  });
}

export function witnessHash(tx) {
  return keccak256(concat(proofDigests(tx)));
}

/** The identifying hash used by JSON-RPC: the witness form of EIPs master, the 32-byte signature hash ('sighash') if
 *  PR 12974 is merged, or keccak256 of the raw bytes ('raw'), which the reth image for hegota-devnet-1 of 18 Dec 2026
 *  returns. A caller should trust the hash eth_sendRawTransaction returns. */
export function txHash(tx, mode = 'witness') {
  if (mode === 'sighash') return sigHash(tx);
  if (mode === 'raw') return keccak256(raw(tx));
  if (mode !== 'witness') throw new Error("mode is 'witness', 'sighash' or 'raw'");
  return keccak256(concat([toBeHex(TX_TYPE, 1), encodeRlp([sigHash(tx), witnessHash(tx)])]));
}

export function resolvedClaims(tx) {
  const h = sigHash40(tx);
  return tx.frames.filter((f) => f.mode === MODE.PROOF).map((f) => resolveClaim(f.data, h));
}

/** HASCLAIM(verifier, offset, length) on `slice` (66 to 130 bytes). */
export function hasClaim(tx, verifier, slice) {
  const s = bytes(slice);
  if (s.length < HASCLAIM_MIN || s.length > HASCLAIM_MAX) return false;
  try { if (claimLength(s) !== s.length) return false; } catch { return false; }
  const h = sigHash40(tx);
  const want = resolveClaim(s, h);
  const word = (a) => hexlify(getBytes(a)).toLowerCase().slice(2).padStart(64, '0');
  const target = word(verifier);
  return tx.frames.some((f) => f.mode === MODE.PROOF && word(f.target || tx.sender) === target && resolveClaim(f.data, h) === want);
}

/** Rebuild a transaction from its raw bytes (nonce_keys must be empty). */
export function fromRaw(rawTx) {
  const b = getBytes(rawTx);
  if (b[0] !== TX_TYPE) throw new Error('not a type 0x06 transaction');
  const [chainId, nonceKeys, nonce, sender, frames, fees, blobs] = decodeRlp(b.subarray(1));
  if (nonceKeys.length) throw new Error('nonce_keys must be empty');
  const n = (h) => (h === '0x' ? 0n : BigInt(h));
  const tx = {
    chainId: n(chainId), nonce: n(nonce), sender: getAddress(sender),
    frames: frames.map(([mode, flags, target, limits, value, data]) =>
      frame(Number(n(mode)), Number(n(flags)), target === '0x' ? null : getAddress(target), n(limits[0]), n(limits[1]), n(value), data)),
    maxFee: n(fees[0]), maxPriorityFeePerGas: n(fees[1]), blobVersionedHashes: blobs,
  };
  if (raw(tx) !== hexlify(b)) throw new Error('not a canonical encoding');
  return tx;
}

// ------------------------------------------------------------------ gas

function tokensIn(d) {
  let zeros = 0;
  for (const x of d) if (x === 0) zeros++;
  return BigInt(zeros + (d.length - zeros) * 4);
}

const sameAddress = (a, b) => a != null && b != null && hex(a).toLowerCase() === hex(b).toLowerCase();

/** frame_tx_intrinsic_gas: a proof is priced as if all non-zero (only its length is signed). */
export function intrinsicGas(tx) {
  let gas = FRAME_TX_INTRINSIC_COST + BigInt(tx.frames.length) * FRAME_TX_PER_FRAME_COST;
  for (const f of tx.frames) {
    const d = bytes(f.data);
    let tokens;
    if (f.mode === MODE.PROOF) {
      const end = claimLength(d);
      tokens = tokensIn(d.subarray(0, end)) + BigInt(4 * (d.length - end));
    } else tokens = tokensIn(d);
    gas += STANDARD_TOKEN_COST * tokens;
    if (BigInt(f.value || 0) > 0n && f.target && !sameAddress(f.target, tx.sender)) gas += TX_VALUE_COST;
  }
  return gas;
}

/** calldata_floor_gas: every encoded byte of every frame. */
export function floorGas(tx) {
  const n = tx.frames.reduce((s, f) => s + getBytes(encodeRlp(frameItems(f, false))).length, 0);
  return FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * BigInt(n);
}

export function maxGas(tx) {
  const execution = tx.frames.reduce((s, f) => s + BigInt(f.execution || 0), 0n);
  const state = tx.frames.reduce((s, f) => s + BigInt(f.state || 0), 0n);
  const standard = intrinsicGas(tx) + execution + state;
  const floor = floorGas(tx) + state;
  return standard > floor ? standard : floor;
}

/** Public mempool limits on the validation prefix (up to the first VERIFY frame that can set the payer). */
export function fitsPublicMempool(tx) {
  let i = tx.frames.findIndex((f) => f.mode === MODE.VERIFY && (f.flags & SCOPE.PAYMENT));
  if (i < 0) i = tx.frames.length - 1;
  const prefix = tx.frames.slice(0, i + 1);
  return prefix.reduce((s, f) => s + BigInt(f.execution || 0), 0n) <= MAX_VERIFY_GAS
    && prefix.reduce((s, f) => s + BigInt(f.state || 0), 0n) <= MAX_VERIFY_STATE_GAS;
}

// ------------------------------------------------------------------ frames

/** A PROOF frame claiming (verifier, key, msg); a zero msg of 32 or 40 bytes is the signature hash of that length. */
export function proofFrame(verifier, key, proof, execution, msg = new Uint8Array(32)) {
  return frame(MODE.PROOF, 0, verifier, execution, 0n, 0n, concat([encodeClaim(key, msg), proof]));
}

/** A copy of tx whose PROOF frame `index` carries `proof` (the signature hash only depends on its length). */
export function withProof(tx, index, proof) {
  const f = tx.frames[index];
  if (f.mode !== MODE.PROOF) throw new Error('not a proof frame');
  const d = bytes(f.data);
  const end = claimLength(d);
  if (d.length - end !== bytes(proof).length) throw new Error('another proof length');
  const frames = tx.frames.slice();
  frames[index] = { ...f, data: hexlify(concat([d.subarray(0, end), proof])) };
  return { ...tx, frames };
}
