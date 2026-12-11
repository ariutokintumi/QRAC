// EIP-8141 frame transactions with PROOF frames, as specified at EIPs commit 4ac9c0fd: the hegota-devnet-0 profile,
// without EIP-8250 (nonce_keys stays empty and nonce is the account nonce). Browser port of
// tools/qrac/frametx_proof.py, checked against it byte for byte in test.html (test/hegota-vectors.json).
//
//   raw      = 0x06 || rlp([chainId, [], nonce, sender, frames, [maxFee, maxPriorityFee], blobHashes])
//   frame    = [mode, flags, target, [execution, state], value, data]          (empty target = tx.sender)
//   PROOF    = data key (32) || msg (32) || proof; a zero msg stands for the signature hash
//   sigHash  = keccak256(0x06 || rlp(payload where each PROOF frame's data is [data[0:64], len(proof)]))
//   txHash   = keccak256(0x06 || rlp([sigHash, keccak256(keccak256(proof_1) || keccak256(proof_2) || ...)]))
//
// QRAC accounts on this profile (contracts/hegota/): the LMS signature travels in a PROOF frame checked by
// QRACLMSClaimVerifier, and the account's VERIFY frame calls validate(uint32 q), which asks HASCLAIM for that claim.
// The Daisugi profile (signatures inside the transaction, EIP-8250) is frametx-sig.js and does not change.

import {
  encodeRlp, decodeRlp, keccak256, toBeArray, toBeHex, getAddress, getBytes, concat, hexlify, id, toUtf8Bytes,
} from './eth.js';
import { sha256 } from './sha256.js';

export const TX_TYPE = 0x06;
export const MODE = { DEFAULT: 0, VERIFY: 1, SENDER: 2, PROOF: 3 };
export const SCOPE = { NONE: 0, PAYMENT: 1, EXECUTION: 2, EXECUTION_AND_PAYMENT: 3 };
export const FLAG_ATOMIC_BATCH = 4;

export const FRAME_TX_INTRINSIC_COST = 12_000n;
export const FRAME_TX_PER_FRAME_COST = 475n;
export const STANDARD_TOKEN_COST = 4n;
export const FLOOR_GAS_PER_BYTE = 64n; // every encoded byte of every frame
export const TX_VALUE_COST = 6_000n;
export const MAX_VERIFY_GAS = 100_000n;
export const MAX_VERIFY_STATE_GAS = 500_000n;
export const COLD_ACCOUNT_ACCESS = 3_000n; // EIP-8038 (2,600 before it); the larger one is used
export const NEW_ACCOUNT_STATE_GAS = 183_600n; // 120 bytes * 1,530: value sent to an address that does not exist

export const SECP256K1_VERIFIER = '0x00000000000000000000000000000000000081a1';
export const P256_VERIFIER = '0x00000000000000000000000000000000000081a2';
export const LEANSPHINCS_VERIFIER = '0x00000000000000000000000000000000000081a3';
export const EXPIRY_VERIFIER = '0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf';
export const EXPIRY_FRAME_GAS = 10_000n;
export const SET_DELEGATE_SELECTOR = '0xca5eb5e1';

// QRAC accounts (contracts/hegota/)
export const CLAIM_DOMAIN = keccak256(toUtf8Bytes('QRAC.FrameClaim.v1'));
export const VALIDATE_SELECTOR = id('validate(uint32)').slice(0, 10);
export const PUBLIC_KEY_LENGTH = 56;
export const SIGNATURE_LENGTH = 2508;
export const LEAVES_PER_NONCE = 4;
export const CLAIM_BASE_GAS = 46_300n;
export const CLAIM_GAS_PER_STEP = 291n;
export const CLAIM_GAS_MARGIN = 5_000n;
export const FIRST_SEND_CLAIM_GAS = 450_000n; // until the devnet's real claim cost is measured
export const MAX_CLAIM_STEPS = 67 * 15;
export const VERIFY_GAS = 60_000n; // measured 19,000 to 26,000; a leanSPHINCS prefix still fits MAX_VERIFY_GAS
export const SEND_GAS = 50_000n;
export const ROTATE_STATE_GAS = 100_000n;

const int = (n) => toBeArray(BigInt(n)); // minimal big-endian bytes; 0 -> empty
const hex = (b) => (b == null || b === '' ? '0x' : hexlify(b));
const len = (b) => getBytes(hex(b)).length;

/** A frame. target null/undefined = tx.sender. Gas, value as bigint (or anything BigInt() takes). */
export function frame(mode, flags = 0, target = null, execution = 0n, state = 0n, value = 0n, data = '0x') {
  return { mode, flags, target, execution: BigInt(execution), state: BigInt(state), value: BigInt(value), data: hex(data) };
}

function frameItems(f, elide) {
  const data = hex(f.data);
  const body = elide && f.mode === MODE.PROOF ? ['0x' + data.slice(2, 130), int(len(data) - 64)] : data;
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

/** compute_sig_hash: what every signer signs (TXPARAM 0x08). Proofs are elided, their lengths are not. */
export function sigHash(tx) {
  return keccak256(concat([toBeHex(TX_TYPE, 1), encodeRlp(payload(tx, true))]));
}

export function witnessHash(tx) {
  const proofs = tx.frames.filter((f) => f.mode === MODE.PROOF).map((f) => keccak256('0x' + hex(f.data).slice(130)));
  return keccak256(concat(proofs));
}

/** compute_tx_hash: the identifying hash used by JSON-RPC. */
export function txHash(tx) {
  return keccak256(concat([toBeHex(TX_TYPE, 1), encodeRlp([sigHash(tx), witnessHash(tx)])]));
}

/** Rebuild a transaction from its raw bytes (nonce_keys must be empty). */
export function fromRaw(rawTx) {
  const b = getBytes(rawTx);
  if (b[0] !== TX_TYPE) throw new Error('not a type 0x06 transaction');
  const [chainId, nonceKeys, nonce, sender, frames, fees, blobs] = decodeRlp(b.subarray(1));
  if (nonceKeys.length) throw new Error('nonce_keys must be empty on this profile');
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

function tokensIn(data) {
  let zeros = 0;
  for (const x of data) if (x === 0) zeros++;
  return BigInt(zeros + (data.length - zeros) * 4);
}

function sameAddress(a, b) {
  return a != null && b != null && hex(a).toLowerCase() === hex(b).toLowerCase();
}

/** frame_tx_intrinsic_gas */
export function intrinsicGas(tx) {
  let gas = FRAME_TX_INTRINSIC_COST + BigInt(tx.frames.length) * FRAME_TX_PER_FRAME_COST;
  for (const f of tx.frames) {
    const d = getBytes(hex(f.data));
    if (f.mode === MODE.PROOF && d.length < 64) throw new Error('proof frame data is key || msg || proof');
    const tokens = f.mode === MODE.PROOF ? tokensIn(d.subarray(0, 64)) + BigInt(4 * (d.length - 64)) : tokensIn(d);
    gas += STANDARD_TOKEN_COST * tokens;
    if (BigInt(f.value || 0) > 0n && f.target && !sameAddress(f.target, tx.sender)) gas += TX_VALUE_COST;
  }
  return gas;
}

/** calldata_floor_gas: every encoded byte of every frame. */
export function floorGas(tx) {
  const bytes = tx.frames.reduce((s, f) => s + len(encodeRlp(frameItems(f, false))), 0);
  return FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * BigInt(bytes);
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

export function expiryFrame(deadline) {
  const t = typeof deadline === 'bigint' ? deadline : BigInt(Math.floor(Number(deadline)));
  return frame(MODE.VERIFY, 0, EXPIRY_VERIFIER, EXPIRY_FRAME_GAS, 0n, 0n, toBeHex(t, 8));
}

/** A PROOF frame claiming (verifier, key, msg); the default zero msg is the transaction's signature hash. */
export function proofFrame(verifier, key, proof, execution, msg = '0x' + '00'.repeat(32)) {
  if (len(key) !== 32 || len(msg) !== 32 || /^0x0*$/.test(hex(key))) throw new Error('key and msg are 32 bytes, key not zero');
  return frame(MODE.PROOF, 0, verifier, execution, 0n, 0n, concat([key, msg, proof]));
}

/** A copy of tx whose PROOF frame `index` carries `proof` (the signature hash only depends on its length). */
export function withProof(tx, index, proof) {
  const f = tx.frames[index];
  if (f.mode !== MODE.PROOF || len(f.data) - 64 !== len(proof)) throw new Error('not a proof frame, or another proof length');
  const frames = tx.frames.slice();
  frames[index] = { ...f, data: concat(['0x' + hex(f.data).slice(2, 130), proof]) };
  return { ...tx, frames };
}

/** Data of the SENDER frame (target = the sender) that moves an account without code to `delegate`, ECDSA off. */
export function setDelegateData(delegate) {
  return concat([SET_DELEGATE_SELECTOR, getAddress(delegate)]);
}

// ------------------------------------------------------------------ QRAC accounts

export function claimMessage(h) {
  if (len(h) !== 32) throw new Error('sig hash must be 32 bytes');
  return concat([CLAIM_DOMAIN, h]);
}

export function claimKey(publicKey, q) {
  return keccak256(concat([publicKey, toBeHex(q, 4)]));
}

export function validateData(q) {
  return concat([VALIDATE_SELECTOR, toBeHex(q, 32)]);
}

function coef(S, i, w) {
  return ((1 << w) - 1) & (S[(i * w) >> 3] >> (8 - (w * (i % (8 / w)) + w)));
}

/** Hash-chain steps the verifier runs for one-time key q of {I, seed} signing `message` (H10/W4: p = 67, w = 4). */
export function claimSteps({ I, seed }, q, message) {
  const u32 = (v) => [v >>> 24, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
  const C = sha256(Uint8Array.from([...getBytes(I), ...u32(q), 0xff, 0xfd, 0xff, ...getBytes(seed)]));
  const Q = sha256(Uint8Array.from([...getBytes(I), ...u32(q), 0x81, 0x81, ...C, ...getBytes(message)]));
  let sum = 0;
  for (let i = 0; i < 64; i++) sum += 15 - coef(Q, i, 4);
  const cksm = (sum << 4) & 0xffff; // ls = 4 for W4
  const S = Uint8Array.from([...Q, cksm >>> 8, cksm & 0xff]);
  let steps = 0;
  for (let i = 0; i < 67; i++) steps += 15 - coef(S, i, 4);
  return steps;
}

/** PROOF frame execution limit for a claim with `steps` chain steps (the verifier's cold access included). */
export function claimGas(steps, margin = CLAIM_GAS_MARGIN) {
  return COLD_ACCOUNT_ACCESS + CLAIM_BASE_GAS + CLAIM_GAS_PER_STEP * BigInt(steps) + margin;
}

/** Unsigned QRAC transaction: PROOF (LMS claim, zero placeholder), [expiry], VERIFY validate(q), then the actions. */
export function qracProofTx({ chainId, account, nonce, q, publicKey, verifier, actions, claimGasLimit, maxFee = 0n,
  maxPriorityFeePerGas = 0n, deadline = null, verifyGas = VERIFY_GAS }) {
  const pk = getBytes(publicKey);
  if (pk.length !== PUBLIC_KEY_LENGTH || hexlify(pk.subarray(0, 8)) !== '0x0000000600000003') {
    throw new Error('an LMS H10/W4 public key (56 bytes)');
  }
  const frames = [proofFrame(verifier, claimKey(pk, q), concat([pk, new Uint8Array(SIGNATURE_LENGTH)]), claimGasLimit)];
  if (deadline != null) frames.push(expiryFrame(deadline));
  frames.push(frame(MODE.VERIFY, SCOPE.EXECUTION_AND_PAYMENT, null, verifyGas, 0n, 0n, validateData(q)));
  frames.push(...actions);
  return { chainId: BigInt(chainId), sender: account, nonce: BigInt(nonce), frames, maxFee: BigInt(maxFee),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [] };
}

/** Choose the PROOF frame's limit: build(limit) gives the unsigned transaction with that limit. Returns { tx, steps }. */
export function fitClaimGas(build, key, q, start = null) {
  const cap = claimGas(MAX_CLAIM_STEPS);
  let limit = start ?? claimGas(505);
  for (let round = 0; round < 128; round++) {
    const tx = build(limit);
    const steps = claimSteps(key, q, claimMessage(sigHash(tx)));
    const need = claimGas(steps);
    if (need <= limit) return { tx, steps };
    limit = need > limit + 2_000n ? need : limit + 2_000n;
    if (limit > cap) limit = cap;
  }
  throw new Error('no claim gas limit found');
}
