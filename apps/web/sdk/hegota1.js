// QRAC.me transactions for the V2 contracts (contracts/hegota/v2) on EIP-8141 as of EIPs master d2bd6d42 with the
// open PR 12932, the text planned for hegota-devnet-1. Builders and signers (port of tools/qrac/hegota1.py, byte for
// byte against its vectors, test/hegota1-vectors.json), and FRAME_CLAIM_PROFILE: the network profile that runs the
// account flows of hegota.js (proofAccount, migrateEoa, leanAccount, deployLeanAccount, migrateEoaLean) on this text,
// with the same key-safety rules. Pass it as `profile`; hegota-devnet-0 keeps hegota.js's default profile.
//
//   LMS account      claim 0x20 || m || keccak256(publicKey || u32 q) || m zero bytes, proof publicKey (56) || signature.
//                    m is the account's claim size, fixed at creation: 32 (the key signs
//                    keccak256("QRAC.FrameClaim.v1") || sigHash40[0:32]) or 40, recommended
//                    (keccak256("QRAC.FrameClaim.v2") || sigHash40). An LMS claim is over the public mempool's limit.
//   leanSPHINCS      claim 0x28 || 0x28 || publicKey (40) || 40 zero bytes, proof the leanSPHINCS:160-v1 signature
//                    (6,772 bytes) of sigHash40; it fits the public mempool.
//   EOA migration    the EOA's ECDSA signature of the 32-byte hash at SECP256K1_VERIFIER, the new key's possession
//                    claim, the default code's approval, set-delegate (atomic) and initialize(newPublicKey, m).

import { AbiCoder, Interface, Signature, concat, getAddress, getBytes, hexlify, keccak256, recoverAddress, toUtf8Bytes,
  zeroPadValue } from './eth.js';
import { PROFILE } from './networks.js';
import * as C from './frametx-claim.js';
import * as P from './frametx-proof.js';
import * as lms from './lms.js';
import * as L160 from './leansphincs160.js';
import { LMS_TYPE, OTS_TYPE } from './keys.js';
import { secp256k1Proof, POSSESSION_KEY, SECP256K1_PROOF_LENGTH, SECP256K1_PROOF_GAS, DEFAULT_VERIFY_GAS, SET_DELEGATE_GAS,
  SET_DELEGATE_STATE_GAS, NEW_SLOT_STATE_GAS, INITIALIZE_GAS, INITIALIZE_STATE_GAS } from './hegota.js';
import { PROOF_ACCOUNT_V2_CREATION, FRAME_OPS_V2_RUNTIME_KECCAK, CLAIM_VERIFIER_V2_RUNTIME_KECCAK } from './hegota1-bytecode.js';

export { PROOF_ACCOUNT_V2_CREATION, FRAME_OPS_V2_RUNTIME_KECCAK, CLAIM_VERIFIER_V2_RUNTIME_KECCAK, POSSESSION_KEY };

export const CLAIM_DOMAINS = Object.freeze({ 32: keccak256(toUtf8Bytes('QRAC.FrameClaim.v1')), 40: keccak256(toUtf8Bytes('QRAC.FrameClaim.v2')) });
export const DEFAULT_LMS_CLAIM_BYTES = 40; // recommended: the full 40-byte signature hash
export const LEAN_KEY_LENGTH = L160.PK_LEN; // 40
export const LEAN_SIGNATURE_LENGTH = L160.SIG; // 6,772
export const LEANSPHINCS_GAS = 23_500n; // EIPs PR 12932 (open)
export const LEANSPHINCS_PROOF_GAS = LEANSPHINCS_GAS + 100n; // the verifier plus a warm access
export const LEAN_VERIFY_GAS = 40_000n;
export const LEAN_INITIALIZE_GAS = 120_000n;
export const LEAN_INITIALIZE_STATE_GAS = 3n * NEW_SLOT_STATE_GAS;
export const LEAN_ROTATE_GAS = 60_000n;
export const LEAN_ROTATE_STATE_GAS = 0n; // leanSPHINCS to leanSPHINCS: both key slots are already set

/** The V2 account and delegate wallet (what the SDK calls or reads). */
export const ACCOUNT_V2 = new Interface([
  'function scheme() view returns (uint8)',
  'function epoch() view returns (uint64)',
  'function epochNonceBase() view returns (uint64)',
  'function lmsClaimBytes() view returns (uint8)',
  'function lmsPublicKey() view returns (bytes)',
  'function leanPublicKey() view returns (bytes)',
  'function claimKey(uint32 q) view returns (bytes32)',
  'function lmsClaimVerifier() view returns (address)',
  'function frameOps() view returns (address)',
  'function implementation() view returns (address)',
  'function initialize(bytes newPublicKey, uint8 lmsClaimBytes)',
  'function switchToLeanSphincs(bytes newLeanPublicKey)',
  'function rotateLms(bytes newLmsPublicKey)',
]);

const lower = (s) => String(s || '').toLowerCase();
const abi = AbiCoder.defaultAbiCoder();

export function checkClaimBytes(m) {
  if (m !== 32 && m !== 40) throw new Error('an LMS claim size of 32 or 40 bytes');
  return m;
}

/** The bytes an LMS one-time key signs for a claim of size m over the 40-byte signature hash. */
export function lmsClaimMessage(sigHash40, m) {
  const h = getBytes(sigHash40);
  if (h.length !== C.SIG_HASH_WIDE) throw new Error('the 40-byte signature hash');
  return concat([CLAIM_DOMAINS[checkClaimBytes(m)], h.subarray(0, m)]);
}

function lmsKey(publicKey) {
  const pk = getBytes(publicKey);
  if (pk.length !== P.PUBLIC_KEY_LENGTH || hexlify(pk.subarray(0, 8)) !== '0x0000000600000003') throw new Error('an LMS H10/W4 public key (56 bytes)');
  return pk;
}

function leanKey(publicKey) {
  const pk = getBytes(publicKey);
  if (pk.length !== LEAN_KEY_LENGTH || pk.every((x) => x === 0)) throw new Error('a 40-byte leanSPHINCS:160-v1 public key');
  return pk;
}

export function lmsProofFrame(verifier, publicKey, q, m, execution) {
  const pk = lmsKey(publicKey);
  if (!verifier || execution == null || BigInt(execution) <= 0n) throw new Error("an LMS proof frame needs the claim verifier's address and a gas limit");
  if (!Number.isInteger(q) || q < 0 || q > POSSESSION_KEY) throw new Error('a one-time key from 0 to 1023');
  return C.proofFrame(verifier, P.claimKey(pk, q), concat([pk, new Uint8Array(P.SIGNATURE_LENGTH)]), execution, new Uint8Array(checkClaimBytes(m)));
}

/** The protocol claim of a 40-byte key. proofGas: the verifier's price is PR 12932's (open), not yet a client's. */
export function leanProofFrame(publicKey, proofGas = LEANSPHINCS_PROOF_GAS) {
  return C.proofFrame(C.LEANSPHINCS_VERIFIER, leanKey(publicKey), new Uint8Array(LEAN_SIGNATURE_LENGTH), proofGas, new Uint8Array(40));
}

function tx(chainId, sender, nonce, frames, maxFee, maxPriorityFeePerGas) {
  return { chainId: BigInt(chainId), sender: getAddress(sender), nonce: BigInt(nonce), frames, maxFee: BigInt(maxFee),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [] };
}

const verifyFrame = (gas, data) => C.frame(C.MODE.VERIFY, C.SCOPE.EXECUTION_AND_PAYMENT, null, gas, 0n, 0n, data);

/** Unsigned: PROOF (LMS claim of one-time key q, zero placeholder), [expiry], VERIFY validate(q), the actions. */
export function lmsSendTx({ chainId, account, nonce, q, publicKey, verifier, actions, claimGasLimit, maxFee = 0n,
  maxPriorityFeePerGas = 0n, claimBytes = DEFAULT_LMS_CLAIM_BYTES, deadline = null, verifyGas = P.VERIFY_GAS }) {
  if (q >= POSSESSION_KEY) throw new Error("key 1023 is reserved for a new tree's proof of possession: a send uses 0 to 1022");
  const frames = [lmsProofFrame(verifier, publicKey, q, claimBytes, claimGasLimit)];
  if (deadline != null) frames.push(C.expiryFrame(deadline));
  frames.push(verifyFrame(verifyGas, P.validateData(q)));
  frames.push(...actions);
  return tx(chainId, account, nonce, frames, maxFee, maxPriorityFeePerGas);
}

/** The proof frame of `t` that claims one-time key q of `publicKey` over the signature hash: { frame, m }. */
function lmsClaimFrame(t, publicKey, q) {
  const want = lower(P.claimKey(publicKey, q));
  for (const f of t.frames) {
    if (f.mode !== C.MODE.PROOF) continue;
    const c = C.splitClaim(f.data);
    const msg = getBytes(c.msg);
    if (lower(c.key) === want && (msg.length === 32 || msg.length === 40) && msg.every((x) => x === 0)) return { frame: f, m: msg.length };
  }
  throw new Error('no proof frame claims this one-time key over the signature hash');
}

/**
 * As frametx-proof's fitClaimGas, over this claim size's message. `build(limit)` gives the unsigned transaction, which
 * must claim key q of `key` ({ I, seed, publicKey }) in this claim size with exactly that limit (so a wrong size or a
 * build that ignores the limit cannot leave the proof frame short). Returns { tx, steps }.
 */
export function fitClaimGas(build, key, q, claimBytes, start = null) {
  const cap = P.claimGas(P.MAX_CLAIM_STEPS);
  let limit = start ?? P.claimGas(505);
  for (let round = 0; round < 128; round++) {
    const t = build(limit);
    const { frame, m } = lmsClaimFrame(t, key.publicKey, q);
    if (m !== claimBytes || BigInt(frame.execution) !== limit) throw new Error('the built transaction does not claim this key in this size with this limit');
    const steps = P.claimSteps(key, q, lmsClaimMessage(C.sigHash40(t), m));
    const need = P.claimGas(steps);
    if (need <= limit) return { tx: t, steps };
    limit = need > limit + 2_000n ? need : limit + 2_000n;
    if (limit > cap) limit = cap;
  }
  throw new Error('no claim gas limit found');
}

/**
 * Sign with one-time key `leaf` of `tree` ({ I, seed, T, publicKey }) in the claim size the frame states. The caller
 * must have reserved the key in its journal first (persisted): this function records nothing.
 */
export function signLmsClaim(t, tree, leaf, index = 0) {
  const f = t.frames[index];
  const c = f.mode === C.MODE.PROOF ? C.splitClaim(f.data) : null;
  const m = c ? getBytes(c.msg).length : 0;
  if (!c || lower(c.key) !== lower(P.claimKey(tree.publicKey, leaf)) || (m !== 32 && m !== 40) || getBytes(c.msg).some((x) => x)) {
    throw new Error('this proof frame does not claim this one-time key over the signature hash');
  }
  if (getBytes(f.data).length !== C.claimLength(f.data) + P.PUBLIC_KEY_LENGTH + P.SIGNATURE_LENGTH) {
    throw new Error('the proof placeholder is not one public key and one signature');
  }
  const message = getBytes(lmsClaimMessage(C.sigHash40(t), m));
  const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree.I, seed: tree.seed, T: tree.T }, leaf, message);
  if (!lms.verify(getBytes(tree.publicKey), message, sig)) throw new Error('self-verification failed');
  return C.withProof(t, index, hexlify(concat([tree.publicKey, sig])));
}

/** Unsigned send of a leanSPHINCS account: PROOF (protocol claim, zero placeholder), [expiry], VERIFY, the actions. */
export function leanSendTx({ chainId, account, nonce, publicKey, actions, maxFee = 0n, maxPriorityFeePerGas = 0n, deadline = null,
  verifyGas = LEAN_VERIFY_GAS, proofGas = LEANSPHINCS_PROOF_GAS }) {
  const frames = [leanProofFrame(publicKey, proofGas)];
  if (deadline != null) frames.push(C.expiryFrame(deadline));
  frames.push(verifyFrame(verifyGas, P.validateData(0)));
  frames.push(...actions);
  return tx(chainId, account, nonce, frames, maxFee, maxPriorityFeePerGas);
}

export function switchToLeanData(newPublicKey) {
  return ACCOUNT_V2.encodeFunctionData('switchToLeanSphincs', [hexlify(leanKey(newPublicKey))]);
}

/** Unsigned rotation of a leanSPHINCS account: the current key's claim and the new key's (proof of possession), both
 *  over the same signature hash, then switchToLeanSphincs(newPublicKey). */
export function leanRotationTx({ chainId, account, nonce, publicKey, newPublicKey, maxFee = 0n, maxPriorityFeePerGas = 0n, deadline = null,
  verifyGas = LEAN_VERIFY_GAS, proofGas = LEANSPHINCS_PROOF_GAS }) {
  if (hexlify(getBytes(publicKey)) === hexlify(getBytes(newPublicKey))) throw new Error('the new leanSPHINCS key is the current one');
  const frames = [leanProofFrame(publicKey, proofGas), leanProofFrame(newPublicKey, proofGas)];
  if (deadline != null) frames.push(C.expiryFrame(deadline));
  frames.push(verifyFrame(verifyGas, P.validateData(0)));
  frames.push(C.frame(C.MODE.SENDER, 0, getAddress(account), LEAN_ROTATE_GAS, LEAN_ROTATE_STATE_GAS, 0n, switchToLeanData(newPublicKey)));
  return tx(chainId, account, nonce, frames, maxFee, maxPriorityFeePerGas);
}

/** Sign the 40-byte signature hash with a leanSPHINCS:160-v1 key (leansphincs160.js keygen) into proof frame `index`.
 *  The caller counts the key's signing requests (130,687 per standard key, repeats included). */
export function signLeanClaim(t, key, index = 0) {
  const f = t.frames[index];
  const pk = getBytes(key.publicKey);
  const want = hexlify(concat([Uint8Array.from([40, 40]), pk, new Uint8Array(40)]));
  const d = getBytes(f.data);
  if (f.mode !== C.MODE.PROOF || lower(f.target) !== lower(C.LEANSPHINCS_VERIFIER) || hexlify(d.subarray(0, C.claimLength(d))) !== want) {
    throw new Error('this proof frame does not claim this leanSPHINCS key over the signature hash');
  }
  const h40 = getBytes(C.sigHash40(t));
  const sig = L160.signClaimMessage(key, h40);
  if (!L160.verify(pk, h40, sig)) throw new Error('self-verification failed: an inconsistent key object');
  return C.withProof(t, index, hexlify(sig));
}

function keyOfEither(publicKey) {
  const pk = getBytes(publicKey);
  return pk.length === LEAN_KEY_LENGTH ? leanKey(pk) : lmsKey(pk);
}

/** Constructor arguments of QRACProofAccountV2 (append to PROOF_ACCOUNT_V2_CREATION). */
export function accountCreationArgs(verifier, frameOps, publicKey, claimBytes = DEFAULT_LMS_CLAIM_BYTES) {
  return abi.encode(['address', 'address', 'bytes', 'uint8'], [getAddress(verifier), getAddress(frameOps),
    hexlify(keyOfEither(publicKey)), checkClaimBytes(claimBytes)]);
}

/** The data of a transaction that deploys a QRACProofAccountV2. */
export function accountCreationData(verifier, frameOps, publicKey, claimBytes = DEFAULT_LMS_CLAIM_BYTES) {
  return concat([PROOF_ACCOUNT_V2_CREATION, accountCreationArgs(verifier, frameOps, publicKey, claimBytes)]);
}

/** Data of a migration's last frame: initialize(bytes newPublicKey, uint8 lmsClaimBytes). */
export function initializeData(publicKey, claimBytes = DEFAULT_LMS_CLAIM_BYTES) {
  return ACCOUNT_V2.encodeFunctionData('initialize', [hexlify(keyOfEither(publicKey)), checkClaimBytes(claimBytes)]);
}

const secpFrame = (eoa) => C.proofFrame(C.SECP256K1_VERIFIER, zeroPadValue(getAddress(eoa), 32), new Uint8Array(SECP256K1_PROOF_LENGTH), SECP256K1_PROOF_GAS);

function migrationTail(wallet, initGas, initStateGas, data) {
  return [
    C.frame(C.MODE.VERIFY, C.SCOPE.EXECUTION_AND_PAYMENT, null, DEFAULT_VERIFY_GAS, 0n, 0n, '0x'),
    C.frame(C.MODE.SENDER, C.FLAG_ATOMIC_BATCH, null, SET_DELEGATE_GAS, SET_DELEGATE_STATE_GAS, 0n, C.setDelegateData(wallet)),
    C.frame(C.MODE.SENDER, 0, null, initGas, initStateGas, 0n, data),
  ];
}

/** Unsigned migration of `eoa` to `wallet` with a new LMS tree: sign proof 0 with signSecp256k1 and proof 1 with
 *  signLmsClaim(tx, tree, POSSESSION_KEY, 1). */
export function lmsMigrationTx({ chainId, eoa, nonce, wallet, publicKey, verifier, claimGasLimit, maxFee = 0n, maxPriorityFeePerGas = 0n,
  claimBytes = DEFAULT_LMS_CLAIM_BYTES }) {
  const frames = [secpFrame(eoa), lmsProofFrame(verifier, publicKey, POSSESSION_KEY, claimBytes, claimGasLimit),
    ...migrationTail(wallet, INITIALIZE_GAS, INITIALIZE_STATE_GAS, initializeData(publicKey, claimBytes))];
  return tx(chainId, eoa, nonce, frames, maxFee, maxPriorityFeePerGas);
}

/** Unsigned migration of `eoa` to `wallet` with a 40-byte leanSPHINCS key (claimBytes is kept for a later LMS
 *  rotation): sign proof 0 with signSecp256k1 and proof 1 with signLeanClaim(tx, key, 1). */
export function leanMigrationTx({ chainId, eoa, nonce, wallet, publicKey, maxFee = 0n, maxPriorityFeePerGas = 0n,
  claimBytes = DEFAULT_LMS_CLAIM_BYTES, proofGas = LEANSPHINCS_PROOF_GAS }) {
  const frames = [secpFrame(eoa), leanProofFrame(publicKey, proofGas),
    ...migrationTail(wallet, LEAN_INITIALIZE_GAS, LEAN_INITIALIZE_STATE_GAS, initializeData(publicKey, claimBytes))];
  return tx(chainId, eoa, nonce, frames, maxFee, maxPriorityFeePerGas);
}

/**
 * The EOA's ECDSA signature of the 32-byte signature hash into its SECP256K1_VERIFIER proof frame. `signDigest(hash)`
 * signs a raw 32-byte hash: an ethers SigningKey (its sign method) or a function (test networks: wallets do not sign
 * raw hashes).
 */
export async function signSecp256k1(t, signDigest, index = 0) {
  const f = t.frames[index];
  const d = getBytes(f.data);
  if (f.mode !== C.MODE.PROOF || lower(f.target) !== lower(C.SECP256K1_VERIFIER) || d[0] !== 32 || d[1] !== 32 || d.subarray(34, 66).some((x) => x)) {
    throw new Error('not a secp256k1 proof frame over the signature hash');
  }
  const h = C.sigHash(t);
  const proof = getBytes(secp256k1Proof(Signature.from(typeof signDigest === 'function' ? await signDigest(h) : await signDigest.sign(h))));
  const signer = recoverAddress(h, { r: hexlify(proof.subarray(1, 33)), s: hexlify(proof.subarray(33, 65)), yParity: proof[0] });
  if (proof[0] > 1 || lower(zeroPadValue(signer, 32)) !== lower(hexlify(d.subarray(2, 34)))) throw new Error('the ECDSA key is not the one this frame claims');
  return C.withProof(t, index, hexlify(proof));
}

// ---- the network profile for hegota.js --------------------------------------------------------------------------------

export const TX_HASH_MODES = Object.freeze(['witness', 'sighash', 'raw']);

/**
 * The frame-claim profile of hegota.js's flows (see "network profiles" there): this file's builders and signers,
 * frametx-claim.js and the V2 contracts. `txHash` is the identifying hash it computes and records: 'witness' (EIPs
 * master d2bd6d42), 'sighash' (EIPs PR 12974) or 'raw' (keccak256 of the raw bytes, what reth's hegota-devnet-1 image of
 * 18 Dec 2026 returns). Receipts are read under all three, and under the hash eth_sendRawTransaction returns.
 */
export function frameClaimProfile({ txHash = 'witness' } = {}) {
  if (!TX_HASH_MODES.includes(txHash)) throw new Error("txHash is 'witness', 'sighash' or 'raw'");
  const codec = Object.freeze({ ...C, txHash: (t) => C.txHash(t, txHash), SEND_GAS: P.SEND_GAS, NEW_ACCOUNT_STATE_GAS: P.NEW_ACCOUNT_STATE_GAS });
  const order = [txHash, ...TX_HASH_MODES.filter((m) => m !== txHash)];
  const probe = getBytes(concat([keccak256(toUtf8Bytes('QRAC leanSPHINCS key check (local only, never sent)')), new Uint8Array(8)]));
  return Object.freeze({
    name: PROFILE.FRAME_CLAIM,
    txHashMode: txHash,
    codec,
    txHashes: (signed) => order.map((m) => C.txHash(signed, m)),
    account: ACCOUNT_V2,
    frameOpsRuntimeKeccak: FRAME_OPS_V2_RUNTIME_KECCAK,
    claimVerifierRuntimeKeccak: CLAIM_VERIFIER_V2_RUNTIME_KECCAK,
    signSecp256k1: (t, signDigest, index) => signSecp256k1(t, signDigest, index),
    lms: Object.freeze({
      claimBytes: async (call, address) => Number(await call(address, 'lmsClaimBytes')),
      defaultClaimBytes: DEFAULT_LMS_CLAIM_BYTES,
      sendTx: (o) => lmsSendTx(o),
      fit: (build, key, q, m) => fitClaimGas(build, key, q, m),
      sign: (t, tree, leaf, index) => signLmsClaim(t, tree, leaf, index),
      migrationTx: (o) => lmsMigrationTx(o),
    }),
    lean: Object.freeze({
      set: '160',
      keyLength: LEAN_KEY_LENGTH,
      limit: L160.PROFILES.standard.limit,
      standardB: L160.PROFILES.standard.b,
      deriveSeed: L160.deriveSeed,
      keygen: (seed) => L160.keygen(seed, L160.PROFILES.standard.b),
      stored: (publicKey) => hexlify(getBytes(publicKey)), // the account keeps the 40-byte key itself
      sendTx: (o) => leanSendTx(o),
      rotationTx: (o) => leanRotationTx(o),
      migrationTx: (o) => leanMigrationTx(o),
      sign: (t, key, index) => signLeanClaim(t, key, index),
      // one signing request of the key that no journal counts (a deployment has none): LEAN_ROTATION_RESERVE covers it
      selfCheck: (key) => L160.verify(getBytes(key.publicKey), probe, L160.signClaimMessage(key, probe)),
      creationData: (verifier, frameOps, publicKey, claimBytes) => accountCreationData(verifier, frameOps, publicKey, claimBytes),
    }),
  });
}

/** hegota-devnet-1 as EIPs master states it (witness hash); frameClaimProfile({ txHash }) for a network that differs. */
export const FRAME_CLAIM_PROFILE = frameClaimProfile();
