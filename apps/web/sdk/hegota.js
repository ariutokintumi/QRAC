// The frame-proof profile (hegota-devnet-0): EIP-8141 frame transactions with PROOF frames, no EIP-8250. The LMS
// signature travels in a PROOF frame checked by QRACLMSClaimVerifier; the account's VERIFY frame calls validate(q),
// which finds that claim over the transaction's signature hash (contracts/hegota/). A port of tools/hegota.py `send`
// and `migrate`, with the same key-safety rules:
//
//  - The account accepts four one-time keys per account nonce (the window), and key 1023 never: it proves possession
//    of a new tree. Every key this journal ever reserved stays used, signed or not.
//  - Everything that could make the transaction fail is checked before a key is reserved; the reservation reaches
//    storage before the signature exists; the signed bytes are saved before they are sent.
//  - Signed bytes that may still be included are re-sent as they are, never signed again. A replacement uses the next
//    key of the window and beats the live version's fees by 10% (newKey). The last key of a window is signed without
//    expiry, so it can always be re-sent (lastKey).
//  - A transaction over MAX_VERIFY_GAS in its validation prefix is refused by public mempool nodes (geth
//    hegota-devnet-0 refuses it at eth_sendRawTransaction). An LMS claim costs about 182,000 to 212,000 gas, so every
//    LMS transaction is over: without `overLimit` (an RPC that includes such transactions directly) nothing is
//    reserved or signed.
//  - A journal that did not migrate or first use the account locks it: another device may hold signed keys of the
//    current window. There is no restore from the chain on this profile; adopt() lifts the lock only on the user's word
//    that no other device or tool has signed for this account.
//
// Moving an existing EOA to a QRACDelegateWallet (EIP-7851, EIP-8141 example 1c): migrateEoa(). One transaction,
// signed once by the EOA's ECDSA key, turns ECDSA off for good, keeps the address and installs this seed's LMS tree.
// The account record stays locked ('migrating') until this journal's own migration is verified on chain. The wallet
// address is trusted as given: pass only a QRACDelegateWallet you deployed or one a network record lists. Its opcode
// helper and claim verifier must be the compiled ones (code hashes below), and an LMS send through the same helper
// must have been included first (or the caller says so: helperProven), because a wrong opcode number in the helper
// would leave an account that can never approve again, with ECDSA already off.
//
// Network profiles: every flow takes `profile`, what differs between networks (see "network profiles" below). The
// default, FRAME_PROOF_PROFILE, is hegota-devnet-0 as above. hegota1.js FRAME_CLAIM_PROFILE runs the same flows on
// the text planned for hegota-devnet-1: claims with lengths, the V2 contracts (an LMS claim of 32 or 40 bytes, fixed
// per account), leanSPHINCS:160-v1 keys. The safety rules above hold on both. Receipts are read by every hash a node
// may give these bytes (the profile's, and the one eth_sendRawTransaction returns), since the identifying hash of a
// frame transaction is still moving in the EIP and its clients.

import { AbiCoder, Interface, Signature, concat, formatEther, getAddress, getBytes, getCreateAddress, hexlify, isHexString,
  keccak256, recoverAddress, toBeHex, zeroPadValue } from './eth.js';
import * as P from './frametx-proof.js';
import * as lms from './lms.js';
import * as LS from './leansphincs.js';
import { mnemonicToSeed } from './bip39.js';
import { treeSecrets, LMS_TYPE, OTS_TYPE, CAPACITY } from './keys.js';
import { accountId } from './journal.js';
import { PROFILE } from './networks.js';
import { asRpc, explain, verdict } from './rpc.js';
import { PROOF_ACCOUNT_CREATION } from './hegota-bytecode.js';

export const PRIORITY_FEE = 2_000_000_000n;
export const EXPIRY_SECONDS = 600n;
export const POSSESSION_KEY = 1023;
export const TX_GAS_CAP = 16_777_216n; // EIP-7825: the most gas one transaction may ask for
export const WARN_RELATIVE_NONCE = 240; // of 255: time to rotate (not in this SDK yet)
export const SCHEME = { NONE: 0, LMS: 1, LEANSPHINCS: 2, LOCKED: 255 };

// The migration transaction (tools/qrac/frametx_proof.py migration_tx; values measured or explained there)
export const SECP256K1_PROOF_LENGTH = 65;
export const SECP256K1_PROOF_GAS = 6_100n;
export const DEFAULT_VERIFY_GAS = 10_000n;
export const SET_DELEGATE_GAS = 15_000n;
export const SET_DELEGATE_STATE_GAS = 2n * 23n * 1_530n;
export const NEW_SLOT_STATE_GAS = 64n * 1_530n;
export const INITIALIZE_GAS = 200_000n;
export const INITIALIZE_STATE_GAS = 6n * NEW_SLOT_STATE_GAS;
// keccak256 of QRACFrameOps' runtime (contracts/hegota/QRACFrameOps.yul with EIP-8141 4ac9c0fd and EIP-7851 7620737a
// opcodes); tools/tests/test_sdk.py checks it against the compiler. A wallet whose helper differs is refused.
export const FRAME_OPS_RUNTIME_KECCAK = '0xe5f00c098e702bcfc5389f9f2a0d7b9316b5feec8d53190f9ddf75b2526ad75d';
// keccak256 of QRACLMSClaimVerifier's runtime (no immutables: the deployed code is exactly the compiled one)
export const CLAIM_VERIFIER_RUNTIME_KECCAK = '0x57c19c6517f40b0740c7ea66d8e571cae79a7b80c6f4a51a80f1afe7293a3258';
// chains with real funds: never
export const PUBLIC_CHAINS = [1, 10, 56, 100, 137, 250, 324, 1101, 5000, 8453, 34443, 42161, 42170, 43114, 59144, 81457,
  534352, 7777777];

const SECP256K1N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const ZERO32 = '0x' + '00'.repeat(32);
const lower = (s) => String(s || '').toLowerCase();
const q = (n) => '0x' + BigInt(n).toString(16);

export const ACCOUNT = new Interface([
  'function scheme() view returns (uint8)',
  'function epoch() view returns (uint64)',
  'function epochNonceBase() view returns (uint64)',
  'function lmsPublicKey() view returns (bytes)',
  'function leanPublicKey() view returns (bytes32)',
  'function claimKey(uint32 q) view returns (bytes32)',
  'function lmsClaimVerifier() view returns (address)',
  'function frameOps() view returns (address)',
  'function implementation() view returns (address)',
  'function initialize(bytes newLmsPublicKey)',
  'function switchToLeanSphincs(bytes32 newLeanPublicKey)',
]);

// ---- codec additions (byte-identical with tools/qrac/frametx_proof.py; test/hegota-migration-vectors.json) ------------

/** The keys the account accepts at relative nonce `rel` (account nonce minus epochNonceBase). */
export function keyWindow(rel) {
  const from = Number(rel) * P.LEAVES_PER_NONCE;
  return Array.from({ length: P.LEAVES_PER_NONCE }, (_, i) => from + i).filter((k) => k < CAPACITY);
}

/** Data of the migration's last frame: initialize(bytes newLmsPublicKey). */
export function initializeData(publicKey) {
  const pk = getBytes(publicKey);
  if (pk.length !== P.PUBLIC_KEY_LENGTH || hexlify(pk.subarray(0, 8)) !== '0x0000000600000003') throw new Error('an LMS H10/W4 public key (56 bytes)');
  return ACCOUNT.encodeFunctionData('initialize', [hexlify(pk)]);
}

/**
 * The unsigned migration of `eoa` to `wallet` with a new LMS tree (EIP-8141 example 1c):
 *   0 PROOF  SECP256K1_VERIFIER, the EOA's signature over the signature hash
 *   1 PROOF  the claim verifier, the new tree's POSSESSION_KEY over the same hash
 *   2 VERIFY the EOA's default code: approves execution and payment on frame 0's claim
 *   3 SENDER ATOMIC_BATCH set-delegate to the wallet (0xef0101 || wallet: ECDSA off for good)
 *   4 SENDER initialize(publicKey), already running the wallet; if it fails, frame 3 is undone
 */
export function migrationTx({ chainId, eoa, nonce, wallet, publicKey, verifier, claimGasLimit, maxFee = 0n, maxPriorityFeePerGas = 0n }) {
  const pk = getBytes(publicKey);
  const frames = [
    P.proofFrame(P.SECP256K1_VERIFIER, zeroPadValue(getAddress(eoa), 32), new Uint8Array(SECP256K1_PROOF_LENGTH), SECP256K1_PROOF_GAS),
    P.proofFrame(verifier, P.claimKey(pk, POSSESSION_KEY), new Uint8Array([...pk, ...new Uint8Array(P.SIGNATURE_LENGTH)]), claimGasLimit),
    P.frame(P.MODE.VERIFY, P.SCOPE.EXECUTION_AND_PAYMENT, null, DEFAULT_VERIFY_GAS, 0n, 0n, '0x'),
    P.frame(P.MODE.SENDER, P.FLAG_ATOMIC_BATCH, null, SET_DELEGATE_GAS, SET_DELEGATE_STATE_GAS, 0n, P.setDelegateData(wallet)),
    P.frame(P.MODE.SENDER, 0, null, INITIALIZE_GAS, INITIALIZE_STATE_GAS, 0n, initializeData(pk)),
  ];
  return { chainId: BigInt(chainId), sender: getAddress(eoa), nonce: BigInt(nonce), frames, maxFee: BigInt(maxFee),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [] };
}

/** SECP256K1_VERIFIER proof from an ECDSA signature of the signature hash: v (recovery id 0 or 1) || r || s, low s. */
export function secp256k1Proof(signature) {
  let s = BigInt(signature.s);
  let v = signature.yParity ?? (Number(signature.v) >= 27 ? Number(signature.v) - 27 : Number(signature.v));
  if (s > SECP256K1N / 2n) [s, v] = [SECP256K1N - s, v ^ 1]; // the verifier accepts only the low-s form
  return hexlify(new Uint8Array([v, ...getBytes(zeroPadValue(signature.r, 32)), ...getBytes(toBeHex(s, 32))]));
}

/**
 * Put the EOA's signature in its SECP256K1_VERIFIER proof frame. `signDigest(hash)` signs a raw 32-byte hash: an
 * ethers SigningKey (its sign method) or a function. Browser wallets do not sign raw hashes; this needs the key itself
 * (test networks) or a signer built for EIP-8141.
 */
export async function signSecp256k1(tx, signDigest, index = 0) {
  const f = tx.frames[index];
  if (f.mode !== P.MODE.PROOF || lower(f.target) !== lower(P.SECP256K1_VERIFIER)) throw new Error('not a secp256k1 proof frame');
  const h = P.sigHash(tx);
  const sig = Signature.from(typeof signDigest === 'function' ? await signDigest(h) : await signDigest.sign(h));
  const proof = secp256k1Proof(sig);
  // check the bytes the verifier will see, not the signer's object
  const b = getBytes(proof);
  const signer = recoverAddress(h, { r: hexlify(b.subarray(1, 33)), s: hexlify(b.subarray(33, 65)), yParity: b[0] });
  if (b[0] > 1 || lower(zeroPadValue(signer, 32)) !== lower(f.data.slice(0, 66))) throw new Error('the ECDSA key is not the one this frame claims');
  return P.withProof(tx, index, proof);
}

/**
 * Sign the claim of one-time key `leaf` of `tree` ({ I, seed, T, publicKey }) and put it in PROOF frame `index`. The
 * caller must have reserved the key in its journal first (persisted): this function records nothing.
 */
export function signClaim(tx, tree, leaf, index = 0) {
  const f = tx.frames[index];
  if (f.mode !== P.MODE.PROOF || lower(f.data.slice(0, 66)) !== lower(P.claimKey(tree.publicKey, leaf))) {
    throw new Error('this proof frame does not claim this one-time key');
  }
  const message = getBytes(P.claimMessage(P.sigHash(tx)));
  const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree.I, seed: tree.seed, T: tree.T }, leaf, message);
  if (!lms.verify(getBytes(tree.publicKey), message, sig)) throw new Error('self-verification failed');
  return P.withProof(tx, index, hexlify(new Uint8Array([...getBytes(tree.publicKey), ...sig])));
}

/** Per-frame statuses of a frame-transaction receipt, or null if this client names them otherwise. */
export function frameStatuses(receipt) {
  for (const k of ['frameReceipts', 'frames', 'frameResults', 'frameStatuses']) {
    const v = receipt?.[k];
    if (Array.isArray(v)) return v.map((f) => Number(typeof f === 'object' && f ? f.status : f));
  }
  return null;
}

/** true only when every frame of the receipt reports success; false if one failed; null when the receipt carries no
 *  statuses (missing, or an empty list): an unknown action result is never taken as success (QRAC-20261218-01). */
export function framesOk(statuses) {
  if (!Array.isArray(statuses) || !statuses.length) return null;
  return statuses.every((s) => s === 1) ? true : (statuses.some((s) => s === 0) ? false : null);
}

// ---- network profiles ---------------------------------------------------------------------------------------------------
//
// What differs between networks. Every flow below takes one (`profile`) and runs unchanged on each:
//   name               'frame-proof' or 'frame-claim' (networks.js PROFILE), recorded with each LMS account
//   codec              raw, txHash (the identifying hash this profile computes), sigHash, maxGas, fitsPublicMempool,
//                      frame, expiryFrame, MODE, SCOPE, EXPIRY_VERIFIER, SEND_GAS, NEW_ACCOUNT_STATE_GAS
//   txHashes(signed)   every hash a node may give signed bytes, codec.txHash's first: receipts are read under each
//   account            the account's ABI (an ethers Interface)
//   frameOpsRuntimeKeccak, claimVerifierRuntimeKeccak   the compiled opcode helper and claim verifier
//   signSecp256k1(tx, signDigest, index)               the EOA's signature in a migration
//   lms                claimBytes(call, address): the account's LMS claim size (null where there is one form);
//                      defaultClaimBytes; sendTx(o); fit(build, key, q, claimBytes); sign(tx, tree, leaf, index);
//                      migrationTx(o)
//   lean               set ('144' or '160'); keyLength; limit and standardB of a standard key; deriveSeed; keygen(seed);
//                      stored(publicKey): what the account stores for that key; sendTx(o); rotationTx(o);
//                      migrationTx(o); sign(tx, key, index); selfCheck(key): it signs for its own public key;
//                      creationData(verifier, frameOps, publicKey, claimBytes)

/** hegota-devnet-0: EIP-8141 PROOF frames as of 4ac9c0fd (frametx-proof.js), the V1 contracts, leanSPHINCS of 144 bits. */
export const FRAME_PROOF_PROFILE = Object.freeze({
  name: PROFILE.FRAME_PROOF,
  codec: P,
  txHashes: (signed) => [P.txHash(signed)],
  account: ACCOUNT,
  frameOpsRuntimeKeccak: FRAME_OPS_RUNTIME_KECCAK,
  claimVerifierRuntimeKeccak: CLAIM_VERIFIER_RUNTIME_KECCAK,
  signSecp256k1: (tx, signDigest, index) => signSecp256k1(tx, signDigest, index),
  lms: Object.freeze({
    claimBytes: async () => null,
    defaultClaimBytes: null,
    sendTx: (o) => P.qracProofTx(o),
    fit: (build, key, q) => P.fitClaimGas(build, key, q),
    sign: (tx, tree, leaf, index) => signClaim(tx, tree, leaf, index),
    migrationTx: (o) => migrationTx(o),
  }),
  lean: Object.freeze({
    set: '144',
    keyLength: LS.PK_LEN,
    limit: LS.PROFILES.standard.limit,
    standardB: LS.PROFILES.standard.b,
    deriveSeed: LS.deriveSeed,
    keygen: (seed) => LS.keygen(seed, LS.PROFILES.standard.b),
    stored: (publicKey) => hexlify(LS.claimKey(getBytes(publicKey))),
    sendTx: (o) => leanSendTx(o),
    rotationTx: (o) => leanRotationTx(o),
    migrationTx: (o) => leanMigrationTx(o),
    sign: (tx, key, index) => signLeanClaim(tx, key, index),
    selfCheck(key) {
      const probe = getBytes(keccak256(new TextEncoder().encode('QRAC leanSPHINCS key check (local only, never sent)')));
      return LS.verify(key.publicKey, new Uint8Array([...probe, 0, 0, 0, 0]), LS.signClaimMessage(key, probe));
    },
    creationData: (verifier, frameOps, publicKey, claimBytes, creationCode = PROOF_ACCOUNT_CREATION) => concat([creationCode,
      AbiCoder.defaultAbiCoder().encode(['address', 'address', 'bytes'], [verifier, frameOps, hexlify(LS.claimKey(getBytes(publicKey)))])]),
  }),
});

// ---- shared plumbing ----------------------------------------------------------------------------------------------------

/** Every hash these signed bytes may be known by (a journal entry or a pending record: txHash first, then altHashes). */
const hashesOf = (x) => [...new Set([x?.txHash, ...(Array.isArray(x?.altHashes) ? x.altHashes : [])]
  .filter((h) => typeof h === 'string' && /^0x[0-9a-fA-F]+$/.test(h)).map(lower))]; // a damaged list is skipped, not thrown on

/** The receipt of signed bytes under any of their hashes, or null if none shows. A read that fails throws before
 *  anything is decided (no answer is not "no receipt"). */
async function receiptOf(R, x) {
  for (const h of hashesOf(x)) {
    const r = await R('eth_getTransactionReceipt', [h]);
    if (r) return r;
  }
  return null;
}

const MAX_ALT_HASHES = 4; // journal.js validateJournal: the same limit

/** The hashes of signed bytes other than their identifying one (the profile's other candidates). */
const altHashesOf = (profile, signed, hash) => profile.txHashes(signed).map(lower).filter((h) => h !== lower(hash));

/** An LMS claim size where the profile has two (32 or 40); null where it has one form, whatever was passed. */
function checkedClaimBytes(profile, claimBytes) {
  if (profile.lms.defaultClaimBytes == null) return null;
  if (claimBytes !== 32 && claimBytes !== 40) throw new Error('claimBytes is 32 or 40');
  return claimBytes;
}

function client(rpc, chainId, profile = FRAME_PROOF_PROFILE) {
  const R = asRpc(rpc);
  const A = profile.account;
  const call = async (to, fn, args = [], block = 'latest') => A.decodeFunctionResult(fn,
    await R('eth_call', [{ to, data: A.encodeFunctionData(fn, args) }, block]))[0];
  return {
    R, call,
    async checkChain() {
      if (PUBLIC_CHAINS.includes(Number(chainId))) throw new Error(`chain ${chainId} has real funds: this profile runs on test networks only`);
      const cid = BigInt(await R('eth_chainId'));
      if (cid !== BigInt(chainId)) throw new Error(`the RPC is on chain ${cid}, not ${chainId}`);
    },
    code: (a) => R('eth_getCode', [a, 'latest']),
    balance: async (a) => BigInt(await R('eth_getBalance', [a, 'latest'])),
    // "latest", not "pending": a transaction waiting in one node's pool must not move us to the next window
    nonce: async (a) => BigInt(await R('eth_getTransactionCount', [a, 'latest'])),
    async head() {
      const b = await R('eth_getBlockByNumber', ['latest', false]);
      return { timestamp: BigInt(b.timestamp), baseFee: BigInt(b.baseFeePerGas || 0), hash: b.hash || null };
    },
    /** Bytes of `nonce` from `a` past their deadline at head `h`: is that nonce still unused at that same block? One read
     *  pinned to the head's own block by its hash (EIP-1898, canonical only), so a node behind for the nonce, another
     *  ahead for the head, or one on another fork cannot together call an included send expired. true: unused then, and
     *  the deadline has passed, so these bytes can never be included; false: the nonce was used by then (by these bytes
     *  or others); null: no answer (or a node without that block), nothing is decided. */
    async unusedAt(a, nonce, h) {
      if (!h.hash) return null;
      try {
        return BigInt(await R('eth_getTransactionCount', [a, { blockHash: h.hash, requireCanonical: true }])) <= BigInt(nonce);
      } catch {
        return null;
      }
    },
  };
}

/**
 * Proof that the opcode helper `frameOps` works on this chain, as the node shows it now: a send from this journal whose
 * receipt the node returns with every frame ok, from an account whose helper is `frameOps`. A journal entry alone is
 * not enough: the chain may have been reset since (a dev node that restarted, a devnet relaunched with the same id),
 * and a helper with other opcode numbers would leave a migrated account that can never approve, with ECDSA off.
 */
async function helperProvenOnChain(C, j, chainId, frameOps) {
  if (!j) return false;
  const found = [];
  for (const e of j.log || []) {
    if (e.op === 'send' && !e.imported && String(e.chainId) === String(chainId) && e.status === 'included' && e.txHash) {
      found.push({ x: e, address: j.accounts?.[e.accountId]?.address });
    }
  }
  for (const a of Object.values(j.lean || {})) {
    if (String(a.chainId) !== String(chainId) || !a.address) continue;
    for (const x of [...(a.pending || []), ...(a.history || [])]) {
      if (!x.migration && x.status === 'included' && x.txHash) found.push({ x, address: a.address });
    }
  }
  for (const c of found.slice(-20)) {
    if (!c.address) continue;
    try {
      const r = await receiptOf(C.R, c.x);
      const st = r ? frameStatuses(r) : null;
      if (!st || !st.length || !st.every((v) => v === 1)) continue;
      if (getAddress(await C.call(c.address, 'frameOps')) === getAddress(frameOps)) return true;
    } catch {
      // no answer, or no code at that address now: not proof
    }
  }
  return false;
}

async function seedTree(mnemonic, chainId, accountIndex, epoch, buildTree) {
  const { I, seed } = await treeSecrets(mnemonic, { chainId, account: accountIndex, epoch });
  const T = buildTree ? await buildTree(I, seed) : lms.buildTree(LMS_TYPE, OTS_TYPE, I, seed);
  const publicKey = hexlify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T));
  if (buildTree) { // a tree from elsewhere must be this seed's: a local signature, never sent, has to verify
    const msg = new TextEncoder().encode('QRAC tree check (local only, never sent)');
    let ok = false;
    try { ok = lms.verify(getBytes(publicKey), msg, lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I, seed, T }, 0, msg)); } catch { /* shape */ }
    if (!ok) throw new Error('the key tree from buildTree does not match this seed');
  }
  return { I, seed, T, publicKey };
}

const OVER_LIMIT = `not sent, no key used: the validation prefix is over MAX_VERIFY_GAS (${P.MAX_VERIFY_GAS}), and public `
  + 'mempool nodes refuse it (geth of hegota-devnet-0 and reth of hegota-devnet-1 do at eth_sendRawTransaction). Pass '
  + 'overLimit: true only with an RPC that includes such transactions directly.';

/**
 * Send `raw` and wait for its receipt; a node's refusal is recorded, the key stays used and the bytes can be re-sent.
 * `note(patch)` records progress: by default on the journal log entry `entryId` (LMS); leanSPHINCS passes its own.
 * The receipt is read under `hash`, the other hashes the profile knows for these bytes (`alts`) and the hash the node
 * returns, which is recorded with them when it is new.
 */
async function deliver({ R, journal, entryId, note, raw, hash, alts = [], log, pollMs, sleep }) {
  note ??= (patch) => journal.update((j) => {
    const e = j.log.find((x) => x.id === entryId);
    if (e) Object.assign(e, patch, { updatedAt: new Date().toISOString() });
  });
  const known = { txHash: hash, altHashes: [...alts] };
  let got = null;
  try {
    got = await R('eth_sendRawTransaction', [raw]);
  } catch (e) {
    if (verdict(e) && !/already ?known|already imported/i.test(verdict(e))) {
      await note({ status: 'refused', note: explain(e) });
      throw new Error(`refused by the node: ${explain(e)}. The key stays used; asking again re-sends these same bytes while they can be included (for example through another RPC), or reports them once included; newKey (LMS) or replace (leanSPHINCS) signs a replacement`);
    }
    if (!verdict(e)) {
      log(`send not confirmed (${explain(e)}); asking again re-sends the same bytes, or reports them once included`);
      throw new Error(`the network did not confirm the send (${explain(e)}): ask again for the same transfer, it re-sends the same bytes or reports them once included`);
    }
  }
  // at most MAX_ALT_HASHES others (the journal refuses an entry with more): a node that answers another hash on every
  // re-send cannot grow the list
  if (typeof got === 'string' && /^0x[0-9a-fA-F]{64}$/.test(got) && !hashesOf(known).includes(lower(got)) && known.altHashes.length < MAX_ALT_HASHES) {
    known.altHashes.push(lower(got)); // read under it from now on, here and in every later settle
    await note({ altHashes: [...known.altHashes] });
    log(`the node returned ${got}; the identifying hash is ${hash} (its receipt is read under both)`);
  }
  await note({ status: 'submitted' });
  for (let i = 0; i < 120; i++) {
    const r = await receiptOf(R, known).catch(() => null);
    if (r) {
      const statuses = frameStatuses(r);
      const ok = framesOk(statuses); // null: no statuses to read (missing or empty): the action is not known to have happened
      await note({ status: ok === false ? 'failed' : 'included', block: Number(r.blockNumber), frames: statuses, raw: null,
        note: ok === false ? 'included, but a frame failed: the nonce and the key are consumed, the action did not happen'
          : ok === null ? 'included; frame statuses not found in the receipt: check the action on chain' : '' });
      log(`${hash} included in block ${Number(r.blockNumber)}${ok === false ? ' with a failed frame' : ''}`);
      return { ok, receipt: r, statuses, hash };
    }
    await sleep(pollMs);
  }
  throw new Error('sent, but not included yet: settle() later (asking again re-sends the same bytes while they can be included, or reports them once included)');
}

// ---- an LMS account on this profile ---------------------------------------------------------------------------------------

/**
 * One QRAC account on a frame-proof chain: a QRACProofAccount, or an EOA migrated to a QRACDelegateWallet.
 *
 *   rpc           the chain's JSON-RPC: a URL or a function (rpc.js); node errors must carry e.rpc
 *   chainId       the chain (its id is part of the key derivation)
 *   address       the account
 *   mnemonic      the 24 words; accountIndex the account number of this seed (default 0)
 *   journal       journal.createJournal(...): one per seed and device
 *   buildTree     optional async (I, seed) => T (checked against the seed)
 *   overLimit     sign transactions over MAX_VERIFY_GAS (only with an RPC that includes them directly)
 *   profile       the network's (default FRAME_PROOF_PROFILE); on a V2 account the claim size is the account's own
 */
export function proofAccount({ profile = FRAME_PROOF_PROFILE, rpc, chainId, address, mnemonic, accountIndex = 0, journal, buildTree,
  log = () => {}, overLimit = false, pollMs = 3000 }) {
  if (!rpc || !journal || !mnemonic || !address || chainId == null) throw new Error('rpc, chainId, address, mnemonic and journal are required');
  const C = client(rpc, chainId, profile);
  const X = profile.codec;
  const id = accountId(String(chainId), accountIndex);
  address = getAddress(address);
  const trees = new Map();
  const plans = new WeakSet();
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

  async function getTree(epoch) {
    if (!trees.has(epoch)) trees.set(epoch, await seedTree(mnemonic, chainId, accountIndex, epoch, buildTree));
    return trees.get(epoch);
  }
  const record = async () => (await journal.read()).accounts[id] || null;
  const mine = (j) => j.log.filter((e) => e.accountId === id && !e.imported);
  // every key of this account any journal entry holds, imported ones included: none of them is free
  const usedKeys = (j, epoch) => new Set(j.log.filter((e) => e.accountId === id && Number(e.epoch) === epoch).map((e) => Number(e.leaf)));

  /** The account as the chain shows it; it must be this seed's LMS account. */
  async function chainState() {
    const [scheme, epoch, base, pk, verifier, nonce, balance, claimBytes] = await Promise.all([C.call(address, 'scheme'), C.call(address, 'epoch'),
      C.call(address, 'epochNonceBase'), C.call(address, 'lmsPublicKey'), C.call(address, 'lmsClaimVerifier'), C.nonce(address),
      C.balance(address), profile.lms.claimBytes(C.call, address)]);
    return { scheme: Number(scheme), epoch: Number(epoch), base, publicKey: pk, verifier: getAddress(verifier), nonce, balance, claimBytes };
  }

  /** Register (or check) this account in the journal. A journal that did not migrate or first use it locks it. */
  async function open() {
    await C.checkChain();
    const s = await chainState();
    if (s.scheme !== SCHEME.LMS) throw new Error(`the account's scheme is ${s.scheme}: this SDK signs LMS (1) only`);
    if (s.claimBytes != null && s.claimBytes !== 32 && s.claimBytes !== 40) throw new Error(`the account's LMS claim size is ${s.claimBytes}, not 32 or 40`);
    const rec0 = await record();
    if (rec0?.profile && rec0.profile !== profile.name) throw new Error(`account ${id} of this journal is a ${rec0.profile} account, not ${profile.name}`);
    const t = await getTree(s.epoch);
    if (lower(t.publicKey) !== lower(s.publicKey)) throw new Error(`the account's LMS key (epoch ${s.epoch}) is not this seed's account ${id}`);
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (acct && acct.address && getAddress(acct.address) !== address) throw new Error(`account ${id} of this seed is ${acct.address}: one key tree serves one account`);
      if (acct && !acct.address) acct.address = address;
      if (acct && lower(acct.trees?.[s.epoch]?.publicKey || t.publicKey) !== lower(t.publicKey)) throw new Error('the journal holds another key for this account');
      if (!acct) {
        const fresh = s.nonce === s.base; // no key of this tree used yet; still, another device may hold a signed window
        j.accounts[id] = { id, chainId: String(chainId), accountIndex, address, profile: profile.name, currentEpoch: s.epoch,
          trees: { [s.epoch]: { I: hexlify(t.I), publicKey: t.publicKey, nextLeaf: 0 } }, locked: null, lockKind: null };
        j.accounts[id].locked = `this journal did not migrate or first use this account${fresh ? '' : ' (its nonce moved on)'}: another `
          + 'device may hold signed keys of its current window. adopt() lifts this only if no other device or tool has signed for it.';
        j.accounts[id].lockKind = 'unknown-activity';
      }
      j.accounts[id].trees[s.epoch] ??= { I: hexlify(t.I), publicKey: t.publicKey, nextLeaf: 0 };
      j.accounts[id].currentEpoch = Math.max(j.accounts[id].currentEpoch || 0, s.epoch);
    });
    return record();
  }

  /** The user's word: no other device or tool has signed for this account. Lifts the lock open() set. */
  async function adopt() {
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (!acct?.locked || acct.lockKind !== 'unknown-activity') throw new Error('nothing to adopt');
      [acct.locked, acct.lockKind] = [null, null];
      acct.adopted = new Date().toISOString();
    });
  }

  /**
   * Entries whose nonce passed or whose deadline passed can never be included: their keys stay used, their bytes go.
   * An entry whose nonce passed without a receipt is checked again on later calls: it may be the one that was included.
   */
  async function settle() {
    const j0 = await journal.read();
    // the journal's entries of this account number are filed against this address's nonce only: never another's
    if (j0.accounts[id]?.address && getAddress(j0.accounts[id].address) !== address) throw new Error(`account ${id} of this seed is ${j0.accounts[id].address}`);
    const [nonce, h] = await Promise.all([C.nonce(address), C.head()]);
    const open = mine(j0).filter((e) => e.raw || (e.status === 'nonce-passed' && e.txHash));
    for (const e of open) {
      let r = null;
      if (e.txHash) {
        try { r = await receiptOf(C.R, e); } catch { continue; } // no answer: decide nothing
      }
      let patch = null;
      if (r) {
        const st = frameStatuses(r);
        patch = { status: st && !st.every((x) => x === 1) ? 'failed' : 'included', block: Number(r.blockNumber), frames: st, raw: null };
      } else if (e.raw && BigInt(e.nonce) < nonce) {
        patch = { status: 'nonce-passed', raw: null, note: 'the nonce moved on and no receipt was found yet: checked again later' };
      } else if (e.raw && e.deadline != null && BigInt(e.deadline) < h.timestamp) {
        // a second read, pinned to the head's block, before calling it expired (the nonce read may come from a node behind)
        const unused = await C.unusedAt(address, e.nonce, h);
        if (unused === null) continue; // no answer: decide nothing
        patch = unused ? { status: 'expired', raw: null, note: 'past its deadline: it can never be included now (the key stays used)' }
          : { status: 'nonce-passed', raw: null, note: 'the nonce moved on and no receipt was found yet: checked again later' };
      }
      if (patch) {
        await journal.update((j) => {
          const cur = j.log.find((x) => x.id === e.id);
          if (cur && (cur.raw || cur.status === 'nonce-passed')) Object.assign(cur, patch, { updatedAt: new Date().toISOString() });
        });
      }
    }
  }

  async function state() {
    await C.checkChain();
    await settle();
    const s = await chainState();
    const a = await record();
    const rel = Number(s.nonce - s.base);
    const window = keyWindow(rel).filter((k) => k !== POSSESSION_KEY);
    const used = usedKeys(await journal.read(), s.epoch);
    return { address, ...s, relativeNonce: rel, window, freeInWindow: window.filter((k) => !used.has(k)),
      locked: a?.locked || null, warnRotate: rel >= WARN_RELATIVE_NONCE };
  }

  /**
   * Plan a send: re-send of live signed bytes for this nonce, or a new signature with the next free key of the window.
   * Checks everything (balance, the account's key and verifier, the mempool limit) before any key is touched.
   */
  async function prepare({ to, value = 0n, data = '0x', newKey = false, lastKey = false, expiry = true } = {}) {
    await C.checkChain();
    await settle();
    const a = await record();
    if (!a) throw new Error('open the account first');
    if (a.locked) throw new Error('signing is locked for this account: ' + a.locked);
    const s = await chainState();
    if (s.scheme !== SCHEME.LMS) throw new Error('the account no longer uses LMS');
    if (s.epoch !== a.currentEpoch) throw new Error(`the account is at key epoch ${s.epoch}, the journal at ${a.currentEpoch}: rotations are not in this SDK yet`);
    const t = await getTree(s.epoch);
    const h = await C.head();
    const log0 = mine(await journal.read());
    const live = log0.filter((e) => BigInt(e.nonce) === s.nonce && e.raw && (e.deadline == null || BigInt(e.deadline) > h.timestamp));
    if (live.length && !newKey) {
      const last = live[live.length - 1];
      // the signed bytes go out as they are: only when this call asks for the same transfer (entries from before this
      // check carry no `to`)
      if (to != null && last.to != null && (getAddress(String(to)) !== getAddress(last.to) || BigInt(value) !== BigInt(last.value)
        || lower(data || '0x') !== lower(last.data || '0x'))) {
        throw new Error(`nonce ${s.nonce} already has a signed transaction (${last.summary}), which is re-sent as it is: ask for the `
          + 'same transfer, or sign a replacement with the next one-time key (newKey: true)');
      }
      const plan = Object.freeze({ resend: last.id, nonce: s.nonce, summary: last.summary, at: Date.now() });
      plans.add(plan);
      return plan;
    }
    const used = usedKeys(await journal.read(), s.epoch);
    const free = keyWindow(Number(s.nonce - s.base)).filter((k) => k !== POSSESSION_KEY && !used.has(k));
    if (!free.length) throw new Error(`the keys of nonce ${s.nonce} are all used: re-send a signed one, or wait for it`);
    if (free.length === 1 && !lastKey) {
      throw new Error(`only key ${free[0]} is left for nonce ${s.nonce}: pass lastKey to use it (signed without expiry so the same bytes can be re-sent until included)`);
    }
    const leaf = free[0];
    const outbid = live.reduce((m, e) => (m == null || BigInt(e.maxFee) > BigInt(m.maxFee) ? e : m), null);
    let priority = PRIORITY_FEE;
    let floor = 0n;
    if (outbid) {
      const p = BigInt(outbid.maxPriorityFeePerGas) * 11n / 10n + 1n;
      if (p > priority) priority = p;
      floor = BigInt(outbid.maxFee) * 11n / 10n + 1n;
    }
    const fee = 2n * h.baseFee + priority;
    const useExpiry = expiry && free.length > 1 && (await C.code(X.EXPIRY_VERIFIER)) !== '0x';
    const deadline = useExpiry ? h.timestamp + EXPIRY_SECONDS : null;
    const target = getAddress(String(to));
    value = BigInt(value);
    data = String(data || '0x');
    if (!isHexString(data)) throw new Error('data must be hex (0x…)');
    let gas = X.SEND_GAS;
    if (data !== '0x') {
      const est = BigInt(await C.R('eth_estimateGas', [{ from: address, to: target, value: q(value), data }]).catch((e) => {
        throw new Error(`this call would fail: ${explain(e)}`);
      }));
      if (est + 10_000n > gas) gas = est + 10_000n;
    }
    // value sent to an address that does not exist costs state gas at frame entry; unused state gas is refunded
    const action = X.frame(X.MODE.SENDER, 0, target, gas, value ? X.NEW_ACCOUNT_STATE_GAS : 0n, value, data);
    const build = (limit) => {
      const tx = profile.lms.sendTx({ chainId, account: address, nonce: s.nonce, q: leaf, publicKey: t.publicKey, verifier: s.verifier,
        actions: [action], claimGasLimit: limit, maxPriorityFeePerGas: priority, deadline, claimBytes: s.claimBytes });
      const mf = X.maxGas(tx) * fee;
      return { ...tx, maxFee: mf > floor ? mf : floor };
    };
    const { tx, steps } = profile.lms.fit(build, t, leaf, s.claimBytes);
    if (s.balance < tx.maxFee + value) throw new Error(`the account holds ${formatEther(s.balance)} ETH; this needs ${formatEther(tx.maxFee + value)} (fee budget and value)`);
    if (lower(await C.call(address, 'claimKey', [leaf])) !== lower(P.claimKey(t.publicKey, leaf))) throw new Error('the account\'s LMS key is not this seed\'s');
    if ((await C.code(s.verifier)) === '0x') throw new Error('the claim verifier has no code on this chain');
    if (!overLimit && !X.fitsPublicMempool(tx)) throw new Error(OVER_LIMIT);
    const plan = Object.freeze({ nonce: s.nonce, epoch: s.epoch, leaf, steps, deadline, tx, summary: `send ${formatEther(value)} ETH to ${target}`,
      to: target, value: value.toString(), data, at: Date.now() });
    plans.add(plan);
    return plan;
  }

  /** Reserve the key (persisted), sign, self-verify, save the bytes, send. Or re-send a plan's live bytes. */
  async function signAndSend(plan) {
    if (!plans.has(plan)) throw new Error('sign only a plan made by prepare() of this account');
    if (Date.now() - plan.at > 60_000) throw new Error('this plan is more than a minute old: prepare again');
    const R = C.R;
    if (plan.resend) {
      const e = (await journal.read()).log.find((x) => x.id === plan.resend);
      if (!e?.raw) throw new Error('those bytes can no longer be included: prepare again');
      log(`re-sending the transaction already signed for nonce ${e.nonce} (key ${e.leaf}, no new signature)`);
      return deliver({ R, journal, entryId: e.id, raw: e.raw, hash: e.txHash, alts: e.altHashes || [], log, pollMs, sleep });
    }
    if ((await C.nonce(address)) !== plan.nonce) throw new Error('the account nonce moved: prepare again');
    const entryId = `${id}:${plan.epoch}:${plan.leaf}`;
    await journal.update((j) => { // on storage before the signature exists
      const acct = j.accounts[id];
      if (!acct || !acct.address || getAddress(acct.address) !== address) throw new Error('open the account first');
      if (acct.locked) throw new Error('signing is locked for this account: ' + acct.locked);
      if (j.log.some((e) => e.accountId === id && Number(e.epoch) === plan.epoch && Number(e.leaf) === plan.leaf)) {
        throw new Error(`key ${plan.leaf} is already in the journal: prepare again`);
      }
      const t = acct.trees[plan.epoch];
      t.nextLeaf = Math.max(t.nextLeaf || 0, plan.leaf + 1);
      j.log.push({ id: entryId, accountId: id, chainId: String(chainId), account: address, epoch: plan.epoch, leaf: plan.leaf,
        nonce: plan.nonce.toString(), kind: 1, op: 'send', status: 'reserved', summary: plan.summary, to: plan.to, value: plan.value,
        data: plan.data, createdAt: new Date().toISOString() });
    });
    let signed;
    try {
      signed = profile.lms.sign(plan.tx, await getTree(plan.epoch), plan.leaf, 0);
    } catch (e) {
      await journal.update((j) => { const x = j.log.find((y) => y.id === entryId); if (x?.status === 'reserved') Object.assign(x, { status: 'aborted', note: explain(e) }); });
      throw e;
    }
    const raw = X.raw(signed);
    const hash = X.txHash(signed);
    const alts = altHashesOf(profile, signed, hash);
    await journal.update((j) => {
      const x = j.log.find((y) => y.id === entryId);
      if (x?.status !== 'reserved') throw new Error('the reservation changed meanwhile');
      Object.assign(x, { status: 'signed', raw, txHash: hash, ...(alts.length ? { altHashes: alts } : {}), sigHash: X.sigHash(plan.tx),
        deadline: plan.deadline == null ? null : plan.deadline.toString(), maxFee: plan.tx.maxFee.toString(),
        maxPriorityFeePerGas: plan.tx.maxPriorityFeePerGas.toString(), updatedAt: new Date().toISOString() });
    });
    log(`nonce ${plan.nonce}, one-time key ${plan.leaf}${plan.deadline == null ? ' (no expiry)' : ''}: ${hash}`);
    return deliver({ R, journal, entryId, raw, hash, alts, log, pollMs, sleep });
  }

  async function send(opts) {
    return signAndSend(await prepare(opts));
  }

  return { id, address, getTree, record, open, adopt, state, settle, prepare, signAndSend, send };
}

// ---- moving an existing EOA to QRAC (EIP-7851) ------------------------------------------------------------------------------

/**
 * Migrate the EOA `eoa` (no code yet) to `wallet`, a locked QRACDelegateWallet, with this seed's LMS tree of
 * (chainId, accountIndex, epoch 0). `signDigest` signs a raw hash with the EOA's key (see signSecp256k1). Signed bytes are
 * re-sent while they can be included; key 1023 of the tree is reserved before it signs. The account record is locked
 * ('migrating') until this journal's own migration is verified on chain; afterwards proofAccount({ address: eoa, ... })
 * sends with LMS from the same journal. helperProven: the caller vouches that an LMS send through this wallet's opcode
 * helper was included on this chain (otherwise this journal must hold one). On a profile with two claim sizes (V2),
 * `claimBytes` (32 or 40, default 40) is the account's for good; a migration signed earlier keeps its own.
 */
export async function migrateEoa({ profile = FRAME_PROOF_PROFILE, rpc, chainId, eoa, signDigest, wallet, mnemonic, accountIndex = 0, journal,
  buildTree, log = () => {}, overLimit = false, helperProven = false, pollMs = 3000, claimBytes = profile.lms.defaultClaimBytes,
  frameOpsRuntimeKeccak = profile.frameOpsRuntimeKeccak, claimVerifierRuntimeKeccak = profile.claimVerifierRuntimeKeccak }) {
  if (!rpc || !journal || !mnemonic || !eoa || !wallet || !signDigest || chainId == null) throw new Error('rpc, chainId, eoa, signDigest, wallet, mnemonic and journal are required');
  claimBytes = checkedClaimBytes(profile, claimBytes);
  const C = client(rpc, chainId, profile);
  const X = profile.codec;
  await C.checkChain();
  eoa = getAddress(eoa);
  wallet = getAddress(wallet);
  const id = accountId(String(chainId), accountIndex);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  const t = await seedTree(mnemonic, chainId, accountIndex, 0, buildTree);
  const entryId = `${id}:0:${POSSESSION_KEY}`;
  const indicator = lower('0xef0101' + wallet.slice(2));
  const MIGRATING = 'migrating: this account is not this journal\'s LMS account until its own migration is verified on chain';
  const UNKNOWN = 'this account was migrated by another device or tool, which may hold signed keys of its current window. '
    + 'proofAccount(...).adopt() lifts this only if no other device or tool has signed for it.';

  /** Read the result on chain; unlock only for this journal's own migration (nonceUsed), with the expected base (and,
   *  with two claim sizes, the size `expectBytes` it was signed with). */
  async function verify(nonceUsed, expectBytes = claimBytes) {
    const code = lower(await C.code(eoa));
    if (code !== indicator) return { ok: false, ecdsaOff: false, why: 'the account does not delegate to the wallet' };
    const [scheme, pk, base, cb] = await Promise.all([C.call(eoa, 'scheme'), C.call(eoa, 'lmsPublicKey'), C.call(eoa, 'epochNonceBase'),
      profile.lms.claimBytes(C.call, eoa)]);
    const out = { ecdsaOff: true, scheme: Number(scheme), keyMatches: lower(pk) === lower(t.publicKey), nonceBase: base, ...(cb != null ? { claimBytes: cb } : {}) };
    out.ok = out.scheme === SCHEME.LMS && out.keyMatches && nonceUsed != null && base === BigInt(nonceUsed) + 1n
      && (cb == null || cb === expectBytes);
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (!acct) return;
      const own = j.log.some((e) => e.id === entryId && !e.imported && e.txHash);
      if (out.ok && own && acct.lockKind === 'migrating') {
        Object.assign(acct, { address: eoa, currentEpoch: 0, migrated: true, locked: null, lockKind: null });
      } else if (!out.ok && nonceUsed == null && out.keyMatches && acct.lockKind === 'migrating') {
        [acct.locked, acct.lockKind] = [UNKNOWN, 'unknown-activity']; // migrated elsewhere with this seed
      }
    });
    if (!out.ok && nonceUsed != null) out.why = 'the result on chain is not this migration\'s (scheme, key, claim size or first nonce): do not send; check the opcode helper';
    return out;
  }

  // the journal: one account per tree, and this tree's possession key only for this EOA; locked until verified
  await journal.update((j) => {
    const acct = j.accounts[id];
    if (acct && acct.address && getAddress(acct.address) !== eoa) throw new Error(`account ${id} of this seed is ${acct.address}: use another account number`);
    if (acct && lower(acct.trees?.[0]?.publicKey) !== lower(t.publicKey)) throw new Error('the journal holds another key for this account number');
    if (acct?.profile && acct.profile !== profile.name) throw new Error(`account ${id} of this journal is a ${acct.profile} account, not ${profile.name}`);
    j.accounts[id] ??= { id, chainId: String(chainId), accountIndex, address: eoa, profile: profile.name, currentEpoch: 0,
      trees: { 0: { I: hexlify(t.I), publicKey: t.publicKey, nextLeaf: 0 } }, locked: MIGRATING, lockKind: 'migrating' };
    j.accounts[id].address ??= eoa;
  });

  const code = lower(await C.code(eoa));
  const prior = (await journal.read()).log.find((e) => e.id === entryId);
  const priorBytes = prior?.claimBytes ?? claimBytes; // signed bytes keep the size they were signed with
  if (code === indicator) return { already: true, ...(await verify(prior?.txHash && !prior.imported ? prior.nonce : null, priorBytes)) };
  if (code !== '0x' && code !== '0x0') throw new Error(`${eoa} has code: only an account without code can migrate this way`);
  if (prior?.raw) {
    if ((await C.nonce(eoa)) > BigInt(prior.nonce)) { // the EOA used that nonce for something else: those bytes are dead
      await journal.update((j) => { const x = j.log.find((y) => y.id === entryId); if (x?.raw) Object.assign(x, { status: 'dead', raw: null, note: 'the EOA used this nonce for another transaction' }); });
      throw new Error(`the signed migration can no longer be included (the EOA's nonce moved on), and key ${POSSESSION_KEY} of this tree is spent: use another account number`);
    }
    log(`re-sending the migration already signed (no new signature${priorBytes !== claimBytes ? `, LMS claims of ${priorBytes} bytes as signed` : ''})`);
    const r = await deliver({ R: C.R, journal, entryId, raw: prior.raw, hash: prior.txHash, alts: prior.altHashes || [], log, pollMs, sleep });
    return { ...r, ...(await verify(prior.nonce, priorBytes)) };
  }
  if (prior) throw new Error(`key ${POSSESSION_KEY} of this tree is spent (${prior.status}) and nothing live is left: use another account number`);

  // the wallet: locked implementation, the compiled opcode helper and claim verifier, and a helper proven on this chain
  if ((await C.code(wallet)) === '0x') throw new Error(`no contract at ${wallet}`);
  const [scheme, verifier, frameOps, implementation] = await Promise.all([C.call(wallet, 'scheme'), C.call(wallet, 'lmsClaimVerifier'),
    C.call(wallet, 'frameOps'), C.call(wallet, 'implementation')]);
  if (Number(scheme) !== SCHEME.LOCKED || getAddress(implementation) !== wallet) throw new Error(`${wallet} is not a locked QRACDelegateWallet`);
  if (keccak256(await C.code(frameOps)) !== frameOpsRuntimeKeccak) throw new Error('the wallet\'s opcode helper is not the one this SDK knows: refusing to turn ECDSA off with it');
  if (keccak256(await C.code(verifier)) !== claimVerifierRuntimeKeccak) throw new Error('the wallet\'s claim verifier is not the one this SDK knows');
  const proven = helperProven || await helperProvenOnChain(C, await journal.read(), chainId, frameOps);
  if (!proven) {
    throw new Error('not sent, no key used: first include one send from an account using the same opcode helper on this chain, as it '
      + 'is now (it proves the helper\'s opcode numbers), or pass helperProven: true if you proved it elsewhere. Migrating turns ECDSA off for good.');
  }

  const [nonce, h, balance] = await Promise.all([C.nonce(eoa), C.head(), C.balance(eoa)]);
  const fee = 2n * h.baseFee + PRIORITY_FEE;
  const build = (limit) => {
    const tx = profile.lms.migrationTx({ chainId, eoa, nonce, wallet, publicKey: t.publicKey, verifier: getAddress(verifier), claimGasLimit: limit,
      maxPriorityFeePerGas: PRIORITY_FEE, claimBytes });
    return { ...tx, maxFee: X.maxGas(tx) * fee };
  };
  const { tx } = profile.lms.fit(build, t, POSSESSION_KEY, claimBytes);
  if (balance < tx.maxFee) throw new Error(`not sent, no key used: ${eoa} holds ${formatEther(balance)} ETH, the migration needs ${formatEther(tx.maxFee)}`);
  if (!overLimit && !X.fitsPublicMempool(tx)) throw new Error(OVER_LIMIT);
  // ECDSA first: it is not one-time, so a wrong key or a failed signer costs no LMS key
  const withEcdsa = await profile.signSecp256k1(tx, signDigest, 0);

  await journal.update((j) => { // on storage before the LMS signature exists
    if (j.log.some((e) => e.id === entryId)) throw new Error(`key ${POSSESSION_KEY} of this tree is already in the journal: run again`);
    j.log.push({ id: entryId, accountId: id, chainId: String(chainId), account: eoa, epoch: 0, leaf: POSSESSION_KEY, nonce: nonce.toString(),
      kind: 1, op: 'migration', status: 'reserved', summary: `migrate ${eoa} to ${wallet} (EIP-7851, ECDSA off)`,
      ...(claimBytes != null ? { claimBytes } : {}), createdAt: new Date().toISOString() });
  });
  let signed;
  try {
    signed = profile.lms.sign(withEcdsa, t, POSSESSION_KEY, 1);
  } catch (e) {
    await journal.update((j) => { const x = j.log.find((y) => y.id === entryId); if (x?.status === 'reserved') Object.assign(x, { status: 'aborted', note: explain(e) }); });
    throw e;
  }
  const raw = X.raw(signed);
  const hash = X.txHash(signed);
  const alts = altHashesOf(profile, signed, hash);
  await journal.update((j) => {
    const x = j.log.find((y) => y.id === entryId);
    if (x?.status !== 'reserved') throw new Error('the reservation changed meanwhile');
    Object.assign(x, { status: 'signed', raw, txHash: hash, ...(alts.length ? { altHashes: alts } : {}), sigHash: X.sigHash(tx), deadline: null,
      maxFee: tx.maxFee.toString(), maxPriorityFeePerGas: tx.maxPriorityFeePerGas.toString(), updatedAt: new Date().toISOString() });
  });
  log(`migration of ${eoa} at nonce ${nonce}: ${hash}`);
  const r = await deliver({ R: C.R, journal, entryId, raw, hash, alts, log, pollMs, sleep });
  return { ...r, ...(await verify(nonce)) };
}

// ---- leanSPHINCS keys: sends and migrations that fit the public mempool -----------------------------------------------------
//
// The protocol checks a leanSPHINCS claim (EIP-8141 LEANSPHINCS_VERIFIER, 21,200 gas), so these transactions fit
// MAX_VERIFY_GAS where an LMS claim does not (tools/qrac/frametx_proof.py lean_send_tx, lean_migration_tx):
//   send       PROOF leanSPHINCS (keccak256(pk), pk || signature)  [expiry]  VERIFY validate(0)  SENDER...
//   migration  PROOF secp256k1  PROOF leanSPHINCS  VERIFY default  SENDER set-delegate (atomic)  SENDER initialize(32 bytes)
//   rotation   PROOF leanSPHINCS (current key)  PROOF leanSPHINCS (next key)  [expiry]  VERIFY validate(0)
//              SENDER switchToLeanSphincs(keccak256(next pk)) to the account itself
// leanSPHINCS is stateless: no one-time key to reserve, and signing the same message again reveals nothing; a key of
// the standard profile may sign 340,000 distinct messages, which the journal counts when there is one (journal.lean).
//
// Key epochs: key e of (chain, account number) is leanKeyFromMnemonic(words, chainId, accountIndex, e). Accounts start
// with key 0; a rotation installs the next one, signed by both keys in one transaction (the new key proves possession,
// as switchToLeanSphincs requires). The chain stores only keccak256 of the key, not its epoch: the journal records it,
// and without a record the first LEAN_EPOCH_SEARCH epochs are tried, one key build each. A rotation replaces a key
// that nears its signature limit, or one whose key object may have leaked; the new key comes from the same 24 words,
// so it does not help if the words leaked (move the funds to an account of new words instead).

export const LEANSPHINCS_PROOF_GAS = 21_300n; // the verifier (21,200) plus a warm access, as the spec's secp256k1 example
export const LEAN_VERIFY_GAS = 40_000n;
export const LEAN_INITIALIZE_GAS = 120_000n;
export const LEAN_INITIALIZE_STATE_GAS = 3n * NEW_SLOT_STATE_GAS;
export const LEAN_SIGNATURE_LIMIT = LS.PROFILES.standard.limit;
export const LEAN_ROTATE_GAS = 60_000n; // switchToLeanSphincs: one claim test and one slot that is already set
export const LEAN_EPOCH_SEARCH = 8; // key epochs a device without a record tries; rotate() stops at the last one
export const LEAN_ROTATION_RESERVE = 16; // the last signatures of a key, kept for rotations away from it

/** The leanSPHINCS key of (chain, account number, epoch) from the 24 words: standard profile, about 1.6 s to build
 *  (leanSPHINCS:160-v1 on FRAME_CLAIM_PROFILE, about 3 to 5 s). */
export async function leanKeyFromMnemonic(mnemonic, chainId, accountIndex = 0, epoch = 0, profile = FRAME_PROOF_PROFILE) {
  const seed = await profile.lean.deriveSeed(await mnemonicToSeed(mnemonic), chainId, accountIndex, epoch);
  try {
    return profile.lean.keygen(seed);
  } finally {
    seed.fill(0); // keygen keeps its own copy
  }
}

/** An unsigned send from an account whose scheme is leanSPHINCS; the proof frame carries a zero placeholder. */
export function leanSendTx({ chainId, account, nonce, publicKey, actions, maxFee = 0n, maxPriorityFeePerGas = 0n, deadline = null,
  verifyGas = LEAN_VERIFY_GAS }) {
  const pk = getBytes(publicKey);
  const frames = [P.proofFrame(P.LEANSPHINCS_VERIFIER, LS.claimKey(pk), new Uint8Array([...pk, ...new Uint8Array(LS.SIG)]), LEANSPHINCS_PROOF_GAS)];
  if (deadline != null) frames.push(P.expiryFrame(deadline));
  frames.push(P.frame(P.MODE.VERIFY, P.SCOPE.EXECUTION_AND_PAYMENT, null, verifyGas, 0n, 0n, P.validateData(0)));
  frames.push(...actions);
  return { chainId: BigInt(chainId), sender: getAddress(account), nonce: BigInt(nonce), frames, maxFee: BigInt(maxFee),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [] };
}

/** The unsigned migration of `eoa` to `wallet` with a leanSPHINCS key (initialize takes its 32-byte claim key). */
export function leanMigrationTx({ chainId, eoa, nonce, wallet, publicKey, maxFee = 0n, maxPriorityFeePerGas = 0n }) {
  const pk = getBytes(publicKey);
  const claim = LS.claimKey(pk);
  const frames = [
    P.proofFrame(P.SECP256K1_VERIFIER, zeroPadValue(getAddress(eoa), 32), new Uint8Array(SECP256K1_PROOF_LENGTH), SECP256K1_PROOF_GAS),
    P.proofFrame(P.LEANSPHINCS_VERIFIER, claim, new Uint8Array([...pk, ...new Uint8Array(LS.SIG)]), LEANSPHINCS_PROOF_GAS),
    P.frame(P.MODE.VERIFY, P.SCOPE.EXECUTION_AND_PAYMENT, null, DEFAULT_VERIFY_GAS, 0n, 0n, '0x'),
    P.frame(P.MODE.SENDER, P.FLAG_ATOMIC_BATCH, null, SET_DELEGATE_GAS, SET_DELEGATE_STATE_GAS, 0n, P.setDelegateData(wallet)),
    P.frame(P.MODE.SENDER, 0, null, LEAN_INITIALIZE_GAS, LEAN_INITIALIZE_STATE_GAS, 0n, ACCOUNT.encodeFunctionData('initialize', [hexlify(claim)])),
  ];
  return { chainId: BigInt(chainId), sender: getAddress(eoa), nonce: BigInt(nonce), frames, maxFee: BigInt(maxFee),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [] };
}

/**
 * The unsigned rotation of a leanSPHINCS account from `publicKey` to `newPublicKey`: frame 0 carries the current key's
 * claim (validate() approves on it), frame 1 the new key's (switchToLeanSphincs checks it: proof of possession), and the
 * last frame installs the new key. Both claims are over the same signature hash.
 */
export function leanRotationTx({ chainId, account, nonce, publicKey, newPublicKey, maxFee = 0n, maxPriorityFeePerGas = 0n, deadline = null,
  verifyGas = LEAN_VERIFY_GAS, rotateGas = LEAN_ROTATE_GAS }) {
  const pk = getBytes(publicKey);
  const npk = getBytes(newPublicKey);
  const claim = LS.claimKey(npk);
  if (hexlify(claim) === hexlify(LS.claimKey(pk))) throw new Error('the new leanSPHINCS key is the current one');
  account = getAddress(account);
  const frames = [
    P.proofFrame(P.LEANSPHINCS_VERIFIER, LS.claimKey(pk), new Uint8Array([...pk, ...new Uint8Array(LS.SIG)]), LEANSPHINCS_PROOF_GAS),
    P.proofFrame(P.LEANSPHINCS_VERIFIER, claim, new Uint8Array([...npk, ...new Uint8Array(LS.SIG)]), LEANSPHINCS_PROOF_GAS),
  ];
  if (deadline != null) frames.push(P.expiryFrame(deadline));
  frames.push(P.frame(P.MODE.VERIFY, P.SCOPE.EXECUTION_AND_PAYMENT, null, verifyGas, 0n, 0n, P.validateData(0)));
  frames.push(P.frame(P.MODE.SENDER, 0, account, rotateGas, 0n, 0n, ACCOUNT.encodeFunctionData('switchToLeanSphincs', [hexlify(claim)])));
  return { chainId: BigInt(chainId), sender: account, nonce: BigInt(nonce), frames, maxFee: BigInt(maxFee),
    maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [] };
}

/** Sign the signature hash with a leanSPHINCS key (leansphincs.js keygen) into its proof frame `index`. */
export function signLeanClaim(tx, key, index = 0) {
  const f = tx.frames[index];
  if (f.mode !== P.MODE.PROOF || lower(f.target) !== lower(P.LEANSPHINCS_VERIFIER) || lower(f.data.slice(0, 66)) !== lower(hexlify(LS.claimKey(key.publicKey)))) {
    throw new Error('this proof frame does not claim this leanSPHINCS key');
  }
  const msg = getBytes(P.sigHash(tx));
  const sig = LS.signClaimMessage(key, msg);
  if (!LS.verify(key.publicKey, new Uint8Array([...msg, 0, 0, 0, 0]), sig)) throw new Error('self-verification failed: an inconsistent key object');
  return P.withProof(tx, index, hexlify(new Uint8Array([...key.publicKey, ...sig])));
}

/**
 * A leanSPHINCS key must be of the standard profile (its limit is what the journal counts), and when the 24 words are
 * at hand it must be the one they give for (chain, account number, key epoch): a key from elsewhere could otherwise be
 * installed in an account the words can never sign for again.
 */
async function checkLeanKey(key, { mnemonic, chainId, accountIndex, epoch = 0 }, profile = FRAME_PROOF_PROFILE) {
  if (key?.b !== profile.lean.standardB) throw new Error(`a leanSPHINCS key of the standard profile (b = ${profile.lean.standardB}) is required`);
  if (getBytes(key.publicKey).length !== profile.lean.keyLength) throw new Error(`a leanSPHINCS key of the ${profile.lean.set}-bit set is required`);
  if (mnemonic) {
    const seed = await profile.lean.deriveSeed(await mnemonicToSeed(mnemonic), chainId, accountIndex, epoch);
    if (!sameBytes(seed, key.S)) {
      throw new Error(`this leanSPHINCS key is not the one the 24 words give for chain ${chainId}, account ${accountIndex}${epoch ? `, key ${epoch}` : ''}`);
    }
  }
  return key;
}

const sameBytes = (a, b) => !!a && !!b && a.length === b.length && a.every((v, i) => v === b[i]);

// The journal's `lean` section (counts and signed bytes of leanSPHINCS accounts) is per device: importing a journal file
// does not carry it. leanSPHINCS needs no shared state to be safe; only the signature count and live re-sends are local.
function leanJournal(journal, id) {
  const note = (fn) => (journal ? journal.update((j) => { j.lean ??= {}; return fn(j.lean, j); }) : Promise.resolve(null));
  const read = async () => (journal ? ((await journal.read()).lean || {})[id] || null : null);
  return { note, read };
}

/**
 * An account whose scheme is leanSPHINCS on a frame-proof chain: a QRACProofAccount deployed with a 32-byte key, or
 * an EOA migrated with migrateEoaLean. Stateless: several devices may sign with the same key. `journal` (optional)
 * keeps the signed bytes for re-sends and counts the key's signatures against its limit.
 *
 * Keys (see "Key epochs" above): with the 24 words, the account may hold any of this account number's key epochs, and
 * the one it holds on chain is used; `keyFor(epoch)` may build them elsewhere (a worker), and `leanKey` is one already
 * built (its epoch is found from the words). A rotation made on another device is followed: leanSPHINCS keeps no
 * one-time state that two devices could spend twice. With `leanKey` and no words, that key is the only one: it must
 * be the account's, and rotate() is not available.
 */
export function leanAccount({ profile = FRAME_PROOF_PROFILE, rpc, chainId, address, mnemonic, accountIndex = 0, journal = null, leanKey = null,
  keyFor = null, maxEpochs = LEAN_EPOCH_SEARCH, wallet = null, log = () => {}, pollMs = 3000 }) {
  if (!rpc || !address || chainId == null || (!mnemonic && !leanKey)) throw new Error('rpc, chainId, address and mnemonic (or leanKey) are required');
  const C = client(rpc, chainId, profile);
  const X = profile.codec;
  const L = profile.lean;
  address = getAddress(address);
  const id = accountId(String(chainId), accountIndex);
  const J = leanJournal(journal, id);
  const plans = new WeakSet();
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  const keys = new Map(); // key epoch -> Promise of the checked key
  let given = null; // { epoch, key } of `leanKey` (epoch null without the words)
  let current = null; // { epoch, key } the account held when last read
  const pkHex = (k) => hexlify(k.publicKey);
  const claimOf = (k) => L.stored(k.publicKey); // what the account stores for key k

  /** Key epoch `e` of this account number, built once (keyFor, or here) and checked against the words. */
  function keyAt(e) {
    if (!mnemonic) throw new Error('other key epochs need the 24 words');
    if (!keys.has(e)) {
      const p = (async () => checkLeanKey(keyFor ? await keyFor(e) : await leanKeyFromMnemonic(mnemonic, chainId, accountIndex, e, profile),
        { mnemonic, chainId, accountIndex, epoch: e }, profile))();
      keys.set(e, p);
      p.catch(() => keys.delete(e));
    }
    return keys.get(e);
  }

  /** The epoch of `leanKey` (a seed comparison per epoch, no key build); without the words it is taken as it is. */
  async function givenKey() {
    if (!leanKey) return null;
    if (given) return given;
    await checkLeanKey(leanKey, {}, profile); // the key's set and profile
    if (!mnemonic) return (given = { epoch: null, key: leanKey });
    const bip = await mnemonicToSeed(mnemonic);
    for (let e = 0; e < maxEpochs; e++) {
      if (sameBytes(await L.deriveSeed(bip, chainId, accountIndex, e), leanKey.S)) {
        keys.set(e, Promise.resolve(leanKey));
        return (given = { epoch: e, key: leanKey });
      }
    }
    throw new Error(`this leanSPHINCS key is not one the 24 words give for chain ${chainId}, account ${accountIndex}`);
  }

  /** The journal record follows the key the account holds (a rotation here or on another device); never another address. */
  async function follow({ epoch, key: k }) {
    let moved = null;
    await J.note((lean) => {
      const cur = lean[id];
      if (!cur) return; // open() creates it
      if (cur.address && getAddress(cur.address) !== address) throw new Error(`account ${id} of this seed is ${cur.address}`);
      if (lower(cur.publicKey) === lower(pkHex(k))) {
        if (epoch != null && cur.epoch !== epoch) cur.epoch = epoch;
        return;
      }
      if (epoch == null) return; // a key given without the words: open() refuses a record of another key, as before
      const before = (cur.retired || []).find((x) => lower(x.publicKey) === lower(pkHex(k))); // a key this journal held already
      cur.retired = (cur.retired || []).filter((x) => x !== before);
      cur.retired.push({ epoch: cur.epoch ?? 0, publicKey: cur.publicKey, signed: cur.signed });
      if (cur.retired.length > 20) cur.retired.shift();
      moved = cur.epoch ?? 0;
      cur.publicKey = pkHex(k);
      cur.epoch = epoch;
      // this device's signatures by the new key so far: the rotations that installed it, or its count from before
      const rotations = [...(cur.pending || []), ...(cur.history || [])].filter((x) => lower(x.rotation?.publicKey) === lower(cur.publicKey)).length;
      cur.signed = Math.max(rotations, before?.signed ?? 0);
    });
    if (moved != null) log(`account ${id} now holds leanSPHINCS key ${epoch} of this seed (it held key ${moved})`);
  }

  /** The key the account holds on chain now, and its epoch: the journal's first, then the first `maxEpochs`. */
  async function resolve() {
    const [scheme, stored] = await Promise.all([C.call(address, 'scheme'), C.call(address, 'leanPublicKey')]);
    if (Number(scheme) !== SCHEME.LEANSPHINCS) throw new Error(`the account's scheme is ${Number(scheme)}, not leanSPHINCS (2)`);
    const holds = (k) => lower(stored) === lower(claimOf(k));
    if (current && holds(current.key)) return current;
    current = null;
    const rec = await J.read();
    // a record of another address stops here, before any key is built (follow() would refuse it anyway)
    if (rec?.address && getAddress(rec.address) !== address) throw new Error(`account ${id} of this seed is ${rec.address}`);
    let found = null;
    const g = await givenKey();
    if (g && holds(g.key)) found = g;
    else if (!mnemonic) throw new Error('the account\'s leanSPHINCS key is not this key');
    else {
      const order = rec ? [rec.epoch ?? 0, ...[...(rec.pending || []), ...(rec.history || [])].map((x) => x.rotation?.epoch).filter((e) => e != null)] : [];
      for (let e = 0; e < maxEpochs; e++) order.push(e);
      const tried = new Set();
      for (const e of order) {
        if (tried.has(e) || !Number.isSafeInteger(e) || e < 0) continue;
        tried.add(e);
        const k = await keyAt(e);
        if (holds(k)) {
          found = { epoch: e, key: k };
          break;
        }
      }
      if (!found) throw new Error(`the account's leanSPHINCS key is none of this seed's first ${maxEpochs} keys for account ${accountIndex}`);
    }
    await follow(found);
    current = found; // only once the journal agrees
    return current;
  }

  /** Check the account on chain and record it. An EIP-7851 address is recorded as migrated here too, whenever the chain
   *  shows it delegating to `wallet` (any 0xef0101 delegation when no wallet is given) with this seed's key installed:
   *  a migration whose own check met a node that was behind is still found. */
  async function open() {
    await C.checkChain();
    const { epoch, key: k } = await resolve(); // scheme 2 and this seed's key, on chain
    const code = lower(await C.code(address));
    const migrated = code.startsWith('0xef0101') && code.length === 48 && (!wallet || code === lower('0xef0101' + getAddress(wallet).slice(2)));
    await J.note((lean) => {
      const cur = lean[id];
      if (cur && cur.address && getAddress(cur.address) !== address) throw new Error(`account ${id} of this seed is ${cur.address}`);
      if (cur && cur.publicKey && lower(cur.publicKey) !== lower(pkHex(k))) throw new Error(`the journal holds another leanSPHINCS key for account ${id}`);
      lean[id] = { ...(cur || { signed: 0, pending: [] }), id, chainId: String(chainId), accountIndex, address, publicKey: pkHex(k),
        ...(epoch != null ? { epoch } : {}), ...(migrated ? { migrated: true } : {}) };
    });
    return { address, publicKey: pkHex(k), scheme: SCHEME.LEANSPHINCS, epoch, migrated };
  }

  /** Pending bytes with a receipt, or whose nonce moved on, leave the pending list; those without a receipt yet stay in
   *  the history as 'nonce-passed' and are checked again here, since one of them may be the one that was included. */
  async function settle() {
    const unread = new Set(); // hashes whose receipt could not be read in this pass: nothing is decided about them
    const rec = await J.read();
    if (!rec) return unread;
    // the record's sends are filed against this address's nonce only: a record of another address is not this account's
    if (rec.address && getAddress(rec.address) !== address) throw new Error(`account ${id} of this seed is ${rec.address}`);
    const open = [...(rec.pending || []), ...(rec.history || []).filter((x) => x.status === 'nonce-passed')];
    if (!open.length) return unread;
    const [nonce, h] = await Promise.all([C.nonce(address), C.head()]);
    for (const p of open) {
      let r = null;
      try { r = await receiptOf(C.R, p); } catch { unread.add(p.txHash); continue; } // no answer: decide nothing
      let passed = p.raw && BigInt(p.nonce) < nonce;
      let expired = false;
      if (!r && !passed && p.raw && p.deadline != null && BigInt(p.deadline) < h.timestamp) {
        // past its deadline by this head: expired only if a second read, the nonce at the head's own block, agrees that
        // its nonce is still unused (the nonce read above may come from a node behind, the head from one ahead)
        const unused = await C.unusedAt(address, p.nonce, h);
        if (unused === null) { unread.add(p.txHash); continue; } // no answer: decide nothing
        if (unused) expired = true;
        else passed = true; // used by then: checked again later as nonce-passed, since these bytes may be the ones included
      }
      if (!r && !passed && !expired) continue;
      const st = r ? frameStatuses(r) : null;
      await J.note((lean) => {
        const cur = lean[id];
        const x = cur.pending.find((y) => y.txHash === p.txHash) || (cur.history || []).find((y) => y.txHash === p.txHash);
        if (!x) return;
        if (r) Object.assign(x, { status: st && !st.every((v) => v === 1) ? 'failed' : 'included', raw: null, frames: st, block: Number(r.blockNumber) });
        else if (passed) Object.assign(x, { status: 'nonce-passed', raw: null, passedAt: x.passedAt || Date.now() });
        else Object.assign(x, { status: 'expired', raw: null });
        if (cur.pending.includes(x)) {
          cur.pending = cur.pending.filter((y) => y !== x);
          (cur.history ??= []).push(x);
          if (cur.history.length > 50) { // the oldest entry goes, unless it is a send still held for its unknown outcome
            const held = (y) => y.unreported && y.status !== 'expired'; // not reconciled yet: unknown, or seen and not reported
            const k = cur.history.findIndex((y) => !held(y));
            if (k >= 0) cur.history.splice(k, 1);
          }
        }
      });
    }
    return unread;
  }

  /** `keyKnown`: the account holds the key this journal records (false: another key, for example after a rotation on
   *  another device, which the next resolve finds). `signaturesLeft`: sends this key may still sign here (the last
   *  LEAN_ROTATION_RESERVE are kept for rotations). `earlierKeys`: keys of this account this journal held before.
   *  `claimBytes`: the LMS claim size the account keeps (V2; null on a profile with one form). */
  async function state() {
    await C.checkChain();
    await settle();
    const [nonce, balance, scheme, stored, claimBytes] = await Promise.all([C.nonce(address), C.balance(address), C.call(address, 'scheme'),
      C.call(address, 'leanPublicKey'), profile.lms.claimBytes(C.call, address)]);
    const rec = await J.read();
    const keyKnown = rec?.publicKey ? lower(stored) === lower(L.stored(rec.publicKey)) : null;
    return { address, nonce, balance, scheme: Number(scheme), epoch: rec?.epoch ?? (rec ? 0 : null), keyKnown, claimBytes,
      signed: rec?.signed ?? null, signaturesLeft: rec ? Math.max(0, L.limit - LEAN_ROTATION_RESERVE - rec.signed) : null,
      pending: rec?.pending?.length ?? 0, earlierKeys: rec ? (rec.retired || []).length : null };
  }

  /** Signed bytes of this nonce that can still be included (a migration's are not this account's sends). */
  async function liveAt(nonce, h) {
    return ((await J.read())?.pending || []).filter((p) => !p.migration && BigInt(p.nonce) === nonce && p.raw
      && (p.deadline == null || BigInt(p.deadline) > h.timestamp));
  }

  /** The fees of a new signature at this nonce: 10% over every live version, so it can replace them. */
  function fees(live, h) {
    let priority = PRIORITY_FEE;
    let floor = 0n;
    for (const p of live) {
      const pr = BigInt(p.maxPriorityFeePerGas) * 11n / 10n + 1n;
      if (pr > priority) priority = pr;
      const f = BigInt(p.maxFee) * 11n / 10n + 1n;
      if (f > floor) floor = f;
    }
    return { priority, floor, fee: 2n * h.baseFee + priority };
  }

  function resendPlan(last, consent = []) {
    const plan = Object.freeze({ resend: last.txHash, summary: last.summary, at: Date.now(), ...(consent.length ? { sendAgain: consent } : {}) });
    plans.add(plan);
    return plan;
  }

  const sameTransfer = (x, to, value, data) => x.to != null && to != null && getAddress(String(to)) === getAddress(x.to)
    && BigInt(value) === BigInt(x.value) && lower(data || '0x') === lower(x.data || '0x');

  /**
   * Plan a send: the same bytes again if a signed version of this nonce is still live, unless `replace` (10% more fees).
   * A send of the same transfer whose outcome the caller never got (signAndSend threw: a lost answer, a refusal, a wait
   * that ran out, a page closed) and that the chain shows included is not signed again, however long after: the plan
   * reports it ({ reported }), and only the next call for that transfer signs a new one. If its nonce was used and its
   * outcome is not known (no receipt of it can be read, however long ago that was), prepare() throws, with code
   * 'outcome-unknown', `txHash` and every such send in `txHashes`, instead of signing the same transfer again: a used
   * nonce does not say which transaction used it. It holds until its receipt shows, or another send of that nonce is
   * known included or failed, or the person agrees to a new send that may arrive as well: the caller shows them exactly
   * `txHashes` and passes them back as `sendAgain`. That consent covers only those sends (another unknown one throws
   * again) and only this plan: it is recorded with them when the new send is included, not before, so a send that is
   * cancelled, refused or lost leaves them held.
   */
  async function prepare({ to, value = 0n, data = '0x', replace = false, expiry = true, sendAgain = null } = {}) {
    await C.checkChain();
    await settle();
    const { key: k } = await resolve();
    const rec0 = await J.read();
    const same = [...(rec0?.pending || []), ...(rec0?.history || [])].reverse().filter((x) => x.unreported && !x.rotation && !x.migration
      && sameTransfer(x, to, value, data));
    const lost = same.find((x) => x.status === 'included' || x.status === 'failed');
    if (lost) {
      const plan = Object.freeze({ reported: lost.txHash, summary: lost.summary, status: lost.status, at: Date.now() });
      plans.add(plan);
      return plan;
    }
    const [nonce, h, balance] = await Promise.all([C.nonce(address), C.head(), C.balance(address)]);
    // an earlier send of this transfer whose nonce the account has used, with no known outcome: its receipt could not
    // be read, or none is visible (a node behind, for however long). It may have been included, so the same transfer is
    // not signed again until positive evidence (its receipt, or another entry of its nonce known included or failed) or
    // the person's consent (`sendAgain`). No time limit releases it.
    const all0 = [...(rec0?.pending || []), ...(rec0?.history || [])];
    const nonceSettled = (x) => all0.some((y) => y !== x && y.nonce === x.nonce && (y.status === 'included' || y.status === 'failed'));
    const unknown = same.filter((x) => x.status !== 'included' && x.status !== 'failed' && x.status !== 'expired' && !x.sendAgainAt
      && BigInt(x.nonce) < nonce && !nonceSettled(x));
    const agreed = new Set((Array.isArray(sendAgain) ? sendAgain : []).map((x) => lower(x)));
    if (unknown.some((x) => !agreed.has(lower(x.txHash)))) { // consent names every one of them, or nothing is planned
      const held = new Set(unknown.map((x) => x.txHash));
      await J.note((lean) => {
        const cur = lean[id];
        for (const x of [...(cur?.pending || []), ...(cur?.history || [])]) if (held.has(x.txHash) && !x.heldAt) x.heldAt = new Date().toISOString();
      });
      throw Object.assign(new Error('an earlier send of this same transfer may have been included (its nonce was used, its outcome is not '
        + 'known yet): nothing new is signed until it is known, unless the person agrees to a new send that may arrive as well'),
      { code: 'outcome-unknown', txHash: unknown[0].txHash, txHashes: unknown.map((x) => x.txHash) });
    }
    const consent = Object.freeze(unknown.map((x) => x.txHash)); // recorded with them once the new send is included
    const live = await liveAt(nonce, h);
    if (live.length && !replace) {
      const last = live[live.length - 1];
      if (last.rotation) {
        throw new Error(`nonce ${nonce} already has a signed key rotation, which is re-sent as it is: rotate again, or replace it (replace: true)`);
      }
      // the signed bytes go out as they are: only when this call asks for the same transfer (entries from before this
      // check carry no `to`)
      if (to != null && last.to != null && (getAddress(String(to)) !== getAddress(last.to) || BigInt(value) !== BigInt(last.value)
        || lower(data || '0x') !== lower(last.data || '0x'))) {
        throw new Error(`nonce ${nonce} already has a signed transaction (${last.summary}), which is re-sent as it is: ask for the `
          + 'same transfer, or replace it (replace: true)');
      }
      return resendPlan(last, consent);
    }
    const { priority, floor, fee } = fees(live, h);
    const deadline = expiry && (await C.code(X.EXPIRY_VERIFIER)) !== '0x' ? h.timestamp + EXPIRY_SECONDS : null;
    const target = getAddress(String(to));
    value = BigInt(value);
    data = String(data || '0x');
    if (!isHexString(data)) throw new Error('data must be hex (0x…)');
    let gas = X.SEND_GAS;
    if (data !== '0x') {
      const est = BigInt(await C.R('eth_estimateGas', [{ from: address, to: target, value: q(value), data }]).catch((e) => {
        throw new Error(`this call would fail: ${explain(e)}`);
      }));
      if (est + 10_000n > gas) gas = est + 10_000n;
    }
    // value sent to an address that does not exist costs state gas at frame entry; unused state gas is refunded
    const action = X.frame(X.MODE.SENDER, 0, target, gas, value ? X.NEW_ACCOUNT_STATE_GAS : 0n, value, data);
    const tx0 = L.sendTx({ chainId, account: address, nonce, publicKey: k.publicKey, actions: [action], maxPriorityFeePerGas: priority, deadline });
    const mf = X.maxGas(tx0) * fee;
    const tx = { ...tx0, maxFee: mf > floor ? mf : floor };
    if (balance < tx.maxFee + value) throw new Error(`the account holds ${formatEther(balance)} ETH; this needs ${formatEther(tx.maxFee + value)} (fee budget and value)`);
    if (!X.fitsPublicMempool(tx)) throw new Error(OVER_LIMIT);
    const plan = Object.freeze({ nonce, deadline, tx, publicKey: pkHex(k), summary: `send ${formatEther(value)} ETH to ${target}`, to: target,
      value: value.toString(), data, at: Date.now(), ...(consent.length ? { sendAgain: consent } : {}) });
    plans.add(plan);
    return plan;
  }

  /**
   * Plan a rotation to the next key epoch of these words: one transaction signed by the current key and the next one.
   * A signed rotation still live is re-sent as it is; another transaction live at this nonce must be replaced first.
   */
  async function prepareRotation({ replace = false, expiry = true } = {}) {
    if (!mnemonic) throw new Error('a rotation needs the 24 words: the new key must be one they can build again');
    await C.checkChain();
    await settle();
    const cur = await resolve();
    const next = cur.epoch + 1;
    if (next >= maxEpochs) throw new Error(`key ${next} is past the ${maxEpochs} keys another device would look for: pass a larger maxEpochs everywhere first`);
    const nk = await keyAt(next);
    const [nonce, h, balance] = await Promise.all([C.nonce(address), C.head(), C.balance(address)]);
    const live = await liveAt(nonce, h);
    if (live.length && !replace) {
      const last = live[live.length - 1];
      if (last.rotation && last.rotation.epoch === next && lower(last.rotation.publicKey) === lower(pkHex(nk))) return resendPlan(last);
      throw new Error(`nonce ${nonce} already has a signed transaction (${last.summary}), which is re-sent as it is: wait for it, or replace it (replace: true)`);
    }
    const { priority, floor, fee } = fees(live, h);
    const deadline = expiry && (await C.code(X.EXPIRY_VERIFIER)) !== '0x' ? h.timestamp + EXPIRY_SECONDS : null;
    const tx0 = L.rotationTx({ chainId, account: address, nonce, publicKey: cur.key.publicKey, newPublicKey: nk.publicKey, maxPriorityFeePerGas: priority, deadline });
    const mf = X.maxGas(tx0) * fee;
    const tx = { ...tx0, maxFee: mf > floor ? mf : floor };
    if (balance < tx.maxFee) throw new Error(`the account holds ${formatEther(balance)} ETH; a rotation needs ${formatEther(tx.maxFee)} (fee budget)`);
    if (!X.fitsPublicMempool(tx)) throw new Error(OVER_LIMIT);
    const plan = Object.freeze({ nonce, deadline, tx, publicKey: pkHex(cur.key), rotation: { from: cur.epoch, epoch: next, publicKey: pkHex(nk) },
      summary: `rotate account ${accountIndex} to leanSPHINCS key ${next}`, at: Date.now() });
    plans.add(plan);
    return plan;
  }

  async function signAndSend(plan) {
    if (!plans.has(plan)) throw new Error('sign only a plan made by prepare() or prepareRotation() of this account');
    if (Date.now() - plan.at > 60_000) throw new Error('this plan is more than a minute old: prepare again');
    const note = (hash) => (patch) => J.note((lean) => {
      const x = lean[id]?.pending.find((y) => y.txHash === hash);
      if (x) Object.assign(x, patch, { updatedAt: new Date().toISOString() });
    });
    // whether the caller got this transaction's outcome: a delivery that throws leaves it `unreported`, so a later
    // prepare() of the same transfer reports it instead of signing it again
    const mark = (hash, unreported) => J.note((lean) => {
      const cur = lean[id];
      const x = cur && [...(cur.pending || []), ...(cur.history || [])].find((y) => y.txHash === hash);
      if (!x) return;
      if (unreported) x.unreported = true;
      else delete x.unreported;
    });
    const delivered = async (raw, hash, alts = []) => {
      let r;
      try {
        r = await deliver({ R: C.R, note: note(hash), raw, hash, alts, log, pollMs, sleep });
      } catch (e) {
        await mark(hash, true).catch(() => {});
        throw e;
      }
      await mark(hash, false);
      return r;
    };
    if (plan.reported) {
      const rec1 = await J.read();
      const known = [...(rec1?.pending || []), ...(rec1?.history || [])].find((y) => y.txHash === plan.reported) || { txHash: plan.reported };
      let r;
      try { r = await receiptOf(C.R, known); } catch {
        throw new Error('the node did not answer for that transaction: prepare again');
      }
      if (!r) { // the journal says included, this node shows no receipt: its outcome is unknown again (held until evidence or consent)
        await J.note((lean) => {
          const cur = lean[id];
          const x = [...(cur?.pending || []), ...(cur?.history || [])].find((y) => y.txHash === plan.reported);
          if (x && (x.status === 'included' || x.status === 'failed')) Object.assign(x, { status: 'nonce-passed', passedAt: Date.now() });
        });
        throw new Error('that transaction has no receipt on this node now: prepare again');
      }
      const statuses = frameStatuses(r);
      const ok = framesOk(statuses);
      // one journal operation clears the reminder and, for an agreed send whose own answer was lost and that is now seen
      // included with every frame successful, records the consent it carried (QRAC-20261219-02, 18-01). If it fails, the
      // reminder stays: the next prepare() reports this transaction again instead of signing a new one.
      await J.note((lean) => {
        const cur = lean[id];
        const all = [...(cur?.pending || []), ...(cur?.history || [])];
        const x = all.find((y) => y.txHash === plan.reported);
        if (!x) return;
        delete x.unreported;
        if (ok === true && x.consentFor?.length) {
          const covered = new Set(x.consentFor);
          for (const y of all) if (covered.has(y.txHash) && !y.sendAgainAt) Object.assign(y, { sendAgainAt: new Date().toISOString(), sendAgainFor: plan.reported });
        }
      });
      try { log(`the earlier transaction of this transfer, ${plan.reported}, was included in block ${Number(r.blockNumber)}: nothing new was signed`); } catch { /* the outcome is returned anyway */ }
      return { ok, receipt: r, statuses, hash: plan.reported, already: true };
    }
    if (plan.resend) {
      const p = ((await J.read())?.pending || []).find((x) => x.txHash === plan.resend);
      if (!p?.raw) throw new Error('those bytes can no longer be included: prepare again');
      log(`re-sending the transaction already signed for nonce ${p.nonce} (no new signature)`);
      await mark(p.txHash, true);
      const r = await delivered(p.raw, p.txHash, p.altHashes || []);
      await consented(plan, r, p.txHash);
      return p.rotation ? { ...r, ...(await rotated(r, p.rotation.epoch)) } : r;
    }
    if ((await C.nonce(address)) !== plan.nonce) throw new Error('the account nonce moved: prepare again');
    const cur = await resolve();
    if (lower(pkHex(cur.key)) !== lower(plan.publicKey)) throw new Error('the account\'s key changed since this plan: prepare again');
    const rec = await J.read();
    // a key's last LEAN_ROTATION_RESERVE signatures are kept for rotations away from it
    if (rec && plan.rotation && rec.signed >= L.limit) throw new Error(`this key has signed ${rec.signed} messages, its profile's limit`);
    if (rec && !plan.rotation && rec.signed >= L.limit - LEAN_ROTATION_RESERVE) {
      throw new Error(`this key has signed ${rec.signed} messages: the last ${LEAN_ROTATION_RESERVE} of its ${L.limit} are kept for rotations: rotate to the next key`);
    }
    let signed = L.sign(plan.tx, cur.key, 0);
    if (plan.rotation) signed = L.sign(signed, await keyAt(plan.rotation.epoch), 1);
    const raw = X.raw(signed);
    const hash = X.txHash(signed);
    const alts = altHashesOf(profile, signed, hash);
    await J.note((lean) => { // the bytes are kept before they leave, for re-sends
      const x = lean[id] ??= { id, chainId: String(chainId), accountIndex, address, publicKey: pkHex(cur.key), signed: 0, pending: [],
        ...(cur.epoch != null ? { epoch: cur.epoch } : {}) };
      x.signed += 1;
      // born unreported (the page may close before the answer): cleared only when the caller gets the outcome
      x.pending.push({ nonce: plan.nonce.toString(), raw, txHash: hash, ...(alts.length ? { altHashes: alts } : {}), status: 'signed', unreported: true,
        deadline: plan.deadline == null ? null : plan.deadline.toString(),
        maxFee: plan.tx.maxFee.toString(), maxPriorityFeePerGas: plan.tx.maxPriorityFeePerGas.toString(), summary: plan.summary,
        ...(plan.rotation ? { rotation: plan.rotation } : { to: plan.to, value: plan.value, data: plan.data }),
        ...(plan.sendAgain?.length ? { consentFor: [...plan.sendAgain] } : {}), createdAt: new Date().toISOString() });
    });
    log(`nonce ${plan.nonce}, leanSPHINCS${plan.rotation ? `, rotation to key ${plan.rotation.epoch}` : ''}: ${hash}`);
    const r = await delivered(raw, hash, alts);
    await consented(plan, r, hash);
    return plan.rotation ? { ...r, ...(await rotated(r, plan.rotation.epoch)) } : r;
  }

  /** The agreed new send (`plan.sendAgain`, the earlier sends the person was shown) is included with every frame
   *  successful: those sends hold no more. A receipt without frame statuses records nothing (the earlier sends stay held,
   *  QRAC-20261218-01). A failed write only means the person is asked again: it never turns a delivered send into an error. */
  async function consented(plan, r, hash) {
    if (!plan.sendAgain?.length || r.ok !== true) return;
    await consentedWrite(plan.sendAgain, hash).catch(() => {});
  }
  async function consentedWrite(list, hash) {
    const covered = new Set(list);
    await J.note((lean) => {
      const cur = lean[id];
      for (const x of [...(cur?.pending || []), ...(cur?.history || [])]) {
        if (covered.has(x.txHash) && !x.sendAgainAt) Object.assign(x, { sendAgainAt: new Date().toISOString(), sendAgainFor: hash });
      }
    });
  }

  /** After a rotation's receipt: the key the account holds now (`epoch`; the new one, `expected`, unless a frame failed
   *  or the node is behind). A node behind the
   *  one that gave the receipt may still show the old key: read a few times. A read that fails leaves epoch null: the
   *  rotation is still included, and the next resolve() finds the key. */
  async function rotated(r, expected) {
    for (let i = 0; ; i++) {
      current = null;
      try {
        const now = await resolve();
        if (r.ok !== true || now.epoch === expected || i >= 4) return { epoch: now.epoch, publicKey: pkHex(now.key), expected };
      } catch {
        if (i >= 4) return { epoch: null, publicKey: null, expected };
      }
      await sleep(pollMs);
    }
  }

  async function send(opts) {
    return signAndSend(await prepare(opts));
  }

  async function rotate(opts) {
    return signAndSend(await prepareRotation(opts));
  }

  /** The key the account holds now (built if needed). */
  async function getKey() {
    return (await resolve()).key;
  }

  return { id, address, getKey, open, state, settle, prepare, prepareRotation, signAndSend, send, rotate };
}

/** Sign a plain EIP-1559 transaction at the sender's latest nonce (or at `atNonce`). A second call is a second
 *  transaction: after a lost answer, settle the first one (settlePlain) instead of calling again. */
async function plainTx(C, chainId, wallet, to, value, data, atNonce = null) {
  const from = getAddress(wallet.address);
  const call = { from, value: q(value), data };
  if (to) call.to = getAddress(to);
  const est = BigInt(await C.R('eth_estimateGas', [call]).catch((e) => { throw new Error(`this transaction would fail: ${explain(e)}`); }));
  const [latest, h] = await Promise.all([C.nonce(from), C.head()]);
  if (atNonce != null && BigInt(atNonce) < latest) throw new Error(`nonce ${atNonce} of ${from} is already used`);
  const nonce = atNonce != null ? BigInt(atNonce) : latest;
  // a margin over the estimate, within EIP-7825's cap per transaction (a V2 account takes about 10.5M to deploy)
  const want = est * 12n / 10n + 30_000n;
  const gasLimit = want > TX_GAS_CAP && est <= TX_GAS_CAP ? TX_GAS_CAP : want;
  const raw = await wallet.signTransaction({ type: 2, chainId: BigInt(chainId), nonce: Number(nonce), to: to ? getAddress(to) : null,
    value: BigInt(value), data, gasLimit, maxFeePerGas: 2n * h.baseFee + PRIORITY_FEE, maxPriorityFeePerGas: PRIORITY_FEE });
  return { from, nonce, raw, hash: keccak256(raw) };
}

async function sendAndWait(C, { raw, hash }, pollMs, tries) {
  try {
    await C.R('eth_sendRawTransaction', [raw]);
  } catch (e) {
    // a node's refusal stops here; "already known", or no answer at all, goes on to look for the receipt
    // on a first send, these bytes reached no pool here; on a re-send they may be in a pool or included already
    if (verdict(e) && !/already ?known|already imported|known transaction/i.test(verdict(e))) {
      throw Object.assign(new Error(`refused by the node: ${explain(e)}`), { code: 'refused' });
    }
  }
  for (let i = 0; i < tries; i++) {
    const r = await C.R('eth_getTransactionReceipt', [hash]).catch(() => null);
    if (r) {
      if (r.status !== '0x1') throw Object.assign(new Error(`transaction ${hash} reverted`), { code: 'reverted', receipt: r });
      return r;
    }
    await new Promise((ok) => setTimeout(ok, pollMs));
  }
  throw new Error(`transaction ${hash} is not included yet`);
}

/**
 * A plain EIP-1559 transaction (a transfer, or a contract creation when `to` is null) from an ECDSA key the caller
 * holds: on a devnet, the funding key that pays for deployments and funding, which gets no rights over a QRAC account.
 * `wallet` signs transactions (an ethers Wallet). Waits for the receipt; throws if it reverted.
 *
 * `onSigned(sent)` gets the signed bytes before they are sent ({ from, nonce, to, value, raw, hash }). Keep them until
 * this call returns: if it throws or the page closes, the transaction may still be included, and calling sendPlain
 * again would pay twice. settlePlain({ sent }) finds out instead. `nonce` signs at that nonce instead of the latest one:
 * to replace earlier bytes that are refused but whose nonce is still free, so that at most one of the two is included.
 */
export async function sendPlain({ rpc, chainId, wallet, to = null, value = 0n, data = '0x', pollMs = 3000, tries = 80, onSigned = null,
  nonce = null }) {
  if (!rpc || chainId == null || !wallet?.address || typeof wallet.signTransaction !== 'function') throw new Error('rpc, chainId and wallet are required');
  const C = client(rpc, chainId);
  await C.checkChain();
  const t = await plainTx(C, chainId, wallet, to, value, data, nonce);
  if (onSigned) await onSigned({ from: t.from, nonce: t.nonce.toString(), to: to ? getAddress(to) : null, value: BigInt(value).toString(), raw: t.raw, hash: t.hash });
  return sendAndWait(C, t, pollMs, tries);
}

const NONCE_USED_TEXT = (sent) => `nonce ${sent.nonce} of ${sent.from} was used and no receipt of ${sent.hash} shows: these bytes may be `
  + 'the ones included (a node behind), or another transaction took that nonce';

/**
 * The outcome of a plain transaction signed earlier (`sent`, as onSigned gave it): its receipt if it was included
 * (`already: true`); otherwise the same bytes sent again while their nonce is still free. Errors with a `code`:
 *   'nonce-used'  the sender's nonce moved past these bytes and no receipt of them shows over several reads: a used
 *                 nonce does not say which transaction used it, so these bytes may be the ones included (a node far
 *                 behind). A new transaction is safe only with positive evidence that another one took the nonce (see
 *                 settlePlainAll) or the person's consent
 *   'nonce-gap'   the node stays behind that nonce over several reads: a node far behind (these bytes may be included
 *                 on the chain it has not reached yet) or a chain that restarted. Nothing is decided: the bytes are
 *                 kept and their outcome is unknown until a later read shows it (QRAC-20261215-01)
 *   'reverted'    they were included and reverted: they did nothing, so a new transaction is safe
 *   'refused'     a node refused the re-send while their nonce is still free: they may still be in a pool, so a new
 *                 transaction is safe only at that same nonce (sendPlain's `nonce`), where at most one is included
 */
export async function settlePlain({ rpc, chainId, sent, pollMs = 3000, tries = 80 }) {
  if (!rpc || chainId == null || !sent?.hash || !sent?.raw || sent.nonce == null) throw new Error('rpc, chainId and sent are required');
  const C = client(rpc, chainId);
  await C.checkChain();
  if (keccak256(sent.raw) !== lower(sent.hash)) throw new Error('these signed bytes do not match their hash');
  const receipt = async () => {
    const r = await C.R('eth_getTransactionReceipt', [sent.hash]); // no answer: throws, and nothing is decided
    if (r && r.status !== '0x1') throw Object.assign(new Error(`transaction ${sent.hash} reverted`), { code: 'reverted', receipt: r });
    return r ? Object.assign(r, { already: true }) : null;
  };
  const first = await receipt();
  if (first) return first;
  const n = await C.nonce(getAddress(sent.from));
  if (n > BigInt(sent.nonce)) {
    // the nonce moved: read the receipt a few more times, a node behind may not have the block that used it yet
    for (let i = 0; i < 5; i++) {
      const again = await receipt();
      if (again) return again;
      await new Promise((ok) => setTimeout(ok, pollMs));
    }
    throw Object.assign(new Error(NONCE_USED_TEXT(sent)), { code: 'nonce-used' });
  }
  if (n < BigInt(sent.nonce)) {
    // a node behind, or a restart: read several times; if it stays behind, nothing is decided about these bytes
    let behind = true;
    for (let i = 0; i < 5 && behind; i++) {
      await new Promise((ok) => setTimeout(ok, pollMs));
      const again = await receipt();
      if (again) return again;
      if ((await C.nonce(getAddress(sent.from))) >= BigInt(sent.nonce)) behind = false;
    }
    if (behind) {
      throw Object.assign(new Error(`this node is at nonce ${n} for ${sent.from}, behind ${sent.nonce}: a node far behind, or a chain `
        + 'that restarted. The outcome of these bytes is not known yet: they are kept and checked again'), { code: 'nonce-gap' });
    }
  }
  try {
    return await sendAndWait(C, { raw: sent.raw, hash: sent.hash }, pollMs, tries);
  } catch (e) {
    if (e.code !== 'refused') throw e;
    // a refused re-send says little: the bytes may have been included meanwhile ("nonce too low"), or sit in a pool.
    // Read the receipt five times in any case (a node behind may not have the block yet) before deciding.
    let moved = false;
    for (let i = 0; i < 5; i++) {
      const again = await receipt();
      if (again) return again;
      if (!moved && (await C.nonce(getAddress(sent.from))) > BigInt(sent.nonce)) moved = true;
      await new Promise((ok) => setTimeout(ok, pollMs));
    }
    if (moved) {
      throw Object.assign(new Error(NONCE_USED_TEXT(sent)), { code: 'nonce-used' });
    }
    throw e;
  }
}

/**
 * settlePlain for every plain transaction kept by a caller (`sents`, as onSigned gave them), in order. Each result is
 * { sent, receipt } (included), or { sent, code, error }. A 'nonce-used' result stays 'nonce-used' (these bytes can
 * never be included) only when another of `sents` with the same sender and nonce has a receipt here (a revert counts):
 * positive evidence of which transaction took the nonce. Otherwise it becomes 'unknown': it may have been included, and
 * a new transaction may pay twice. A 'refused' or 'nonce-gap' result at a nonce taken that way becomes 'nonce-used' too.
 * Errors without a code are no answer from the node: nothing is decided about those bytes.
 */
export async function settlePlainAll({ rpc, chainId, sents, pollMs = 3000, tries = 80 }) {
  const out = [];
  for (const sent of sents || []) {
    try {
      out.push({ sent, receipt: await settlePlain({ rpc, chainId, sent, pollMs, tries }) });
    } catch (e) {
      out.push({ sent, code: e.code || null, error: e });
    }
  }
  const slot = (x) => { try { return `${lower(getAddress(x.from))}:${BigInt(x.nonce)}`; } catch { return null; } }; // damaged: no evidence
  // a receipt, a revert included, shows which transaction took that sender's nonce
  const taken = new Map(); // slot: hashes with a receipt
  for (const o of out) {
    const at = (o.receipt || (o.code === 'reverted' && o.error?.receipt)) ? slot(o.sent) : null;
    if (at) taken.set(at, (taken.get(at) || new Set()).add(lower(o.sent.hash)));
  }
  const byAnother = (o) => { const at = slot(o.sent); return !!at && [...(taken.get(at) || [])].some((h) => h !== lower(o.sent?.hash)); };
  for (const o of out) {
    if (o.code === 'nonce-used' && !byAnother(o)) o.code = 'unknown';
    // bytes refused, or behind the node, at a nonce another kept transaction of this pass took: never to be included
    else if ((o.code === 'refused' || o.code === 'nonce-gap') && byAnother(o)) o.code = 'nonce-used';
  }
  return out;
}

/**
 * What settlePlainAll's results mean for a new plain transfer to `to` (no network). `done`: a kept transfer to `to` was
 * included (it counts as this one). `drop`: hashes that can be forgotten (included, or never to be included with
 * evidence). `reuse`: the lowest nonce of bytes a node refuses while it is free (a new transfer takes it). `pending`: no
 * answer, nothing decided. `unknownSame`: transfers to `to` that may have paid: a new one needs the person's consent,
 * naming exactly these. `unknownOther`: transfers to other recipients whose outcome is not known: kept, and not a reason
 * to stop this one. `why`: for each unknown hash, 'nonce-used' (its nonce was used, no receipt shows) or 'nonce-gap'
 * (the node is behind its nonce: a node far behind, or a restart; QRAC-20261215-01). Consent never drops a record.
 * With `shown` (the hashes the person was shown), `changed` says that an unknown transfer to `to` appeared that they
 * were not shown: ask again.
 */
export function plainFundingPlan({ results, to, shown = null }) {
  const same = (x) => { try { return !!x?.to && getAddress(x.to) === getAddress(String(to)); } catch { return false; } };
  const plan = { done: null, reuse: null, drop: [], pending: [], unknownSame: [], unknownOther: [], why: {}, changed: false };
  for (const o of results || []) {
    const s = o.sent;
    if (o.receipt) {
      plan.drop.push(s.hash);
      if (!plan.done && same(s)) plan.done = s;
    } else if (o.code === 'refused') {
      if (plan.reuse == null || BigInt(s.nonce) < BigInt(plan.reuse)) plan.reuse = s.nonce;
    } else if (o.code === 'nonce-used' || o.code === 'reverted') {
      plan.drop.push(s.hash);
    } else if (o.code === 'unknown' || o.code === 'nonce-gap') {
      // a node behind can hide a transfer that was included: kept like any other unknown outcome, never dropped
      (same(s) ? plan.unknownSame : plan.unknownOther).push(s);
      plan.why[s.hash] = o.code === 'nonce-gap' ? 'nonce-gap' : 'nonce-used';
    } else {
      plan.pending.push(o);
    }
  }
  if (shown) {
    const seen = new Set(shown.map((h) => lower(h)));
    plan.changed = plan.unknownSame.some((s) => !seen.has(lower(s.hash)));
  }
  return plan;
}

/**
 * Deploy a QRACProofAccount holding this seed's leanSPHINCS key of (chainId, accountIndex), paid by `wallet` (see
 * sendPlain), with the network's claim verifier and opcode helper. Both must be the compiled ones (code hashes), the key
 * must sign and verify here first, and the new account must read scheme 2 and this key. If anything fails after the
 * deployment is sent, the error names its transaction and the account's address. Fund it afterwards (sendPlain), then
 * leanAccount({ address }) sends. On a profile with two LMS claim sizes (V2), `claimBytes` (32 or 40, default 40) is the
 * size the account keeps for a later switch to LMS keys; the new account must read it too.
 */
export async function deployLeanAccount({ profile = FRAME_PROOF_PROFILE, rpc, chainId, wallet, verifier, frameOps, mnemonic, accountIndex = 0,
  leanKey = null, pollMs = 3000, claimBytes = profile.lms.defaultClaimBytes, frameOpsRuntimeKeccak = profile.frameOpsRuntimeKeccak,
  claimVerifierRuntimeKeccak = profile.claimVerifierRuntimeKeccak, creationCode = undefined }) {
  if (!rpc || chainId == null || !wallet?.address || typeof wallet.signTransaction !== 'function' || !verifier || !frameOps || (!mnemonic && !leanKey)) {
    throw new Error('rpc, chainId, wallet, verifier, frameOps and mnemonic (or leanKey) are required');
  }
  claimBytes = checkedClaimBytes(profile, claimBytes);
  const C = client(rpc, chainId, profile);
  await C.checkChain();
  verifier = getAddress(verifier);
  frameOps = getAddress(frameOps);
  if (keccak256(await C.code(frameOps)) !== frameOpsRuntimeKeccak) throw new Error('the opcode helper is not the one this SDK knows');
  if (keccak256(await C.code(verifier)) !== claimVerifierRuntimeKeccak) throw new Error('the claim verifier is not the one this SDK knows');
  const k = await checkLeanKey(leanKey ?? await leanKeyFromMnemonic(mnemonic, chainId, accountIndex, 0, profile), { mnemonic, chainId, accountIndex }, profile);
  // a key object from elsewhere (a worker, storage) must sign for its own public key before an account holds it
  if (!profile.lean.selfCheck(k)) throw new Error('this leanSPHINCS key object does not sign for its public key');
  const claim = profile.lean.stored(k.publicKey);
  const data = profile.lean.creationData(verifier, frameOps, k.publicKey, claimBytes, ...(creationCode ? [creationCode] : []));
  const t = await plainTx(C, chainId, wallet, null, 0n, data);
  const predicted = getCreateAddress({ from: t.from, nonce: t.nonce });
  const where = `the deployment is ${t.hash}; once included, the account is at ${predicted}`;
  let r;
  try {
    r = await sendAndWait(C, t, pollMs, 80);
  } catch (e) {
    throw new Error(`${e.message} (${where})`);
  }
  const address = getAddress(r.contractAddress || predicted);
  let read = null;
  for (let i = 0; i < 5 && !read; i++) { // a node behind the relay may not have the block yet
    try {
      read = await Promise.all([C.call(address, 'scheme'), C.call(address, 'leanPublicKey'), C.call(address, 'frameOps'), C.call(address, 'lmsClaimVerifier'),
        profile.lms.claimBytes(C.call, address)]);
    } catch {
      await new Promise((ok) => setTimeout(ok, pollMs));
    }
  }
  if (!read) throw new Error(`the new account does not answer yet (${where}): check it before using it`);
  const [scheme, stored, ops, ver, cb] = read;
  if (Number(scheme) !== SCHEME.LEANSPHINCS || lower(stored) !== lower(claim) || getAddress(ops) !== frameOps || getAddress(ver) !== verifier
    || (cb != null && cb !== claimBytes)) {
    throw new Error(`the account at ${address} does not hold this key with this helper, verifier and claim size: do not use it`);
  }
  return { address, txHash: t.hash, publicKey: hexlify(k.publicKey), claimKey: claim, gasUsed: BigInt(r.gasUsed), ...(cb != null ? { claimBytes: cb } : {}) };
}

/**
 * Migrate the EOA `eoa` (no code yet) to `wallet`, a locked QRACDelegateWallet, with this seed's leanSPHINCS key of
 * (chainId, accountIndex). It fits the public mempool. `signDigest` signs a raw hash with the EOA's key (see
 * signSecp256k1). A signed migration still live is re-sent as it is; helperProven as in migrateEoa. Afterwards
 * leanAccount({ address: eoa, ... }) sends from it. claimBytes (V2): the LMS claim size the account keeps for a later
 * switch to LMS keys (32 or 40, default 40). A live migration re-sent keeps the size it was signed with, whatever
 * claimBytes this call passes (the log says so, and the result is checked against that size).
 */
export async function migrateEoaLean({ profile = FRAME_PROOF_PROFILE, rpc, chainId, eoa, signDigest, wallet, mnemonic, accountIndex = 0,
  journal = null, leanKey = null, log = () => {}, overLimit = false, helperProven = false, pollMs = 3000, claimBytes = profile.lms.defaultClaimBytes,
  frameOpsRuntimeKeccak = profile.frameOpsRuntimeKeccak, claimVerifierRuntimeKeccak = profile.claimVerifierRuntimeKeccak }) {
  if (!rpc || !eoa || !wallet || !signDigest || chainId == null || (!mnemonic && !leanKey)) throw new Error('rpc, chainId, eoa, signDigest, wallet and mnemonic (or leanKey) are required');
  claimBytes = checkedClaimBytes(profile, claimBytes);
  const C = client(rpc, chainId, profile);
  const X = profile.codec;
  await C.checkChain();
  eoa = getAddress(eoa);
  wallet = getAddress(wallet);
  const id = accountId(String(chainId), accountIndex);
  const J = leanJournal(journal, id);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  // with only `leanKey`, the caller must hold the seed it came from: ECDSA goes off under this key
  const k = await checkLeanKey(leanKey ?? await leanKeyFromMnemonic(mnemonic, chainId, accountIndex, 0, profile), { mnemonic, chainId, accountIndex }, profile);
  const claim = profile.lean.stored(k.publicKey);
  const pkHex = hexlify(k.publicKey);
  const indicator = lower('0xef0101' + wallet.slice(2));

  /** The result on chain. For this journal's own migration (nonceUsed), the expected first nonce and, with two LMS
   *  claim sizes, the size it was signed with (`expectBytes`). */
  async function verify(nonceUsed, expectBytes = claimBytes) {
    const code = lower(await C.code(eoa));
    if (code !== indicator) {
      const off = code.startsWith('0xef0101') && code.length === 48;
      return { ok: false, ecdsaOff: off, delegatedTo: off ? getAddress('0x' + code.slice(8)) : null,
        why: off ? 'the account delegates to another wallet (ECDSA is off)' : 'the account does not delegate to the wallet' };
    }
    const [scheme, stored, base, cb] = await Promise.all([C.call(eoa, 'scheme'), C.call(eoa, 'leanPublicKey'), C.call(eoa, 'epochNonceBase'),
      profile.lms.claimBytes(C.call, eoa)]);
    const out = { ecdsaOff: true, scheme: Number(scheme), keyMatches: lower(stored) === lower(claim), nonceBase: base, ...(cb != null ? { claimBytes: cb } : {}) };
    out.ok = out.scheme === SCHEME.LEANSPHINCS && out.keyMatches && (nonceUsed == null || (base === BigInt(nonceUsed) + 1n
      && (cb == null || cb === expectBytes)));
    if (out.ok) await J.note((lean) => { if (lean[id]) Object.assign(lean[id], { address: eoa, migrated: true }); });
    return out;
  }

  if (journal) {
    const j = await journal.read();
    const other = j.accounts?.[id]?.address || j.lean?.[id]?.address;
    if (other && getAddress(other) !== eoa) throw new Error(`account ${id} of this seed is ${other}: use another account number`);
  }
  await J.note((lean) => { lean[id] ??= { id, chainId: String(chainId), accountIndex, address: eoa, publicKey: hexlify(k.publicKey), signed: 0, pending: [] }; });

  const code = lower(await C.code(eoa));
  if (code === indicator) return { already: true, ...(await verify(null)) };
  if (code !== '0x' && code !== '0x0') throw new Error(`${eoa} has code: only an account without code can migrate this way`);
  const nonceNow = await C.nonce(eoa);
  // a live signed migration to the same wallet with the same key is re-sent as it is, with the LMS claim size it was
  // signed with (a second one of another size would race it, and whichever landed would fix the size for good);
  // another wallet or key gets a new signature (leanSPHINCS is stateless) and verify() reads which one landed
  const live = ((await J.read())?.pending || []).find((p) => p.migration && p.raw && BigInt(p.nonce) === nonceNow
    && p.wallet && getAddress(p.wallet) === wallet && lower(p.publicKey) === lower(pkHex));
  const note = (hash) => (patch) => J.note((lean) => {
    const x = lean[id]?.pending.find((y) => y.txHash === hash);
    if (x) Object.assign(x, patch, { updatedAt: new Date().toISOString() });
  });
  if (live) {
    const liveBytes = live.claimBytes ?? null;
    log(`re-sending the migration already signed (no new signature${liveBytes !== claimBytes ? `, LMS claims of ${liveBytes} bytes as signed` : ''})`);
    const r = await deliver({ R: C.R, note: note(live.txHash), raw: live.raw, hash: live.txHash, alts: live.altHashes || [], log, pollMs, sleep });
    return { ...r, ...(await verify(live.nonce, liveBytes)) };
  }

  if ((await C.code(wallet)) === '0x') throw new Error(`no contract at ${wallet}`);
  const [scheme, frameOps, implementation, lmsVerifier] = await Promise.all([C.call(wallet, 'scheme'), C.call(wallet, 'frameOps'),
    C.call(wallet, 'implementation'), C.call(wallet, 'lmsClaimVerifier')]);
  if (Number(scheme) !== SCHEME.LOCKED || getAddress(implementation) !== wallet) throw new Error(`${wallet} is not a locked QRACDelegateWallet`);
  if (keccak256(await C.code(frameOps)) !== frameOpsRuntimeKeccak) throw new Error('the wallet\'s opcode helper is not the one this SDK knows: refusing to turn ECDSA off with it');
  // not used by leanSPHINCS, but a later rotateLms trusts it
  if (keccak256(await C.code(lmsVerifier)) !== claimVerifierRuntimeKeccak) throw new Error('the wallet\'s claim verifier is not the one this SDK knows');
  const proven = helperProven || await helperProvenOnChain(C, journal ? await journal.read() : null, chainId, frameOps);
  if (!proven) {
    throw new Error('not sent: first include one send from an account using the same opcode helper on this chain (it proves the helper\'s '
      + 'opcode numbers), or pass helperProven: true if you proved it elsewhere. Migrating turns ECDSA off for good.');
  }
  const [h, balance] = await Promise.all([C.head(), C.balance(eoa)]);
  const fee = 2n * h.baseFee + PRIORITY_FEE;
  const tx0 = profile.lean.migrationTx({ chainId, eoa, nonce: nonceNow, wallet, publicKey: k.publicKey, maxPriorityFeePerGas: PRIORITY_FEE, claimBytes });
  const tx = { ...tx0, maxFee: X.maxGas(tx0) * fee };
  if (balance < tx.maxFee) throw new Error(`not sent: ${eoa} holds ${formatEther(balance)} ETH, the migration needs ${formatEther(tx.maxFee)}`);
  if (!overLimit && !X.fitsPublicMempool(tx)) throw new Error(OVER_LIMIT);
  const rec = await J.read();
  if (rec && rec.signed >= profile.lean.limit) throw new Error(`this key has signed ${rec.signed} messages, its profile's limit: use another account number`);
  const signed = profile.lean.sign(await profile.signSecp256k1(tx, signDigest, 0), k, 1);
  const raw = X.raw(signed);
  const hash = X.txHash(signed);
  const alts = altHashesOf(profile, signed, hash);
  await J.note((lean) => {
    lean[id].signed += 1;
    lean[id].pending.push({ nonce: nonceNow.toString(), raw, txHash: hash, ...(alts.length ? { altHashes: alts } : {}), status: 'signed', migration: true,
      wallet, publicKey: pkHex, ...(claimBytes != null ? { claimBytes } : {}), deadline: null, maxFee: tx.maxFee.toString(),
      maxPriorityFeePerGas: tx.maxPriorityFeePerGas.toString(), summary: `migrate ${eoa} to ${wallet} (EIP-7851, leanSPHINCS)`,
      createdAt: new Date().toISOString() });
  });
  log(`migration of ${eoa} at nonce ${nonceNow} (leanSPHINCS): ${hash}`);
  const r = await deliver({ R: C.R, note: note(hash), raw, hash, alts, log, pollMs, sleep });
  return { ...r, ...(await verify(nonceNow)) };
}
