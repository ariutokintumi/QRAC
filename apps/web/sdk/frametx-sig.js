// EIP-8141 frame transactions, profile `frame-sig-8250`: the signature travels inside the transaction, the account
// checks it in its VERIFY frame, and EIP-8250 keyed nonces bind each one-time key. Format of the Daisugi devnet
// (chain 701563864; Nethermind feature/eip8288-lean @ af50ed19). Browser port of tools/qrac/frametx_sig.py, checked
// against it byte for byte in test.html (test/daisugi-vectors.json).
//
//   raw      = 0x06 || rlp([chainId, nonceKeys?, nonce, sender, frames, signatures, [maxFee, maxPriorityFee], blobHashes])
//   frame    = [mode, flags, target, [executionGas, stateGas], value, data]      (empty target = tx.sender)
//   sig      = [scheme, signer, msg, signature]                                 (empty signer = tx.sender)
//   sigHash  = keccak256(raw where the `signature` of every empty-`msg` entry is replaced by its length)
//   txHash   = keccak256(raw)
//
// The November devnet codec (another layout) stays in legacy/js/frametx.js.

import {
  encodeRlp, keccak256, toBeArray, toBeHex, getAddress, getBytes, concat, hexlify, id, toUtf8Bytes,
  getCreate2Address, Interface,
} from './eth.js';

export const TX_TYPE = 0x06;
export const MODE = { DEFAULT: 0, VERIFY: 1, SENDER: 2, ASSERT: 3, DEP_VERIFY: 4 };
export const SCOPE = { NONE: 0, PAYMENT: 1, EXECUTION: 2, EXECUTION_AND_PAYMENT: 3 };
export const SCHEME = { ARBITRARY: 0, SECP256K1: 1, P256: 2 };

// Genesis predeploy: invalidates the transaction once block.timestamp passes the 8-byte big-endian deadline.
export const EXPIRY_VERIFIER = '0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf';
export const EXPIRY_FRAME_GAS = 5_000n;
// EIP-8250 NONCE_MANAGER: slot keccak256(pad32(sender) || key) holds the key's next sequence.
export const NONCE_MANAGER = '0x8250968C12e01A19d6F667b9B2F3b3A4d0e51cB7';

// QRAC accounts (QRACFrameAccount: same contract and signed domain as on the November devnet).
export const FRAME_DOMAIN = keccak256(toUtf8Bytes('QRAC.FrameTx.v1'));
export const VALIDATE_SELECTOR = id('validateFrameTx()').slice(0, 10);
export const VERIFY_GAS = 320_000n;
export const VERIFY_STATE_GAS = 100_000n; // a nonce key's first use costs the approving frame 97,920 state gas
// With a deploy frame the pool caps the prefix's execution limits at 500,000 (Daisugi FrameTxMaxVerifyGas) and its
// state limits at 500,000 (FrameTxMaxVerifyStateGas): 5,000 + 160,000 + 310,000 (+100) and 200,000 + 100,000.
export const DEPLOY_GAS = 160_000n; // mint measured 145,431
export const DEPLOY_STATE_GAS = 200_000n;
export const SELF_VERIFY_GAS = 310_000n; // validateFrameTx measured 224k to 246k

const FACTORY = new Interface(['function mint(bytes publicKey)']);
const int = (n) => toBeArray(BigInt(n)); // minimal big-endian bytes; 0 -> empty
const q = (n) => '0x' + BigInt(n).toString(16);
const hex = (b) => (b == null || b === '' ? '0x' : hexlify(b));

/** A frame. target null/undefined = tx.sender. Gas, value as bigint (or anything BigInt() takes). */
export function frame(mode, flags = 0, target = null, execution = 0n, state = 0n, value = 0n, data = '0x') {
  return { mode, flags, target, execution: BigInt(execution), state: BigInt(state), value: BigInt(value), data: hex(data) };
}

function payload(tx, elide) {
  const items = [int(tx.chainId)];
  if (tx.nonceKeys != null) items.push(tx.nonceKeys.map(int));
  items.push(
    int(tx.nonce || 0),
    getAddress(tx.sender),
    tx.frames.map((f) => [int(f.mode), int(f.flags || 0), f.target ? getAddress(f.target) : '0x',
      [int(f.execution || 0), int(f.state || 0)], int(f.value || 0), hex(f.data)]),
    tx.signatures.map((s) => {
      const sig = hex(s.signature);
      const msg = hex(s.msg);
      const body = elide && msg === '0x' ? int(getBytes(sig).length) : sig;
      return [int(s.scheme), hex(s.signer), msg, body];
    }),
    [int(tx.maxFee || 0), int(tx.maxPriorityFeePerGas || 0)],
    (tx.blobVersionedHashes || []).map(hex),
  );
  return items;
}

export function raw(tx) {
  return concat([toBeHex(TX_TYPE, 1), encodeRlp(payload(tx, false))]);
}

export function sigHash(tx) {
  return keccak256(concat([toBeHex(TX_TYPE, 1), encodeRlp(payload(tx, true))]));
}

export function txHash(tx) {
  return keccak256(raw(tx));
}

export function totalGas(tx) {
  return tx.frames.reduce((a, f) => a + BigInt(f.execution || 0) + BigInt(f.state || 0), 0n);
}

/** The JSON a Nethermind node takes in eth_call / eth_estimateGas (FrameTransactionForRpc). */
export function rpcJson(tx) {
  const out = {
    type: '0x6', chainId: q(tx.chainId), from: getAddress(tx.sender), nonce: q(tx.nonce || 0),
    frames: tx.frames.map((f) => ({
      mode: q(f.mode), flags: q(f.flags || 0), ...(f.target ? { target: getAddress(f.target) } : {}),
      executionGas: q(f.execution || 0), stateGas: q(f.state || 0), value: q(f.value || 0), data: hex(f.data),
    })),
    signatures: tx.signatures.map((s) => ({
      scheme: q(s.scheme), ...(hex(s.signer) !== '0x' ? { signer: getAddress(hex(s.signer)) } : {}),
      msg: hex(s.msg), signature: hex(s.signature),
    })),
    maxFee: q(tx.maxFee || 0), maxPriorityFeePerGas: q(tx.maxPriorityFeePerGas || 0),
    blobVersionedHashes: (tx.blobVersionedHashes || []).map(hex),
  };
  if (tx.nonceKeys != null) out.nonceKeys = tx.nonceKeys.map(q);
  return out;
}

/** Rebuild a transaction from the JSON a Nethermind node returns for it (eth_getTransactionByHash). */
export function fromRpc(j) {
  const n = (v) => BigInt(v || 0);
  return {
    chainId: n(j.chainId), sender: j.from, nonceKeys: j.nonceKeys == null ? null : j.nonceKeys.map(n), nonce: n(j.nonce),
    frames: j.frames.map((f) => frame(Number(n(f.mode)), Number(n(f.flags)), f.target || null, n(f.executionGas),
      n(f.stateGas), n(f.value), f.data || '0x')),
    signatures: (j.signatures || []).map((s) => ({ scheme: Number(n(s.scheme)), signer: s.signer || '0x', msg: s.msg || '0x',
      signature: s.signature || '0x' })),
    maxFee: n(j.maxFee), maxPriorityFeePerGas: n(j.maxPriorityFeePerGas), blobVersionedHashes: j.blobVersionedHashes || [],
  };
}

/** The leading frame that makes a transaction invalid once block.timestamp passes `deadline` (unix seconds). */
export function expiryFrame(deadline) {
  return frame(MODE.VERIFY, SCOPE.NONE, EXPIRY_VERIFIER, EXPIRY_FRAME_GAS, 0n, 0n, toBeHex(BigInt(deadline), 8));
}

/** The EIP-8250 nonce key bound to one-time key `leaf` of key epoch `epoch` (QRACFrameAccount.frameNonceKey). */
export function frameNonceKey(epoch, leaf) {
  return ((BigInt(epoch) << 32n) | BigInt(leaf)) + 1n;
}

/** NONCE_MANAGER storage slot of (sender, key). */
export function nonceSlot(sender, key) {
  return keccak256(concat([toBeHex(BigInt(getAddress(sender)), 32), toBeHex(BigInt(key), 32)]));
}

/** The exact bytes the LMS key signs: abi.encode(keccak256("QRAC.FrameTx.v1"), sigHash). */
export function frameMessage(h) {
  if (getBytes(h).length !== 32) throw new Error('sig hash must be 32 bytes');
  return concat([FRAME_DOMAIN, h]);
}

/** Address of the account the factory mints for `publicKey`: CREATE2 of the ERC-1167 clone, salt keccak256(pk). */
export function predictAddress(factory, implementation, publicKey) {
  const init = concat(['0x3d602d80600a3d3981f3363d3d373d3d3d363d73', getAddress(implementation),
    '0x5af43d82803e903d91602b57fd5bf3']);
  return getCreate2Address(getAddress(factory), keccak256(publicKey), keccak256(init));
}

/**
 * An unsigned QRAC frame transaction: [expiry], VERIFY (validateFrameTx), then the SENDER `actions`. One ARBITRARY
 * signature entry holds a zero placeholder of the final LMS signature length (the sig hash commits to the length).
 * The EIP-8250 key binds the one-time key: exactly one key, frameNonceKey(epoch, leaf), at sequence 0.
 */
export function qracTx({ chainId, account, epoch, leaf, actions, signatureLength, maxFee = 0n,
  maxPriorityFeePerGas = 0n, deadline = null, verifyGas = VERIFY_GAS, verifyStateGas = VERIFY_STATE_GAS }) {
  const frames = deadline != null ? [expiryFrame(deadline)] : [];
  frames.push(frame(MODE.VERIFY, SCOPE.EXECUTION_AND_PAYMENT, account, verifyGas, verifyStateGas, 0n, VALIDATE_SELECTOR));
  frames.push(...actions);
  return {
    chainId: BigInt(chainId), sender: getAddress(account), frames,
    signatures: [{ scheme: SCHEME.ARBITRARY, signer: '0x', msg: '0x', signature: hexlify(new Uint8Array(signatureLength)) }],
    nonceKeys: [frameNonceKey(epoch, leaf)], nonce: 0n,
    maxFee: BigInt(maxFee), maxPriorityFeePerGas: BigInt(maxPriorityFeePerGas), blobVersionedHashes: [],
  };
}

/**
 * The account's first transaction, which creates it: [expiry, deploy (factory.mint(publicKey)), VERIFY, actions].
 * The deploy frame is DEFAULT mode with no approval scope, right behind the expiry frame; the pool lets it CREATE2
 * only at tx.sender and write only tx.sender storage, which is what mint does. Key epoch is 0 for a new account.
 */
export function selfDeployTx({ chainId, account, factory, publicKey, leaf, actions, signatureLength, maxFee = 0n,
  maxPriorityFeePerGas = 0n, deadline, deployGas = DEPLOY_GAS, deployStateGas = DEPLOY_STATE_GAS,
  verifyGas = SELF_VERIFY_GAS }) {
  if (deadline == null) throw new Error('a self-deploying transaction needs its expiry frame');
  const tx = qracTx({ chainId, account, epoch: 0, leaf, actions, signatureLength, maxFee, maxPriorityFeePerGas, deadline,
    verifyGas, verifyStateGas: VERIFY_STATE_GAS });
  tx.frames.splice(1, 0, frame(MODE.DEFAULT, 0, factory, deployGas, deployStateGas, 0n,
    FACTORY.encodeFunctionData('mint', [hexlify(publicKey)])));
  return tx;
}

// The restoring ("anchor") transaction of the Daisugi page. Frozen: every version of the site must sign the same bytes
// for the same (account, one-time key), because two restores of one chain state rely on signing the same message.
// Never change these values; a new format needs a new name (ANCHOR_V2) and its own rules.
export const ANCHOR_V1 = Object.freeze({
  verifyGas: 320_000n, verifyStateGas: 100_000n, senderGas: 30_000n, priorityFee: 2_000_000_000n, margin: 150_000n,
  price: 10_000_000_000n,
});

/** The restoring transaction: the account calls itself with no value and no data, no expiry, fixed fees. */
export function anchorTx(chainId, account, leaf, signatureLength) {
  const A = ANCHOR_V1;
  const draft = qracTx({ chainId, account, epoch: 0, leaf, actions: [frame(MODE.SENDER, 0, account, A.senderGas, 0n, 0n, '0x')],
    signatureLength, maxFee: 0n, maxPriorityFeePerGas: A.priorityFee, deadline: null, verifyGas: A.verifyGas,
    verifyStateGas: A.verifyStateGas });
  return { ...draft, maxFee: (totalGas(draft) + A.margin) * A.price };
}

/** A copy of `tx` whose signature entry `index` carries `signature` (the sig hash only depends on its length). */
export function withSignature(tx, index, signature) {
  const signatures = tx.signatures.map((s, i) => (i === index ? { ...s, signature: hexlify(signature) } : s));
  return { ...tx, signatures };
}
