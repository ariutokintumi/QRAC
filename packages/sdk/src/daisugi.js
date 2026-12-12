// The frame-sig-8250 profile (Daisugi devnet, chain 701563864): EIP-8141 frame transactions that carry only the
// account's LMS signature, inside its VERIFY frame, with EIP-8250 keyed nonces (one nonce key per one-time key). No
// ECDSA anywhere: the account creates itself with its first transaction and pays its own gas. A port of the QRAC.me
// Daisugi page (apps/web/js/daisugi-app.js) without the page, with every key-safety rule it has:
//
//  - The account must be this seed's: its address is computed here (CREATE2 of the factory's ERC-1167 clone) and must
//    match the factory's answer. One journal per seed and device; a record of another key is refused.
//  - A one-time key is reserved under the journal lock, in the same step that checks no other transaction of the account
//    is in flight. Signing only ever happens for an entry in state 'reserved'.
//  - Signed bytes are saved before they leave this process. Until there is a receipt, or the chain is past the
//    transaction's deadline and a last read of its nonce key shows it unused, nothing new is signed. A retry re-sends the
//    same bytes, never a new signature for the same key.
//  - An address that already has code or funds when this journal first sees it is locked until it is restored from the
//    chain (another device may hold signatures this journal does not know). Funds this process is about to send are
//    announced first with expectFunding().
//  - Never sign a one-time key more than MAX_AHEAD keys past the last one the chain shows as used. Restoring signs key
//    last + MAX_AHEAD + 1 with a fixed message (frametx-sig.js ANCHOR_V1), so two restores of one chain state sign the
//    same bytes.
//  - Success means every SENDER frame succeeded, not only the transaction status.
//
// Key epoch 0 only (the Daisugi page does not rotate keys), and accounts never used through submit().

import { Interface, formatEther, getAddress, getBytes, hexlify, isHexString, keccak256, toUtf8Bytes } from './eth.js';
import * as F from './frametx-sig.js';
import * as lms from './lms.js';
import { treeSecrets, LMS_TYPE, OTS_TYPE, CAPACITY } from './keys.js';
import { accountId, RENEWAL_RESERVE } from './journal.js';
import { network, NETWORKS, PROFILE } from './networks.js';
import { asRpc, explain, verdict } from './rpc.js';

export const CHAIN_ID = 701563864;
export const SIG_LEN = lms.signatureLength(LMS_TYPE, OTS_TYPE);
export const PRIORITY_FEE = 2_000_000_000n;
export const INTRINSIC_MARGIN = 150_000n; // intrinsic gas: 2.5 KB signature as calldata, nonce key, frames
export const EXPIRY_SECONDS = 300n; // deadline = chain time + 5 minutes
export const SENDER_GAS = 60_000n;
export const ACTIVATION_GAS = 30_000n;
export const STALE_RESERVED_MS = 120_000; // a reservation never signed within 2 minutes is retired
export const MAX_AHEAD = 64;
export const RESTORE_GAP = MAX_AHEAD;
export const PLAN_MAX_AGE_MS = 60_000;
const NO_DEADLINE = (2n ** 63n).toString();
const BLOCKING = ['signed', 'submitted', 'rejected'];

export const LOCK_TEXT = 'this address already has on-chain activity (code or funds) that this journal does not know about. '
  + 'Restore it from the chain, or use a new account number.';
export const FUNDS_LOCK_TEXT = 'this account is not created yet, and its address received funds that this journal did not '
  + 'expect. Another device with the same 24 words may be creating it, and may already hold a signature made with the '
  + 'one-time key this journal would use next. Once that device creates it, restore it from the chain; or use a new '
  + 'account number. If you sent those funds yourself, unlockOwnFunds() lifts this lock.';

const FACTORY = new Interface(['function predictAddress(bytes publicKey) view returns (address)']);
const ACCOUNT = new Interface([
  'function epoch() view returns (uint64)',
  'function nonce() view returns (uint64)',
  'function publicKey() view returns (bytes)',
  'function frameMessage(bytes32 sigHash) pure returns (bytes)',
]);

const q = (n) => '0x' + BigInt(n).toString(16);
const lower = (s) => String(s || '').toLowerCase();

function addresses(chainId, factory, implementation) {
  if (factory && implementation) return { factory: getAddress(factory), implementation: getAddress(implementation) };
  const n = network(chainId);
  if (n.profile !== PROFILE.FRAME_SIG_8250) throw new Error(`chain ${chainId} does not use the frame-sig-8250 profile`);
  return { factory: getAddress(n.factory), implementation: getAddress(n.implementation) };
}

async function seedTree(mnemonic, chainId, accountIndex, buildTree) {
  const { I, seed } = await treeSecrets(mnemonic, { chainId, account: accountIndex, epoch: 0 });
  const T = buildTree ? await buildTree(I, seed) : lms.buildTree(LMS_TYPE, OTS_TYPE, I, seed);
  if (buildTree) {
    // a tree from elsewhere (a worker, a cache) must be this seed's: a local signature, never sent, has to verify
    const msg = toUtf8Bytes('QRAC tree check (local only, never sent)');
    let ok = false;
    try {
      ok = lms.verify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T), msg,
        lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I, seed, T }, CAPACITY - 1, msg));
    } catch { /* not a tree of this shape */ }
    if (!ok) throw new Error('the key tree from buildTree does not match this seed');
  }
  return { I, seed, T, publicKey: hexlify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T)) };
}

/**
 * One QRAC account on a frame-sig-8250 chain (Daisugi).
 *
 *   rpc           the chain's JSON-RPC: a URL, or a function (method, params) => result (rpc.js); node errors must
 *                 carry e.rpc = { message } (httpRpc does)
 *   chainId       default 701563864
 *   factory, implementation   QRACFrameFactory and its implementation (default: networks.js)
 *   mnemonic      the 24 words (kept in this closure; never written to the journal)
 *   accountIndex  the account number of this seed (default 0)
 *   journal       journal.createJournal(...): one per seed and device
 *   buildTree     optional async (I, seed) => T, e.g. a Web Worker (checked against the seed)
 *   log           optional (message) => void
 *   checkClock    when restoring, refuse a chain view more than 120 s from this computer's clock (default true).
 *                 false is for local test nodes only (a stale view can put the restoring key on a key another device
 *                 signed): it is refused on the known networks
 *   pollMs        receipt polling interval (default 3000)
 */
export function frameSigAccount({ rpc, chainId = CHAIN_ID, factory, implementation, mnemonic, accountIndex = 0, journal,
  buildTree, log = () => {}, checkClock = true, pollMs = 3000 }) {
  if (!rpc || !journal || !mnemonic) throw new Error('rpc, journal and mnemonic are required');
  if (!Number.isSafeInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
    throw new Error('the account number must be a whole number from 0');
  }
  if (!checkClock && NETWORKS[Number(chainId)]) throw new Error('checkClock: false is for local test nodes only');
  const R = asRpc(rpc);
  const CHAIN = String(chainId);
  const id = accountId(CHAIN, accountIndex);
  const D = addresses(chainId, factory, implementation);
  const plans = new WeakSet();
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  let tree = null;
  let genesis = null;
  let deployedChecked = false;

  // ---- reads ---------------------------------------------------------------------------------------------------------

  async function call(to, fn, args = [], iface = ACCOUNT) {
    return iface.decodeFunctionResult(fn, await R('eth_call', [{ to, data: iface.encodeFunctionData(fn, args) }, 'latest']));
  }
  const getCode = (a) => R('eth_getCode', [a, 'latest']);
  const getBalance = async (a) => BigInt(await R('eth_getBalance', [a, 'latest']));
  async function head() {
    const b = await R('eth_getBlockByNumber', ['latest', false]);
    return { number: BigInt(b.number), timestamp: BigInt(b.timestamp), baseFee: BigInt(b.baseFeePerGas || 0) };
  }
  async function nonceSeq(address, key, block = 'latest') {
    return BigInt(await R('eth_getStorageAt', [F.NONCE_MANAGER, F.nonceSlot(address, key), block]));
  }

  /** The chain must be `chainId`; its genesis hash tells a reset devnet from the one the journal saw. */
  async function chainGenesis() {
    if (genesis) return genesis;
    const [cid, g] = await R.batch([['eth_chainId', []], ['eth_getBlockByNumber', ['0x0', false]]]);
    if (BigInt(cid) !== BigInt(chainId)) throw new Error(`the RPC is on chain ${BigInt(cid)}, not ${chainId}`);
    genesis = g.hash;
    return genesis;
  }

  async function getTree() {
    tree ??= await seedTree(mnemonic, chainId, accountIndex, buildTree);
    return tree;
  }

  async function record() {
    return (await journal.read()).accounts[id] || null;
  }

  const isActivated = (a) => !!(a?.activated && a.activated.genesis === genesis);

  /** One-time keys (epoch 0) in [from, to] whose EIP-8250 nonce key the chain shows as used, read at one block. */
  async function usedLeaves(address, block = 'latest', from = 0, to = CAPACITY - 1) {
    const leaves = [];
    for (let l = Math.max(0, from); l <= Math.min(to, CAPACITY - 1); l++) leaves.push(l);
    const used = new Set();
    for (let i = 0; i < leaves.length; i += 128) {
      const part = leaves.slice(i, i + 128);
      const res = await R.batch(part.map((l) => ['eth_getStorageAt', [F.NONCE_MANAGER, F.nonceSlot(address, F.frameNonceKey(0, l)), block]]));
      res.forEach((v, k) => { if (BigInt(v) !== 0n) used.add(part[k]); });
    }
    return used;
  }

  // ---- the account record ----------------------------------------------------------------------------------------------

  /**
   * Key tree, address and journal record of this account. The address is computed here and must match the factory's
   * own answer. A record created for an address that already has code or funds is locked until it is restored.
   */
  async function open() {
    await chainGenesis();
    const t = await getTree();
    const address = F.predictAddress(D.factory, D.implementation, t.publicKey);
    const [onchain] = await call(D.factory, 'predictAddress', [t.publicKey], FACTORY);
    if (getAddress(onchain) !== address) throw new Error(`the factory predicts ${onchain} but this SDK computes ${address}: refusing to continue`);
    const mineOrThrow = (acct) => {
      if (acct && lower(acct.trees?.[0]?.publicKey) !== lower(t.publicKey)) throw new Error(`the journal's account ${id} belongs to another 24-word key`);
      if (acct && acct.address && getAddress(acct.address) !== address) throw new Error(`the journal's account ${id} has another address`);
    };
    const old = await record();
    mineOrThrow(old);
    let locked = null;
    let lockKind = null;
    if (!old) {
      const [code, bal] = await Promise.all([getCode(address), getBalance(address)]);
      if (code !== '0x') [locked, lockKind] = [LOCK_TEXT, 'unknown-activity'];
      else if (bal > 0n) [locked, lockKind] = [FUNDS_LOCK_TEXT, 'unexpected-funds'];
    }
    await journal.update((j) => {
      mineOrThrow(j.accounts[id]);
      j.accounts[id] ??= {
        id, chainId: CHAIN, accountIndex, address, lmsType: LMS_TYPE, otsType: OTS_TYPE, currentEpoch: 0,
        trees: { 0: { I: hexlify(t.I), publicKey: t.publicKey, nextLeaf: 0 } }, locked, lockKind, frame: true,
        profile: PROFILE.FRAME_SIG_8250, activated: null, fundingExpected: null,
      };
      j.accounts[id].address ??= address;
    });
    const a = await record();
    if (a.locked) log(`Account ${id} (${address}) is locked: ${a.locked}`);
    return a;
  }

  async function requireAccount() {
    await chainGenesis();
    const a = await record();
    if (!a) throw new Error('open the account first');
    if (a.locked) throw new Error('signing is locked for this account: ' + a.locked);
    return a;
  }

  /** Deployed account: it must be ours (same public key) and at key epoch 0. */
  async function checkDeployed(a) {
    if (deployedChecked) return;
    const [[pk], [ep]] = await Promise.all([call(a.address, 'publicKey'), call(a.address, 'epoch')]);
    if (lower(pk) !== lower(a.trees[0].publicKey)) throw new Error('the account on chain has another public key');
    if (ep !== 0n) throw new Error(`the account is at key epoch ${ep}; this profile only signs with epoch 0`);
    deployedChecked = true;
  }

  async function lockAccount(reason, kind = 'unknown-activity') {
    await journal.update((j) => { [j.accounts[id].locked, j.accounts[id].lockKind] = [reason, kind]; });
    log(`Account ${id} locked: ${reason}`);
  }

  async function markActivated(via) {
    await journal.update((j) => { j.accounts[id].activated = { genesis, ...via, at: new Date().toISOString() }; });
  }

  const ownDeploy = (j) => j.log.some((e) => e.accountId === id && !e.imported && e.deploy
    && ['signed', 'submitted', 'confirmed', 'failed'].includes(e.status));

  /**
   * The account has code on chain but this journal never saw it created. If no creating transaction of ours could have
   * landed, another device with the same seed created it: lock (restoring clears it, importing a journal never does).
   */
  async function adoptDeployed() {
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (acct.activated && acct.activated.genesis === genesis) return;
      acct.activated = { genesis, via: 'code on chain', at: new Date().toISOString() };
      if (!ownDeploy(j)) [acct.locked, acct.lockKind] = [LOCK_TEXT, 'unknown-activity'];
    });
  }

  /**
   * Call before this process (or its user) funds the address: funds that show up are then expected. Returns false
   * (and decides on the lock) when funds are already there, since they were not asked for now.
   */
  async function expectFunding(via = 'transfer') {
    const a = await record();
    if (!a) throw new Error('open the account first');
    const [code, bal] = await Promise.all([getCode(a.address), getBalance(a.address)]);
    if (bal > 0n) {
      await checkUnexpectedFunds(a, code, bal);
      return false;
    }
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (acct && !acct.fundingExpected) acct.fundingExpected = { via: String(via), at: new Date().toISOString() };
    });
    return true;
  }

  /** Not on chain, holds funds, never asked for nor any creating transaction of ours: another device may be creating it. */
  async function checkUnexpectedFunds(a, code, balance) {
    if (code !== '0x' || !balance) return false;
    let locked = false;
    await journal.update((j) => {
      locked = false; // the callback may run again on a fresher journal
      const acct = j.accounts[id];
      const fe = acct?.fundingExpected;
      const expected = fe && !(fe.via === 'sponsor' && !fe.tx); // a sponsor request that never got an answer does not count
      if (!acct || acct.locked || expected || (acct.activated && acct.activated.genesis === genesis)) return;
      if (ownDeploy(j)) return;
      [acct.locked, acct.lockKind, locked] = [FUNDS_LOCK_TEXT, 'unexpected-funds', true];
    });
    if (locked) log(`Account ${id} locked: ${FUNDS_LOCK_TEXT}`);
    return locked;
  }

  /** After an explicit confirmation of the user: they sent the funds themselves. Only for the unexpected-funds lock. */
  async function unlockOwnFunds() {
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (acct?.lockKind !== 'unexpected-funds' || !acct.locked) throw new Error('this lock can only be lifted by restoring the account from the chain');
      [acct.locked, acct.lockKind] = [null, null];
      acct.fundingExpected = { via: 'unlocked by the user (own funds)', at: new Date().toISOString() };
    });
    log(`Account ${id} unlocked by the user: the funds were their own.`);
  }

  /**
   * Record a funder's answer for an expected funding: its transaction hash. `repeat`: the funder says it had already
   * funded this address for another request (the QRAC.me sponsor answers repeat: true). Unless that earlier transfer is
   * the one this journal recorded, another device with the same words asked for it and may be creating the account
   * with the same next one-time key: the account is locked (unexpected funds), as the Daisugi page does.
   */
  async function noteFunding(tx, { repeat = false } = {}) {
    let locked = false;
    await journal.update((j) => {
      locked = false;
      const acct = j.accounts[id];
      if (!acct?.fundingExpected) return;
      if (repeat && acct.fundingExpected.tx !== tx) {
        if (!acct.locked) [acct.locked, acct.lockKind, locked] = [FUNDS_LOCK_TEXT, 'unexpected-funds', true];
        return;
      }
      acct.fundingExpected.tx = tx;
    });
    if (locked) {
      log(`Account ${id} locked: the funder had already funded this address for another request.`);
      throw new Error('signing is locked for this account: ' + FUNDS_LOCK_TEXT);
    }
  }

  // ---- journal transitions ----------------------------------------------------------------------------------------------

  const isStaleReserved = (e) => e.status === 'reserved' && Date.now() - Date.parse(e.createdAt) > STALE_RESERVED_MS;
  // entries imported from another device's journal are history only: never in flight here, never re-sent from here
  const inFlightIn = (j) => j.log.find((e) => e.accountId === id && !e.imported
    && (BLOCKING.includes(e.status) || (e.status === 'reserved' && !isStaleReserved(e))));
  const inFlightText = (e) => `one-time key #${e.leaf} has a transaction in flight`
    + `${e.deadline && e.deadline !== NO_DEADLINE ? ` (it can be included until chain time ${Number(e.deadline)})` : ''}: `
    + 'wait for its receipt or its deadline before signing another';

  /** Reserve the next one-time key, under the journal lock, only if nothing of this account is in flight. */
  async function reserve(a, meta) {
    return journal.update((j) => {
      const acct = j.accounts[id];
      if (!acct) throw new Error('unknown account in journal');
      if (acct.address !== a.address || lower(acct.trees?.[0]?.publicKey) !== lower(a.trees?.[0]?.publicKey)) {
        throw new Error('this account changed meanwhile (another key was loaded): prepare again');
      }
      if (acct.locked) throw new Error('signing is locked for this account: ' + acct.locked);
      const busy = inFlightIn(j);
      if (busy) throw new Error(inFlightText(busy));
      const t = acct.trees[0];
      if (t.nextLeaf >= CAPACITY - RENEWAL_RESERVE) throw new Error('this account has used all its one-time keys for transfers');
      const leaf = t.nextLeaf;
      t.nextLeaf = leaf + 1;
      const entry = { id: `${id}:0:${leaf}`, accountId: id, epoch: 0, leaf, kind: 1, frame: true, chainId: CHAIN,
        account: a.address, status: 'reserved', createdAt: new Date().toISOString(), ...meta };
      j.log.push(entry);
      return { ...entry };
    });
  }

  /** Move a journal entry to a new state only from the expected one(s). */
  async function transition(entryId, from, patch) {
    return journal.update((j) => {
      const e = j.log.find((x) => x.id === entryId);
      if (!e) throw new Error('journal entry not found: ' + entryId);
      if (!from.includes(e.status)) throw new Error(`journal entry ${entryId} is "${e.status}", expected ${from.join(' or ')}`);
      Object.assign(e, patch, { updatedAt: new Date().toISOString() });
      return { ...e };
    });
  }

  const entry = async (entryId) => (await journal.read()).log.find((x) => x.id === entryId) || null;

  /**
   * A receipt for one of our transactions: success only if every SENDER frame succeeded. A failed deploy frame with code
   * at the address means the account already existed (anyone can call the factory's mint): the actions still ran.
   */
  async function finish(a, e, r) {
    const frs = r.frameReceipts || [];
    const modes = e.modes || [];
    const bad = modes.map((m, i) => (m === F.MODE.SENDER && frs[i]?.status !== '0x1' ? i : -1)).filter((i) => i >= 0);
    const ok = r.status === '0x1' && bad.length === 0;
    const gas = frs.map((f) => `${Number(f.executionGasUsed ?? f.gasUsed)}${Number(f.stateGasUsed || 0) ? `+${Number(f.stateGasUsed)}` : ''}`);
    let note = ok ? '' : `included, but frame(s) ${bad.join(', ')} failed: gas was paid, the action did not happen`;
    const deployFailed = e.deploy && modes[1] === F.MODE.DEFAULT && frs[1]?.status !== '0x1';
    if (deployFailed && (await getCode(a.address)) !== '0x') note = `${note ? note + '; ' : ''}the account already existed`;
    try {
      await transition(e.id, BLOCKING, { status: ok ? 'confirmed' : 'failed', block: Number(r.blockNumber), gasUsed: Number(r.gasUsed),
        frameGas: gas, raw: null, note });
    } catch (err) {
      const cur = await entry(e.id); // another process closed it first
      if (cur && ['confirmed', 'failed'].includes(cur.status)) return { ok: cur.status === 'confirmed', receipt: r, bad };
      throw err;
    }
    if (e.deploy && modes[1] === F.MODE.DEFAULT) {
      if (frs[1]?.status === '0x1') await markActivated({ txHash: e.txHash, block: Number(r.blockNumber) });
      else if (deployFailed && note.includes('already existed')) await adoptDeployed();
    }
    log(`Transaction ${e.txHash} ${ok ? 'confirmed' : 'included with a failed action'} in block ${Number(r.blockNumber)}.`);
    return { ok, receipt: r, bad };
  }

  /**
   * Resolve this account's in-flight entries: receipt -> confirmed/failed; past the deadline on chain (and long enough
   * here) with the nonce key still unused -> expired; otherwise re-send the same bytes.
   */
  async function settle() {
    await chainGenesis();
    const a = await record();
    if (!a) return;
    for (const e of (await journal.read()).log.filter((x) => x.accountId === id && !x.imported && isStaleReserved(x) && !x.raw)) {
      await transition(e.id, ['reserved'], { status: 'burned', note: 'reserved but never signed; this one-time key is retired' }).catch(() => {});
    }
    const open = (await journal.read()).log.filter((x) => x.accountId === id && !x.imported && BLOCKING.includes(x.status));
    if (!open.length) return;
    const h = await head();
    for (const e of open) {
      const r = await R('eth_getTransactionReceipt', [e.txHash]).catch(() => null);
      if (r) { await finish(a, e, r); continue; }
      const pastDeadline = h.timestamp > BigInt(e.deadline);
      const waitedHere = Date.now() - Date.parse(e.signedAt || e.createdAt) > Number(EXPIRY_SECONDS) * 1000;
      if (pastDeadline && waitedHere) {
        // read the nonce key at the block whose time is already past the deadline (a lagging node answers an error)
        const seq = await nonceSeq(a.address, BigInt(e.nonceKey), q(h.number)).catch(() => null);
        if (seq === 0n) {
          const late = await R('eth_getTransactionReceipt', [e.txHash]).catch(() => null);
          if (late) { await finish(a, e, late); continue; }
          await transition(e.id, BLOCKING, { status: 'expired', raw: null, note: 'not included before its deadline: it can never be included now' });
          log(`One-time key #${e.leaf}: its transaction expired unused.`);
        } else if (seq != null && h.timestamp > BigInt(e.deadline) + 900n) {
          // its nonce key is used, yet our transaction has no receipt 15 minutes after its deadline: another device may
          // have signed with the same one-time key
          await transition(e.id, BLOCKING, { status: 'unknown', raw: null, note: 'its one-time key was used on chain by a transaction this journal cannot find' });
          await lockAccount('one of its one-time keys was used on chain by a transaction this journal did not send. ' + LOCK_TEXT);
        }
        continue; // nonce key used: wait for the receipt
      }
      if (e.anchor && Number.isInteger(e.last) && e.leaf - 1 > e.last) {
        const moved = await usedLeaves(a.address, 'latest', e.last + 1, e.leaf - 1).catch(() => new Set());
        if (moved.size) { // another device used keys since: this restoring transaction must not go out any more
          await transition(e.id, BLOCKING, { status: 'unknown', raw: null, note: 'the chain moved on before it was included: not sent again' });
          await lockAccount('another device used this account while it was being restored. ' + LOCK_TEXT);
          continue;
        }
      }
      if (e.raw && (e.status !== 'rejected' || e.anchor)) R('eth_sendRawTransaction', [e.raw]).catch(() => {}); // same bytes
    }
  }

  /** Settle until nothing of this account is in flight (or give up after `tries`). */
  async function waitSettled(onTick, tries = 200) {
    for (let i = 0; i < tries; i++) {
      await settle();
      const busy = inFlightIn(await journal.read());
      if (!busy) return;
      onTick?.(busy);
      await sleep(Math.max(pollMs, 1000));
    }
    throw new Error('a transaction is still in flight; try again later');
  }

  /** The account as the chain and this journal see it, after settling. */
  async function state() {
    await settle();
    const a = await record();
    if (!a) return null;
    const [code, balance] = await Promise.all([getCode(a.address), getBalance(a.address)]);
    const busy = inFlightIn(await journal.read());
    return {
      address: a.address, onChain: code !== '0x', balance, activated: isActivated(a), nextLeaf: a.trees[0].nextLeaf,
      keysLeft: Math.max(0, CAPACITY - RENEWAL_RESERVE - a.trees[0].nextLeaf), locked: a.locked || null,
      lockKind: a.lockKind || null, inFlight: busy ? { leaf: busy.leaf, status: busy.status, txHash: busy.txHash || null, text: inFlightText(busy) } : null,
    };
  }

  // ---- transactions -----------------------------------------------------------------------------------------------------

  /**
   * Everything that needs the network, before any one-time key is reserved: chain head, code, balance, the account's
   * message encoding, and a simulation of the call from the account. Returns a plan for signAndSend() (one minute).
   * `value` in wei. activateOnly: the account's first transaction with no action (it calls itself).
   */
  async function prepare({ to, value = 0n, data = '0x', activateOnly = false } = {}) {
    await settle();
    let a = await requireAccount();
    const busy = inFlightIn(await journal.read());
    if (busy) throw new Error(inFlightText(busy));
    const [h, code, balance] = await Promise.all([head(), getCode(a.address), getBalance(a.address)]);
    const deploy = code === '0x';
    if (deploy && (await checkUnexpectedFunds(a, code, balance))) throw new Error('signing is locked for this account: ' + FUNDS_LOCK_TEXT);
    if (deploy && isActivated(a)) throw new Error('the network has not caught up with this account yet: retry in a few seconds');
    if (!deploy) {
      await checkDeployed(a);
      if (!isActivated(a)) await adoptDeployed();
      a = await record();
      if (a.locked) throw new Error('signing is locked for this account: ' + a.locked);
      if (activateOnly) throw new Error('this account already exists on chain');
    }
    const probe = keccak256(toUtf8Bytes(`QRAC probe ${h.number}`));
    const [encoded] = await call(D.implementation, 'frameMessage', [probe]);
    if (lower(encoded) !== lower(F.frameMessage(probe))) throw new Error('the account signs another message format: refusing to sign');

    let action;
    let summary;
    value = BigInt(value);
    if (value < 0n) throw new Error('value must not be negative');
    if (activateOnly) {
      if (value || (data && data !== '0x') || to) throw new Error('activateOnly takes no call');
      action = F.frame(F.MODE.SENDER, 0, a.address, ACTIVATION_GAS, 0n, 0n, '0x'); // a no-op: call itself, no value, no data
      summary = 'create the account (its first transaction)';
    } else {
      if (!to) throw new Error('to is required');
      const target = getAddress(String(to).trim());
      data = String(data || '0x').trim() || '0x';
      if (!isHexString(data)) throw new Error('data must be hex (0x…)');
      let gas = SENDER_GAS;
      try {
        const est = BigInt(await R('eth_estimateGas', [{ from: a.address, to: target, value: q(value), data }]));
        if (est + 10_000n > gas) gas = est + 10_000n;
      } catch (e) {
        const m = explain(e);
        if (/revert|insufficient|out of gas|invalid opcode/i.test(m)) throw new Error(`this action would fail: ${m}`);
        log(`Action simulation unavailable (${m}); using ${gas} gas for it.`);
      }
      action = F.frame(F.MODE.SENDER, 0, target, gas, 0n, value, data);
      const n = getBytes(data).length;
      summary = `send ${formatEther(value)} ETH to ${target}${n ? ` with ${n} bytes of data` : ''}`;
    }
    const deadline = h.timestamp + EXPIRY_SECONDS;
    const price = 2n * h.baseFee + PRIORITY_FEE;
    const pk = a.trees[0].publicKey;
    const address = a.address;
    const build = (leaf, maxFee = 0n) => (deploy
      ? F.selfDeployTx({ chainId: CHAIN, account: address, factory: D.factory, publicKey: pk, leaf, actions: [action],
        signatureLength: SIG_LEN, maxFee, maxPriorityFeePerGas: PRIORITY_FEE, deadline })
      : F.qracTx({ chainId: CHAIN, account: address, epoch: 0, leaf, actions: [action], signatureLength: SIG_LEN, maxFee,
        maxPriorityFeePerGas: PRIORITY_FEE, deadline }));
    const maxFee = (F.totalGas(build(0)) + INTRINSIC_MARGIN + 16n * BigInt(getBytes(data).length)) * price;
    if (balance < maxFee + value) {
      throw new Error(`the account holds ${formatEther(balance)} ETH; this needs ${formatEther(maxFee + value)} `
        + `(${formatEther(value)} to send plus up to ${formatEther(maxFee)} of gas, held while it is pending)`);
    }
    const plan = Object.freeze({ accountId: id, address, deploy, summary, deadline, maxFee, value, balance,
      draft: build(0, maxFee), build, at: Date.now() });
    plans.add(plan);
    return plan;
  }

  /** Never sign a key more than MAX_AHEAD past the last one used on chain, nor one at or before a key used ahead. */
  async function checkAhead(a, leaf) {
    const ahead = await usedLeaves(a.address, 'latest', leaf, Math.min(leaf + 3 * MAX_AHEAD - 1, CAPACITY - 1));
    if (ahead.size) {
      await lockAccount(`one-time keys from #${Math.min(...ahead)} on were used by another device. ${LOCK_TEXT}`);
      throw new Error('another device used this account ahead of this journal: restore it from the chain');
    }
    if (leaf < MAX_AHEAD) return;
    const recent = await usedLeaves(a.address, 'latest', leaf - MAX_AHEAD, leaf - 1);
    if (recent.size) return;
    await lockAccount(`${MAX_AHEAD} one-time keys in a row were spent without a confirmed transaction: restore it from the chain to continue.`);
    throw new Error(`${MAX_AHEAD} one-time keys in a row were spent without a confirmed transaction: restore the account from the chain`);
  }

  /** Reserve a one-time key, sign locally, verify, save the bytes, then send them. Resolves when included. */
  async function signAndSend(plan, onStep = () => {}) {
    if (!plans.has(plan)) throw new Error('sign only a plan made by prepare() of this account');
    if (Date.now() - plan.at > PLAN_MAX_AGE_MS) throw new Error('this plan is more than a minute old: prepare again');
    const a = await requireAccount();
    if (a.address !== plan.address) throw new Error('this plan is for another account');
    const planned = a.trees[0].nextLeaf;
    const modes = plan.build(planned, plan.maxFee).frames.map((f) => f.mode); // from the builder, not the plan's copy
    await checkAhead(a, planned); // before reserving: a refusal burns no key
    const e0 = await reserve(a, { summary: plan.summary, deploy: plan.deploy, modes, deadline: plan.deadline.toString() });
    const key = F.frameNonceKey(0, e0.leaf);
    try {
      if (e0.leaf !== planned) await checkAhead(a, e0.leaf); // another process reserved in between: check this key too
      if ((await nonceSeq(a.address, key)) !== 0n) {
        await lockAccount(`one-time key #${e0.leaf} was already used on chain by another device. ${LOCK_TEXT}`);
        throw new Error(`one-time key #${e0.leaf} was already used on chain: restore the account from the chain`);
      }
      let tx = plan.build(e0.leaf, plan.maxFee);
      const h = F.sigHash(tx);
      const message = F.frameMessage(h);
      const t = await getTree();
      if (lower(t.publicKey) !== lower(a.trees[0].publicKey)) throw new Error('this account belongs to another 24-word key');
      const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: t.I, seed: t.seed, T: t.T }, e0.leaf, getBytes(message));
      if (!lms.verify(getBytes(t.publicKey), getBytes(message), sig)) throw new Error('local signature check failed');
      tx = F.withSignature(tx, 0, sig);
      const raw = F.raw(tx);
      const hash = F.txHash(tx);
      await journal.update((j) => {
        const cur = j.log.find((x) => x.id === e0.id);
        if (cur?.status !== 'reserved' || isStaleReserved(cur)) throw new Error('this one-time key reservation expired before signing; prepare again');
        const other = j.log.find((x) => x.accountId === id && !x.imported && x.id !== e0.id && BLOCKING.includes(x.status));
        if (other) throw new Error(inFlightText(other));
        Object.assign(cur, { status: 'signed', raw, txHash: hash, sigHash: h, nonceKey: key.toString(), signedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString() });
      });
      log(`Signed with one-time key #${e0.leaf}: ${hash}`);
      onStep('signed', { leaf: e0.leaf, sigBytes: sig.length, hash, nonceKey: key, deploy: plan.deploy });
      return await broadcast(a, await entry(e0.id), onStep);
    } catch (err) {
      const cur = await entry(e0.id);
      if (cur?.status === 'reserved') await transition(e0.id, ['reserved'], { status: 'burned', note: explain(err) }).catch(() => {});
      throw err;
    }
  }

  async function broadcast(a, e, onStep = () => {}, opts = {}) {
    try {
      await R('eth_sendRawTransaction', [e.raw]);
    } catch (err) {
      const m = explain(err);
      const v = verdict(err);
      if (opts.firstAnchor && /already ?known|already imported/i.test(v)) {
        await transition(e.id, ['signed'], { status: 'unknown', raw: null, note: 'another device sent the same restoring transaction at the same time' });
        await lockAccount('another device restored this account at the same time. ' + LOCK_TEXT);
        throw new Error('another device restored this account at the same time: wait until that is included, then restore again here');
      }
      if (!/already ?known|already imported/i.test(v)) {
        // no JSON-RPC answer (network cut, timeout, bad gateway) or a transient one: the bytes may be out there, so the
        // entry stays 'signed' and settle() re-sends the same bytes until there is a receipt or the deadline passes
        if (!v || /timeout|timed out|deferred|busy|rate limit|too many|unavailable|upstream attempts|HTTP 5|^relay:|internal error|exceeded/i.test(v)) {
          log(`Send not confirmed (${m}); the same bytes will be re-sent.`);
          throw new Error(`the network did not confirm the send (${m}); settle() retries it with the same bytes`);
        }
        await transition(e.id, ['signed'], { status: 'rejected', note: m });
        onStep('rejected', m);
        throw new Error(`rejected by the mempool: ${m}. This one-time key is retired; sign again once its deadline passes`);
      }
    }
    await transition(e.id, ['signed', 'submitted'], { status: 'submitted' });
    onStep('submitted', e.txHash);
    log(`Accepted by the mempool: ${e.txHash}`);
    for (let i = 0; i < 100; i++) {
      await sleep(pollMs);
      const r = await R('eth_getTransactionReceipt', [e.txHash]).catch(() => null);
      if (r) {
        const out = await finish(a, await entry(e.id), r);
        onStep(out.ok ? 'confirmed' : 'failed', out);
        return { ...out, hash: e.txHash, leaf: e.leaf };
      }
    }
    throw new Error('accepted, but not included yet: settle() in a minute');
  }

  /** The account's first transaction, which creates it. Fund the address first (expectFunding() before sending). */
  async function create(onStep = () => {}) {
    let a = await open();
    if (a.locked) throw new Error(a.locked);
    await waitSettled((busy) => onStep('waiting', busy));
    a = await record();
    if (isActivated(a) || (await getCode(a.address)) !== '0x') return { already: true, address: a.address };
    if ((await getBalance(a.address)) === 0n) throw new Error(`fund ${a.address} first: its first transaction pays its own gas`);
    return { address: a.address, ...(await signAndSend(await prepare({ activateOnly: true }), onStep)) };
  }

  /** Send value and/or call data to `to` (one action per transaction), end to end. Creates the account if needed. */
  async function send({ to, value = 0n, data = '0x' }, onStep = () => {}) {
    return signAndSend(await prepare({ to, value, data }), onStep);
  }

  /**
   * Restore an account whose journal is lost or behind. Keys up to the last used on chain + MAX_AHEAD may hold
   * signatures that never reached a block: they are retired. The next key signs the restoring transaction (ANCHOR_V1),
   * whose bytes depend only on that chain state; the account pays its gas. Only after the user confirms no other device
   * is still sending from the account.
   */
  async function restore(onStep = () => {}) {
    await chainGenesis();
    const a = await record();
    if (!a) throw new Error('open the account first');
    if ((await getCode(a.address)) === '0x') throw new Error('this account is not on chain yet: there is nothing to restore');
    await checkDeployed(a);
    const [nonce] = await call(a.address, 'nonce');
    if (nonce !== 0n) throw new Error('this account was also used through submit(): restoring is not supported for it');
    const h = await head();
    if (checkClock && Math.abs(Number(h.timestamp) - Date.now() / 1000) > 120) {
      throw new Error('the network view is not fresh (a node behind, or this computer\'s clock is off): try again in a minute');
    }
    onStep('scan');
    const used = await usedLeaves(a.address, q(h.number));
    const last = used.size ? Math.max(...used) : -1;
    if ((await head()).number < h.number) throw new Error('the network view went backwards during the scan: try again');
    const leaf = last + 1 + RESTORE_GAP;
    if (leaf >= CAPACITY - RENEWAL_RESERVE) throw new Error('too few one-time keys would be left: use another account number');
    const NOT_SIGNED = ['reserved', 'burned', 'aborted'];
    const signedPast = (j) => j.log.some((e) => e.accountId === id && e.leaf >= leaf && !NOT_SIGNED.includes(e.status) && !(e.anchor && e.leaf === leaf));
    if (signedPast(await journal.read())) throw new Error('this journal signed one-time keys past the restore point: it does not need restoring');
    let tx = F.anchorTx(CHAIN, a.address, leaf, SIG_LEN);
    const balance = await getBalance(a.address);
    if (balance < tx.maxFee) throw new Error(`restoring needs ${formatEther(tx.maxFee)} ETH in the account to pay its restoring transaction`);
    const t = await getTree();
    if (lower(t.publicKey) !== lower(a.trees[0].publicKey)) throw new Error('this account belongs to another 24-word key');
    const hsig = F.sigHash(tx);
    const message = F.frameMessage(hsig);
    const [encoded] = await call(D.implementation, 'frameMessage', [hsig]);
    if (lower(encoded) !== lower(message)) throw new Error('the account signs another message format: refusing to sign');
    const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: t.I, seed: t.seed, T: t.T }, leaf, getBytes(message));
    if (!lms.verify(getBytes(t.publicKey), getBytes(message), sig)) throw new Error('local signature check failed');
    tx = F.withSignature(tx, 0, sig);
    const raw = F.raw(tx);
    const hash = F.txHash(tx);
    const key = F.frameNonceKey(0, leaf);
    const entryId = `${id}:0:${leaf}`;
    const at = new Date().toISOString();
    // only this journal's own anchor counts: an anchor entry imported from another device's journal is a twin's
    const mine = (await journal.read()).log.find((e) => e.id === entryId && e.anchor && !e.imported);
    // our own anchor at this key that is no longer in flight (a twin sent the same bytes first, or the chain moved):
    // restoring again now would unlock this journal next to the twin. Wait until that restoring transaction is
    // included; the chain then shows a later key used, and restoring picks a new key.
    const closed = (e) => e && e.anchor && !e.imported && !BLOCKING.includes(e.status);
    const TWIN = 'another device sent this restoring transaction: wait until it is included, then restore again here';
    if (closed(mine)) throw new Error(TWIN);
    if (!mine && (await R('eth_getTransactionByHash', [hash]).catch(() => null))) {
      throw new Error('another device is restoring this account right now: wait until its restoring transaction is included, then restore again here');
    }
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (acct.address !== a.address || lower(acct.trees?.[0]?.publicKey) !== lower(a.trees?.[0]?.publicKey)) {
        throw new Error('this account changed meanwhile (another key was loaded): try again');
      }
      if (signedPast(j)) throw new Error('this journal signed one-time keys past the restore point');
      if (closed(j.log.find((e) => e.id === entryId))) throw new Error(TWIN);
      acct.trees[0].nextLeaf = Math.max(acct.trees[0].nextLeaf, leaf + 1);
      [acct.locked, acct.lockKind] = [null, null];
      acct.activated = { genesis, via: 'restored from the chain', at };
      const prior = j.log.find((e) => e.id === entryId);
      // an unsigned reservation of that key, or another device's anchor from an imported journal: replace it
      if (prior && (!prior.anchor || prior.imported)) j.log = j.log.filter((e) => e.id !== entryId);
      if (!prior || !prior.anchor || prior.imported) {
        j.log.push({ id: entryId, accountId: id, epoch: 0, leaf, kind: 1, frame: true, chainId: CHAIN, account: a.address, anchor: true, last,
          status: 'signed', raw, txHash: hash, sigHash: hsig, nonceKey: key.toString(), deadline: NO_DEADLINE,
          modes: tx.frames.map((f) => f.mode), deploy: false, createdAt: at, signedAt: at,
          summary: `restore from the chain: keys 0 to ${leaf - 1} retired, restoring transaction with key #${leaf}` });
      }
    });
    log(`Account ${a.address}: restoring transaction signed with one-time key #${leaf} (last used on chain: #${last}).`);
    onStep('signed', { leaf, hash, last });
    return broadcast(a, await entry(entryId), onStep, { firstAnchor: !mine });
  }

  return {
    id, chainId: Number(chainId), factory: D.factory, implementation: D.implementation, getTree, record, open, state,
    expectFunding, noteFunding, unlockOwnFunds, usedLeaves: (from, to, block) => record().then((a) => usedLeaves(a.address, block, from, to)),
    settle, waitSettled, prepare, signAndSend, create, send, restore,
  };
}

/**
 * This seed's accounts on a frame-sig-8250 chain, read only: account numbers from 0 up, while their address has code
 * or funds (three empty numbers in a row end the scan). Builds one key tree per number. Returns { found, free }.
 */
export async function findAccounts({ rpc, chainId = CHAIN_ID, factory, implementation, mnemonic, max = 20, buildTree }) {
  const R = asRpc(rpc);
  const D = addresses(chainId, factory, implementation);
  const found = [];
  let free = null;
  let gaps = 0;
  for (let idx = 0; idx < max; idx++) {
    const t = await seedTree(mnemonic, chainId, idx, buildTree);
    const address = F.predictAddress(D.factory, D.implementation, t.publicKey);
    const [code, bal] = await R.batch([['eth_getCode', [address, 'latest']], ['eth_getBalance', [address, 'latest']]]);
    if (code === '0x' && BigInt(bal) === 0n) {
      free ??= idx;
      if (++gaps >= 3) break;
      continue;
    }
    gaps = 0;
    found.push({ index: idx, address, onChain: code !== '0x', balance: BigInt(bal) });
  }
  return { found, free };
}
