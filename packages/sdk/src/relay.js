// The relay profile (Sepolia, any EVM chain): a QRACAccount obeys only its LMS key; any ordinary wallet delivers the
// signed action and pays the gas, with no power over the account. A port of the QRAC.me wallet's flow (apps/web/js/app.js)
// without the page, with every key-safety rule it has:
//
//  - The account must be this seed's (finding M-01): the factory's clone for the seed's epoch-0 key, or a standalone
//    account the caller deployed and marked as such (attach(address, { standalone: true }); the mark lives in this
//    journal, and importing another journal never copies it). Code and key alone never make an account the user's.
//  - One journal per seed and device. A persistent journal shared by several processes needs a store with
//    compare-and-swap saves (the bundled ones have it): see journal.js.
//  - Never sign a one-time key more than MAX_AHEAD keys past the last one the chain shows as used, and never one the
//    chain shows as used at or past it (finding A-01): either locks the account until it is restored from the chain.
//  - Reserve the key in the journal before signing; never release it; check the chain for it; self-verify.
//  - Restoring from the chain retires the used keys and MAX_AHEAD more, and signs a CANCEL (or ROTATE in the last 8
//    keys) whose bytes depend only on the chain state. The account unlocks only when a delivery carrying this
//    journal's own tag lands (a twin restoring at the same time stays locked).
//
// Every signer is an ethers Signer (the wallet that pays gas). Reads go through `provider`.

import { AbiCoder, Contract, Interface, ZeroAddress, getAddress, getBytes, hexlify, keccak256, randomBytes, toBeHex,
  zeroPadValue } from './eth.js';
import * as enc from './encoding.js';
import { treeSecrets, LMS_TYPE, OTS_TYPE, CAPACITY } from './keys.js';
import * as lms from './lms.js';
import { accountId, RENEWAL_RESERVE } from './journal.js';
import { ACCOUNT_ABI, FACTORY_ABI } from './relay-abi.js';

export const MAX_AHEAD = 64;
export const RESTORE_GAP = MAX_AHEAD;
export const DEFAULT_VALIDITY = 3600; // seconds; 0 = no expiry
const USED_LEAVES_SLOT = 4n; // storage slot of QRACAccount._usedLeaves: key (epoch << 32) | word, 256 keys per word
const NOT_SIGNED = ['reserved', 'aborted', 'burned'];
export const LOCK_TEXT = 'Restore it from the chain to continue, or use another account number.';

export const accountInterface = new Interface(ACCOUNT_ABI);
export const factoryInterface = new Interface(FACTORY_ABI);

function revertData(e) {
  return e?.data ?? e?.info?.error?.data ?? e?.error?.data ?? e?.revert?.data ?? null;
}

/** A readable reason for a failed call: the account's custom error when there is one. */
export function explain(e) {
  const data = revertData(e);
  if (typeof data === 'string' && data.length >= 10) {
    try {
      const pe = accountInterface.parseError(data);
      if (pe) return `${pe.name}(${pe.args.map((a) => String(a)).join(', ')})`;
    } catch { /* not an account error */ }
    try { return 'reverted: ' + AbiCoder.defaultAbiCoder().decode(['string'], '0x' + data.slice(10))[0]; } catch { /* raw */ }
  }
  return e?.shortMessage || e?.reason || e?.message || String(e);
}

const jsonable = (header) => Object.fromEntries(Object.entries(header).map(([k, v]) => [k, typeof v === 'bigint' ? v.toString() : v]));

/**
 * One QRAC account on a relay-profile chain.
 *
 *   provider      ethers Provider for reads (its chain must be `chainId`)
 *   chainId       the chain (number)
 *   factory       QRACFactory address (networks.network(chainId).factory)
 *   mnemonic      the 24 words (kept in this closure; never written to the journal)
 *   accountIndex  the account number of this seed (default 0)
 *   journal       journal.createJournal(...): one per seed and device
 *   buildTree     optional async (I, seed) => T, e.g. a Web Worker (default: lms.buildTree, synchronous)
 *   log           optional (message) => void
 *   checkClock    when restoring, refuse a chain view more than 120 s from this computer's clock (default true; a
 *                 local test node with time travel turns it off)
 */
export function relayAccount({ provider, chainId, factory, mnemonic, accountIndex = 0, journal, buildTree, log = () => {},
  checkClock = true }) {
  if (!provider || !journal || !mnemonic || !factory) throw new Error('provider, journal, mnemonic and factory are required');
  const id = accountId(chainId, accountIndex);
  const trees = new Map();
  const bound = new Map();
  const factoryContract = new Contract(getAddress(factory), FACTORY_ABI, provider);
  const contract = (address, runner) => new Contract(address, ACCOUNT_ABI, runner || provider);

  async function ensureChain(signer) {
    const net = await provider.getNetwork();
    if (Number(net.chainId) !== Number(chainId)) throw new Error(`the provider is on chain ${net.chainId}, not ${chainId}`);
    if (signer) {
      const sn = await signer.provider?.getNetwork();
      if (!sn || Number(sn.chainId) !== Number(chainId)) throw new Error(`the signer is not on chain ${chainId}`);
    }
  }

  /** The seed's key tree for an epoch: { I, seed, T, publicKey (hex) }. Built once, from the seed (never the journal). */
  async function getTree(epoch) {
    if (trees.has(epoch)) return trees.get(epoch);
    const { I, seed } = await treeSecrets(mnemonic, { chainId, account: accountIndex, epoch });
    const T = buildTree ? await buildTree(I, seed) : lms.buildTree(LMS_TYPE, OTS_TYPE, I, seed);
    const t = { I, seed, T, publicKey: hexlify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T)) };
    trees.set(epoch, t);
    return t;
  }

  async function record() {
    return (await journal.read()).accounts[id] || null;
  }

  /** Create this account's journal record (public data only) if missing. Refuses a record of another key. */
  async function ensureRecord() {
    const t0 = await getTree(0);
    return journal.update((j) => {
      const acct = j.accounts[id];
      if (acct) {
        if (String(acct.trees?.[0]?.publicKey).toLowerCase() !== t0.publicKey.toLowerCase()) {
          throw new Error(`the journal's account ${id} belongs to another 24-word key`);
        }
        return acct;
      }
      j.accounts[id] = { id, chainId: String(chainId), accountIndex, address: null, currentEpoch: 0,
        trees: { 0: { I: hexlify(t0.I), publicKey: t0.publicKey, nextLeaf: 0 } }, locked: null };
      return j.accounts[id];
    });
  }

  async function requireAttached() {
    const a = await record();
    if (!a || !a.address) throw new Error('attach (or mint) the account first');
    return a;
  }

  /** The factory address of this seed's account, before it exists. */
  async function predictedAddress() {
    return getAddress(await factoryContract.predictAddress((await getTree(0)).publicKey));
  }

  /** The transaction that mints the account (anyone may send it; the sender gets no rights). */
  async function mintTransaction() {
    return { to: await factoryContract.getAddress(), data: factoryInterface.encodeFunctionData('mint', [(await getTree(0)).publicKey]) };
  }

  /** Mint the account with `signer` (if not minted yet) and attach it. Returns the address. */
  async function mint(signer) {
    await ensureChain(signer);
    await ensureRecord();
    const pk = (await getTree(0)).publicKey;
    const predicted = await predictedAddress();
    let createdHere = false;
    if (!(await factoryContract.isMinted(pk))) {
      const r = await (await signer.sendTransaction(await mintTransaction())).wait();
      createdHere = r.status === 1;
      log(`Minted ${predicted} in block ${r.blockNumber}.`);
    }
    await attachAccount(predicted, { createdHere, standalone: false });
    return predicted;
  }

  async function lock(reason, kind = 'unknown-activity') {
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (!acct || (acct.locked && acct.lockKind !== 'restoring')) return; // keep the first reason
      [acct.locked, acct.lockKind] = [reason, kind];
    });
    log(`Account ${id} locked: ${reason}`);
  }

  /** M-01: is `a.address` this seed's account? { ok, how } or { ok: false, why }. */
  async function checkBinding(a) {
    const key = `${a.address}|${a.standalone ? 's' : ''}`;
    if (bound.has(key)) return bound.get(key);
    const pk0 = (await getTree(0)).publicKey;
    let res;
    if (String(a.trees?.[0]?.publicKey).toLowerCase() !== pk0.toLowerCase()) {
      res = { ok: false, why: 'this journal record is not of the 24-word key loaded (another key for this account number)' };
    } else if (!a.address) {
      res = { ok: false, why: 'the account is not deployed yet' };
    } else if (getAddress(await factoryContract.predictAddress(pk0)) === getAddress(a.address)) {
      res = { ok: true, how: 'factory account' };
    } else if (a.standalone) {
      const c = contract(a.address);
      const code = await provider.getCode(a.address);
      const [used0, ep, pk] = code === '0x' ? [false, null, null]
        : await Promise.all([c.keyFingerprintUsed(keccak256(pk0)), c.epoch(), c.publicKey()]);
      const seedPk = ep === null ? null : (await getTree(Number(ep))).publicKey;
      res = used0 && pk && seedPk && pk.toLowerCase() === seedPk.toLowerCase()
        ? { ok: true, how: 'standalone account' }
        : { ok: false, why: `the standalone account ${a.address} does not run this seed's keys` };
    } else {
      res = { ok: false, why: `the address ${a.address} is not this key's factory account (a standalone account must be attached with { standalone: true })` };
    }
    bound.set(key, res);
    return res;
  }

  /** One-time keys of `epoch` the account marks as used, read from its storage at one block, cross-checked. */
  async function usedLeaves(address, epoch, blockTag = 'latest') {
    const coder = AbiCoder.defaultAbiCoder();
    const words = await Promise.all([0n, 1n, 2n, 3n].map((w) => provider.getStorage(address,
      keccak256(coder.encode(['uint256', 'uint256'], [(BigInt(epoch) << 32n) | w, USED_LEAVES_SLOT])), blockTag)));
    const used = [];
    words.forEach((v, w) => {
      const bits = BigInt(v);
      for (let i = 0; i < 256; i++) if ((bits >> BigInt(i)) & 1n) used.push(w * 256 + i);
    });
    const last = used.length ? used[used.length - 1] : -1;
    // a wrong slot, or a node answering zero, must not read as "no key used"
    const c = contract(address);
    const fine = last >= 0 ? await c.isLeafUsed(epoch, last, { blockTag })
      : Number(epoch) !== 0 || (await c.nonce({ blockTag })) === 0n;
    if (!fine) throw new Error('the account\'s storage does not read as expected: refusing to sign');
    return { used, last };
  }

  /** This journal signed a rotation into `ep`, and one of its rotations is the one that landed. */
  async function ownRotation(a, ep) {
    const rots = (await journal.read()).log.filter((e) => e.accountId === id && !e.imported && e.kind === enc.KIND.ROTATE
      && Number(e.epoch) === ep - 1 && e.signature && !NOT_SIGNED.includes(e.status));
    for (const rot of rots) if (await contract(a.address).isLeafUsed(ep - 1, rot.leaf)) return true;
    return false;
  }

  /** A-01, before reserving: no key at or past `leaf` used on chain, and the last used key at most MAX_AHEAD behind. */
  async function checkAhead(a, epoch, leaf) {
    const { used } = await usedLeaves(a.address, epoch);
    const ahead = used.filter((l) => l >= leaf);
    if (ahead.length) {
      await lock(`one-time keys from #${ahead[0]} on (epoch ${epoch}) were used by another browser or device. ${LOCK_TEXT}`);
      throw new Error('another browser or device used this account ahead of this one: restore it from the chain');
    }
    if (leaf < MAX_AHEAD || used.some((l) => l >= leaf - MAX_AHEAD)) return;
    await lock(`${MAX_AHEAD} one-time keys in a row were spent without a confirmed action. ${LOCK_TEXT}`);
    throw new Error(`${MAX_AHEAD} one-time keys in a row were spent without a confirmed action: restore the account from the chain`);
  }

  /**
   * Attach a deployed account. It must be this seed's (M-01). It is locked when this journal did not create it and never
   * used it, when the chain is at a key epoch this journal did not rotate to, or when the chain shows keys at or past
   * this journal's next key as used (A-01). Restoring from the chain unlocks it.
   */
  async function attach(address, { standalone = false } = {}) {
    return attachAccount(address, { createdHere: false, standalone });
  }

  // createdHere comes only from mint(): a caller saying "I created it" would skip the lock of another device's account
  async function attachAccount(address, { createdHere, standalone }) {
    await ensureChain();
    let a = await ensureRecord();
    address = getAddress(address);
    if ((await provider.getCode(address)) === '0x') throw new Error('no contract at that address');
    if (a.address && getAddress(a.address) !== address && (await checkBinding(a)).ok) {
      throw new Error(`account ${id} already has an account (${a.address}): one key tree serves one account only`);
    }
    const pk0 = (await getTree(0)).publicKey;
    const clone = getAddress(await factoryContract.predictAddress(pk0)) === address;
    if (!clone && (await factoryContract.isMinted(pk0))) {
      throw new Error(`account ${id} of this key already has a factory account: a second account with the same one-time keys is refused`);
    }
    if (!clone && !standalone) throw new Error(`${address} is not this key's factory account: attach it with { standalone: true } only if you deployed it from this seed`);
    const bind = await checkBinding({ ...a, address, standalone: !clone });
    if (!bind.ok) throw new Error(`refusing to attach ${address}: ${bind.why}`);
    const c = contract(address);
    const [pk, epoch] = await Promise.all([c.publicKey(), c.epoch()]);
    const ep = Number(epoch);
    const tree = await getTree(ep);
    if (pk.toLowerCase() !== tree.publicKey.toLowerCase()) throw new Error(`this contract is not controlled by this seed's account ${id} (epoch ${ep})`);
    const { used } = await usedLeaves(address, ep);
    const rotatedHere = ep > (a.currentEpoch || 0) && (await ownRotation({ ...a, address }, ep));
    let reason = null;
    await journal.update((j) => {
      const acc = j.accounts[id];
      acc.address = address;
      if (!clone) acc.standalone = true;
      acc.trees[ep] = { ...(acc.trees[ep] || { nextLeaf: 0 }), I: hexlify(tree.I), publicKey: tree.publicKey };
      if (createdHere) acc.createdHere = true;
      const known = acc.createdHere || j.log.some((e) => e.accountId === id && !e.imported);
      if (ep !== (acc.currentEpoch || 0)) {
        if (rotatedHere) acc.currentEpoch = ep;
        else reason = `the account is at key epoch ${ep} on chain, a rotation this journal did not make. ${LOCK_TEXT}`;
      }
      if (!reason && !createdHere && !known) {
        reason = `this account was created by another browser or device, which may hold signatures this journal does not know. ${LOCK_TEXT}`;
      }
      if (!reason && used.some((l) => l >= acc.trees[ep].nextLeaf)) {
        reason = `the chain shows one-time keys of this account used past this journal. ${LOCK_TEXT}`;
      }
      if (reason && !acc.locked) [acc.locked, acc.lockKind] = [reason, 'unknown-activity'];
    });
    a = await record();
    log(`Attached ${address}${reason ? ` (locked: ${reason})` : ''}`);
    return a;
  }

  // ---- the state, read from the chain ---------------------------------------------------------------------------

  /** Settle pending deliveries, adopt only this journal's own rotations, lock on activity of another device. */
  async function refresh() {
    await ensureChain();
    let a = await requireAttached();
    const bind = await checkBinding(a);
    if (!bind.ok) throw new Error(bind.why);
    if (a.locked && !a.lockKind) { // a lock of the site's earlier version: same way out (restore)
      await journal.update((j) => { if (j.accounts[id].locked && !j.accounts[id].lockKind) j.accounts[id].lockKind = 'unknown-activity'; });
    }
    await settleRestore(a).catch((e) => log(`Restore check: ${explain(e)}`));
    await settleSubmitted().catch((e) => log(`Pending actions check: ${explain(e)}`));
    const c = contract(a.address);
    const [balance, epoch, nonce, verifier, pk] = await Promise.all([
      provider.getBalance(a.address), c.epoch(), c.nonce(), c.verifier(), c.publicKey()]);
    const ep = Number(epoch);
    a = await record();
    if (ep !== (a.currentEpoch || 0)) {
      if (ep > (a.currentEpoch || 0) && (await ownRotation(a, ep)) && a.trees[ep]) {
        await journal.update((j) => { j.accounts[id].currentEpoch = ep; });
      } else {
        await lock(`the account is at key epoch ${ep} on chain, a rotation this journal did not make. ${LOCK_TEXT}`);
      }
    }
    a = await record();
    if (ep === (a.currentEpoch || 0)) {
      const { used } = await usedLeaves(a.address, ep);
      const ahead = used.filter((l) => l >= (a.trees[ep]?.nextLeaf ?? 0));
      if (ahead.length) await lock(`the chain shows one-time key #${ahead[0]} used, past this journal (another browser or device). ${LOCK_TEXT}`);
    }
    a = await record();
    const next = a.trees[a.currentEpoch]?.nextLeaf ?? 0;
    return {
      address: a.address, how: bind.how, balance, epoch: ep, nonce, verifier,
      publicKeyMatches: (await getTree(ep)).publicKey.toLowerCase() === pk.toLowerCase(),
      nextLeaf: next, keysLeft: Math.max(0, CAPACITY - RENEWAL_RESERVE - next), locked: a.locked || null,
      restorePending: a.restorePending && a.lockKind !== 'restoring' ? a.restorePending : null,
    };
  }

  // ---- prepare, sign, submit ---------------------------------------------------------------------------------------

  /**
   * An action to sign: header from the chain, the encoding cross-checked against the contract, each call simulated
   * from the account. No key is touched. `validFor`: seconds (0 = no expiry); `allowedSubmitter`: ZeroAddress = anyone.
   */
  async function prepare({ kind, payload, summary = '', calls = [], allowedSubmitter = ZeroAddress, validFor = DEFAULT_VALIDITY }) {
    if (!Number.isSafeInteger(validFor) || validFor < 0) throw new Error('validFor must be a whole number of seconds (0 = no expiry)');
    if (![enc.KIND.EXECUTE, enc.KIND.ROTATE, enc.KIND.CANCEL].includes(kind)) throw new Error('unknown action kind');
    await ensureChain();
    const a = await requireAttached();
    if (a.locked) throw new Error('signing is locked: ' + a.locked);
    const c = contract(a.address);
    const [epoch, nonce] = await Promise.all([c.epoch(), c.nonce()]);
    if (Number(epoch) !== a.currentEpoch) throw new Error(`on-chain epoch ${epoch} differs from the journal (${a.currentEpoch}); restore the account from the chain`);
    const now = Number((await provider.getBlock('latest')).timestamp);
    const header = { epoch: Number(epoch), nonce: nonce.toString(), kind, allowedSubmitter: getAddress(allowedSubmitter),
      validAfter: 0, validUntil: validFor > 0 ? now + validFor : 0 };
    const candidate = a.trees[a.currentEpoch].nextLeaf;
    const local = enc.authorizationMessage(chainId, a.address, header, candidate, payload);
    const remote = await c.authorizationMessage(enc.headerTuple(header), candidate, payload);
    if (local.toLowerCase() !== remote.toLowerCase()) throw new Error('local encoding differs from the contract: refusing to sign');
    const simulations = [];
    for (const call of calls) {
      try {
        await provider.call({ from: a.address, to: call.target, value: call.value, data: call.data });
        simulations.push({ ok: true });
      } catch (e) {
        simulations.push({ ok: false, why: explain(e) });
      }
    }
    return { kind, header, payload, summary, account: a.address, accountId: id, candidate, simulations };
  }

  /** Sign a prepared action: guards, reserve (persisted), chain check of the key, sign, self-verify. Returns the entry. */
  async function sign(p) {
    await ensureChain();
    let a = await record();
    if (!a || a.address !== p.account || p.accountId !== id) throw new Error('this plan is for another account');
    if (a.locked) throw new Error('signing is locked for this account: ' + a.locked);
    const epoch = p.header?.epoch;
    if (!Number.isInteger(epoch) || epoch !== a.currentEpoch) throw new Error('this plan is for another key epoch: prepare again');
    if (p.kind !== p.header.kind || ![enc.KIND.EXECUTE, enc.KIND.ROTATE, enc.KIND.CANCEL].includes(p.kind)) {
      throw new Error('the plan\'s kind does not match its header: prepare again');
    }
    const tree0 = await getTree(epoch);
    if (tree0.publicKey.toLowerCase() !== String(a.trees?.[epoch]?.publicKey || '').toLowerCase()) {
      throw new Error('this account belongs to another 24-word key than the one loaded');
    }
    const bind = await checkBinding(a);
    if (!bind.ok) throw new Error(bind.why);
    const leaf = a.trees[epoch].nextLeaf;
    await checkAhead(a, epoch, leaf); // before reserving: a refusal burns no key
    const entry = await journal.reserveLeaf(id, epoch, p.kind, CAPACITY, {
      chainId: String(chainId), account: p.account, nonce: p.header.nonce, header: jsonable(p.header),
      payload: p.payload, summary: p.summary,
    });
    try {
      if (entry.leaf !== leaf) throw new Error('another process signed for this account meanwhile: prepare again');
      const message = enc.authorizationMessage(chainId, p.account, p.header, entry.leaf, p.payload);
      if (await contract(p.account).isLeafUsed(epoch, entry.leaf)) {
        await journal.updateEntry(entry.id, { status: 'burned', note: 'leaf already used on-chain (journal was behind)' });
        a = await record();
        await lock(`one-time key #${entry.leaf} was used on chain by another browser or device. ${LOCK_TEXT}`);
        throw new Error(`one-time key #${entry.leaf} was already used on-chain: this journal is behind the chain. Restore the account from the chain.`);
      }
      const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree0.I, seed: tree0.seed, T: tree0.T }, entry.leaf, getBytes(message));
      if (!lms.verify(getBytes(tree0.publicKey), getBytes(message), sig)) throw new Error('self-verification failed');
      // only our own reservation becomes 'signed': a restore that took this key meanwhile keeps its own entry
      const signed = await journal.update((j) => {
        const e = j.log.find((x) => x.id === entry.id);
        if (!e || e.status !== 'reserved' || e.anchor) throw new Error('this key was taken by a restore meanwhile: prepare again');
        Object.assign(e, { status: 'signed', message, signature: hexlify(sig), updatedAt: new Date().toISOString() });
        return { ...e };
      });
      log(`Signed ${enc.KIND_NAME[p.kind]} nonce ${p.header.nonce} with one-time key #${entry.leaf}.`);
      return signed;
    } catch (e) {
      await journal.update((j) => {
        const cur = j.log.find((x) => x.id === entry.id);
        if (cur && cur.status === 'reserved' && !cur.anchor) Object.assign(cur, { status: 'aborted', note: explain(e) });
      });
      throw e;
    }
  }

  async function landedWithMyTag(entry, fromBlock) {
    if (!entry.tag || entry.imported) return null;
    if (!(await contract(entry.account).isLeafUsed(entry.epoch, entry.leaf))) return null;
    const ev = accountInterface.getEvent('AuthorizationUsed');
    const start = Math.max(0, Math.min(Number(entry.signedBlock ?? fromBlock), fromBlock) - 5);
    const logs = await provider.getLogs({
      address: entry.account, fromBlock: start, toBlock: fromBlock,
      topics: [ev.topicHash, zeroPadValue(toBeHex(BigInt(entry.nonce)), 32), zeroPadValue(toBeHex(entry.epoch), 32)],
    });
    for (const l of logs) {
      const parsed = accountInterface.parseLog(l);
      if (!parsed || BigInt(parsed.args.leaf) !== BigInt(entry.leaf) || Number(parsed.args.kind) !== Number(entry.kind)) continue;
      const tx = await provider.getTransaction(l.transactionHash);
      if (tx && String(tx.data).toLowerCase().endsWith(entry.tag.slice(2).toLowerCase())
        && (await contract(entry.account).isLeafUsed(entry.epoch, entry.leaf))) {
        return provider.getTransactionReceipt(l.transactionHash);
      }
    }
    return null;
  }

  async function failRestore(why) {
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (acct?.lockKind === 'restoring') {
        acct.locked = `${why}. Restore again from this journal before signing from any other device: the restoring `
          + `signature of one-time key #${acct.restorePending?.leaf ?? '?'} may be public, and another device could reach that key. ${LOCK_TEXT}`;
        acct.lockKind = 'unknown-activity';
      }
    });
    log(`Account ${id}: ${why}.`);
  }

  /** A delivery of this journal was confirmed: record it; a rotation moves the epoch; a restore unlocks the account. */
  async function confirmed(entryId, r) {
    const cur = (await journal.read()).log.find((x) => x.id === entryId);
    // read from our provider, not the signer's: the delivery must have reached the account and used this key
    const mined = await provider.getTransactionReceipt(r.hash);
    if (!mined) throw new Error('the delivery is not readable from the provider yet: refresh in a minute');
    if (mined.status !== 1 || !mined.to || getAddress(mined.to) !== getAddress(cur.account)
      || !(await contract(cur.account).isLeafUsed(cur.epoch, cur.leaf))) {
      await journal.updateEntry(entryId, { status: 'reverted', note: 'the delivery did not use this key on the account' });
      if (cur.anchor) await failRestore('the restoring action did not reach the account');
      throw new Error('the delivery did not use this key on the account (another chain, or another transaction)');
    }
    r = mined;
    if (cur?.anchor) {
      const tx = await provider.getTransaction(r.hash);
      if (!tx) throw new Error('the restoring transaction is not readable from this node yet: refresh in a minute');
      if (cur.imported || !cur.tag || !String(tx.data).toLowerCase().endsWith(cur.tag.slice(2).toLowerCase())) {
        await journal.updateEntry(entryId, { status: 'superseded', note: 'the restoring action landed without this journal\'s mark' });
        await failRestore('the restoring action landed without this journal\'s mark (another device delivered it first, or the wallet wraps transactions)');
        return cur;
      }
    }
    const e = await journal.updateEntry(entryId, { status: 'confirmed', gasUsed: String(r.gasUsed), block: r.blockNumber, txHash: r.hash });
    if (e.kind === enc.KIND.ROTATE) {
      await journal.update((j) => { j.accounts[id].currentEpoch = Math.max(j.accounts[id].currentEpoch || 0, e.epoch + 1); });
    }
    if (e.anchor) {
      await journal.update((j) => {
        const acct = j.accounts[id];
        if (acct.lockKind === 'restoring' && acct.restoreId === e.id) {
          [acct.locked, acct.lockKind] = [null, null];
          delete acct.restorePending;
        }
      });
    }
    return e;
  }

  /** Deliver a signed entry (or an exported authorization) with `signer`, who pays gas. Returns the receipt. */
  async function submit(entry, signer) {
    await ensureChain(signer);
    if (entry.chainId != null && Number(entry.chainId) !== Number(chainId)) throw new Error(`this authorization is for chain ${entry.chainId}`);
    // our own entry only if it is the same signed action (id, or account and signature of an exported copy)
    const own = (await journal.read()).log.find((x) => !x.imported && x.signature && x.account === entry.account
      && x.signature === entry.signature && (entry.id == null || x.id === entry.id)) || null;
    const src = own || entry;
    const c = contract(src.account, signer);
    const args = [enc.headerTuple(src.header), src.payload, src.signature];
    await c.submit.staticCall(...args); // fail early with a decoded reason, without spending gas
    // a restoring action carries this journal's tag after the ABI data (the contract ignores trailing bytes)
    const tag = own?.anchor ? own.tag : null;
    const tx = tag
      ? await signer.sendTransaction({ to: src.account, data: c.interface.encodeFunctionData('submit', args) + tag.slice(2) })
      : await c.submit(...args);
    if (own) await journal.updateEntry(own.id, { status: 'submitted', txHash: tx.hash, submitter: await signer.getAddress() });
    let r;
    try {
      r = await tx.wait();
    } catch (e) {
      if (e?.code === 'TRANSACTION_REPLACED' && e.reason === 'repriced' && e.receipt?.status === 1) {
        r = e.receipt; // the wallet sped it up: the same transaction with a higher fee
      } else if (!(e?.code === 'CALL_EXCEPTION' || e?.code === 'TRANSACTION_REPLACED' || e?.receipt)) {
        if (own) await journal.updateEntry(own.id, { note: `no receipt yet: ${explain(e)}` });
        throw new Error(`no receipt yet (${explain(e)}): refresh in a minute (it settles from the chain)`);
      } else {
        let why = e?.code === 'TRANSACTION_REPLACED' ? `replaced in the wallet (${e.reason})` : explain(e);
        try { await c.submit.staticCall(...args); } catch (e2) { why = `did not go through; re-simulating now gives ${explain(e2)}`; }
        const mine = own?.anchor ? await landedWithMyTag(own, e?.receipt?.blockNumber ?? (await provider.getBlockNumber())) : null;
        if (mine?.status === 1) {
          r = mine; // someone delivered this journal's own restoring transaction first
        } else {
          if (own) {
            await journal.updateEntry(own.id, { status: 'reverted', note: why });
            if (own.anchor) await failRestore('the restoring action did not go through');
          }
          throw new Error(why);
        }
      }
      if (own && r.hash !== tx.hash) await journal.updateEntry(own.id, { txHash: r.hash });
    }
    if (own) await confirmed(own.id, r);
    return r;
  }

  /** Own deliveries still 'submitted' (the process stopped, or no answer): settle them from their receipts. */
  async function settleSubmitted() {
    const open = (await journal.read()).log.filter((e) => e.accountId === id && !e.imported && !e.anchor
      && e.status === 'submitted' && e.txHash);
    for (const e of open) {
      const r = await provider.getTransactionReceipt(e.txHash).catch(() => null);
      if (!r) continue;
      if (r.status === 1) await confirmed(e.id, r);
      else await journal.updateEntry(e.id, { status: 'reverted', note: 'reverted on-chain' });
    }
  }

  async function settleRestore(a) {
    if (a.lockKind !== 'restoring' || !a.restoreId) return;
    const e = (await journal.read()).log.find((x) => x.id === a.restoreId && !x.imported);
    if (!e || e.status !== 'submitted' || !e.txHash) return;
    const r = await provider.getTransactionReceipt(e.txHash);
    if (!r) return;
    if (r.status === 1) { await confirmed(e.id, r); return; }
    let mine = null;
    let note = 'reverted on-chain';
    try { mine = await landedWithMyTag(e, r.blockNumber); } catch (err) {
      note = `reverted on-chain; whether a copy of it landed could not be checked (${explain(err)})`;
    }
    if (mine?.status === 1) { await confirmed(e.id, mine); return; }
    await journal.updateEntry(e.id, { status: 'reverted', note });
    await failRestore('the restoring action reverted on-chain (another action used the nonce first)');
  }

  /**
   * Restore an account whose journal is behind or lost. Keys up to the last used on chain + MAX_AHEAD may hold
   * signatures that never landed: they are retired. The next key signs a CANCEL of the current nonce (a ROTATE to the
   * next tree in the last 8 keys), open to any submitter and with no expiry, delivered by `signer`. The account unlocks
   * when that delivery, carrying this journal's tag, is confirmed. Returns { ok, leaf, last }.
   */
  async function restore(signer) {
    await ensureChain(signer);
    let a = await requireAttached();
    if (a.lockKind === 'restoring') {
      await settleRestore(a);
      a = await record();
      const pending = (await journal.read()).log.find((e) => e.id === a.restoreId && e.txHash);
      if (!a.locked) return { ok: true, settled: true, leaf: pending?.leaf, last: pending?.last };
      if (a.lockKind === 'restoring' && pending && pending.status === 'submitted'
        && !(await provider.getTransactionReceipt(pending.txHash)) && (await provider.getTransaction(pending.txHash))) {
        throw new Error('the restoring action is still waiting to be included: check again in a minute');
      }
    }
    const bind = await checkBinding(a);
    if (!bind.ok) throw new Error(bind.why);
    const blk = await provider.getBlock('latest');
    if (checkClock && Math.abs(Number(blk.timestamp) - Date.now() / 1000) > 120) {
      throw new Error('the network view is not fresh (a node behind, or this computer\'s clock is off): try again in a minute');
    }
    const at = blk.number;
    const c = contract(a.address);
    const [epochBn, nonceBn, pk] = await Promise.all([c.epoch({ blockTag: at }), c.nonce({ blockTag: at }), c.publicKey({ blockTag: at })]);
    const ep = Number(epochBn);
    const { last } = await usedLeaves(a.address, ep, at);
    if ((await provider.getBlockNumber()) < at) throw new Error('the network view went backwards during the scan: try again');
    const leaf = last + 1 + RESTORE_GAP;
    if (leaf >= CAPACITY) throw new Error(`no one-time key of this key tree is left past the safety gap (last used #${last}): use another account number`);
    const tree = await getTree(ep);
    if (tree.publicKey.toLowerCase() !== pk.toLowerCase()) throw new Error(`the account's key (epoch ${ep}) is not this seed's`);
    if (await c.isLeafUsed(ep, leaf, { blockTag: at })) throw new Error('the account\'s storage does not read as expected: refusing to sign');
    const rotate = leaf >= CAPACITY - RENEWAL_RESERVE;
    const next = rotate ? await getTree(ep + 1) : null;
    const kind = rotate ? enc.KIND.ROTATE : enc.KIND.CANCEL;
    const payload = rotate ? enc.rotatePayload(next.publicKey, ep + 1) : '0x';
    const header = { epoch: ep, nonce: nonceBn.toString(), kind, allowedSubmitter: ZeroAddress, validAfter: 0, validUntil: 0 };
    const message = enc.authorizationMessage(chainId, a.address, header, leaf, payload);
    const remote = await c.authorizationMessage(enc.headerTuple(header), leaf, payload);
    if (remote.toLowerCase() !== message.toLowerCase()) throw new Error('local encoding differs from the contract: refusing to sign');
    const entryId = `${id}:${ep}:${leaf}`;
    // a signature at or past the restore key, or a reservation there that may be signing right now
    const conflict = (j) => j.log.find((e) => e.accountId === id && Number(e.epoch) === ep && Number(e.leaf) >= leaf
      && (!NOT_SIGNED.includes(e.status) || e.status === 'reserved') && !(e.anchor && e.id === entryId && e.message === message));
    if (conflict(await journal.read())) {
      throw new Error(`this journal already holds a signature of one-time key #${leaf} or later for another message: `
        + 'restoring unblocks once any action of an up-to-date device lands; or use another account number');
    }
    const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree.I, seed: tree.seed, T: tree.T }, leaf, getBytes(message));
    if (!lms.verify(getBytes(tree.publicKey), getBytes(message), sig)) throw new Error('self-verification failed');
    const signature = hexlify(sig);
    const createdAt = new Date().toISOString();
    await journal.update((j) => {
      const acct = j.accounts[id];
      if (!acct || acct.address !== a.address || String(acct.trees?.[0]?.publicKey).toLowerCase() !== String(a.trees?.[0]?.publicKey).toLowerCase()) {
        throw new Error('this account changed meanwhile: try again');
      }
      if (conflict(j)) throw new Error('this journal signed one-time keys at or past the restore point');
      acct.trees[ep] = { ...(acct.trees[ep] || { nextLeaf: 0 }), I: hexlify(tree.I), publicKey: tree.publicKey };
      acct.trees[ep].nextLeaf = Math.max(acct.trees[ep].nextLeaf, leaf + 1);
      if (rotate) acct.trees[ep + 1] = { ...(acct.trees[ep + 1] || { nextLeaf: 0 }), I: hexlify(next.I), publicKey: next.publicKey };
      acct.currentEpoch = ep;
      acct.locked = 'restoring from the chain: waiting for the restoring action to be confirmed';
      acct.lockKind = 'restoring';
      acct.restoreId = entryId;
      acct.restorePending = { leaf, epoch: ep, at: createdAt };
      const prior = j.log.find((e) => e.id === entryId);
      const ownTag = prior && prior.anchor && !prior.imported && prior.message === message ? prior.tag : null;
      j.log = j.log.filter((e) => e.id !== entryId);
      j.log.push({ id: entryId, accountId: id, chainId: String(chainId), account: a.address, epoch: ep, leaf, kind,
        nonce: header.nonce, header: jsonable(header), payload, anchor: true, last, status: 'signed', message, signature,
        signedBlock: at, tag: ownTag || hexlify(randomBytes(16)),
        summary: `restore from the chain: keys up to #${leaf - 1} retired, restoring ${rotate ? `ROTATE to key epoch ${ep + 1}` : 'CANCEL'} with key #${leaf}`,
        createdAt });
    });
    log(`Restoring ${rotate ? 'ROTATE' : 'CANCEL'} signed with one-time key #${leaf} (last used on chain: #${last}).`);
    const entry = (await journal.read()).log.find((e) => e.id === entryId);
    try {
      await submit(entry, signer);
    } catch (e) {
      const j = await journal.read();
      if (j.accounts[id]?.lockKind === 'restoring' && j.log.find((x) => x.id === entryId)?.status !== 'submitted') {
        await failRestore(`the restoring action did not go through (${explain(e)})`);
      }
      throw e;
    }
    return { ok: !(await record()).locked, leaf, last };
  }

  // ---- conveniences ------------------------------------------------------------------------------------------------

  /** Prepare and sign calls ([{ target, value, data, checkReturn }], all or nothing). Returns the signed entry. */
  async function execute(calls, opts = {}) {
    if (!calls.length) throw new Error('add at least one call');
    const plan = await prepare({ summary: `${calls.length} call(s)`, ...opts, kind: enc.KIND.EXECUTE,
      payload: enc.executePayload(calls), calls });
    return sign(plan);
  }

  /** Prepare and sign a CANCEL of the current nonce (whatever was signed for it). */
  async function cancel(opts = {}) {
    return sign(await prepare({ summary: 'cancel whatever was signed for this nonce', ...opts, kind: enc.KIND.CANCEL, payload: '0x' }));
  }

  /** Prepare and sign a rotation to the next key tree (registered in the journal first). */
  async function rotate(opts = {}) {
    const a = await requireAttached();
    const nextEpoch = a.currentEpoch + 1;
    const tree = await getTree(nextEpoch);
    await journal.update((j) => {
      j.accounts[id].trees[nextEpoch] = { ...(j.accounts[id].trees[nextEpoch] || { nextLeaf: 0 }), I: hexlify(tree.I), publicKey: tree.publicKey };
    });
    return sign(await prepare({ summary: `rotate to key epoch ${nextEpoch}`, ...opts, kind: enc.KIND.ROTATE,
      payload: enc.rotatePayload(tree.publicKey, nextEpoch) }));
  }

  /** Execute calls end to end: prepare, sign, and deliver with `signer`. Returns { entry, receipt }. */
  async function send(signer, calls, opts = {}) {
    const entry = await execute(calls, opts);
    return { entry, receipt: await submit(entry, signer) };
  }

  return {
    id, getTree, record, ensureRecord, predictedAddress, mintTransaction, mint, attach, refresh, checkBinding, usedLeaves,
    prepare, sign, submit, settleSubmitted, restore, execute, cancel, rotate, send,
  };
}
