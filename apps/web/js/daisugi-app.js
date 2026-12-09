// QRAC.me on the Daisugi devnet (chain 701563864): EIP-8141 frame transactions that carry only the account's
// post-quantum (LMS) signature, with EIP-8250 keyed nonces (profile frame-sig-8250). Dev mode logic for
// daisugi/index.html, and window.QRACDAPI for User mode. Shares the seed, key derivation, LMS and the signer journal
// with the other pages; keys for this chain are independent (the chain id is part of the derivation).
//
// Safety rules of this page (on top of the journal's):
//  - A one-time key is reserved under the journal lock, in the same step that checks no other transaction of the
//    account is in flight. Signing only ever happens for an entry in state `reserved`.
//  - Signed bytes are saved before they leave the browser. Until there is a receipt, or the chain is past the
//    transaction's deadline and a last read of its nonce key shows it unused, no new transaction is signed. A retry
//    re-sends the same bytes, never a new signature for the same key.
//  - An account whose address already has code or funds when this browser first sees it is locked (read only) until
//    the latest journal is imported: another device may hold signatures this journal does not know about.
//  - Success means every SENDER frame succeeded, not only the transaction status.
import * as E from './eth.js';
import { mnemonicToSeed, loadWordlist, generateMnemonic, mnemonicToEntropy, normalizeMnemonic } from './bip39.js';
import { deriveTree } from './derive.js';
import * as lms from './lms.js';
import { sha256 } from './sha256.js';
import * as J from './journal.js';
import * as F from './frametx-sig.js';

const $ = (id) => document.getElementById(id);
const CHAIN = '701563864';
const CAPACITY = 1024;
const LMS_TYPE = lms.LMS_SHA256_M32_H10;
const OTS_TYPE = lms.LMOTS_SHA256_N32_W4;
const SIG_LEN = lms.signatureLength(LMS_TYPE, OTS_TYPE);
const PRIORITY_FEE = 2_000_000_000n;
const INTRINSIC_MARGIN = 150_000n; // intrinsic gas: 2.5 KB signature as calldata, nonce key, frames
const EXPIRY_SECONDS = 300n; // deadline = chain time + 5 minutes
const SENDER_GAS = 60_000n;
const ACTIVATION_GAS = 30_000n;
const STALE_RESERVED_MS = 120_000; // a reservation never signed within 2 minutes is retired
const SPONSOR_POW_BITS = 20;
const IDX_KEY = 'qrac.v1.daisugi.index';
const RESTORE_GAP = 64; // one-time keys skipped after the last one the chain shows as used, when restoring without a journal
const SCAN_ACCOUNTS = 20;
const BLOCKING = ['signed', 'submitted', 'rejected'];
const LOCK_TEXT = 'this address already has on-chain activity (code or funds) that this browser\'s journal does not know about. '
  + 'Import your latest journal, or use a new account number.';
const FUNDS_LOCK_TEXT = 'this account is not created yet, and its address received funds that this browser did not ask '
  + 'for. Another device with the same 24 words may be creating it, and may already hold a signature made with the '
  + 'one-time key this browser would use next. Import that device\'s latest journal to continue. If you sent those '
  + 'funds yourself, Dev mode can unlock it.';

const RESTORE_CONFIRM = 'Restore this account from the chain?\n\nDo it only if no other browser or device is still '
  + 'sending a transaction from it. The chain shows which one-time keys were used; those, and 64 more for safety, are '
  + 'retired for good, so no key is ever used twice.';

const FACTORY = new E.Interface([
  'function predictAddress(bytes publicKey) view returns (address)',
  'function implementation() view returns (address)',
]);
const ACCOUNT = new E.Interface([
  'function epoch() view returns (uint64)',
  'function publicKey() view returns (bytes)',
  'function frameMessage(bytes32 sigHash) pure returns (bytes)',
]);

const S = { D: null, relay: null, sponsor: null, seed64: null, trees: new Map(), genesis: null, relayOk: false, plan: null,
  checked: new Set() };

// ------------------------------------------------------------------------------------------- helpers

function log(msg) {
  const el = $('log');
  if (el) el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\n` + el.textContent;
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (a) => (a ? `${a.slice(0, 8)}…${a.slice(-6)}` : '');
const q = (n) => '0x' + BigInt(n).toString(16);
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const isHash = (h) => /^0x[0-9a-fA-F]{64}$/.test(String(h));
const explorerTx = (h) => (isHash(h) ? `${S.D.explorer}/tx/${h}` : '');
const explorerAddr = (a) => `${S.D.explorer}/address/${a}`;
// Hashes shown or linked are always the ones computed here (keccak of our own bytes), never text from the relay.
const txLink = (h) => (isHash(h) ? `<a href="${explorerTx(h)}" target="_blank" rel="noopener"><code>${short(h)}</code></a>` : '');

function explain(e) {
  const m = e?.rpc?.message || e?.message || String(e);
  const d = e?.rpc?.data;
  const extra = typeof d === 'string' ? ` (${d.slice(0, 140)})` : d?.message ? ` (${String(d.message).slice(0, 200)})` : '';
  return m + extra;
}
async function guard(label, fn) {
  try { return await fn(); } catch (e) { console.error(e); log(`${label} failed: ${explain(e)}`); alert(`${label} failed:\n${explain(e)}`); }
}

/** JSON-RPC through this site's relay (same origin). The relay answers some node errors with HTTP 500 and a JSON body. */
async function rpc(method, params = []) {
  let r;
  try {
    r = await fetch(S.relay, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(20_000) });
  } catch (e) {
    throw new Error(`the Daisugi relay of this site is not reachable (${e.message})`);
  }
  let j;
  try { j = await r.json(); } catch { throw new Error(`the Daisugi relay answered HTTP ${r.status} without JSON`); }
  if (j.error) throw Object.assign(new Error(j.error.message || JSON.stringify(j.error)), { rpc: j.error });
  if (!('result' in j)) throw new Error('malformed answer from the relay');
  return j.result;
}
async function call(to, iface, fn, args = []) {
  const res = await rpc('eth_call', [{ to, data: iface.encodeFunctionData(fn, args) }, 'latest']);
  return iface.decodeFunctionResult(fn, res);
}
const getCode = (a) => rpc('eth_getCode', [a, 'latest']);
const getBalance = async (a) => BigInt(await rpc('eth_getBalance', [a, 'latest']));
async function head() {
  const b = await rpc('eth_getBlockByNumber', ['latest', false]);
  return { number: BigInt(b.number), timestamp: BigInt(b.timestamp), baseFee: BigInt(b.baseFeePerGas || 0) };
}
async function nonceSeq(sender, key, block = 'latest') {
  return BigInt(await rpc('eth_getStorageAt', [F.NONCE_MANAGER, F.nonceSlot(sender, key), block]));
}

// ------------------------------------------------------------------------------------------- seed and key trees

/** Short id of a seed: the same 8 hex digits as in its file name (qrac-seed-xxxxxxxx.json). */
const seedId = () => (S.seed64 ? E.keccak256(S.seed64).slice(2, 10) : null);

/**
 * Daisugi journal records belong to one seed, but the journal keys them by chain and account number. When the seed in
 * this browser changes, the other seed's records (and their log entries) are parked under `parked[seedId]`, and the
 * new seed's come back if they were parked before. Nothing is merged and no one-time key counter ever goes back.
 */
async function switchSeedRecords(oldId, newId) {
  await J.withJournal((j) => {
    j.parked ??= {};
    for (const acct of Object.values(j.accounts).filter((x) => x.chainId === CHAIN)) {
      const sid = acct.seed || oldId || 'unknown';
      if (sid === newId) continue;
      const box = (j.parked[sid] ??= { accounts: {}, log: [] });
      box.accounts[acct.id] = { ...acct, seed: sid };
      box.log.push(...j.log.filter((e) => e.accountId === acct.id));
      j.log = j.log.filter((e) => e.accountId !== acct.id);
      delete j.accounts[acct.id];
    }
    const back = j.parked[newId];
    if (back) {
      for (const [id, acct] of Object.entries(back.accounts)) j.accounts[id] = acct;
      j.log.push(...back.log);
      delete j.parked[newId];
    }
  });
}

/** The seed file of the seed now in this browser (same format as when it was created). */
function downloadCurrentSeed(suffix = '') {
  const m = J.loadMnemonic();
  if (!m || !S.seed64) return;
  const fp = E.keccak256(S.seed64).slice(0, 18);
  const file = { qrac: 'seed-v1', warning: 'SECRET. Whoever has this file controls the QRAC.me accounts derived from it. Test networks only.',
    mnemonic: m, words: 24, bip39Passphrase: '', fingerprint: fp, createdAt: new Date().toISOString() };
  J.downloadBlob(new Blob([JSON.stringify(file, null, 1)], { type: 'application/json' }), `qrac-seed-${fp.slice(2, 10)}${suffix}.json`);
}

async function loadSeed() {
  const m = J.loadMnemonic();
  S.seed64 = m ? await mnemonicToSeed(m) : null;
  S.trees.clear();
}

function buildInWorker(I, seed, onProgress) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./lms-worker.js', import.meta.url), { type: 'module' });
    w.onmessage = (ev) => {
      if (ev.data.progress !== undefined) { onProgress?.(ev.data.progress); return; }
      w.terminate();
      ev.data.error ? reject(new Error(ev.data.error)) : resolve(ev.data);
    };
    w.postMessage({ id: 1, lmsType: LMS_TYPE, otsType: OTS_TYPE, I, seed });
  });
}

function treeMatchesSeed(I, seed, T) {
  try {
    const msg = E.toUtf8Bytes('QRAC tree check (local only, never sent)');
    const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I, seed, T }, CAPACITY - 1, msg);
    return lms.verify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T), msg, sig);
  } catch {
    return false;
  }
}

async function getTree(idx, onProgress) {
  if (!S.seed64) throw new Error('no seed: create or import your 24 words first');
  const key = `${CHAIN}.${idx}.0`;
  if (S.trees.has(key)) return S.trees.get(key);
  const { seed, I } = await deriveTree(S.seed64, BigInt(CHAIN), idx, 0);
  let T = J.cachedTree(CHAIN, idx, 0);
  // A cached tree must be this seed's: a local test signature (never sent anywhere) has to verify against it.
  if (T && !treeMatchesSeed(I, seed, T)) {
    log(`The cached key tree of account #${idx} does not match this seed: building it again.`);
    T = null;
  }
  if (!T) {
    const r = await buildInWorker(I, seed, onProgress);
    T = r.T;
    J.cacheTree(CHAIN, idx, 0, T);
    log(`Key tree (chain ${CHAIN}, account #${idx}) built in ${(r.ms / 1000).toFixed(2)} s.`);
  }
  const tree = { seed, I, T, publicKey: E.hexlify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T)) };
  S.trees.set(key, tree);
  return tree;
}

// ------------------------------------------------------------------------------------------- accounts

const ofThisSeed = (x) => x.chainId === CHAIN && (!x.seed || x.seed === seedId());
const accountsHere = () => Object.values(J.loadJournal().accounts).filter(ofThisSeed);
const selectedIndex = () => Number(localStorage.getItem(IDX_KEY) || 0);
const currentAccount = () => {
  const a = J.loadJournal().accounts[J.accountId(CHAIN, selectedIndex())];
  return a && ofThisSeed(a) ? a : null;
};
const isActivated = (a) => !!(a?.activated && a.activated.genesis === S.genesis);
function nextIndex() {
  const used = accountsHere().map((x) => x.accountIndex);
  return used.length ? Math.max(...used) + 1 : 0;
}
function selectIndex(idx) {
  localStorage.setItem(IDX_KEY, String(idx));
  if ($('dIndex')) $('dIndex').value = String(idx);
}

/**
 * Key tree, address and journal record of account `idx`. The address is computed here (CREATE2 of the factory's
 * ERC-1167 clone) and must match the factory's own answer. A record created for an address that already has code or
 * funds is locked until the latest journal is imported.
 */
async function prepareAccount(idx, onProgress) {
  if (!Number.isSafeInteger(idx) || idx < 0 || idx > 0xffffffff) throw new Error('the account number must be a whole number from 0');
  const tree = await getTree(idx, onProgress);
  const address = F.predictAddress(S.D.frameFactory, S.D.frameImplementation, tree.publicKey);
  const [onchain] = await call(S.D.frameFactory, FACTORY, 'predictAddress', [tree.publicKey]);
  if (E.getAddress(onchain) !== address) {
    throw new Error(`the factory predicts ${onchain} but this page computes ${address}: refusing to continue`);
  }
  const id = J.accountId(CHAIN, idx);
  const old = J.loadJournal().accounts[id];
  if (old && old.trees?.[0]?.publicKey && old.trees[0].publicKey.toLowerCase() !== tree.publicKey.toLowerCase()) {
    throw new Error(`this browser's journal has an account #${idx} of another 24-word seed: download that journal, `
      + 'or use another account number');
  }
  let locked = null;
  let lockKind = null;
  if (!J.loadJournal().accounts[id]) {
    const [code, bal] = await Promise.all([getCode(address), getBalance(address)]);
    if (code !== '0x') [locked, lockKind] = [LOCK_TEXT, 'unknown-activity'];
    else if (bal > 0n) [locked, lockKind] = [FUNDS_LOCK_TEXT, 'unexpected-funds'];
  }
  await J.withJournal((j) => {
    j.accounts[id] ??= {
      id, chainId: CHAIN, accountIndex: idx, address, lmsType: LMS_TYPE, otsType: OTS_TYPE, currentEpoch: 0,
      trees: { 0: { I: E.hexlify(tree.I), publicKey: tree.publicKey, nextLeaf: 0 } }, locked, lockKind, frame: true,
      profile: 'frame-sig-8250', activated: null, fundingExpected: null, seed: seedId(),
    };
    j.accounts[id].address ??= address;
    j.accounts[id].seed ??= seedId(); // records made before seeds were tagged: the public key matched above
  });
  selectIndex(idx);
  if (locked) log(`Account #${idx} (${address}) is locked: ${LOCK_TEXT}`);
  return J.loadJournal().accounts[id];
}

function requireAccount() {
  if (!S.relayOk || !S.genesis) throw new Error('the Daisugi relay is not available: reload the page');
  const a = currentAccount();
  if (!a) throw new Error('generate the key tree of this account first');
  if (a.locked) throw new Error('signing is locked for this account: ' + a.locked);
  return a;
}

/** Deployed account: it must be ours (same public key) and at key epoch 0 (this page does not rotate keys). */
async function checkDeployed(a) {
  if (S.checked.has(a.address)) return;
  const [[pk], [ep]] = await Promise.all([call(a.address, ACCOUNT, 'publicKey'), call(a.address, ACCOUNT, 'epoch')]);
  if (pk.toLowerCase() !== a.trees[0].publicKey.toLowerCase()) throw new Error('the account on chain has another public key');
  if (ep !== 0n) throw new Error(`the account is at key epoch ${ep}; this page only signs with epoch 0`);
  S.checked.add(a.address);
}

async function markActivated(a, via) {
  await J.withJournal((j) => { j.accounts[a.id].activated = { genesis: S.genesis, ...via, at: new Date().toISOString() }; });
}

/**
 * The account has code on chain but this journal never saw it created. If no creating transaction of ours could have
 * landed, another device with the same seed created it, and may hold signatures this journal does not know: lock.
 * Importing the latest journal clears the lock, and it is not set again (the account stays `activated`).
 */
async function adoptDeployed(a) {
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (acct.activated && acct.activated.genesis === S.genesis) return;
    const ours = j.log.some((e) => e.accountId === a.id && e.deploy && ['signed', 'submitted', 'confirmed', 'failed'].includes(e.status));
    acct.activated = { genesis: S.genesis, via: 'code on chain', at: new Date().toISOString() };
    if (!ours) [acct.locked, acct.lockKind] = [LOCK_TEXT, 'unknown-activity'];
  });
}

/** This browser is about to fund the address (sponsor, faucet, a transfer of the user's): funds that show up are expected. */
async function expectFunding(a, via) {
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (acct && !acct.fundingExpected) acct.fundingExpected = { via, at: new Date().toISOString() };
  });
}

/**
 * The account is not on chain, holds funds, and this browser never asked for them nor signed a creating transaction:
 * another device with the same seed may be creating it with the same next one-time key. Lock until its journal is
 * imported (or, in Dev mode, the user confirms they sent the funds).
 */
async function checkUnexpectedFunds(a, code, balance) {
  if (code !== '0x' || !balance) return false;
  let locked = false;
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (!acct || acct.locked || acct.fundingExpected || (acct.activated && acct.activated.genesis === S.genesis)) return;
    if (j.log.some((e) => e.accountId === a.id && e.deploy && ['signed', 'submitted', 'confirmed', 'failed'].includes(e.status))) return;
    [acct.locked, acct.lockKind, locked] = [FUNDS_LOCK_TEXT, 'unexpected-funds', true];
  });
  if (locked) log(`Account ${a.address} locked: ${FUNDS_LOCK_TEXT}`);
  return locked;
}

/** Dev mode, after an explicit confirmation: the user sent the funds themselves. Only for the unexpected-funds lock. */
async function unlockOwnFunds(a) {
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (acct?.lockKind !== 'unexpected-funds' || !acct.locked) throw new Error('this lock can only be lifted by importing the journal');
    acct.locked = null;
    acct.lockKind = null;
    acct.fundingExpected = { via: 'unlocked by the user (own funds)', at: new Date().toISOString() };
  });
  log(`Account ${a.address} unlocked by the user: the funds were their own.`);
}

/** Highest one-time key (epoch 0) whose EIP-8250 nonce key the chain shows as used, or -1. */
async function lastUsedLeaf(address) {
  let last = -1;
  for (let start = 0; start < CAPACITY; start += 64) {
    const leaves = Array.from({ length: Math.min(64, CAPACITY - start) }, (_, i) => start + i);
    const seqs = await Promise.all(leaves.map((l) => nonceSeq(address, F.frameNonceKey(0, l))));
    let any = false;
    seqs.forEach((q2, i) => { if (q2 !== 0n) { last = leaves[i]; any = true; } });
    if (!any) break; // this page signs keys in order: a whole window of unused keys means none further were used
  }
  return last;
}

/**
 * Restore an account whose journal is lost (another browser, a private window): every included transaction left its
 * one-time key used on chain (EIP-8250). Keys up to the last used one, plus RESTORE_GAP more for signatures that may
 * exist but were never included, are retired for good. Only after the user confirms no other device is still using it.
 */
async function restoreFromChain(a) {
  if (!S.relayOk || !S.genesis) throw new Error('the Daisugi relay is not available: reload the page');
  if ((await getCode(a.address)) === '0x') throw new Error('this account is not on chain yet: there is nothing to restore');
  await checkDeployed(a);
  const last = await lastUsedLeaf(a.address);
  const next = last + 1 + RESTORE_GAP;
  if (next >= CAPACITY - J.RENEWAL_RESERVE) throw new Error('too few one-time keys would be left: use another account');
  const at = new Date().toISOString();
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    acct.trees[0].nextLeaf = Math.max(acct.trees[0].nextLeaf, next);
    acct.locked = null;
    acct.lockKind = null;
    acct.activated = { genesis: S.genesis, via: 'restored from the chain', at };
    j.log.push({ id: `${a.id}:0:restore-${Date.now()}`, accountId: a.id, epoch: 0, leaf: next - 1, kind: 0, chainId: CHAIN,
      account: a.address, status: 'restored', createdAt: at,
      summary: `restored from the chain: one-time keys 0 to ${next - 1} retired (${last + 1} used on chain, ${RESTORE_GAP} skipped for safety)` });
  });
  log(`Account ${a.address} restored from the chain: next one-time key #${next}.`);
  return { last, next };
}

/**
 * The accounts of this seed on Daisugi: account numbers from 0 up, while their address has code or funds. Registers
 * each one (an account with activity this browser does not know is locked until restored or its journal imported).
 * Selects the first one found, or the first free number.
 */
async function findAccounts(onStep) {
  const found = [];
  let free = null;
  for (let idx = 0; idx < SCAN_ACCOUNTS; idx++) {
    onStep?.('scan', idx);
    const known = J.loadJournal().accounts[J.accountId(CHAIN, idx)];
    const a = await prepareAccount(idx, (p) => onStep?.('keys-progress', p));
    const [code, bal] = await Promise.all([getCode(a.address), getBalance(a.address)]);
    const empty = code === '0x' && bal === 0n;
    if (empty && !known) { free ??= idx; break; }
    if (empty) { free ??= idx; continue; } // registered here before but never used: keep looking
    found.push({ index: idx, address: a.address, onChain: code !== '0x', balance: bal });
  }
  selectIndex(found.length ? found[0].index : free ?? 0);
  return { found, free };
}

async function lockAccount(a, reason) {
  await J.withJournal((j) => { [j.accounts[a.id].locked, j.accounts[a.id].lockKind] = [reason, 'unknown-activity']; });
  log(`Account ${a.address} locked: ${reason}`);
}

// ------------------------------------------------------------------------------------------- journal transitions

const isStaleReserved = (e) => e.status === 'reserved' && Date.now() - Date.parse(e.createdAt) > STALE_RESERVED_MS;
const inFlight = (a, j = J.loadJournal()) => j.log.find((e) => e.accountId === a.id
  && (BLOCKING.includes(e.status) || (e.status === 'reserved' && !isStaleReserved(e))));

function inFlightText(e) {
  const until = e.deadline ? ` (it can be included until chain time ${new Date(Number(e.deadline) * 1000).toLocaleTimeString()})` : '';
  return `one-time key #${e.leaf} has a transaction in flight${until}: wait for its receipt or its deadline before signing another`;
}

/** Reserve the next one-time key, under the journal lock, only if nothing of this account is in flight. */
async function reserve(a, meta) {
  return J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (!acct) throw new Error('unknown account in journal');
    if (acct.locked) throw new Error('signing is locked for this account: ' + acct.locked);
    const busy = inFlight(a, j);
    if (busy) throw new Error(inFlightText(busy));
    const tree = acct.trees[0];
    if (tree.nextLeaf >= CAPACITY - J.RENEWAL_RESERVE) throw new Error('this account has used all its one-time keys for transfers');
    const leaf = tree.nextLeaf;
    tree.nextLeaf = leaf + 1;
    const entry = { id: `${a.id}:0:${leaf}`, accountId: a.id, epoch: 0, leaf, kind: 1, frame: true, chainId: CHAIN,
      account: a.address, status: 'reserved', createdAt: new Date().toISOString(), ...meta };
    j.log.push(entry);
    return entry;
  });
}

/** Move a journal entry to a new state only from the expected one(s). */
async function transition(id, from, patch) {
  return J.withJournal((j) => {
    const e = j.log.find((x) => x.id === id);
    if (!e) throw new Error('journal entry not found: ' + id);
    if (!from.includes(e.status)) throw new Error(`journal entry ${id} is "${e.status}", expected ${from.join(' or ')}`);
    Object.assign(e, patch, { updatedAt: new Date().toISOString() });
    return e;
  });
}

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
    const cur = J.loadJournal().log.find((x) => x.id === e.id); // another tab or a refresh closed it first
    if (cur && ['confirmed', 'failed'].includes(cur.status)) return { ok: cur.status === 'confirmed', receipt: r, bad };
    throw err;
  }
  if (e.deploy && modes[1] === F.MODE.DEFAULT) {
    if (frs[1]?.status === '0x1') await markActivated(a, { txHash: e.txHash, block: Number(r.blockNumber) });
    else if (deployFailed && note.includes('already existed')) await adoptDeployed(a);
  }
  log(`Transaction ${e.txHash} ${ok ? 'confirmed' : 'included with a failed action'} in block ${Number(r.blockNumber)}.`);
  return { ok, receipt: r, bad };
}

/**
 * Resolve this account's in-flight entries: receipt -> confirmed/failed; past the deadline on chain (and long enough
 * here) with the nonce key still unused -> expired; otherwise re-send the same bytes.
 */
async function settle(a) {
  if (!a) return;
  const j = J.loadJournal();
  for (const e of j.log.filter((x) => x.accountId === a.id && isStaleReserved(x) && !x.raw)) {
    await transition(e.id, ['reserved'], { status: 'burned', note: 'reserved but never signed; this one-time key is retired' });
  }
  const open = J.loadJournal().log.filter((x) => x.accountId === a.id && BLOCKING.includes(x.status));
  if (!open.length) return;
  const h = await head();
  for (const e of open) {
    const r = await rpc('eth_getTransactionReceipt', [e.txHash]).catch(() => null);
    if (r) { await finish(a, e, r); continue; }
    const pastDeadline = h.timestamp > BigInt(e.deadline);
    const waitedHere = Date.now() - Date.parse(e.signedAt || e.createdAt) > Number(EXPIRY_SECONDS) * 1000;
    if (pastDeadline && waitedHere) {
      // Read the nonce key at the block whose time is already past the deadline (a lagging node answers an error).
      const seq = await nonceSeq(a.address, BigInt(e.nonceKey), q(h.number)).catch(() => null);
      if (seq === 0n) {
        const late = await rpc('eth_getTransactionReceipt', [e.txHash]).catch(() => null);
        if (late) { await finish(a, e, late); continue; }
        await transition(e.id, BLOCKING, { status: 'expired', raw: null, note: 'not included before its deadline: it can never be included now' });
        log(`One-time key #${e.leaf}: its transaction expired unused.`);
      } else if (seq != null && h.timestamp > BigInt(e.deadline) + 900n) {
        // Its nonce key is used, yet our transaction has no receipt 15 minutes after its deadline: another device
        // may have signed with the same one-time key. Stop signing until the latest journal is imported.
        await transition(e.id, BLOCKING, { status: 'unknown', raw: null,
          note: 'its one-time key was used on chain by a transaction this browser cannot find' });
        await lockAccount(a, 'one of its one-time keys was used on chain by a transaction this browser did not send. ' + LOCK_TEXT);
      }
      continue; // nonce key used: wait for the receipt
    }
    if (e.raw && e.status !== 'rejected') rpc('eth_sendRawTransaction', [e.raw]).catch(() => {}); // same bytes, harmless
  }
}

async function waitSettled(a, onTick) {
  for (let i = 0; i < 200; i++) {
    await settle(a);
    const busy = inFlight(a);
    if (!busy) return;
    onTick?.(busy);
    await sleep(4000);
  }
  throw new Error('a transaction is still in flight; try again later');
}

// ------------------------------------------------------------------------------------------- sponsor (0.1 devnet ETH)

/** Small proof of work bound to the address and the UTC day, so the sponsor is not drained by a plain script. */
async function proofOfWork(address, day, bits = SPONSOR_POW_BITS) {
  const prefix = E.getBytes(E.concat([E.toUtf8Bytes('QRAC.Sponsor.v1'), E.toBeHex(BigInt(CHAIN), 8), address, E.toBeHex(day, 4)]));
  const buf = new Uint8Array(prefix.length + 8);
  buf.set(prefix);
  const view = new DataView(buf.buffer);
  for (let n = 0; ; n++) {
    view.setUint32(prefix.length, Math.floor(n / 2 ** 32));
    view.setUint32(prefix.length + 4, n >>> 0);
    const d = sha256(buf);
    let z = 0;
    for (const b of d) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
    if (z >= bits) return n;
    if (n % 20000 === 19999) await sleep(0);
  }
}

async function fundFromSponsor(a, onStep) {
  if (!S.sponsor) throw new Error('no sponsor on this site: use the devnet faucet');
  const before = await getBalance(a.address);
  if (before >= E.parseEther('0.01')) return null;
  await expectFunding(a, 'sponsor');
  onStep?.('pow');
  const day = Math.floor(Date.now() / 86400000);
  const nonce = await proofOfWork(a.address, day);
  onStep?.('request');
  let r;
  try {
    r = await fetch(S.sponsor, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chainId: CHAIN, publicKey: a.trees[0].publicKey, day, nonce }) });
  } catch (e) {
    throw new Error(`the sponsor is not reachable (${e.message}): use the devnet faucet`);
  }
  const j = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok || j.error) throw new Error(`the sponsor declined: ${j.error || r.status}`);
  log(`Sponsor sent ${esc(j.amount || '')} to ${a.address}: ${j.txHash}`);
  onStep?.('sent', j);
  // wait until the funds are visible, then two more blocks, so the activation is not judged on a lagging node
  let seenAt = null;
  for (let i = 0; i < 90; i++) {
    const [bal, h] = await Promise.all([getBalance(a.address), head()]);
    if (bal > before && seenAt == null) seenAt = h.number;
    if (seenAt != null && h.number >= seenAt + 2n) return j;
    await sleep(3000);
  }
  throw new Error('the sponsor transfer is not visible yet: wait a minute and continue');
}

// ------------------------------------------------------------------------------------------- transactions

/**
 * Everything that needs the network, before any one-time key is reserved: chain head, code, balance, the account's
 * message encoding, and a plain simulation of the action from the account. Returns a plan to sign.
 */
async function prepareSend({ to, amount, data = '0x', activateOnly = false } = {}) {
  const a = requireAccount();
  await settle(a);
  const busy = inFlight(a);
  if (busy) throw new Error(inFlightText(busy));
  const [h, code, balance] = await Promise.all([head(), getCode(a.address), getBalance(a.address)]);
  const deploy = code === '0x';
  if (deploy && (await checkUnexpectedFunds(a, code, balance))) throw new Error('signing is locked for this account: ' + FUNDS_LOCK_TEXT);
  if (deploy && isActivated(a)) throw new Error('the network has not caught up with your account yet: retry in a few seconds');
  if (!deploy) {
    await checkDeployed(a);
    if (!isActivated(a)) await adoptDeployed(a);
    if (currentAccount().locked) throw new Error('signing is locked for this account: ' + currentAccount().locked);
    if (activateOnly) throw new Error('this account already exists on chain');
  }
  const probe = E.keccak256(E.toUtf8Bytes(`QRAC probe ${h.number}`));
  const [encoded] = await call(S.D.frameImplementation, ACCOUNT, 'frameMessage', [probe]);
  if (encoded.toLowerCase() !== F.frameMessage(probe).toLowerCase()) throw new Error('the account signs another message format: refusing to sign');

  let action;
  let value = 0n;
  let summary;
  if (activateOnly) {
    action = F.frame(F.MODE.SENDER, 0, a.address, ACTIVATION_GAS, 0n, 0n, '0x'); // a no-op: call itself, no value, no data
    summary = 'create the account (its first transaction)';
  } else {
    const target = E.getAddress(String(to).trim());
    value = E.parseEther(String(amount ?? '0').trim() || '0');
    data = String(data || '0x').trim() || '0x';
    if (!E.isHexString(data)) throw new Error('data must be hex (0x…)');
    let gas = SENDER_GAS;
    try {
      const est = BigInt(await rpc('eth_estimateGas', [{ from: a.address, to: target, value: q(value), data }]));
      if (est + 10_000n > gas) gas = est + 10_000n;
    } catch (e) {
      const m = explain(e);
      if (/revert|insufficient|out of gas|invalid opcode/i.test(m)) throw new Error(`this action would fail: ${m}`);
      log(`Action simulation unavailable (${m}); using ${gas} gas for it.`);
    }
    action = F.frame(F.MODE.SENDER, 0, target, gas, 0n, value, data);
    summary = `send ${E.formatEther(value)} ETH to ${target}${E.getBytes(data).length ? ` with ${E.getBytes(data).length} bytes of data` : ''}`;
  }
  const deadline = h.timestamp + EXPIRY_SECONDS;
  const price = 2n * h.baseFee + PRIORITY_FEE;
  const build = (leaf, maxFee = 0n) => (deploy
    ? F.selfDeployTx({ chainId: CHAIN, account: a.address, factory: S.D.frameFactory, publicKey: a.trees[0].publicKey,
      leaf, actions: [action], signatureLength: SIG_LEN, maxFee, maxPriorityFeePerGas: PRIORITY_FEE, deadline })
    : F.qracTx({ chainId: CHAIN, account: a.address, epoch: 0, leaf, actions: [action], signatureLength: SIG_LEN, maxFee,
      maxPriorityFeePerGas: PRIORITY_FEE, deadline }));
  const draft = build(0);
  const maxFee = (F.totalGas(draft) + INTRINSIC_MARGIN + 16n * BigInt(E.getBytes(data).length)) * price;
  if (balance < maxFee + value) {
    throw new Error(`the account holds ${E.formatEther(balance)} ETH; this needs ${E.formatEther(maxFee + value)} `
      + `(${E.formatEther(value)} to send plus up to ${E.formatEther(maxFee)} of gas, held while it is pending)`);
  }
  return { a, deploy, action, value, summary, deadline, maxFee, build, draft: build(0, maxFee), balance, head: h, at: Date.now() };
}

/** Reserve a one-time key, sign locally, verify, save the bytes, then send them. */
async function signAndSend(plan, onStep = () => {}) {
  if (Date.now() - plan.at > 60_000) throw new Error('this review is more than a minute old: review again');
  const a = plan.a;
  const modes = plan.draft.frames.map((f) => f.mode);
  const entry = await reserve(a, { summary: plan.summary, deploy: plan.deploy, modes, deadline: plan.deadline.toString() });
  const key = F.frameNonceKey(0, entry.leaf);
  try {
    if ((await nonceSeq(a.address, key)) !== 0n) {
      await lockAccount(a, `one-time key #${entry.leaf} was already used on chain by another device. ${LOCK_TEXT}`);
      throw new Error(`one-time key #${entry.leaf} was already used on chain: import your latest journal`);
    }
    let tx = plan.build(entry.leaf, plan.maxFee);
    const h = F.sigHash(tx);
    const message = F.frameMessage(h);
    const tree = await getTree(a.accountIndex);
    if (tree.publicKey.toLowerCase() !== a.trees[0].publicKey.toLowerCase()) throw new Error('this account belongs to another 24-word seed');
    const t0 = performance.now();
    const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree.I, seed: tree.seed, T: tree.T }, entry.leaf, E.getBytes(message));
    if (!lms.verify(E.getBytes(tree.publicKey), E.getBytes(message), sig)) throw new Error('local signature check failed');
    tx = F.withSignature(tx, 0, sig);
    const raw = F.raw(tx);
    const hash = F.txHash(tx);
    await J.withJournal((j) => {
      const cur = j.log.find((x) => x.id === entry.id);
      if (cur?.status !== 'reserved' || isStaleReserved(cur)) throw new Error('this one-time key reservation expired before signing; review again');
      const other = j.log.find((x) => x.accountId === a.id && x.id !== entry.id && BLOCKING.includes(x.status));
      if (other) throw new Error(inFlightText(other));
      Object.assign(cur, { status: 'signed', raw, txHash: hash, sigHash: h, nonceKey: key.toString(), signedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString() });
    });
    log(`Signed with one-time key #${entry.leaf} in ${(performance.now() - t0).toFixed(0)} ms: ${hash}`);
    onStep('signed', { leaf: entry.leaf, sigBytes: sig.length, hash, nonceKey: key, deploy: plan.deploy });
    S.plan = null;
    return await broadcast(a, { ...entry, raw, txHash: hash, status: 'signed' }, onStep);
  } catch (e) {
    const cur = J.loadJournal().log.find((x) => x.id === entry.id);
    if (cur?.status === 'reserved') await transition(entry.id, ['reserved'], { status: 'burned', note: explain(e) });
    throw e;
  }
}

async function broadcast(a, e, onStep = () => {}) {
  try {
    await rpc('eth_sendRawTransaction', [e.raw]);
  } catch (err) {
    const m = explain(err);
    const verdict = err?.rpc?.message || '';
    if (!/already known|already imported/i.test(verdict)) {
      // No JSON-RPC answer (network cut, timeout, bad gateway) or a transient one: the bytes may be out there, so the
      // entry stays `signed` and the same bytes are re-sent until there is a receipt or the deadline passes.
      if (!verdict || /timeout|timed out|deferred|busy|rate limit|too many|unavailable|upstream attempts|HTTP 5/i.test(verdict)) {
        log(`Send not confirmed (${m}); the same bytes will be re-sent.`);
        throw new Error(`the network did not confirm the send (${m}); it will be retried with the same bytes`);
      }
      await transition(e.id, ['signed'], { status: 'rejected', note: m });
      onStep('rejected', m);
      throw new Error(`rejected by the public mempool: ${m}. This one-time key is retired; you can sign again once its deadline passes`);
    }
  }
  await transition(e.id, ['signed', 'submitted'], { status: 'submitted' });
  onStep('submitted', e.txHash);
  log(`Accepted by the public mempool: ${e.txHash}`);
  for (let i = 0; i < 100; i++) {
    await sleep(3000);
    const r = await rpc('eth_getTransactionReceipt', [e.txHash]).catch(() => null);
    if (r) {
      const out = await finish(a, J.loadJournal().log.find((x) => x.id === e.id), r);
      onStep(out.ok ? 'confirmed' : 'failed', out);
      return { ...out, hash: e.txHash, leaf: e.leaf, explorer: explorerTx(e.txHash) };
    }
  }
  throw new Error('accepted, but not included yet: check the activity in a minute');
}

async function create(onStep = () => {}) {
  let a = currentAccount();
  const idx = a ? a.accountIndex : nextIndex();
  onStep('keys');
  a = await prepareAccount(idx, (p) => onStep('keys-progress', p));
  onStep('address', a.address);
  if (a.locked) throw new Error(a.locked);
  await waitSettled(a, (busy) => onStep('waiting', busy));
  a = currentAccount();
  if (isActivated(a) || (await getCode(a.address)) !== '0x') { onStep('done'); return { already: true }; }
  onStep('fund');
  const funded = await fundFromSponsor(a, onStep);
  onStep('funded', funded);
  onStep('activate');
  const plan = await prepareSend({ activateOnly: true });
  return signAndSend(plan, onStep);
}

// ------------------------------------------------------------------------------------------- Dev mode UI

function renderSeedInfo() {
  if (!$('dSeed')) return;
  $('dSeed').innerHTML = S.seed64
    ? `<dt>24-word seed</dt><dd><span class="pill ok">loaded</span> fingerprint <code>${E.keccak256(S.seed64).slice(0, 18)}</code> (shared with the other pages; keys on chain ${CHAIN} are independent)</dd>`
    : '<dt>24-word seed</dt><dd><span class="pill bad">none</span> create one or import your seed file below (the same seed works on every page)</dd>';
}

async function renderNet() {
  if (!$('dNet')) return;
  const h = await head();
  const codes = await Promise.all([S.D.verifier, S.D.frameImplementation, S.D.frameFactory].map(getCode));
  const [impl] = await call(S.D.frameFactory, FACTORY, 'implementation');
  const ref = S.D.referenceAccount ? await nonceSeq(S.D.referenceAccount.address, BigInt(S.D.referenceAccount.usedNonceKey)) : null;
  $('netPill').textContent = `Daisugi · block ${h.number}`;
  $('netPill').className = 'pill ok';
  $('dNet').innerHTML = `<dt>Relay</dt><dd><code>${esc(S.relay)}</code> <span class="pill ok">chain ${CHAIN}</span></dd>
    <dt>Block / base fee</dt><dd>${h.number} · ${E.formatUnits(h.baseFee, 'gwei')} gwei · chain time ${new Date(Number(h.timestamp) * 1000).toLocaleTimeString()}</dd>
    <dt>Genesis</dt><dd><code>${esc(short(S.genesis))}</code></dd>
    <dt>Contracts</dt><dd>verifier ${codes[0] !== '0x' ? 'ok' : 'MISSING'} · implementation ${codes[1] !== '0x' ? 'ok' : 'MISSING'} · factory ${codes[2] !== '0x' ? 'ok' : 'MISSING'}
      ${E.getAddress(impl) === E.getAddress(S.D.frameImplementation) ? '<span class="pill ok">factory uses the known implementation</span>' : '<span class="pill bad">factory implementation differs</span>'}</dd>
    ${ref == null ? '' : `<dt>EIP-8250 nonce manager</dt><dd>${ref === 1n ? '<span class="pill ok">reads used nonce keys</span>' : `<span class="pill bad">unexpected reading ${ref}</span>`}</dd>`}`;
}

async function renderAccount() {
  if (!$('dAcct')) return;
  const a = currentAccount();
  if (!a) { $('dAcct').innerHTML = '<dt>Account</dt><dd class="muted">generate the key tree first</dd>'; return; }
  await settle(a).catch((e) => log(`Settle: ${explain(e)}`));
  const [code, bal] = await Promise.all([getCode(a.address), getBalance(a.address)]);
  const cur = currentAccount();
  const t = cur.trees[0];
  const busy = inFlight(cur);
  $('dAcct').innerHTML = `<dt>Address</dt><dd><a href="${explorerAddr(a.address)}" target="_blank" rel="noopener"><code>${a.address}</code></a>
      ${code !== '0x' ? '<span class="pill ok">on chain</span>' : '<span class="pill warn">not created yet: its first transaction creates it</span>'}</dd>
    <dt>Balance</dt><dd>${E.formatEther(bal)} ETH</dd>
    <dt>Next one-time key</dt><dd>#${t.nextLeaf} of ${CAPACITY} (last ${J.RENEWAL_RESERVE} kept for key renewal)</dd>
    ${cur.locked ? `<dt>Signing</dt><dd><span class="pill bad">locked</span> ${esc(cur.locked)}</dd>` : ''}
    ${busy ? `<dt>In flight</dt><dd><span class="pill warn">${esc(busy.status)}</span> ${esc(inFlightText(busy))}</dd>` : ''}`;
  $('dFaucet').href = S.D.faucet || '#';
  $('btnDUnlock').classList.toggle('hidden', !(cur.locked && cur.lockKind === 'unexpected-funds'));
  $('btnDRestore').classList.toggle('hidden', !(cur.locked && cur.lockKind === 'unknown-activity' && code !== '0x'));
}

function renderReview(plan) {
  const names = ['DEFAULT (deploy)', 'VERIFY', 'SENDER'];
  const rows = plan.draft.frames.map((f, i) => {
    const what = f.target === F.EXPIRY_VERIFIER ? 'expiry'
      : f.mode === F.MODE.DEFAULT ? 'deploy: factory.mint(publicKey)'
        : f.mode === F.MODE.VERIFY ? 'validateFrameTx(): LMS check, APPROVE execution + payment' : 'your action';
    return `<tr><td>${i}</td><td>${names[f.mode] || f.mode}</td><td>${esc(what)}</td><td><code>${short(f.target || plan.a.address)}</code></td>
      <td>${Number(f.execution).toLocaleString()} + ${Number(f.state).toLocaleString()}</td><td>${E.formatEther(f.value)}</td></tr>`;
  }).join('');
  $('dReview').innerHTML = `<div class="table-wrap"><table><tr><th>#</th><th>Mode</th><th>What</th><th>Target</th><th>Gas (execution + state)</th><th>ETH</th></tr>${rows}</table></div>
    <dl class="kv"><dt>Action</dt><dd>${esc(plan.summary)}</dd>
    <dt>Creates the account</dt><dd>${plan.deploy ? 'yes: this is its first transaction (deploy frame)' : 'no'}</dd>
    <dt>Signature</dt><dd>1 post-quantum signature (LMS H10/W4, ${SIG_LEN.toLocaleString()} bytes) · 0 ECDSA</dd>
    <dt>Nonce</dt><dd>EIP-8250 nonce key of the next one-time key, sequence 0</dd>
    <dt>Gas budget</dt><dd>up to ${E.formatEther(plan.maxFee)} ETH (held while pending; only the gas used is charged) · balance ${E.formatEther(plan.balance)} ETH</dd>
    <dt>Valid until</dt><dd>chain time ${new Date(Number(plan.deadline) * 1000).toLocaleTimeString()} (expiry frame)</dd></dl>`;
  $('dSendRow').classList.remove('hidden');
}

function renderActivity() {
  if (!$('dActivity')) return;
  const list = J.loadJournal().log.filter((e) => e.accountId?.startsWith(`${CHAIN}:`)).slice().reverse();
  const cls = (s) => (s === 'confirmed' ? 'ok' : ['rejected', 'burned', 'failed', 'expired'].includes(s) ? 'bad' : 'warn');
  $('dActivity').innerHTML = '<tr><th>When</th><th>Account / key</th><th>Action</th><th>Status</th><th>Tx</th></tr>' + list.map((e) =>
    `<tr><td class="small">${esc(new Date(e.createdAt).toLocaleString())}</td><td>#${Number(e.accountId.split(':')[1])} / key ${Number(e.leaf)}</td>
     <td>${esc(e.summary || '')}${e.frameGas ? `<div class="small muted">gas per frame: ${esc(e.frameGas.join(' · '))}</div>` : ''}</td>
     <td><span class="pill ${cls(e.status)}">${esc(e.status)}</span>${e.note ? `<div class="small muted">${esc(e.note)}</div>` : ''}</td>
     <td>${e.txHash ? txLink(e.txHash) : ''}</td></tr>`).join('');
}

async function refresh() {
  renderSeedInfo();
  await renderNet().catch((e) => log(`Network: ${explain(e)}`));
  await renderAccount().catch((e) => log(`Account: ${explain(e)}`));
  renderActivity();
}

function bindDev() {
  if (!$('dIndex')) return;
  $('btnDNewSeed').onclick = () => guard('Create seed', async () => {
    if (J.loadMnemonic() && !confirm('Replace the 24-word seed stored in this browser? Download its seed file first if you still need it.')) return;
    await window.QRACDAPI.newSeed();
    await refresh();
  });
  $('dSeedFile').onchange = (ev) => guard('Import seed file', async () => {
    const f = ev.target.files[0];
    ev.target.value = '';
    if (!f) return;
    if (J.loadMnemonic() && !confirm('Replace the 24-word seed stored in this browser with the one in this file?')) return;
    await window.QRACDAPI.importSeedFile(f);
    const r = await findAccounts((s, i) => { if (s === 'scan') log(`Looking for account #${i}…`); });
    log(r.found.length ? `Found ${r.found.length} account(s) of this seed on Daisugi.` : 'No account of this seed on Daisugi yet.');
    $('dIndex').value = String(selectedIndex());
    await refresh();
  });
  $('btnDRestore').onclick = () => guard('Restore', async () => {
    const a = currentAccount();
    if (!a) return;
    if (!confirm(RESTORE_CONFIRM)) return;
    const r = await restoreFromChain(a);
    alert(`Restored. One-time keys 0 to ${r.next - 1} are retired; the next one is #${r.next}.`);
    await refresh();
  });
  $('dIndex').value = String(selectedIndex());
  $('dIndex').onchange = () => { selectIndex(Number($('dIndex').value || 0)); refresh(); };
  $('btnDTree').onclick = () => guard('Key tree', async () => {
    $('dProgress').classList.remove('hidden');
    try {
      await prepareAccount(Number($('dIndex').value || 0), (p) => { $('dProgress').firstElementChild.style.width = `${(p * 100).toFixed(0)}%`; });
    } finally { $('dProgress').classList.add('hidden'); }
    await refresh();
  });
  $('btnDNext').onclick = () => guard('New account number', async () => { selectIndex(nextIndex()); await refresh(); });
  $('btnDSponsor').onclick = () => guard('Sponsor', async () => {
    const a = requireAccount();
    const j = await fundFromSponsor(a, (s) => log(`Sponsor: ${s}`));
    if (!j) log('The account already has funds: the sponsor is not needed.');
    await refresh();
  });
  $('btnDCopy').onclick = () => guard('Copy address', async () => {
    const a = currentAccount();
    if (!a) return;
    await expectFunding(a, 'address copied in Dev mode');
    navigator.clipboard?.writeText(a.address);
  });
  $('dFaucet').addEventListener('click', () => { const a = currentAccount(); if (a) expectFunding(a, 'faucet opened in Dev mode'); });
  $('btnDUnlock').onclick = () => guard('Unlock', async () => {
    const a = currentAccount();
    if (!a) return;
    const ok = confirm('Unlock only if YOU sent the funds now at this address (from this browser, the faucet or another '
      + 'wallet of yours), and no other device with these 24 words has signed for this account.\n\nIf another device '
      + 'might have signed, cancel and import its latest journal instead: using a one-time key twice breaks the '
      + 'account\'s post-quantum security.');
    if (!ok) return;
    await unlockOwnFunds(a);
    await refresh();
  });
  $('btnDActivate').onclick = () => guard('Create the account', async () => {
    const plan = await prepareSend({ activateOnly: true });
    renderReview(plan);
    S.plan = plan;
  });
  $('btnDRefresh').onclick = () => guard('Refresh', refresh);
  $('btnDReview').onclick = () => guard('Review', async () => {
    const plan = await prepareSend({ to: $('dTo').value, amount: $('dAmount').value, data: $('dData').value });
    renderReview(plan);
    S.plan = plan;
  });
  $('btnDSend').onclick = () => guard('Sign and send', async () => {
    if (!S.plan) throw new Error('review first');
    $('dSendRow').classList.add('hidden');
    const steps = [];
    const show = () => { $('dResult').innerHTML = `<ul class="small">${steps.map((s) => `<li>${s}</li>`).join('')}</ul>`; };
    try {
      const out = await signAndSend(S.plan, (step, info) => {
        if (step === 'signed') steps.push(`Signed with one-time key #${info.leaf} (${info.sigBytes} bytes, 0 ECDSA) · tx ${txLink(info.hash)}`);
        if (step === 'submitted') steps.push('Accepted by the public mempool (the account\'s VERIFY frame ran in the pool\'s simulation)');
        if (step === 'rejected') steps.push(`<span class="pill bad">rejected</span> ${esc(info)}`);
        if (step === 'confirmed' || step === 'failed') {
          steps.push(`${step === 'confirmed' ? '<span class="pill ok">confirmed</span>' : '<span class="pill bad">included, action failed</span>'} block ${Number(info.receipt.blockNumber)} · ${Number(info.receipt.gasUsed).toLocaleString()} gas · payer the account`);
        }
        show();
      });
      log(`Done: ${out.hash}`);
    } finally {
      await refresh();
    }
  });
  $('btnDSettle').onclick = () => guard('Check pending', async () => { await settle(currentAccount()); await refresh(); });
  $('btnDJournal').onclick = () => J.downloadJournal();
  $('dJournalFile').onchange = (ev) => guard('Import journal', async () => {
    const f = ev.target.files[0];
    if (!f) return;
    const before = J.loadJournal();
    const snap = Object.values(before.accounts).filter((x) => x.chainId === CHAIN && x.locked).map((x) => ({ id: x.id, locked: x.locked,
      kind: x.lockKind, next: x.trees[0].nextLeaf, n: before.log.filter((e) => e.accountId === x.id).length }));
    const incoming = JSON.parse(await f.text());
    for (const [id, inc] of Object.entries(incoming?.accounts || {})) {
      const cur = before.accounts[id];
      const pk = (x) => x?.trees?.[0]?.publicKey?.toLowerCase();
      if (inc.chainId === CHAIN && cur && pk(inc) && pk(cur) && pk(inc) !== pk(cur)) {
        throw new Error(`this journal's account #${inc.accountIndex} belongs to another 24-word key: load that key first`);
      }
    }
    await J.importJournal(incoming);
    await J.withJournal((j) => {
      for (const x of snap) {
        const now = j.accounts[x.id];
        if (now && now.trees[0].nextLeaf === x.next && j.log.filter((e) => e.accountId === x.id).length === x.n) {
          [now.locked, now.lockKind] = [x.locked, x.kind];
        }
      }
    });
    log('Journal imported: one-time keys only move forward; a lock stays unless the file knew more than this browser.');
    await refresh();
  });
}

// ------------------------------------------------------------------------------------------- boot

(async () => {
  const known = await fetch(new URL('../deployments.json', import.meta.url), { cache: 'no-store' }).then((r) => r.json());
  S.D = known[CHAIN];
  S.relay = new URL(S.D.relay, location.origin).href;
  S.sponsor = S.D.sponsor ? new URL(S.D.sponsor, location.origin).href : null;
  await loadSeed();
  try {
    const id = await rpc('eth_chainId');
    if (BigInt(id) !== BigInt(CHAIN)) throw new Error(`the relay serves chain ${BigInt(id)}, not ${CHAIN}`);
    S.genesis = (await rpc('eth_getBlockByNumber', ['0x0', false])).hash;
    S.relayOk = true;
  } catch (e) {
    log(`Relay check failed: ${explain(e)}`);
    if ($('netPill')) { $('netPill').textContent = 'Daisugi relay not reachable'; $('netPill').className = 'pill bad'; }
  }
  bindDev();
  if (S.relayOk) await refresh();
  window.QRACD = { S, F, J };
  window.QRACDAPI = {
    state: async () => {
      const a = currentAccount();
      const j = J.loadJournal();
      let balance = null;
      let code = null;
      if (a && S.relayOk) {
        await settle(a).catch(() => {});
        [code, balance] = await Promise.all([getCode(a.address), getBalance(a.address)]);
        await checkUnexpectedFunds(a, code, balance);
        if (code !== '0x' && !isActivated(currentAccount())) {
          try { await checkDeployed(a); await adoptDeployed(a); } catch { /* shown as not ours */ }
        }
      }
      const cur = currentAccount();
      const t = cur?.trees?.[0];
      return {
        relayOk: S.relayOk, hasSeed: !!S.seed64, seedId: seedId(), account: cur, accounts: accountsHere(), address: cur?.address || null,
        onChain: code != null && code !== '0x', activated: isActivated(cur), balance, locked: cur?.locked || null,
        lockKind: cur?.locked ? cur.lockKind || null : null,
        inFlight: cur ? inFlight(cur) || null : null, sponsor: !!S.sponsor, faucet: S.D.faucet,
        keysLeft: t ? Math.max(0, CAPACITY - J.RENEWAL_RESERVE - t.nextLeaf) : null,
        log: j.log.filter((e) => cur && e.accountId === cur.id).slice().reverse(),
      };
    },
    newSeed: async () => {
      const words = await loadWordlist();
      const m = generateMnemonic(words);
      const oldId = seedId();
      if (J.loadMnemonic()) downloadCurrentSeed('-previous');
      J.saveMnemonic(m);
      await loadSeed();
      if (oldId !== seedId()) await switchSeedRecords(oldId, seedId());
      const fp = E.keccak256(S.seed64).slice(0, 18);
      const file = { qrac: 'seed-v1', warning: 'SECRET. Whoever has this file controls the QRAC.me accounts derived from it. Test networks only.',
        mnemonic: m, words: 24, bip39Passphrase: '', fingerprint: fp, createdAt: new Date().toISOString() };
      J.downloadBlob(new Blob([JSON.stringify(file, null, 1)], { type: 'application/json' }), `qrac-seed-${fp.slice(2, 10)}.json`);
      renderSeedInfo();
    },
    importSeedFile: async (f) => {
      const words = await loadWordlist();
      const text = (await f.text()).trim();
      let m = text;
      if (text.startsWith('{')) {
        const d = JSON.parse(text);
        if (d.qrac !== 'seed-v1' || !d.mnemonic) throw new Error('not a QRAC.me seed file');
        m = d.mnemonic;
      }
      m = normalizeMnemonic(m);
      mnemonicToEntropy(m, words);
      const old = J.loadMnemonic();
      const oldId = seedId();
      if (old && normalizeMnemonic(old) !== m) downloadCurrentSeed('-previous'); // never lose the key it replaces
      J.saveMnemonic(m);
      await loadSeed();
      if (oldId !== seedId()) await switchSeedRecords(oldId, seedId());
      S.checked.clear();
      renderSeedInfo();
    },
    selectIndex: async (idx) => { selectIndex(idx); },
    findAccounts, restoreConfirmText: RESTORE_CONFIRM,
    restore: async () => { const a = currentAccount(); if (!a) throw new Error('no account selected'); return restoreFromChain(a); },
    useNextIndex: async () => { selectIndex(nextIndex()); },
    nextIndex, create, prepareSend, signAndSend, settle: () => settle(currentAccount()),
    expectFunding: async (via) => { const a = currentAccount(); if (a) await expectFunding(a, via); },
    send: async (to, amount, onStep) => signAndSend(await prepareSend({ to, amount }), onStep),
    refresh, explain, explorerTx, explorerAddr,
  };
  window.dispatchEvent(new Event('qrac:ready'));
  log(S.relayOk ? 'Ready (Daisugi devnet).' : 'The Daisugi relay is not reachable.');
})().catch((e) => log('Startup failed: ' + explain(e)));
