// The hegota page (/hegota/): QRAC accounts with leanSPHINCS keys on EIP-8141 frame transactions, run by the SDK this
// site serves (../sdk/, a copy of packages/sdk/src made by tools/sync_site_sdk.py).
//
//  - The networks come from ../deployments.json: each entry with profile "frame-proof" (hegota-devnet-0: the SDK's
//    default profile, leanSPHINCS of 144 bits) or "frame-claim" (hegota-devnet-1: hegota1.js's profile, the V2
//    contracts, leanSPHINCS:160-v1, an LMS claim size of 32 or 40 bytes chosen per account) whose relay answers with its
//    chain id. The one the person picked is used; otherwise the entry marked "default": true, otherwise the newest
//    profile (frame-claim). Every RPC call goes through this site's relay (same origin); nothing else is contacted.
//  - The leanSPHINCS key of (chain, account number) comes from the 24 words (built in a worker), as in the SDK.
//  - A throwaway funding key made here pays to deploy and fund accounts. It gets no rights over them. The site's
//    sponsor (tools/daisugi_sponsor.py --network hegota) gives it 0.1 devnet ETH once, after a small proof of work.
//  - leanSPHINCS is stateless: no one-time keys. The SDK journal (this browser) keeps the signed bytes for re-sends
//    and counts the key's signatures against its limit.
//  - The EIP-7851 demo moves a throwaway address made here: browser wallets cannot sign that transaction yet.

import { SigningKey, Wallet, formatEther, getAddress, getCreateAddress, keccak256, parseEther } from '../sdk/eth.js';
import * as HG from '../sdk/hegota.js';
import * as H1 from '../sdk/hegota1.js';
import * as RPC from '../sdk/rpc.js';
import * as SJ from '../sdk/journal.js';
import * as SEED from '../sdk/seed.js';
import { generateMnemonic, mnemonicToSeed } from '../sdk/bip39.js';
import { sha256 } from '../sdk/sha256.js';

const $ = (id) => document.getElementById(id);
const SEED_KEY = 'qrac.v1.mnemonic'; // the 24 words, shared with the other pages of this site
const PREFIX = 'qrac.v1.hegota.';
const MAX_INDEX = 2 ** 31 - 1;
const SPONSOR_POW_BITS = 20;
const START_AMOUNT = parseEther('0.05'); // what "Create my post-quantum account" puts in the account
const DEPLOY_BUDGET = { 'frame-proof': parseEther('0.03'), 'frame-claim': parseEther('0.04') }; // about 8.5 and 10.5 million gas
const NET_KEY = 'qrac.v1.hegota.network'; // the network the person picked, when several answer
const MIN_FUNDING = parseEther('0.01'); // the sponsor funds only a key below this
const OLD_KEY_BLOCKS = 5; // blocks to watch an old-key transaction that a node's pool took
const S = { net: null, nets: [], profile: null, netGen: 0, claimBytes: H1.DEFAULT_LMS_CLAIM_BYTES, rpc: null, chainId: null, mnemonic: null,
  fingerprint: null, journal: null, keys: new Map(), plan: null,
  planAccount: null, planForm: null, formVersion: 0, busy: false, notice: null, funded: new Set(), reconcileNoted: new Set(),
  uaIndex: null, onLog: null, onKeyProgress: null }; // User mode: the account in use, and what it follows during an action

// ---- small helpers ---------------------------------------------------------------------------------------------------

function log(msg) {
  const el = $('log');
  if (el) el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\n` + el.textContent;
  if (S.busy) notice('working', msg); // the same line, next to the button that was pressed
  S.onLog?.(msg); // User mode follows an action through these lines
}

/** The notice of the section in use: kind is working, ok or bad; no text hides it. */
function notice(kind, text) {
  const el = S.notice;
  if (!el) return;
  el.className = `act ${kind}${text ? '' : ' hidden'}`;
  el.textContent = text || '';
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const code = (s) => `<code>${esc(s)}</code>`;
const short = (a) => (a ? `${a.slice(0, 8)}…${a.slice(-6)}` : '');
const eth = (wei) => `${esc(formatEther(BigInt(wei)))} ETH`;
const explain = (e) => RPC.explain(e);
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const hex = (u8) => '0x' + [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
function kv(id, rows) {
  $(id).innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join(''); // values are escaped by the caller
}

function setBusy(on) {
  for (const b of document.querySelectorAll('button')) b.disabled = on || (b.dataset.needsNet === '1' && !S.net);
  $('hNetPick').disabled = on; // the network changes only between actions
}

/** Run one action: buttons off, its progress and result next to the button (`working` first, then every log line, then
 *  the text `fn` returns, or its last line). */
async function guard(label, fn, button = null, working = '') {
  if (S.busy) return;
  S.notice = button?.closest('section')?.querySelector('[data-notice]') || null;
  notice('working', working);
  S.busy = true;
  setBusy(true);
  let end;
  try {
    const out = await fn();
    end = ['ok', typeof out === 'string' ? out : S.notice?.textContent === working ? '' : S.notice?.textContent];
  } catch (e) {
    end = ['bad', explain(e)];
    log(`${label}: ${explain(e)}`);
  } finally {
    S.busy = false;
    setBusy(false);
  }
  notice(...end);
  await refresh().catch((e) => log(`refresh: ${explain(e)}`));
  if (end[1]) S.notice?.scrollIntoView({ block: 'nearest' });
}

/** A typed address, or an error a person can act on. */
function typedAddress(id, what) {
  try {
    return getAddress($(id).value.trim());
  } catch {
    throw new Error(`${what} is not a valid address. It has 42 characters: 0x, then only digits and the letters a to f. Check for a missing or extra one`);
  }
}

function accountNumber(id) {
  const v = Number($(id).value);
  if (!Number.isInteger(v) || v < 0 || v > MAX_INDEX) throw new Error('the account number is a whole number from 0');
  return v;
}

/** The URL of a path on this site, or null: what the browser will actually request must stay on this origin. */
function sameOrigin(p) {
  if (typeof p !== 'string' || !p.startsWith('/')) return null;
  try {
    const u = new URL(p, location.href);
    return u.origin === location.origin ? u.href : null;
  } catch {
    return null;
  }
}

/** A link to the network's explorer (kind: tx or address), or the plain text when the network lists none. */
function explorer(kind, value, text = value) {
  const base = S.net?.explorer;
  if (typeof base !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(base) || !/^0x[0-9a-fA-F]+$/.test(String(value))) return code(text);
  return `<a href="${esc(`${base}/${kind}/${value}`)}" target="_blank" rel="noopener">${code(text)}</a>`;
}

function requireNet() {
  if (!S.net) throw new Error('no hegota network is reachable from this page yet');
}

function requireSeed() {
  if (!S.mnemonic) throw new Error('create or import a seed first');
}

// ---- network ---------------------------------------------------------------------------------------------------------

/** The SDK profile of a deployments entry, or null for one this page does not run. */
function profileOf(v) {
  if (v.profile === 'frame-proof') return HG.FRAME_PROOF_PROFILE;
  if (v.profile === 'frame-claim') return H1.TX_HASH_MODES.includes(v.txHash ?? 'witness') ? H1.frameClaimProfile({ txHash: v.txHash ?? 'witness' }) : null;
  return null;
}

/** The deployments entries this page runs ("frame-proof", "frame-claim") whose relay answers with their chain id. */
async function findNetworks() {
  let deployments;
  try {
    deployments = await (await fetch('../deployments.json', { cache: 'no-store' })).json();
  } catch {
    return [];
  }
  // asked together, so a relay that hangs does not hold up the others
  const checks = await Promise.allSettled(Object.entries(deployments).map(async ([key, v]) => {
    if (!v || typeof v !== 'object') return null;
    const profile = profileOf(v);
    const relay = sameOrigin(v.relay); // this site's relay only
    if (!profile || !relay) return null;
    const rpc = RPC.httpRpc(relay);
    const cid = BigInt(await rpc('eth_chainId'));
    if (cid !== BigInt(v.chainId ?? key) || HG.PUBLIC_CHAINS.includes(Number(cid))) return null;
    return { ...v, chainId: Number(cid), rpc, sdkProfile: profile };
  }));
  return checks.map((c) => (c.status === 'fulfilled' ? c.value : null)).filter(Boolean); // a relay down is left out
}

/** The network the person picked; else the entry marked "default": true; else the newest profile (frame-claim), not
 *  the order of deployments.json, whose chain-id keys a browser iterates in numeric order. */
function useNetwork(nets) {
  S.nets = nets;
  const picked = localStorage.getItem(NET_KEY);
  const n = nets.find((x) => String(x.chainId) === picked) || nets.find((x) => x.default === true)
    || nets.find((x) => x.profile === 'frame-claim') || nets[0] || null;
  S.net = n;
  S.rpc = n?.rpc || null;
  S.chainId = n?.chainId ?? null;
  S.profile = n?.sdkProfile || null;
  S.netGen += 1;
  S.plan = null;
  S.uaIndex = null;
  S.funded.clear();
  S.reconcileNoted.clear();
  S.formVersion += 1; // a review of the other network is dropped
  for (const id of ['hReview', 'hResult']) $(id).innerHTML = '';
  $('hSendRow').classList.add('hidden');
}

/** The confirmation's line about the LMS claim size, on networks that have two (it is fixed for good). */
const claimNote = () => (S.profile?.lms.defaultClaimBytes == null ? ''
  : `\n\nLMS claims of ${S.claimBytes} bytes, kept by the account for good (for a later switch to LMS keys).`);

/** The LMS claim size of new accounts, chosen with two buttons (frame-claim networks only). */
function setClaimBytes(m) {
  S.claimBytes = m === 32 ? 32 : 40;
  for (const b of document.querySelectorAll('#hClaimBytes button')) b.setAttribute('aria-pressed', String(Number(b.dataset.bytes) === S.claimBytes));
}

async function renderNet() {
  const n = S.net;
  $('hNotLive').classList.toggle('hidden', !!n);
  const pick = $('hNetPick');
  pick.classList.toggle('hidden', S.nets.length < 2);
  pick.innerHTML = S.nets.map((x) => `<option value="${esc(x.chainId)}">${esc(x.name || x.chainId)}</option>`).join('');
  if (n) pick.value = String(n.chainId);
  $('hClaimRow').classList.toggle('hidden', S.profile?.lms.defaultClaimBytes == null);
  if (!n) {
    $('netPill').textContent = 'hegota: not live here yet';
    $('netPill').className = 'pill warn';
    kv('hNet', [['Relay', '<span class="muted">no hegota network answers through this site yet</span>']]);
    return;
  }
  const [block, codes] = await Promise.all([S.rpc('eth_blockNumber'),
    Promise.all(['frameOps', 'verifier', 'wallet'].map((k) => (n[k] ? S.rpc('eth_getCode', [n[k], 'latest']) : '0x')))]);
  $('netPill').textContent = `${n.name || 'hegota-devnet-0'}: live`;
  $('netPill').className = 'pill ok';
  const contract = (k, i) => (n[k] ? `${code(n[k])} ${codes[i] && codes[i] !== '0x' ? '' : '<span class="pill bad">no code</span>'}` : '<span class="muted">not listed</span>');
  kv('hNet', [
    ['Network', `${esc(n.name || 'hegota-devnet-0')} (chain ${esc(n.chainId)}), ${S.profile.name === 'frame-claim'
      ? 'EIP-8141 with a 40-byte signature hash, V2 contracts, leanSPHINCS:160-v1' : 'EIP-8141 PROOF frames, leanSPHINCS of 144 bits'}`],
    ['Relay', `${code(n.relay)}, block ${esc(Number(BigInt(block)).toLocaleString())}`],
    ['Opcode helper', contract('frameOps', 0)],
    ['Claim verifier', contract('verifier', 1)],
    ['Delegate wallet', contract('wallet', 2)],
  ]);
}

// ---- seed ------------------------------------------------------------------------------------------------------------

async function loadSeed() {
  const m = localStorage.getItem(SEED_KEY);
  S.mnemonic = m || null;
  S.fingerprint = m ? keccak256(await mnemonicToSeed(m)).slice(0, 18) : null;
  // this page's records belong to the seed that made them: another seed never sees or reuses them
  S.journal = m ? SJ.createJournal({ store: SJ.webStorageStore(localStorage, `${PREFIX}journal.${S.fingerprint.slice(2)}`),
    lockName: `qrac-hegota-journal-${S.fingerprint}` }) : null;
  S.keys.clear();
  S.plan = null;
}

function download(obj, name) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 1)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadSeed(m, fingerprint, suffix = '') {
  download({ ...SEED.plainSeedFile(m), fingerprint }, `qrac-seed-${fingerprint.slice(2, 10)}${suffix}.json`);
}

const REPLACE_TEXT = 'Replace the 24 words in this browser? The other pages of this site use them too. The current seed '
  + 'file downloads first: keep it, it controls the accounts made with it.';

async function replaceSeed(m) {
  if (S.mnemonic) {
    if (!window.confirm(REPLACE_TEXT)) return false;
    // a copy stays in this browser too, as on the other pages: a blocked download must not lose the old words
    try { localStorage.setItem(`qrac.v1.mnemonic.prev.${S.fingerprint.slice(2, 10)}`, S.mnemonic); } catch { /* quota */ }
    downloadSeed(S.mnemonic, S.fingerprint, '-replaced');
  }
  localStorage.setItem(SEED_KEY, m);
  await loadSeed();
  return true;
}

async function newSeed() {
  const m = generateMnemonic();
  if (!(await replaceSeed(m))) return;
  downloadSeed(m, S.fingerprint);
  log(`new seed ${S.fingerprint}: its seed file download started. Check it was saved (or use "Download seed file") and keep it safe`);
}

async function importSeed(file) {
  const text = await file.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('not a QRAC.me seed file');
  }
  const password = data?.qrac === SEED.ENCRYPTED ? window.prompt('Password of this seed file') : null;
  if (data?.qrac === SEED.ENCRYPTED && password == null) return;
  const m = await SEED.openSeedFile(data, password);
  if (m === S.mnemonic) {
    log('this seed is already the one in this browser');
    return;
  }
  if (await replaceSeed(m)) log(`seed ${S.fingerprint} imported`);
}

function downloadCurrentSeed() {
  requireSeed();
  downloadSeed(S.mnemonic, S.fingerprint);
  log(`seed file of ${S.fingerprint} downloaded`);
}

function renderSeed() {
  kv('hSeed', [['Seed', S.mnemonic ? `${code(S.fingerprint)} <span class="muted">(fingerprint; the words stay in this browser)</span>`
    : '<span class="muted">none in this browser</span>']]);
}

// ---- keys ------------------------------------------------------------------------------------------------------------

/** The cache id of key `e` of account number `i` on this network. */
const keyId = (i, e = 0) => `${S.chainId}.${S.profile.lean.set}.${i}.${e}`;

/** Key `e` of account number `i` on this chain (0 until a rotation), built in a worker (the SDK checks it again). */
function key(i, e = 0) {
  requireSeed();
  requireNet();
  const id = keyId(i, e);
  if (S.keys.has(id)) return S.keys.get(id);
  const bar = $('hProgress');
  const p = new Promise((resolve, reject) => {
    const w = new Worker(new URL('./hegota-lean-worker.js', import.meta.url), { type: 'module' });
    bar.classList.remove('hidden');
    w.onmessage = ({ data }) => {
      if (data.progress != null) {
        bar.firstElementChild.style.width = `${Math.round(data.progress * 100)}%`;
        S.onKeyProgress?.(data.progress);
        return;
      }
      w.terminate();
      bar.classList.add('hidden');
      if (data.error) reject(new Error(data.error));
      else resolve(data.key);
    };
    w.onerror = (e) => {
      w.terminate();
      bar.classList.add('hidden');
      reject(new Error(e.message || 'the key worker failed'));
    };
    w.postMessage({ mnemonic: S.mnemonic, chainId: S.chainId, accountIndex: i, epoch: e, set: S.profile.lean.set });
  });
  S.keys.set(id, p);
  p.catch(() => S.keys.delete(id));
  return p;
}

// ---- journal records ---------------------------------------------------------------------------------------------------

/** This chain's leanSPHINCS records in this browser's journal (an account number in use, with its address). */
async function records() {
  if (!S.journal || !S.net) return [];
  const j = await S.journal.read();
  return Object.values(j.lean || {}).filter((a) => a.chainId === String(S.chainId) && a.address);
}

async function recordOf(i) {
  return (await records()).find((a) => a.accountIndex === i) || null;
}

/** A throwaway address made here that is not migrated yet: no account to send from. */
function unmigrated(a) {
  return !a.migrated && legacy(a.accountIndex)?.address === getAddress(a.address);
}

/** The SDK account. Keys are built in the worker when the SDK needs one: the key the account holds on chain (key 0
 *  until a rotation; the journal says which, or the SDK looks), and the next one for a rotation. */
async function account(address, i, maxEpochs = HG.LEAN_EPOCH_SEARCH, chainId = S.chainId) {
  // a record read before the network changed is never used with the other network's node and journal records
  if (String(chainId) !== String(S.chainId)) throw new Error('the network changed meanwhile: try again');
  return HG.leanAccount({ profile: S.profile, rpc: S.rpc, chainId: S.chainId, address, mnemonic: S.mnemonic, accountIndex: i, journal: S.journal,
    keyFor: (e) => key(i, e), maxEpochs, wallet: S.net?.wallet || null, log, pollMs: 2000 });
}

/** A migration of this browser that the chain shows (the address delegates to this network's wallet) but whose record
 *  was never marked, because its check met a node that was behind: open() checks the wallet, the scheme and this seed's
 *  key, and only then marks it. Until then the address stays out of the account lists, as before. */
async function reconcileMigrations() {
  if (!S.net?.wallet || !S.mnemonic) return;
  const want = ('0xef0101' + S.net.wallet.slice(2)).toLowerCase();
  for (const a of await records()) {
    if (!unmigrated(a)) continue;
    const c = String(await S.rpc('eth_getCode', [a.address, 'latest']).catch(() => '')).toLowerCase();
    if (c !== want) continue;
    try {
      await (await account(a.address, a.accountIndex, undefined, a.chainId)).open();
      log(`account ${a.accountIndex}: the migration of ${a.address} is confirmed on chain (wallet, scheme and key)`);
    } catch (e) {
      if (!S.reconcileNoted.has(a.address)) log(`account ${a.accountIndex}: ${a.address} delegates to the wallet, but its key is not confirmed yet (${explain(e)})`);
      S.reconcileNoted.add(a.address);
    }
  }
}

// ---- funding key -------------------------------------------------------------------------------------------------------

const funderItem = () => `${PREFIX}funder.${S.chainId}`;

function funder() {
  const k = S.net ? localStorage.getItem(funderItem()) : null;
  return k ? new Wallet(k) : null;
}

function requireFunder() {
  const f = funder();
  if (!f) throw new Error('create the funding key first');
  return f;
}

async function renderFunder() {
  const f = funder();
  $('btnHFunder').classList.toggle('hidden', !!f);
  $('btnHDevFund').classList.toggle('hidden', !(sameOrigin(S.net?.devFaucet) && f));
  $('btnHSponsor').classList.toggle('hidden', !(sameOrigin(S.net?.sponsor) && f));
  const faucet = S.net?.faucet;
  $('hFaucet').classList.toggle('hidden', !(typeof faucet === 'string' && faucet.startsWith('https://')));
  if (typeof faucet === 'string' && faucet.startsWith('https://')) $('hFaucet').href = faucet;
  const left = Object.values(plainLeft());
  $('btnHPlainForget').classList.toggle('hidden', !left.length);
  if (!f) {
    kv('hFunder', [['Funding key', '<span class="muted">none yet</span>']]);
    return;
  }
  const rows = [['Address', explorer('address', f.address)]];
  if (left.length) {
    let shown;
    try { // the full hash, selectable: it is what the forget question asks for
      shown = left.map((s) => `${code(String(s.hash))}: ${esc(plainAmount(s))} to ${esc(short(String(s.to ?? '')))}, nonce ${esc(String(s.nonce))}`).join('<br>');
    } catch { shown = '<span class="muted">a damaged record</span>'; }
    rows.push(['Kept transfers', `${shown} <span class="small muted">(not settled yet: checked before every funding)</span>`]);
  }
  kv('hFunder', rows);
  const bal = await S.rpc('eth_getBalance', [f.address, 'latest']).catch(() => null);
  kv('hFunder', [rows[0], ['Balance', bal == null ? '<span class="muted">not read</span>' : eth(bal)], ...rows.slice(1)]);
}

/** The amount of a kept funding transfer, as text; a damaged record never throws. */
function plainAmount(s) {
  try { return `${formatEther(BigInt(s.value))} devnet ETH`; } catch { return 'an unknown amount'; }
}

/** QRAC-20261215-01: a kept funding transfer stays until its outcome is known. The person may forget one, after
 *  reviewing it alone: they name its hash, and confirm that it may still arrive (a new transfer to that address could
 *  then pay twice). This page drops a kept transfer otherwise only once its outcome is known (included, reverted, or
 *  its nonce taken by another kept transfer with a receipt); records missing their bytes, hash, nonce or sender cannot
 *  be settled and are left out, and the Sepolia page's Erase removes everything this site keeps. */
async function forgetPlain() {
  const entries = Object.entries(plainLeft());
  if (!entries.length) return 'There are no kept transfers.';
  const list = entries.map(([, s]) => `- ${String(s.hash)}: ${plainAmount(s)} to ${String(s.to)}, nonce ${String(s.nonce)}`).join('\n');
  const h = window.prompt(`Transfers of the funding key not settled yet:\n${list}\n\nPaste the hash of the one to forget (section 1 shows each in full):`);
  if (!h) return 'Nothing was forgotten.';
  const found = entries.find(([, x]) => String(x.hash).toLowerCase() === h.trim().toLowerCase());
  if (!found) throw new Error('that hash is not one of the kept transfers: nothing was forgotten');
  const [storeKey, s] = found;
  // one read of its receipt (nothing is sent again): an included transfer is settled, not forgotten
  const r = await S.rpc('eth_getTransactionReceipt', [String(s.hash)]).catch(() => undefined);
  if (r) {
    plainDropKey(storeKey);
    log(`the kept transfer ${s.hash} was included (block ${Number(r.blockNumber)}${r.status === '0x1' ? '' : ', reverted'}): settled, no longer kept`);
    return 'That transfer was included: settled.';
  }
  const sure = window.confirm(`Forget the transfer ${s.hash} (${plainAmount(s)} to ${String(s.to)})?\n\n`
    + `${r === null ? 'This node shows no receipt for it now. ' : 'Its receipt could not be read now. '}It may still have arrived, or still arrive. `
    + 'Once forgotten it is no longer checked, and a new transfer to that address is not stopped by it: both may arrive.');
  if (!sure) return 'Nothing was forgotten.';
  plainDropKey(storeKey);
  log(`forgot the kept transfer ${s.hash} (${plainAmount(s)} to ${String(s.to)}) at your request: it is no longer checked`);
  return 'Forgotten.';
}

async function createFunder() {
  requireNet();
  if (funder()) return;
  localStorage.setItem(funderItem(), Wallet.createRandom().privateKey);
  log(`funding key created: ${funder().address}`);
}

async function devFund(address) {
  const url = sameOrigin(S.net?.devFaucet);
  if (!url) throw new Error('this network has no dev faucet');
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address }) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || `HTTP ${res.status}`);
  log(`1 dev ETH sent to ${address}: ${out.txHash || ''}`);
}

const balanceOf = async (address) => BigInt(await S.rpc('eth_getBalance', [address, 'latest']));

/** Small proof of work bound to the chain, the address and the UTC day, so a plain script does not drain the sponsor. */
async function proofOfWork(address, day) {
  const big = (n, bytes) => BigInt(n).toString(16).padStart(bytes * 2, '0');
  const prefix = new Uint8Array([...new TextEncoder().encode('QRAC.Sponsor.v1'),
    ...(big(S.chainId, 8) + address.slice(2) + big(day, 4)).match(/../g).map((b) => parseInt(b, 16))]);
  const buf = new Uint8Array(prefix.length + 8);
  buf.set(prefix);
  const view = new DataView(buf.buffer);
  for (let n = 0; ; n++) {
    view.setUint32(prefix.length + 4, n); // the work needs about 2^20 tries: the high half stays 0
    const d = sha256(buf);
    if ((((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> (32 - SPONSOR_POW_BITS)) === 0) return n;
    if (n % 20000 === 19999) await sleep(0);
  }
}

/** 0.1 devnet ETH from this site's sponsor to the funding key, once per key. Returns when it is in the key's balance. */
async function fundFromSponsor() {
  const url = sameOrigin(S.net?.sponsor);
  if (!url) throw new Error('no sponsor for this network here: use the devnet faucet');
  const f = requireFunder();
  const before = await balanceOf(f.address);
  if (before >= MIN_FUNDING) throw new Error(`the funding key already has ${formatEther(before)} ETH`);
  log('asking QRAC.me for devnet ETH (a few seconds of proof of work first)…');
  const day = Math.floor(Date.now() / 86400000);
  const nonce = await proofOfWork(f.address, day);
  let res;
  try {
    res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chainId: String(S.chainId), address: f.address, day, nonce }) });
  } catch (e) {
    throw new Error(`the sponsor is not reachable (${explain(e)}): use the devnet faucet`);
  }
  const out = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok || out.error) throw new Error(`the sponsor declined: ${out.error || res.status}. You can also use the devnet faucet`);
  log(`QRAC.me sent ${out.amount || 'devnet ETH'} to the funding key: ${out.txHash}`);
  for (let i = 0; i < 60; i++) {
    if (await balanceOf(f.address).catch(() => 0n) > before) return;
    const r = out.txHash ? await S.rpc('eth_getTransactionReceipt', [out.txHash]).catch(() => null) : null;
    if (r && Number(r.status) === 0) throw new Error('the sponsor\'s transfer failed on chain: try again, or use the devnet faucet');
    await sleep(3000);
  }
  throw new Error('the sponsor\'s transfer is not visible yet: wait a minute and try again');
}

// ---- one click: words, funding key, devnet ETH, key and account -------------------------------------------------------------

/** Everything up to an account that can send. Each step is skipped when it is already done, so it can be pressed again.
 *  `onStep` (User mode) hears seed, sponsor, deploy, fund, fund-amount and funded (see fundNew), and ready (with the
 *  account number). */
async function start(onStep = () => {}) {
  requireNet();
  const step = log;
  try {
    if (!S.mnemonic) {
      onStep('seed');
      step('Step 1 of 4: creating your 24 words. Your seed file downloads: keep it, it is the only way back to the account.');
      await newSeed();
    }
    if (!funder()) await createFunder();
    // an account already here: finish funding it, or say it is ready
    let i = null;
    for (const r of await records()) {
      if (r.migrated || unmigrated(r)) continue;
      if ((await S.rpc('eth_getCode', [r.address, 'latest'])) === '0x') {
        throw new Error(`account ${r.accountIndex} has no code on this node now: wait a minute in case the node is behind. If `
          + 'the devnet was reset, choose that account number in section 2 and use "Forget this record"');
      }
      if ((await balanceOf(r.address)) > 0n) {
        $('hIndex').value = r.accountIndex;
        onStep('ready', r.accountIndex);
        return `Account ${r.accountIndex} is ready at ${r.address}: send from it in section 3.`;
      }
      i = r.accountIndex;
      break;
    }
    const make = i == null;
    if (make) for (i = 0; legacy(i) || await recordOf(i); i++);
    $('hIndex').value = i;
    const need = make ? DEPLOY_BUDGET[S.profile.name] : MIN_FUNDING;
    const has = await balanceOf(funder().address);
    if (has < need) {
      if (has >= MIN_FUNDING) {
        throw new Error(`the funding key has ${formatEther(has)} ETH and this needs ${formatEther(need)}: add devnet ETH to it from the faucet in section 1`);
      }
      onStep('sponsor');
      step('Step 2 of 4: getting free devnet ETH from QRAC.me…');
      await fundFromSponsor();
    }
    if (make) {
      onStep('deploy');
      step('Step 3 of 4: building your leanSPHINCS key and deploying the account (up to a minute)…');
      await deployAccount(i);
    }
    onStep('fund');
    step('Step 4 of 4: putting devnet ETH in the account…');
    const rec = await recordOf(i);
    await fundNew(rec, await balanceOf(funder().address), onStep);
    onStep('ready', i);
    return (`Done. Account ${i} is yours at ${rec.address}, with no ECDSA key over it. Send from it in section 3. Check that you `
      + 'have your seed file: some phone apps block the download, and "Download seed file" below gives it again.');
  } catch (e) {
    throw new Error(`Stopped: ${explain(e)}. What is done is kept: pressing the button again continues from there`);
  }
}

// ---- 2 · the account ---------------------------------------------------------------------------------------------------

async function buildKey() {
  const i = accountNumber('hIndex');
  const rec = await recordOf(i);
  if (rec && !unmigrated(rec) && (await S.rpc('eth_getCode', [rec.address, 'latest'])) !== '0x') { // the key it holds now
    const A = await account(rec.address, i, undefined, rec.chainId);
    const k = await A.getKey();
    log(`leanSPHINCS key ${(await recordOf(i))?.epoch ?? 0} of account ${i} ready: ${hex(k.publicKey)}`);
    return;
  }
  const k = await key(i);
  log(`leanSPHINCS key of account ${i} ready: ${hex(k.publicKey)}`);
}

async function deploy() {
  requireNet();
  requireSeed();
  requireFunder();
  const i = accountNumber('hIndex');
  const rec = await recordOf(i);
  if (rec) throw new Error(`account ${i} of this seed is already ${rec.address} on this network`);
  if (legacy(i)) throw new Error(`account number ${i} is the throwaway address of section 4: pick another number`);
  const amount = parseEther(String($('hDeployAmount').value || '0'));
  if (!window.confirm(`Deploy account ${i} with your leanSPHINCS key, paid by the funding key, and send it ${formatEther(amount)} ETH?${claimNote()}`)) return;
  await deployAccount(i);
  if (amount > 0n) await fundRecord(await recordOf(i), amount);
}

/** Check the account on chain and record it in this browser's journal; a node may be a block behind, so it insists.
 *  `maxEpochs` 1 only looks for key 0 (a deployment made here, never rotated). */
async function recordAccount(address, i, tries = 8, maxEpochs = 1) {
  for (let t = 1; ; t++) {
    try {
      await (await account(address, i, maxEpochs)).open();
      return;
    } catch (e) {
      if (t >= tries) throw e;
      await sleep(3000);
    }
  }
}

/** An account this funding key already deployed with this seed's key `i` and that never got recorded (the page was
 *  closed, or the node stopped answering): its address follows from the funding key and its nonces. */
async function deployedBefore(f, i) {
  const nonce = Number(BigInt(await S.rpc('eth_getTransactionCount', [f.address, 'latest'])));
  const codes = await Promise.all(Array.from({ length: Math.min(nonce, 30) }, (_, n) => getCreateAddress({ from: f.address, nonce: nonce - 1 - n }))
    .map(async (a) => [a, await S.rpc('eth_getCode', [a, 'latest'])]));
  for (const [a, c] of codes) {
    if (c === '0x') continue;
    try {
      await recordAccount(a, i, 1); // refuses an account that does not hold this key
      return a;
    } catch {
      // another account number's, or a node that does not answer: deploying again is safe, only devnet ETH
    }
  }
  return null;
}

/** Deploy account number `i` with this seed's key, paid by the funding key, and record it in this browser's journal. */
async function deployAccount(i) {
  const f = requireFunder();
  const k = await key(i);
  const found = await deployedBefore(f, i);
  if (found) {
    log(`account ${i} was already deployed at ${found}: using it`);
    return;
  }
  log(`deploying account ${i}…`);
  const d = await HG.deployLeanAccount({ profile: S.profile, rpc: S.rpc, chainId: S.chainId, wallet: f, verifier: S.net.verifier,
    frameOps: S.net.frameOps, mnemonic: S.mnemonic, accountIndex: i, leanKey: k, pollMs: 2000, claimBytes: S.profile.lms.defaultClaimBytes == null ? null : S.claimBytes });
  log(`account ${i} deployed at ${d.address} (${d.gasUsed.toLocaleString()} gas, tx ${d.txHash}${d.claimBytes ? `, LMS claims of ${d.claimBytes} bytes` : ''})`);
  await recordAccount(d.address, i);
}

const plainItem = () => `${PREFIX}plain.${S.chainId}`;
// the signed bytes of funding-key transfers not settled yet, by hash (one entry per transfer, so two tabs keep both)
const plainLeft = () => {
  let m;
  try { m = JSON.parse(localStorage.getItem(plainItem()) || '{}') || {}; } catch { m = {}; }
  // an entry without its bytes, hash, nonce or sender cannot be settled: it is left out rather than block every funding
  return Object.fromEntries(Object.entries(m).filter(([, v]) => v && typeof v === 'object' && v.hash && v.raw && v.nonce != null && v.from));
};
const plainKeep = (sent) => localStorage.setItem(plainItem(), JSON.stringify({ ...plainLeft(), [sent.hash]: sent }));
const plainDrop = (hash) => { const m = plainLeft(); delete m[hash]; localStorage.setItem(plainItem(), JSON.stringify(m)); };
const plainDropKey = plainDrop; // records are stored under their own hash: the key of an entry is what is deleted
/** Settle every kept transfer of the funding key and act on what is certain: included or provably dead bytes are dropped
 *  (an included one to `to` counts as this transfer). Returns HG.plainFundingPlan's answer. */
async function checkLeftovers(to, shown = null) {
  const left0 = Object.values(plainLeft());
  if (left0.length) log(`checking ${left0.length} earlier transfer(s) of the funding key first…`);
  const results = await HG.settlePlainAll({ rpc: S.rpc, chainId: S.chainId, sents: left0, pollMs: 2000 });
  const plan = HG.plainFundingPlan({ results, to, shown });
  for (const o of results) {
    const left = o.sent;
    if (!plan.drop.includes(left.hash)) continue;
    plainDrop(left.hash);
    if (o.receipt) log(`an earlier transfer of the funding key was included: ${formatEther(BigInt(left.value))} ETH to ${left.to} (tx ${left.hash})`);
    else if (o.code === 'nonce-used') log(`the earlier transfer ${left.hash} can never be included: another kept transfer of its nonce ${left.nonce} has a receipt. Dropped`);
    else if (o.code === 'reverted') log(`the earlier transfer ${left.hash} was included and reverted: it did nothing. Dropped`);
  }
  for (const o of results) if (o.code === 'refused') log(`the node refuses the earlier transfer ${o.sent.hash} (${explain(o.error)}): a new one takes its nonce ${o.sent.nonce}, so only one of them can be included`);
  return plan;
}

/** A transfer from the funding key to `to`. Its signed bytes are kept until it has an outcome: a transfer whose outcome
 *  this page never saw (a lost answer, a wait that ran out, a page closed) is settled first, never paid twice. If such
 *  an earlier transfer went to the same address and was included, it counts as this one: the text says so and nothing
 *  new is sent (pressing again sends). Bytes that can no longer be included are dropped; bytes the node refuses on a
 *  re-send are kept, and the new transfer takes their nonce. A first send the node refuses is dropped: it reached no pool.
 *  An earlier transfer to the same address whose nonce was used with no receipt in sight may have paid: nothing new is
 *  sent unless the person agrees, in a question that names each of them and this transfer, and the check is made again
 *  after the answer. Their records are kept either way (checked, and asked about, again next time); unknown transfers
 *  to other addresses are kept and do not stop this one. */
async function plainSend(to, amount) {
  const already = (done) => ({ already: true, hash: done.hash, value: BigInt(done.value), text: `An earlier transfer of `
    + `${formatEther(BigInt(done.value))} ETH to this address, whose outcome this page had not seen, was included. Nothing new was sent; press again to send more.` });
  let c = await checkLeftovers(to);
  if (c.done) return already(c.done);
  if (c.pending.length) {
    throw new Error(`an earlier transfer of the funding key (${c.pending[0].sent.hash}) has no outcome yet (${explain(c.pending[0].error)}). `
      + 'Nothing new was sent: try again in a minute');
  }
  const whyText = (u) => (c.why?.[u.hash] === 'nonce-gap' ? 'the node is behind its nonce (a node behind, or a restart)' : 'its nonce was used, but no node shows its receipt');
  for (const u of c.unknownOther) log(`kept: the earlier transfer ${u.hash} to ${u.to} has no known outcome (${whyText(u)}); it is checked again next time`);
  if (c.unknownSame.length) {
    const shown = c.unknownSame.map((u) => u.hash);
    const amountOf = (u) => { try { return `${formatEther(BigInt(u.value))} devnet ETH`; } catch { return 'an unknown amount'; } };
    const list = c.unknownSame.map((u) => `- ${amountOf(u)} (${u.hash}): ${whyText(u)}`).join('\n');
    const ask = `${shown.length === 1 ? 'An earlier transfer' : `${shown.length} earlier transfers`} of the funding key to ${to} may have gone `
      + 'through, and the outcome is not known:'
      + `\n${list}\n\nSend this new transfer of ${formatEther(amount)} devnet ETH anyway? `
      + `${shown.length === 1 ? 'Both' : 'All of them and the new one'} may arrive. Cancel to wait and check again later. `
      + 'The earlier ones stay recorded either way (Dev mode, section 1, can forget one).';
    if (!window.confirm(ask)) {
      throw new Error(`an earlier transfer of the funding key to this address (${shown[0]}) may have gone through and its outcome is not known. `
        + 'Nothing new was sent: try again in a few minutes');
    }
    c = await checkLeftovers(to, shown); // again after the answer: the question may have been open a while
    if (c.done) return already(c.done);
    if (c.pending.length || c.changed) {
      throw new Error('the earlier transfers of the funding key changed while the question was open: nothing was sent. Try again');
    }
    log(`with your consent, a new transfer goes out; the ${shown.length} earlier transfer(s) stay recorded and are checked again next time`);
  }
  const reuse = c.reuse;
  let mineHash = null;
  let r;
  const kept = new Set(Object.keys(plainLeft())); // a replacement can come out byte for byte equal to a kept leftover
  try {
    r = await HG.sendPlain({ rpc: S.rpc, chainId: S.chainId, wallet: requireFunder(), to, value: amount, pollMs: 2000, nonce: reuse,
      onSigned: (sent) => { mineHash = sent.hash; plainKeep(sent); } });
  } catch (e) {
    // refused on its first send (it reached no pool), or included and reverted (it did nothing): nothing to settle later
    if (mineHash && (e.code === 'refused' || e.code === 'reverted') && !kept.has(mineHash)) plainDrop(mineHash);
    throw e;
  }
  if (mineHash) plainDrop(mineHash);
  if (reuse != null) { // this transfer took that nonce, a receipt shows it: the earlier bytes of that nonce can never be included
    const from = getAddress(requireFunder().address);
    for (const x of Object.values(plainLeft())) {
      if (getAddress(x.from) === from && BigInt(x.nonce) === BigInt(reuse) && x.hash !== mineHash) plainDrop(x.hash);
    }
  }
  return { already: false, hash: r.transactionHash, value: amount, text: '' };
}

async function fundRecord(rec, amount) {
  return (await fundRecordSent(rec, amount)).text;
}
async function fundRecordSent(rec, amount) {
  const r = await plainSend(rec.address, amount);
  if (!r.already) log(`funded ${rec.address} with ${formatEther(amount)} ETH (tx ${r.hash})`);
  return r;
}

/** The last step of the one click: devnet ETH into an account that holds none, from the funding key (which holds `has`).
 *  The amount depends on what that key holds, so `onStep` hears it once known: 'fund-amount' with the amount about to go,
 *  then 'funded' with what went in (an earlier transfer this page had not seen can be the one), both in wei, or 'funded'
 *  with null when the account already held devnet ETH and nothing was sent. */
async function fundNew(rec, has, onStep) {
  if ((await balanceOf(rec.address)) !== 0n) {
    onStep('funded', null);
    return;
  }
  const amount = has >= START_AMOUNT + MIN_FUNDING * 2n ? START_AMOUNT : has / 2n;
  onStep('fund-amount', amount);
  const r = await fundRecordSent(rec, amount);
  onStep('funded', r.value);
}

async function forgetRecord() {
  const i = accountNumber('hIndex');
  const rec = await recordOf(i);
  if (!rec) return;
  if ((await S.rpc('eth_getCode', [rec.address, 'latest'])) !== '0x') throw new Error('this account has code on this chain: it is not forgotten');
  if (!window.confirm(`Forget account ${i} (${rec.address}) in this browser? It has no code on this chain now.`)) return;
  await S.journal.update((j) => { if (j.lean) delete j.lean[rec.id]; });
  log(`account ${i} forgotten in this browser (${rec.address})`);
}

async function useExisting() {
  requireNet();
  requireSeed();
  const i = accountNumber('hIndex');
  if (legacy(i)) throw new Error(`account number ${i} is the throwaway address of section 4: pick another number`);
  const address = typedAddress('hExisting', 'The account');
  await (await account(address, i)).open(); // checks scheme 2 and this key on chain
  log(`account ${i}: ${address} holds this seed's leanSPHINCS key`);
}

async function fundAccount() {
  requireFunder();
  const i = accountNumber('hIndex');
  const rec = await recordOf(i);
  if (!rec) throw new Error(`account ${i} is not deployed (or not known in this browser) yet`);
  const amount = parseEther(String($('hDeployAmount').value || '0'));
  if (amount <= 0n) throw new Error('enter an amount above 0');
  return (await fundRecord(rec, amount)) || undefined;
}

async function renderAccount() {
  $('btnHForget').classList.add('hidden');
  $('btnHRotate').classList.add('hidden');
  if (!S.net || !S.mnemonic) {
    kv('hAcct', []);
    return;
  }
  let i;
  try { i = accountNumber('hIndex'); } catch { kv('hAcct', []); return; }
  const rec = await recordOf(i);
  const k = S.keys.get(keyId(i));
  const rows = [];
  if (rec?.publicKey && !unmigrated(rec)) rows.push(['Public key', code(rec.publicKey)]);
  else if (k) {
    const kk = await k.catch(() => null);
    if (kk) rows.push(['Public key', code(hex(kk.publicKey))]);
  }
  if (!rec || unmigrated(rec)) {
    rows.push(['Account', rec ? `<span class="muted">account number ${esc(i)} is the throwaway address of section 4, not migrated yet</span>`
      : '<span class="muted">not deployed from this browser yet</span>']);
    kv('hAcct', rows);
    return;
  }
  if ((await S.rpc('eth_getCode', [rec.address, 'latest'])) === '0x') {
    rows.push(['Address', `${code(rec.address)} <span class="pill bad">no code on this chain</span>`],
      ['', '<span class="muted">a dev chain that restarted, or a node behind the chain. If the account is gone, forget this record to deploy again.</span>']);
    $('btnHForget').classList.remove('hidden');
    kv('hAcct', rows);
    return;
  }
  const st = await (await account(rec.address, i, undefined, rec.chainId)).state();
  const keyNote = st.keyKnown === false
    ? ' <span class="pill warn">the account holds another key than the one this browser recorded (for example after a rotation on another device): the next send or rotation looks for it</span>'
    : st.earlierKeys ? ` <span class="muted">(${esc(st.earlierKeys)} earlier key${st.earlierKeys === 1 ? '' : 's'} seen by this browser)</span>` : '';
  rows.push(['Address', explorer('address', rec.address) + (rec.migrated ? ' <span class="pill">migrated address</span>' : '')],
    ['Balance', eth(st.balance)], ['Nonce', esc(st.nonce)], ['Scheme', st.scheme === 2 ? 'leanSPHINCS (2)' : `<span class="pill bad">${esc(st.scheme)}</span>`],
    ['Key', `key ${esc(st.epoch ?? 0)} of your 24 words${keyNote}`],
    ['Signatures', `${esc(st.signed ?? 0)} of ${esc(S.profile.lean.limit.toLocaleString())} by this key (this browser)`]);
  if (st.claimBytes != null) rows.push(['LMS claims', `${esc(st.claimBytes)} bytes, kept by the account for a switch to LMS keys`]);
  kv('hAcct', rows);
  if (st.scheme === 2) $('btnHRotate').classList.remove('hidden');
}

/** Rotation: the account moves to the next key of the same 24 words, in one transaction signed by both keys. */
async function rotateKey() {
  requireNet();
  requireSeed();
  const i = accountNumber('hIndex');
  const rec = await recordOf(i);
  if (!rec || unmigrated(rec)) throw new Error(`account ${i} is not deployed (or not known in this browser) yet`);
  const A = await account(rec.address, i, undefined, rec.chainId);
  let plan;
  try {
    plan = await A.prepareRotation();
  } catch (e) {
    if (!/already has a signed transaction/.test(explain(e))) throw e;
    throw new Error('a transaction of this account is still waiting for a block: wait for it (up to 10 minutes) and rotate then');
  }
  if (plan.resend) {
    if (!window.confirm(`A key rotation of account ${i} is already signed and waiting (${plan.summary}). Send those same bytes again?`)) return;
    const approved = plan.resend; // the transaction the person agreed to send again: nothing else goes out under that answer
    if (Date.now() - plan.at > 50_000) plan = await A.prepareRotation();
    if (plan.resend !== approved) {
      throw new Error('the waiting rotation changed while the question was open: nothing was sent. Press "Rotate to a new key" again to see it');
    }
  } else {
    const ask = (p, again) => window.confirm(`${again ? 'The rotation changed while the question was open. ' : ''}Rotate account ${i} to key `
      + `${p.rotation.epoch} of your 24 words?\n\nOne transaction at nonce ${p.nonce}, signed by the current key and the new one, with a fee `
      + `budget of ${formatEther(p.tx.maxFee)} ETH (unused gas is refunded). After it, key ${p.rotation.from} no longer controls the `
      + 'account. Your seed file does not change: the new key comes from the same words.');
    // what is signed is what was approved: a plan older than 50 s is made again, and asked again if anything in it changed
    const same = (a, b) => !b.resend && a.nonce === b.nonce && b.tx.maxFee <= a.tx.maxFee && a.rotation.from === b.rotation.from
      && a.rotation.epoch === b.rotation.epoch && a.rotation.publicKey === b.rotation.publicKey;
    if (!ask(plan, false)) return;
    for (let n = 0; Date.now() - plan.at > 50_000; n++) {
      if (n >= 3) throw new Error('the rotation kept changing while the question was open: try again');
      const fresh = await A.prepareRotation();
      if (!same(plan, fresh)) {
        if (fresh.resend || !ask(fresh, true)) return fresh.resend ? 'A rotation of this account is already waiting: press the button again to see it.' : undefined;
      }
      plan = fresh;
    }
  }
  const r = await A.signAndSend(plan);
  if (r.ok === false) throw new Error(`the rotation was included, but a frame failed: the account keeps its key (tx ${r.hash})`);
  if (r.ok !== true) return 'Included, but this node does not report each frame: the account\'s key is checked again on the next send.';
  if (r.epoch == null || r.epoch !== r.expected) {
    return `Included (tx ${r.hash}), but this node does not show the new key yet: refresh in a minute.`;
  }
  return `Done: account ${i} now uses key ${r.epoch} of your 24 words (tx ${r.hash}). The previous key no longer controls it.`;
}

// ---- 3 · send ----------------------------------------------------------------------------------------------------------

async function renderFrom() {
  const sel = $('hFrom');
  const keep = sel.value;
  const all = (await records()).filter((a) => !unmigrated(a));
  const codes = await Promise.all(all.map((a) => S.rpc('eth_getCode', [a.address, 'latest']).catch(() => '0x')));
  const recs = all.filter((a, n) => codes[n] !== '0x');
  sel.innerHTML = recs.map((a) => `<option value="${esc(a.id)}">#${esc(a.accountIndex)} ${esc(short(a.address))}${a.migrated ? ' (migrated)' : ''}</option>`).join('')
    || '<option value="">no account yet</option>';
  if (recs.some((a) => a.id === keep)) sel.value = keep;
}

function prefixGas(tx) {
  const X = S.profile.codec;
  let i = tx.frames.findIndex((f) => f.mode === X.MODE.VERIFY && (f.flags & X.SCOPE.PAYMENT));
  if (i < 0) i = tx.frames.length - 1;
  return tx.frames.slice(0, i + 1).reduce((s, f) => s + BigInt(f.execution || 0), 0n);
}

/** The send form as it is now: a review is signed only while the form still reads the same. */
const sendForm = () => JSON.stringify([$('hFrom').value, $('hTo').value.trim(), String($('hAmount').value).trim(), $('hReplace').checked]);

async function review() {
  requireNet();
  requireSeed();
  S.plan = null;
  $('hSendRow').classList.add('hidden');
  $('hResult').innerHTML = '';
  const version = S.formVersion;
  const form = sendForm();
  const rec = (await records()).find((a) => a.id === $('hFrom').value && !unmigrated(a));
  if (!rec) throw new Error('deploy or migrate an account first');
  const to = typedAddress('hTo', 'The recipient');
  const value = parseEther(String($('hAmount').value || '0'));
  const A = await account(rec.address, rec.accountIndex, undefined, rec.chainId);
  const plan = await prepareSend(A, { to, value, replace: $('hReplace').checked });
  // an edit while the node answered: this review is of the old values, so it is dropped
  if (S.formVersion !== version || sendForm() !== form) throw new Error('the form changed while the review was being prepared: review again');
  S.plan = plan;
  S.planAccount = A;
  S.planForm = form;
  if (plan.reported) {
    $('hReview').innerHTML = `<p class="small">This same transfer was signed before and its outcome was not seen (${esc(plan.summary || '')}).
      It ${plan.status === 'included' ? 'was included' : 'was included, but a frame failed'}: ${explorer('tx', plan.reported, short(plan.reported))}.
      "Sign with leanSPHINCS and send" only shows it: nothing new is signed. To send the same transfer again, review again after that.</p>`;
  } else if (plan.resend) {
    $('hReview').innerHTML = `<p class="small">A transaction for this nonce is already signed (${esc(plan.summary || '')}). Sending
      re-sends those same bytes; tick "replace" to sign a new one with fees 10% higher.</p>`;
  } else {
    const t = plan.tx;
    const modes = ['DEFAULT', 'VERIFY', 'SENDER', 'PROOF'];
    $('hReview').innerHTML = `<dl class="kv">
      <dt>From</dt><dd>${code(rec.address)} (account ${esc(rec.accountIndex)})</dd>
      <dt>Action</dt><dd>${esc(plan.summary)}</dd>
      <dt>Nonce</dt><dd>${esc(plan.nonce)}${plan.deadline != null ? `, valid until ${esc(new Date(Number(plan.deadline) * 1000).toLocaleTimeString())}` : ', no expiry'}</dd>
      <dt>Frames</dt><dd>${esc(t.frames.map((f) => modes[f.mode]).join(', '))}</dd>
      <dt>Validation</dt><dd>${esc(prefixGas(t).toLocaleString())} gas, within the public mempool's ${esc(S.profile.codec.MAX_VERIFY_GAS.toLocaleString())}</dd>
      <dt>Max gas</dt><dd>${esc(S.profile.codec.maxGas(t).toLocaleString())}</dd>
      <dt>Max fee</dt><dd>${eth(t.maxFee)} (unused gas is refunded)</dd></dl>`;
  }
  $('hSendRow').classList.remove('hidden');
}

async function send() {
  if (!S.plan || !S.planAccount) throw new Error('review first');
  if (sendForm() !== S.planForm) {
    S.plan = null;
    $('hSendRow').classList.add('hidden');
    throw new Error('the form changed after the review: review again');
  }
  const plan = S.plan;
  const A = S.planAccount;
  S.plan = null;
  $('hSendRow').classList.add('hidden');
  $('hResult').innerHTML = '<p class="small muted">signing and sending…</p>';
  let r;
  try {
    r = await A.signAndSend(plan);
  } catch (e) {
    $('hResult').innerHTML = `<p class="small">${esc(explain(e))}</p>`;
    throw e;
  }
  const frames = (r.statuses || []).map((s, i) => `frame ${i}: ${s === 1 ? 'ok' : 'failed'}`).join(', ');
  const verdict = r.ok === true ? '<span class="pill ok">included</span>'
    : r.ok === false ? '<span class="pill bad">a frame failed</span>'
      : '<span class="pill warn">included; this node does not report frame statuses</span>';
  $('hResult').innerHTML = `<dl class="kv"><dt>Transaction</dt><dd>${explorer('tx', r.receipt?.transactionHash || r.hash)}</dd>
    <dt>Result</dt><dd>${verdict} ${esc(frames)}</dd>
    <dt>Gas used</dt><dd>${esc(Number(BigInt(r.receipt.gasUsed)).toLocaleString())}</dd></dl>`;
  if (r.ok === false) throw new Error('the transaction was included, but a frame failed: the transfer did not happen');
  if (r.ok !== true) return 'Included, but this node does not report each frame: open the transaction to check the transfer.';
  if (r.already) return 'Your earlier send of this transfer, whose outcome had not been shown, was included. Nothing new was signed or sent.';
  return 'Sent: the network checked your post-quantum signature and included the transaction.';
}

// ---- 4 · EIP-7851 migration of a throwaway address ----------------------------------------------------------------------

const legacyItem = (i) => `${PREFIX}legacy.${S.fingerprint.slice(2)}.${S.chainId}.${i}`;

function legacy(i) {
  const k = S.net && S.fingerprint ? localStorage.getItem(legacyItem(i)) : null;
  return k ? new Wallet(k) : null;
}

function requireLegacy(i) {
  const w = legacy(i);
  if (!w) throw new Error('create the throwaway address first');
  return w;
}

async function createLegacy() {
  requireNet();
  requireSeed();
  const i = accountNumber('hMigIndex');
  if (legacy(i)) throw new Error(`account number ${i} already has a throwaway address here`);
  const rec = await recordOf(i);
  if (rec) throw new Error(`account number ${i} is already ${rec.address}: pick another number`);
  localStorage.setItem(legacyItem(i), Wallet.createRandom().privateKey);
  log(`throwaway address for account ${i}: ${legacy(i).address} (an ordinary ECDSA address, like any wallet's)`);
  return 'Address created: an ordinary one, controlled by an ECDSA key, like any wallet\'s. Next: fund it.';
}

async function fundLegacy() {
  requireFunder();
  const i = accountNumber('hMigIndex');
  const w = requireLegacy(i);
  const amount = parseEther(String($('hMigAmount').value || '0'));
  if (amount <= 0n) throw new Error('enter an amount above 0');
  const r = await plainSend(w.address, amount);
  S.funded.add(w.address);
  if (r.already) return `${r.text} Next: migrate it.`;
  log(`funded ${w.address} with ${formatEther(amount)} ETH (tx ${r.hash})`);
  return `Sent ${formatEther(amount)} devnet ETH to the address. Next: migrate it.`;
}

async function migrate() {
  requireNet();
  requireSeed();
  if (!S.net.wallet) throw new Error('this network lists no delegate wallet yet');
  const i = accountNumber('hMigIndex');
  const w = requireLegacy(i);
  if (!window.confirm(`Migrate ${w.address} to QRAC's wallet with account ${i}'s leanSPHINCS key?\n\nIts ECDSA key stops `
    + `working for good: from then on only the 24 words of this seed control this address.${claimNote()}`)) return;
  const k = await key(i);
  log(`migrating ${w.address}…`);
  const m = await HG.migrateEoaLean({ profile: S.profile, rpc: S.rpc, chainId: S.chainId, eoa: w.address, signDigest: new SigningKey(w.privateKey),
    wallet: S.net.wallet, mnemonic: S.mnemonic, accountIndex: i, journal: S.journal, leanKey: k, log, pollMs: 2000,
    claimBytes: S.profile.lms.defaultClaimBytes == null ? null : S.claimBytes });
  log(m.ok ? `migrated: ${w.address} now delegates to ${S.net.wallet}, ECDSA off, leanSPHINCS key installed${m.claimBytes ? `, LMS claims of ${m.claimBytes} bytes` : ''}`
    : `migration not confirmed: ${m.why || JSON.stringify({ ecdsaOff: m.ecdsaOff, scheme: m.scheme, keyMatches: m.keyMatches })}`);
  try {
    await recordAccount(w.address, i); // reads the scheme and this key on chain, and waits for a node that is a block behind
  } catch (e) {
    throw new Error(`the migration is not confirmed yet (${m.why || explain(e)}): look at its transaction in Activity before trying again`);
  }
  if (!String(await S.rpc('eth_getCode', [w.address, 'latest'])).toLowerCase().startsWith('0xef0101')) {
    throw new Error('this node does not show ECDSA off for this address yet: press Refresh in section 1 in a few seconds');
  }
  return `Migrated: same address, and its ECDSA key is off for good. Only your 24 words control it now. It is account ${i} in section 3.`;
}

async function tryOldKey() {
  requireNet();
  const i = accountNumber('hMigIndex');
  const w = requireLegacy(i);
  if (!String(await S.rpc('eth_getCode', [w.address, 'latest'])).toLowerCase().startsWith('0xef0101')) {
    if ((await recordOf(i))?.migrated) throw new Error('this node does not show the migration yet: wait a few seconds and try again');
    throw new Error('this address has not migrated yet: its ECDSA key still works, so this would be a real transaction');
  }
  const [nonce, head] = await Promise.all([S.rpc('eth_getTransactionCount', [w.address, 'latest']), S.rpc('eth_getBlockByNumber', ['latest', false])]);
  const base = BigInt(head.baseFeePerGas || 0);
  const raw = await w.signTransaction({ type: 2, chainId: BigInt(S.chainId), nonce: Number(BigInt(nonce)), to: w.address, value: 0n, gasLimit: 21_000n,
    maxFeePerGas: 2n * base + HG.PRIORITY_FEE, maxPriorityFeePerGas: HG.PRIORITY_FEE });
  let h;
  try {
    h = await S.rpc('eth_sendRawTransaction', [raw]);
  } catch (e) {
    if (!/7851|ecdsa|delegat|disabled|eoa|invalid sender/i.test(explain(e))) {
      throw new Error(`no answer about the old key: the node refused its transaction for another reason (${explain(e)}). Try again`);
    }
    log(`the node refused a transaction signed by the old ECDSA key: ${explain(e)}`);
    return 'The old ECDSA key no longer works: the network refused a transaction signed with it.';
  }
  // some nodes (Nimbus) keep it in their pool without checking EIP-7851: what counts is that no block can include it
  log(`Sent a transaction signed with the old ECDSA key. Watching ${OLD_KEY_BLOCKS} blocks, about a minute: none should accept it… (${h})`);
  const from = BigInt(head.number);
  for (let i = 0; i < 60; i++) {
    await sleep(3000);
    const [r, n] = await Promise.all([S.rpc('eth_getTransactionReceipt', [h]), S.rpc('eth_blockNumber')]).catch(() => [null, from]);
    if (r) throw new Error(`a block included a transaction signed by the old ECDSA key (${h}): ECDSA is not off for this address`);
    if (BigInt(n) >= from + BigInt(OLD_KEY_BLOCKS)) {
      log(`not included ${OLD_KEY_BLOCKS} blocks later, and the address's code is the ECDSA-off delegation of EIP-7851 (0xef0101…)`);
      return `The old ECDSA key no longer works: ${OLD_KEY_BLOCKS} blocks passed and none accepted a transaction signed with it.`;
    }
  }
  throw new Error('no new blocks to check the old key with: try again later');
}

/** Only the buttons that make sense now: create, then fund, then migrate, then try the old key. */
function migButtons(...shown) {
  for (const id of ['btnHMigEoa', 'btnHMigFund', 'btnHMigrate', 'btnHOldKey']) $(id).classList.toggle('hidden', !shown.includes(id));
}

async function renderMig() {
  if (!S.net) {
    migButtons('btnHMigEoa');
    kv('hMig', []);
    return;
  }
  let i;
  try { i = accountNumber('hMigIndex'); } catch { kv('hMig', []); return; }
  const w = legacy(i);
  if (!w) {
    migButtons('btnHMigEoa');
    kv('hMig', [['Throwaway address', '<span class="muted">none yet for this account number</span>']]);
    return;
  }
  const [bal, c] = await Promise.all([S.rpc('eth_getBalance', [w.address, 'latest']), S.rpc('eth_getCode', [w.address, 'latest'])]);
  const lc = String(c).toLowerCase();
  const state = lc === '0x' ? 'an ordinary address: its ECDSA key controls it'
    : lc.startsWith('0xef0101') ? `delegates to ${short('0x' + lc.slice(8))}: ECDSA off${S.net.wallet && lc === ('0xef0101' + S.net.wallet.slice(2)).toLowerCase() ? ' (QRAC wallet)' : ''}`
      : 'has other code';
  // the record too: a node a block behind must not bring an earlier step back
  if (lc.startsWith('0xef0101') || (await recordOf(i))?.migrated) migButtons('btnHOldKey');
  else if (BigInt(bal) === 0n && !S.funded.has(w.address)) migButtons('btnHMigFund');
  else migButtons('btnHMigFund', 'btnHMigrate');
  $('btnHMigFund').classList.toggle('secondary', !$('btnHMigrate').classList.contains('hidden'));
  kv('hMig', [['Address', explorer('address', w.address)], ['Balance', eth(bal)], ['State', esc(state)]]);
}

// ---- activity ----------------------------------------------------------------------------------------------------------

async function renderActivity() {
  const recs = S.net ? await records() : [];
  const rows = [];
  for (const a of recs) {
    for (const x of [...(a.pending || []), ...(a.history || [])]) {
      rows.push({ a, x, at: x.createdAt || '' });
    }
  }
  rows.sort((p, q) => (p.at < q.at ? 1 : -1));
  $('hActivity').innerHTML = rows.length
    ? '<tr><th>Account</th><th>Nonce</th><th>Status</th><th>What</th><th>Transaction</th></tr>'
      + rows.slice(0, 40).map(({ a, x }) => `<tr><td>#${esc(a.accountIndex)} ${esc(short(a.address))}</td><td>${esc(x.nonce)}</td>`
        + `<td>${esc(x.status)}</td><td>${esc(x.summary || '')}</td><td>${x.txHash ? explorer('tx', x.txHash, short(x.txHash)) : ''}</td></tr>`).join('')
    : '<tr><td class="muted">nothing signed in this browser yet</td></tr>';
}

async function settleAll() {
  for (const a of await records()) await (await account(a.address, a.accountIndex, undefined, a.chainId)).settle();
  log('pending transactions checked');
}

// ---- User mode (js/user-mode.js): the same logic, behind a small API -------------------------------------------------------

/** The explorer URL of a transaction, or '' when the network lists no explorer we trust. */
function explorerUrl(kind, value) {
  const base = S.net?.explorer;
  if (typeof base !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(base) || !/^0x[0-9a-fA-F]+$/.test(String(value))) return '';
  return `${base}/${kind}/${value}`;
}

/** User mode actions take the same lock as Dev mode's buttons, so the two never run at once on this page. */
async function locked(fn) {
  if (S.busy) throw new Error('another action is still running on this page: wait for it to finish');
  S.busy = true;
  S.notice = null; // log lines go to User mode, not to a Dev section
  setBusy(true);
  try {
    return await fn();
  } finally {
    S.busy = false;
    setBusy(false);
  }
}

/** What User mode shows: the network, the seed, the accounts of this seed that have code here, and the one in use.
 *  `unreadable`: the node did not answer for an account this browser knows, so "no account" would be a guess. */
async function uaState() {
  const st = { live: !!S.net, hasSeed: !!S.mnemonic, seedId: S.fingerprint ? S.fingerprint.slice(2, 10) : null,
    faucet: typeof S.net?.faucet === 'string' && S.net.faucet.startsWith('https://') ? S.net.faucet : null,
    chainId: S.chainId, accounts: [], account: null, balance: null, unreadable: false, log: [] };
  if (!S.net || !S.mnemonic) return st;
  if (!S.busy) await reconcileMigrations().catch(() => {});
  const all = (await records()).filter((a) => !unmigrated(a));
  const codes = await Promise.all(all.map((a) => S.rpc('eth_getCode', [a.address, 'latest']).then((c) => c, () => null)));
  const live = all.filter((a, n) => codes[n] != null && codes[n] !== '0x');
  st.accounts = live.map((a) => ({ accountIndex: a.accountIndex, address: a.address, migrated: !!a.migrated }));
  // the account in use did not answer: say so, never move to another account in its place
  const pinned = S.uaIndex == null ? -1 : all.findIndex((a) => a.accountIndex === S.uaIndex);
  if (pinned >= 0 && codes[pinned] == null) {
    st.unreadable = true;
    return st;
  }
  let cur = live.find((a) => a.accountIndex === S.uaIndex) || live.find((a) => !a.migrated) || live[0];
  if (!cur) {
    st.unreadable = codes.some((c) => c == null);
    return st;
  }
  S.uaIndex = cur.accountIndex;
  st.account = { accountIndex: cur.accountIndex, address: cur.address, migrated: !!cur.migrated };
  if (!S.busy) { // pending transactions that were included (or can no longer be) since the last look
    try {
      await (await account(cur.address, cur.accountIndex, undefined, cur.chainId)).settle();
      cur = (await recordOf(cur.accountIndex)) || cur;
    } catch { /* the journal stays as it was: shown as it is */ }
  }
  try {
    st.balance = await balanceOf(cur.address);
  } catch {
    st.unreadable = true;
  }
  st.log = [...(cur.pending || []), ...(cur.history || [])].sort((p, q) => ((p.createdAt || '') < (q.createdAt || '') ? 1 : -1))
    .map((x) => ({ summary: x.summary || '', status: x.status || '', txHash: x.txHash || null }));
  return st;
}

/** One click, as the Start button: `onStep` hears seed, sponsor, deploy, fund, fund-amount, funded, key-progress and ready. */
async function uaStart(onStep = () => {}) {
  return locked(async () => {
    S.onKeyProgress = (p) => onStep('key-progress', p);
    try {
      await start((s, p) => { if (s === 'ready') S.uaIndex = p; onStep(s, p); });
    } finally {
      S.onKeyProgress = null;
      refresh().catch(() => {}); // Dev mode shows the same state when the person switches
    }
  });
}

/** The account in use is deployed but holds nothing (its setup stopped before the last step): fund it from the funding
 *  key, asking the sponsor first when that key is short. `onStep` hears sponsor, fund, fund-amount, funded and ready. `target` pins the chain,
 *  account number and address the person saw, through every retry: nothing goes to another account. */
async function uaFinish(onStep = () => {}, target = null) {
  return locked(async () => {
    requireNet();
    requireSeed();
    if (target && String(target.chainId) !== String(S.chainId)) throw new Error('the page is on another network now: reload it');
    if (target && Number(target.accountIndex) !== S.uaIndex) { // the selection moved on: funding is for the account in use only
      throw new Error('the account in use changed after this button was shown: nothing was sent. Choose the account again');
    }
    const rec = await recordOf(target ? Number(target.accountIndex) : S.uaIndex);
    if (!rec || unmigrated(rec)) throw new Error('create your account first');
    if (target && getAddress(rec.address) !== getAddress(target.address)) throw new Error('this browser records another address for that account now: reload the page');
    try {
      await balanceOf(rec.address);
    } catch {
      throw new Error('the devnet did not answer for your account: nothing was sent. Press Continue in a minute');
    }
    if (!funder()) await createFunder();
    let has = await balanceOf(funder().address);
    if (has < MIN_FUNDING) {
      onStep('sponsor');
      await fundFromSponsor();
      has = await balanceOf(funder().address);
    }
    onStep('fund');
    await fundNew(rec, has, onStep);
    onStep('ready');
    refresh().catch(() => {});
  });
}

/** A.prepare, asking the person when earlier sends of the same transfer have no known outcome (the SDK's code
 *  'outcome-unknown': their nonce was used and no receipt shows). The question names the transfer and every one of
 *  those sends; consent covers exactly them, and only the send planned now (the SDK records it once that send is
 *  included). `consent`: an answer already given in this same action, so the person is not asked twice. */
async function prepareSend(A, args, consent = null) {
  try {
    return await A.prepare({ ...args, ...(consent ? { sendAgain: consent } : {}) });
  } catch (e) {
    if (e.code !== 'outcome-unknown') throw e;
    const hashes = e.txHashes || [e.txHash];
    const what = `${formatEther(BigInt(args.value ?? 0))} ETH to ${args.to}`;
    const ask = `${hashes.length === 1 ? 'An earlier send' : `${hashes.length} earlier sends`} of this same transfer (${what}) may have gone `
      + `through: the nonce was used, but no node shows the outcome.\n${hashes.map((h) => `- ${h}`).join('\n')}\n\nSend it again anyway? `
      + `${hashes.length === 1 ? 'The earlier send and the new one' : 'All of them and the new one'} may arrive. Cancel to wait and check again later.`;
    if (!window.confirm(ask)) {
      throw new Error('an earlier send of this same transfer may have gone through and its outcome is not known. Nothing new was signed: '
        + 'try again in a few minutes');
    }
    try {
      return await A.prepare({ ...args, sendAgain: hashes });
    } catch (e2) {
      if (e2.code === 'outcome-unknown') throw new Error('the earlier sends of this transfer changed while the question was open: nothing was signed. Try again');
      throw e2;
    }
  }
}

/** Send from the account in use: key, check, sign and send. `onStep` hears key, key-progress, check, sign, signed (hash).
 *  `pin` ({ chainId, accountIndex, address }) is the account the person sees: the send goes from it, or not at all. */
async function uaSend(to, amount, onStep = () => {}, pin = null) {
  return locked(async () => {
    S.plan = null; // a plan reviewed in Dev mode is not this one
    $('hSendRow').classList.add('hidden');
    $('hReview').innerHTML = '';
    return sendNow(to, amount, onStep, pin);
  });
}

async function sendNow(to, amount, onStep, pin = null) {
  requireNet();
  requireSeed();
  if (pin && String(pin.chainId) !== String(S.chainId)) throw new Error('the page is on another network now: nothing was sent. Reload it');
  if (pin && Number(pin.accountIndex) !== S.uaIndex) {
    throw new Error('the account in use changed after this Send panel was opened: nothing was sent. Open Send again');
  }
  const i = pin ? Number(pin.accountIndex) : S.uaIndex;
  const rec = (await records()).find((a) => a.accountIndex === i && !unmigrated(a));
  if (!rec) throw new Error('create your account first');
  if (pin && getAddress(rec.address) !== getAddress(pin.address)) {
    throw new Error('the account on screen is not the one this browser records for that number now: nothing was sent. Open Send again');
  }
  let target;
  try { target = getAddress(String(to).trim()); } catch {
    throw new Error('the recipient is not a valid address. It has 42 characters: 0x, then only digits and the letters a to f');
  }
  let value;
  try { value = parseEther(String(amount).trim() || '0'); } catch { throw new Error('the amount is not a number of ETH'); }
  onStep('key');
  S.onKeyProgress = (p) => onStep('key-progress', p);
  let A;
  try {
    A = await account(rec.address, rec.accountIndex, undefined, rec.chainId);
    await A.getKey(); // the key the account holds now (key 0 until a rotation), built here so its progress shows
  } finally { S.onKeyProgress = null; }
  onStep('check');
  // a node refused the last signed transaction, so it never reached a pool: sign anew instead of re-sending those bytes
  // (leanSPHINCS keys keep no state, so a new signature costs nothing but the fee bump)
  const lastRefused = async () => ((await recordOf(rec.accountIndex))?.pending || []).filter((p) => p.raw && !p.migration)
    .at(-1)?.status === 'refused';
  let plan;
  try {
    plan = await prepareSend(A, { to: target, value });
    if (plan.resend && await lastRefused()) plan = await prepareSend(A, { to: target, value, replace: true }, plan.sendAgain || null);
  } catch (e) {
    if (!/already has a signed (transaction|key rotation)/.test(explain(e))) throw e;
    if (!(await lastRefused())) {
      if (/key rotation/.test(explain(e))) throw new Error('a key rotation of your account is still waiting for a block. It can take up to 10 minutes: send after that');
      throw new Error('your previous transaction is still waiting for a block. It can take up to 10 minutes; until then, '
        + 'sending the same transfer again re-sends it');
    }
    plan = await prepareSend(A, { to: target, value, replace: true });
  }
  onStep('sign', plan.reported ? (plan.status === 'failed' ? 'already-failed' : 'already') : !!plan.resend);
  S.onLog = (m) => { const h = /leanSPHINCS: (0x[0-9a-fA-F]{64})/.exec(m); if (h) onStep('signed', h[1]); };
  let r;
  try { r = await A.signAndSend(plan); } finally {
    S.onLog = null;
    refresh().catch(() => {});
  }
  return { hash: r.hash, ok: r.ok, block: Number(BigInt(r.receipt.blockNumber)), gasUsed: Number(BigInt(r.receipt.gasUsed)), already: !!r.already };
}

function publishApi() {
  window.QRACHAPI = {
    state: uaState,
    start: uaStart,
    finish: uaFinish,
    send: uaSend,
    selectIndex: async (i) => { S.uaIndex = Number(i); },
    newSeed: () => locked(async () => { await newSeed(); refresh().catch(() => {}); }),
    importSeedFile: (f) => locked(async () => { await importSeed(f); S.uaIndex = null; refresh().catch(() => {}); }),
    downloadSeed: async () => downloadCurrentSeed(),
    retry: async () => {
      if (!S.net) useNetwork(await findNetworks());
      if (!S.busy) setBusy(false); // the buttons that need the network come back on
      refresh().catch(() => {});
    },
    explain,
    explorerTx: (h) => explorerUrl('tx', h),
    explorerAddr: (a) => explorerUrl('address', a),
  };
  window.dispatchEvent(new Event('qrac:ready'));
}

// ---- page ----------------------------------------------------------------------------------------------------------------

async function refresh() {
  const gen = S.netGen; // a pass that started on another network stops between parts (each part reads S.* afresh)
  renderSeed();
  for (const [name, part] of [['network', renderNet], ['migrations', reconcileMigrations], ['funding key', renderFunder], ['account', renderAccount], ['send', renderFrom],
    ['migration', renderMig], ['activity', renderActivity]]) {
    if (gen !== S.netGen) return;
    try {
      await part();
    } catch (e) {
      if (gen === S.netGen) log(`${name}: ${explain(e)}`);
    }
  }
}

function bind() {
  for (const id of ['btnHStart', 'btnHSponsor', 'btnHFunder', 'btnHDevFund', 'btnHCopyFunder', 'btnHKey', 'btnHDeploy', 'btnHUse', 'btnHFund', 'btnHForget', 'btnHRotate', 'btnHReview',
    'btnHSend', 'btnHMigEoa', 'btnHMigFund', 'btnHMigrate', 'btnHOldKey', 'btnHSettle']) $(id).dataset.needsNet = '1';
  const on = (id, label, fn, working) => $(id).addEventListener('click', (ev) => guard(label, fn, ev.currentTarget, working));
  on('btnHSeedDownload', 'seed file', downloadCurrentSeed);
  on('btnHForget', 'forget', forgetRecord);
  on('btnHNewSeed', 'new seed', newSeed);
  $('hSeedFile').addEventListener('change', (ev) => {
    const file = ev.target.files?.[0];
    ev.target.value = '';
    if (file) guard('import seed', () => importSeed(file), ev.target);
  });
  on('btnHStart', 'create my account', start, 'Starting…');
  on('btnHSponsor', 'devnet ETH', fundFromSponsor, 'Asking for devnet ETH…');
  on('btnHFunder', 'funding key', createFunder);
  on('btnHDevFund', 'dev ETH', () => devFund(requireFunder().address));
  on('btnHCopyFunder', 'copy', async () => { await navigator.clipboard.writeText(requireFunder().address); return 'Address copied.'; });
  on('btnHRefresh', 'refresh', async () => {});
  on('btnHPlainForget', 'forget a kept transfer', forgetPlain);
  on('btnHKey', 'key', buildKey, 'Building the key, a few seconds…');
  on('btnHDeploy', 'deploy', deploy, 'Deploying, up to a minute…');
  on('btnHUse', 'use address', useExisting, 'Checking the address (a few seconds per key if it was rotated)…');
  on('btnHFund', 'fund', fundAccount, 'Sending devnet ETH, about 15 seconds…');
  on('btnHRotate', 'rotate key', rotateKey, 'Building the new key and rotating, about 20 seconds…');
  on('btnHReview', 'review', review, 'Preparing…');
  on('btnHSend', 'send', send, 'Signing with leanSPHINCS and sending, about 15 seconds…');
  on('btnHMigEoa', 'throwaway address', createLegacy);
  on('btnHMigFund', 'fund', fundLegacy, 'Sending devnet ETH, about 15 seconds…');
  on('btnHMigrate', 'migrate', migrate, 'Migrating, about 20 seconds…');
  on('btnHOldKey', 'old key', tryOldKey, 'Trying the old ECDSA key…');
  on('btnHSettle', 'check', settleAll, 'Checking…');
  $('hIndex').addEventListener('change', (ev) => guard('account', async () => {}, ev.target));
  $('hNetPick').addEventListener('change', (ev) => guard('network', async () => {
    localStorage.setItem(NET_KEY, ev.target.value);
    useNetwork(S.nets); // a view of the previous network still running stops at its next part (S.netGen)
  }, ev.target, 'Switching network…'));
  for (const b of document.querySelectorAll('#hClaimBytes button')) b.addEventListener('click', () => setClaimBytes(Number(b.dataset.bytes)));
  setClaimBytes(S.claimBytes);
  $('hMigIndex').addEventListener('change', (ev) => guard('account', async () => {}, ev.target));
  // any edit drops the reviewed plan, and also a review still waiting for the node (formVersion)
  const dropReview = () => { S.formVersion += 1; S.plan = null; $('hSendRow').classList.add('hidden'); $('hReview').innerHTML = ''; };
  for (const id of ['hTo', 'hAmount', 'hFrom', 'hReplace']) {
    $(id).addEventListener('input', dropReview);
    $(id).addEventListener('change', dropReview);
  }
  // the 24 words changed in another tab: start again with them (as the other pages do), even in the middle of an action
  window.addEventListener('storage', (ev) => { if (ev.key === SEED_KEY) location.reload(); });
}

(async () => {
  try {
    bind();
    await loadSeed();
    useNetwork(await findNetworks());
  } catch (e) {
    log(`start: ${explain(e)}`);
  } finally {
    setBusy(false);
    publishApi(); // User mode must never wait for ever on "Loading…"
  }
  await refresh().catch((e) => log(`start: ${explain(e)}`));
})();
