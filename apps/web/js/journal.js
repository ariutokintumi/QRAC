// Signer journal: the local record of which one-time keys (leaves) have been used.
//
// Rules:
//  - A leaf is RESERVED and persisted BEFORE the signature is computed.
//  - A reserved leaf is never released: not on failure, not on revert, not on page reload.
//  - nextLeaf only moves forward; importing an older journal never moves it back.
//  - The exported journal contains NO secrets (the 24 words are never written into it).
//  - Several browser tabs are serialized with the Web Locks API.

import { sha256 } from './sha256.js';

const KEY = 'qrac.v1.journal';
const SEED_KEY = 'qrac.v1.mnemonic';
const TREE_PREFIX = 'qrac.v1.tree.';
const SETTINGS_KEY = 'qrac.v1.settings';

export const RENEWAL_RESERVE = 8; // last leaves of each tree are kept for ROTATE only

function emptyJournal() {
  return { version: 1, accounts: {}, log: [] };
}

export function loadJournal() {
  try {
    const j = JSON.parse(localStorage.getItem(KEY) || 'null');
    return j && j.version === 1 ? j : emptyJournal();
  } catch {
    return emptyJournal();
  }
}

export function saveJournal(j) {
  localStorage.setItem(KEY, JSON.stringify(j));
}

export function accountId(chainId, accountIndex) {
  return `${chainId}:${accountIndex}`;
}

/** Run fn(journal) under a cross-tab lock, re-reading the journal inside the lock and saving after. */
export async function withJournal(fn) {
  const run = async () => {
    const j = loadJournal();
    const result = await fn(j);
    saveJournal(j);
    return result;
  };
  if (navigator.locks && navigator.locks.request) return navigator.locks.request('qrac-signer-journal', run);
  return run();
}

/** Reserve the next leaf of (account, epoch). Persisted before returning. */
export async function reserveLeaf(accId, epoch, kind, capacity, meta) {
  return withJournal((j) => {
    const acct = j.accounts[accId];
    if (!acct) throw new Error('unknown account in journal');
    if (acct.locked) throw new Error('signing is locked for this account: ' + acct.locked);
    const tree = acct.trees[epoch];
    if (!tree) throw new Error(`no key tree for epoch ${epoch}`);
    const limit = kind === 2 /* ROTATE */ ? capacity : capacity - RENEWAL_RESERVE;
    if (tree.nextLeaf >= limit) {
      throw new Error(kind === 2
        ? 'this key tree is exhausted'
        : `only the ${RENEWAL_RESERVE} renewal keys are left: rotate to a new key tree first`);
    }
    const leaf = tree.nextLeaf;
    tree.nextLeaf = leaf + 1;
    const entry = {
      id: `${accId}:${epoch}:${leaf}`, accountId: accId, epoch, leaf, kind, status: 'reserved',
      createdAt: new Date().toISOString(), ...meta,
    };
    j.log.push(entry);
    return entry;
  });
}

export async function updateEntry(id, patch) {
  return withJournal((j) => {
    const e = j.log.find((x) => x.id === id);
    if (!e) throw new Error('journal entry not found: ' + id);
    Object.assign(e, patch, { updatedAt: new Date().toISOString() });
    return e;
  });
}

// An imported journal is a snapshot of another browser or device (or an old backup of this one). Nothing can tell
// whether it is that device's latest state: after the export, that device may have signed with keys the file does not
// show. So importing never lifts a lock, and a file that shows activity this browser does not know locks the account.
// Only restoring from the chain unlocks it: it skips past every key another device could have signed.
export const IMPORT_LOCK = 'the imported journal shows activity of another browser or device, which may have signed '
  + 'more after the file was saved. Restore the account from the chain before signing here.';

const U32 = 0xffffffff;
const isUint = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
const isHex = (s, bytes) => typeof s === 'string' && new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`).test(s);

/** Shape checks of an imported journal. The whole file is refused when anything does not fit: it may come from anywhere. */
export function validateJournal(data) {
  if (!data || typeof data !== 'object' || data.version !== 1 || !data.accounts || typeof data.accounts !== 'object'
    || Array.isArray(data.accounts)) {
    throw new Error('not a QRAC journal (version 1)');
  }
  const bad = (what) => { throw new Error(`malformed journal: ${String(what).slice(0, 80)}`); };
  for (const [id, a] of Object.entries(data.accounts)) {
    if (!a || typeof a !== 'object') bad(`account ${id}`);
    if (!/^\d{1,20}$/.test(String(a.chainId)) || !isUint(a.accountIndex, U32) || a.id !== id
      || id !== `${a.chainId}:${a.accountIndex}`) bad(`account ${id}: its id must be chain:number`);
    if (a.address != null && !isHex(a.address, 20)) bad(`account ${id}: address`);
    if (a.currentEpoch != null && !isUint(a.currentEpoch, U32)) bad(`account ${id}: key epoch`);
    if (!a.trees || typeof a.trees !== 'object' || !a.trees[0]) bad(`account ${id}: key trees`);
    for (const [ep, t] of Object.entries(a.trees)) {
      if (!/^\d{1,10}$/.test(ep) || !isUint(Number(ep), U32) || !t || typeof t !== 'object') bad(`account ${id}: key tree ${ep}`);
      if (!isUint(t.nextLeaf, 1024)) bad(`account ${id}: key counter of epoch ${ep}`); // a tree has 1,024 keys
      if (!isHex(t.publicKey, 56)) bad(`account ${id}: public key of epoch ${ep}`);
      if (t.I != null && !isHex(t.I, 16)) bad(`account ${id}: key identifier of epoch ${ep}`);
    }
    if (a.locked != null && typeof a.locked !== 'string') bad(`account ${id}: lock`);
  }
  if (data.log != null && !Array.isArray(data.log)) bad('log');
  const ids = new Set();
  for (const e of data.log || []) {
    if (!e || typeof e !== 'object' || typeof e.accountId !== 'string' || !/^\d{1,20}:\d{1,10}$/.test(e.accountId)) bad('log entry');
    if (!data.accounts[e.accountId]) bad(`log entry ${e.id}: its account is not in the file`);
    if (!isUint(e.epoch, U32) || !isUint(e.leaf, 1023) || e.id !== `${e.accountId}:${e.epoch}:${e.leaf}` || ids.has(e.id)) {
      bad(`log entry ${e.id}: its id must be account:epoch:key, once`);
    }
    ids.add(e.id);
    if (![1, 2, 3].includes(e.kind)) bad(`log entry ${e.id}: kind`);
    // short plain words only (the legacy frame page wrote 'not mined' and nonce 'n/a'); pages escape them anyway
    if (typeof e.status !== 'string' || !/^[a-z][a-z -]{0,23}$/.test(e.status)) bad(`log entry ${e.id}: status`);
    if (e.txHash != null && !isHex(e.txHash, 32)) bad(`log entry ${e.id}: transaction hash`);
    if (e.nonce != null && !/^[\w./:-]{1,40}$/.test(String(e.nonce))) bad(`log entry ${e.id}: nonce`);
    if (e.createdAt != null && Number.isNaN(Date.parse(e.createdAt))) bad(`log entry ${e.id}: date`);
    for (const k of ['summary', 'note', 'message', 'signature', 'payload', 'raw']) {
      if (e[k] != null && typeof e[k] !== 'string') bad(`log entry ${e.id}: ${k}`);
    }
  }
}

/**
 * Merge an imported journal into `j` (in memory; no storage). Union of entries; key counters only move forward. An
 * account of another key (another public key or address for the same chain and number) refuses the whole file. Locks
 * are never lifted; an account the file shows activity for that this browser did not know is locked (see IMPORT_LOCK).
 * Returns the ids of the accounts this import locked.
 */
export function mergeJournal(j, data) {
  validateJournal(data);
  const incoming = data.log || [];
  const known = new Set(j.log.map((e) => e.id));
  const locked = [];
  const lock = (acct) => {
    // a restore of this browser in flight stays: only its own tagged delivery can end it, and another device's
    // activity makes that delivery fail (the nonce moves), which locks the account again
    if (acct.lockKind === 'restoring') return;
    if (!acct.locked) locked.push(acct.id);
    acct.locked = IMPORT_LOCK;
    acct.lockKind = 'unknown-activity';
  };
  for (const [id, inc] of Object.entries(data.accounts)) { // first every refusal, before anything changes
    const cur = j.accounts[id];
    if (cur) {
      for (const [ep, t] of Object.entries(inc.trees)) {
        const mine = cur.trees?.[ep];
        if (mine?.publicKey && mine.publicKey.toLowerCase() !== t.publicKey.toLowerCase()) {
          throw new Error(`the journal's account ${id} belongs to another 24-word key: load that key first`);
        }
      }
      if (inc.address && cur.address && inc.address.toLowerCase() !== cur.address.toLowerCase()) {
        throw new Error(`the journal's account ${id} has another address than this browser's (${cur.address}): refusing the file`);
      }
    }
  }
  for (const [id, inc] of Object.entries(data.accounts)) {
    const cur = j.accounts[id];
    const theirs = incoming.filter((e) => e.accountId === id);
    if (!cur) {
      // An account with no activity in the file: the Daisugi page rebuilds its record from the seed, with its own chain
      // checks; a Sepolia account not deployed yet has nothing to protect. Anything else is another device's account.
      if (!theirs.length && inc.frame) continue;
      const fresh = {
        ...inc, trees: Object.fromEntries(Object.entries(inc.trees).map(([ep, t]) => [ep, { ...t }])),
        currentEpoch: inc.trees[inc.currentEpoch ?? 0] ? (inc.currentEpoch ?? 0) : 0, locked: null, lockKind: null,
      };
      for (const k of ['createdHere', 'restoreId', 'restorePending', 'standalone']) delete fresh[k]; // another device's facts
      j.accounts[id] = fresh;
      if (theirs.length || inc.address) lock(fresh);
      continue;
    }
    const knewMore = Object.entries(inc.trees).some(([ep, t]) => (cur.trees?.[ep]?.nextLeaf ?? 0) < t.nextLeaf)
      || theirs.some((e) => !known.has(e.id));
    if (inc.address && !cur.address) { // the other device deployed or attached it: it may have signed with it
      cur.address = inc.address;
      lock(cur);
    }
    cur.trees ??= {};
    for (const [ep, t] of Object.entries(inc.trees)) {
      if (!cur.trees[ep]) cur.trees[ep] = { ...t };
      else cur.trees[ep].nextLeaf = Math.max(cur.trees[ep].nextLeaf, t.nextLeaf);
    }
    if (knewMore) lock(cur);
  }
  for (const e of incoming) {
    if (known.has(e.id)) continue;
    // history only: never counted as this browser's own activity, never in flight or re-sent from here
    const copy = { ...e, imported: true };
    delete copy.tag; // a delivery mark belongs to the browser that made it
    j.log.push(copy);
    known.add(e.id);
  }
  // Any leaf seen in the log is burned, whatever the trees say.
  for (const e of j.log) {
    const t = j.accounts[e.accountId]?.trees?.[e.epoch];
    if (t && Number.isInteger(e.leaf) && t.nextLeaf <= e.leaf) t.nextLeaf = e.leaf + 1;
  }
  return locked;
}

/** Import a journal file into this browser's journal, under the cross-tab lock. Returns the ids it locked. */
export async function importJournal(data) {
  validateJournal(data);
  return withJournal((j) => mergeJournal(j, data));
}

export function exportJournalBlob() {
  const j = loadJournal();
  const out = { ...j, exportedAt: new Date().toISOString(), note: 'QRAC signer journal. Contains no secrets. Keep the LATEST copy.' };
  return new Blob([JSON.stringify(out, null, 1)], { type: 'application/json' });
}

export function downloadBlob(blob, filename) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

export function downloadJournal() {
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  downloadBlob(exportJournalBlob(), `qrac-journal-${ts}.json`);
}

// ---- DEV MODE secret storage (24 words in localStorage, never exported) --------------------

export function loadMnemonic() {
  return localStorage.getItem(SEED_KEY);
}
export function saveMnemonic(m) {
  localStorage.setItem(SEED_KEY, m);
}
export function forgetMnemonic() {
  localStorage.removeItem(SEED_KEY);
}

// ---- key-tree cache (public data only: tree nodes, rebuildable from the seed) ---------------

function b64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(str) {
  const s = atob(str);
  const u8 = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u8[i] = s.charCodeAt(i);
  return u8;
}
// Cached trees belong to the seed that built them: the key carries a short hash of the stored seed, so a tree of one
// seed is never used with another (the key used to be per chain, account and epoch only).
// Pass the seed that built the tree (a page keeps it in memory): another tab may have changed the stored one since.
function seedTag(mnemonic) {
  const m = mnemonic ?? localStorage.getItem(SEED_KEY);
  if (!m) return 'noseed';
  return Array.from(sha256(new TextEncoder().encode(m)).subarray(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
}
export function cacheTree(chainId, idx, epoch, T, mnemonic) {
  try {
    localStorage.removeItem(`${TREE_PREFIX}${chainId}.${idx}.${epoch}`); // the old, seed-less key
    localStorage.setItem(`${TREE_PREFIX}${seedTag(mnemonic)}.${chainId}.${idx}.${epoch}`, b64(T));
  } catch { /* quota: rebuild later */ }
}
export function cachedTree(chainId, idx, epoch, mnemonic) {
  const v = localStorage.getItem(`${TREE_PREFIX}${seedTag(mnemonic)}.${chainId}.${idx}.${epoch}`);
  return v ? unb64(v) : null;
}

export function loadSettings() {
  try { return { autoDownload: true, ...(JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}')) }; } catch { return { autoDownload: true }; }
}
export function saveSettings(s) {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(s));
}

export function wipeAll() {
  for (const k of Object.keys(localStorage)) if (k.startsWith('qrac.v1.')) localStorage.removeItem(k);
}
