// Signer journal: the record of which one-time keys (leaves) have been used. The same rules as the site's journal
// (apps/web/js/journal.js), with the storage and the lock passed in, so it runs in a browser, a worker or Node.
//
// Rules:
//  - A leaf is RESERVED and persisted BEFORE the signature is computed.
//  - A reserved leaf is never released: not on failure, not on revert, not on reload.
//  - nextLeaf only moves forward; importing an older journal never moves it back.
//  - The exported journal contains NO secrets (the 24 words are never written into it).
//  - Every change runs under one lock (Web Locks across tabs when available, else one queue per journal), re-reading
//    the stored journal inside it, and is saved only if nobody else saved since it was read (a revision number,
//    compare-and-swap); otherwise it runs again on the fresh journal. The bundled stores do this; a store of your own
//    must too (save(journal, expectedRevision) throws JournalConflict), or be used by one process only.
//  - A stored journal that cannot be read is an error, never an empty journal: an empty one would hand out used keys.

export const RENEWAL_RESERVE = 8; // last leaves of each tree are kept for ROTATE only
export const KIND = { EXECUTE: 1, ROTATE: 2, CANCEL: 3 };

export function emptyJournal() {
  return { version: 1, accounts: {}, log: [] };
}

export function accountId(chainId, accountIndex) {
  return `${chainId}:${accountIndex}`;
}

// ---- stores: { load(): Promise<object|null>, save(journal, expectedRevision): Promise<void> } ------------------------

/** Thrown by a store when the journal was saved by someone else since it was read. */
export class JournalConflict extends Error {
  constructor() { super('the journal changed since it was read'); this.name = 'JournalConflict'; }
}
const revisionOf = (text) => (text == null ? 0 : (JSON.parse(text).rev || 0));

/** In memory (tests, short-lived agents). Saves a deep copy, as a real store would. */
export function memoryStore(initial = null) {
  let value = initial == null ? null : JSON.stringify(initial);
  return {
    async load() { return value == null ? null : JSON.parse(value); },
    async save(j, expected) {
      if (expected !== undefined && revisionOf(value) !== expected) throw new JournalConflict();
      value = JSON.stringify(j);
    },
  };
}

/** A Web Storage area (localStorage by default) under `key`; the site uses 'qrac.v1.journal'. */
export function webStorageStore(storage = globalThis.localStorage, key = 'qrac.v1.journal') {
  if (!storage) throw new Error('no Web Storage here: pass a store (memoryStore, or your own load/save)');
  return {
    async load() {
      const text = storage.getItem(key);
      return text == null ? null : JSON.parse(text); // a damaged value throws: never treated as empty
    },
    async save(j, expected) {
      // read and write in one synchronous step: another tab cannot run in between
      if (expected !== undefined && revisionOf(storage.getItem(key)) !== expected) throw new JournalConflict();
      storage.setItem(key, JSON.stringify(j));
    },
  };
}

// ---- the journal -----------------------------------------------------------------------------------------------------

function localQueue() {
  let tail = Promise.resolve();
  return (fn) => {
    const run = tail.then(fn, fn);
    tail = run.catch(() => {});
    return run;
  };
}

/**
 * A journal over `store`. All changes go through update(fn): under the lock, the stored journal is read, fn changes it,
 * and it is saved before update returns. `lockName` names the Web Lock (one per journal; the site uses
 * 'qrac-signer-journal'); without Web Locks, changes are queued in this process.
 */
export function createJournal({ store = memoryStore(), lockName = 'qrac-signer-journal' } = {}) {
  const queue = localQueue();
  const locks = globalThis.navigator?.locks;
  const exclusive = (fn) => (locks?.request ? locks.request(lockName, fn) : queue(fn));

  async function read() {
    const j = await store.load();
    if (j == null) return emptyJournal();
    if (typeof j !== 'object' || j.version !== 1 || !j.accounts || !Array.isArray(j.log)) {
      throw new Error('the stored journal is not a QRAC journal (version 1): refusing to sign from it');
    }
    return j;
  }

  async function update(fn) {
    return exclusive(async () => {
      for (let attempt = 0; attempt < 8; attempt++) {
        const j = await read();
        const expected = j.rev || 0;
        const result = await fn(j); // fn only changes j: running it again on a fresh journal is safe
        j.rev = expected + 1;
        try {
          await store.save(j, expected);
          return result;
        } catch (e) {
          if (!(e instanceof JournalConflict) && e?.name !== 'JournalConflict') throw e;
        }
      }
      throw new Error('the journal kept changing under this process (another process writing it): try again');
    });
  }

  /** Register an account and its key tree for an epoch (public data only). Never lowers a counter. */
  async function addTree(accId, { chainId, accountIndex, epoch = 0, publicKey, I, address = null }) {
    return update((j) => {
      const acct = j.accounts[accId] ??= { id: accId, chainId: String(chainId), accountIndex, address, currentEpoch: epoch,
        trees: {}, locked: null };
      const mine = acct.trees[epoch];
      if (mine && mine.publicKey.toLowerCase() !== publicKey.toLowerCase()) {
        throw new Error(`account ${accId} already has another key tree for epoch ${epoch}`);
      }
      acct.trees[epoch] ??= { publicKey, I, nextLeaf: 0 };
      if (address && !acct.address) acct.address = address;
      return acct;
    });
  }

  /** Reserve the next leaf of (account, epoch). Persisted before it returns: sign only after. */
  async function reserveLeaf(accId, epoch, kind, capacity, meta = {}) {
    return update((j) => {
      const acct = j.accounts[accId];
      if (!acct) throw new Error('unknown account in journal');
      if (acct.locked) throw new Error('signing is locked for this account: ' + acct.locked);
      const tree = acct.trees[epoch];
      if (!tree) throw new Error(`no key tree for epoch ${epoch}`);
      const limit = kind === KIND.ROTATE ? capacity : capacity - RENEWAL_RESERVE;
      if (tree.nextLeaf >= limit) {
        throw new Error(kind === KIND.ROTATE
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

  async function updateEntry(id, patch) {
    return update((j) => {
      const e = j.log.find((x) => x.id === id);
      if (!e) throw new Error('journal entry not found: ' + id);
      Object.assign(e, patch, { updatedAt: new Date().toISOString() });
      return e;
    });
  }

  /** Merge a journal file (see mergeJournal). Returns the ids of the accounts it locked. */
  async function importJournal(data) {
    validateJournal(data);
    return update((j) => mergeJournal(j, data));
  }

  /** A copy to keep (no secrets). Keep the LATEST copy: an old one hides keys signed since. */
  async function exportJournal() {
    const j = await read();
    return { ...j, exportedAt: new Date().toISOString(), note: 'QRAC signer journal. Contains no secrets. Keep the LATEST copy.' };
  }

  return { read, update, addTree, reserveLeaf, updateEntry, import: importJournal, export: exportJournal };
}

// ---- importing another device's journal ------------------------------------------------------------------------------

// An imported journal is a snapshot of another browser or device (or an old backup of this one). Nothing can tell
// whether it is that device's latest state: after the export, that device may have signed with keys the file does not
// show. So importing never lifts a lock, and a file that shows activity this journal does not know locks the account.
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
    // short plain words only (the legacy frame page wrote 'not mined' and nonce 'n/a')
    if (typeof e.status !== 'string' || !/^[a-z][a-z -]{0,23}$/.test(e.status)) bad(`log entry ${e.id}: status`);
    if (e.txHash != null && !isHex(e.txHash, 32)) bad(`log entry ${e.id}: transaction hash`);
    // the other hashes a node may give the same bytes (hegota.js network profiles), and an LMS claim size (V2 accounts)
    if (e.altHashes != null && (!Array.isArray(e.altHashes) || e.altHashes.length > 4 || !e.altHashes.every((h) => isHex(h, 32)))) {
      bad(`log entry ${e.id}: other transaction hashes`);
    }
    if (e.claimBytes != null && e.claimBytes !== 32 && e.claimBytes !== 40) bad(`log entry ${e.id}: claim size`);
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
 * are never lifted; an account the file shows activity for that this journal did not know is locked (see IMPORT_LOCK).
 * Returns the ids of the accounts this import locked.
 */
export function mergeJournal(j, data) {
  validateJournal(data);
  const incoming = data.log || [];
  const known = new Set(j.log.map((e) => e.id));
  const locked = [];
  const lock = (acct) => {
    // a restore of this journal in flight stays: only its own tagged delivery can end it, and another device's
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
        throw new Error(`the journal's account ${id} has another address than this journal's (${cur.address}): refusing the file`);
      }
    }
  }
  for (const [id, inc] of Object.entries(data.accounts)) {
    const cur = j.accounts[id];
    const theirs = incoming.filter((e) => e.accountId === id);
    if (!cur) {
      // An account with no activity in the file and a frame record is rebuilt from the seed with its own chain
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
    // history only: never counted as this journal's own activity, never in flight or re-sent from here
    const copy = { ...e, imported: true };
    delete copy.tag; // a delivery mark belongs to the device that made it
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
