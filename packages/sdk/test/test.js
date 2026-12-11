// @qrac/sdk browser tests. Vectors: the site's test/*.json (produced by the Python references, tools/gen_web_fixtures.py).
import * as sdk from '../src/index.js';
import { hexlify, getBytes } from 'ethers';

const { sha256, lms, bip39, deriveTree, keys, journal: J, seed: S, authorization: A, networks: N, frameSig: F,
  frameProof: P } = sdk;

const rows = document.getElementById('rows');
const summary = document.getElementById('summary');
const results = [];

function report(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail });
  const tr = document.createElement('tr');
  tr.className = ok ? 'ok' : 'bad';
  for (const text of [name, ok ? 'PASS' : 'FAIL', detail]) {
    const td = document.createElement('td');
    td.textContent = text;
    tr.appendChild(td);
  }
  rows.appendChild(tr);
}
const hx = (b) => hexlify(b);
const by = (h) => getBytes(h);
const eq = (a, b) => hx(a) === (typeof b === 'string' ? b.toLowerCase() : hx(b));
const vectors = async (name) => (await fetch(`/apps/web/test/${name}`)).json();
async function throws(fn) {
  try { await fn(); return false; } catch { return true; }
}

function treeInWorker(lmsType, otsType, I, seed) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('../src/lms-worker.js', import.meta.url), { type: 'module' });
    w.onmessage = (ev) => {
      if (ev.data.progress !== undefined) return;
      w.terminate();
      ev.data.error ? reject(new Error(ev.data.error)) : resolve(ev.data);
    };
    w.postMessage({ id: 1, lmsType, otsType, I, seed });
  });
}

async function cryptoChecks() {
  const fx = await vectors('fixtures.json');
  let shaOk = true;
  for (const c of fx.sha256) {
    const web = new Uint8Array(await crypto.subtle.digest('SHA-256', by(c.data)));
    shaOk &&= eq(sha256(by(c.data)), c.digest) && eq(sha256(by(c.data)), web);
  }
  report('SHA-256 vs Python and WebCrypto', shaOk, `${fx.sha256.length} lengths`);

  let b39 = bip39.ENGLISH.length === 2048 && bip39.ENGLISH[0] === 'abandon' && bip39.ENGLISH[2047] === 'zoo';
  for (const v of fx.bip39) {
    b39 &&= bip39.entropyToMnemonic(by('0x' + v.entropy)) === v.mnemonic;
    b39 &&= eq(bip39.mnemonicToEntropy(v.mnemonic), '0x' + v.entropy);
    b39 &&= eq(await bip39.mnemonicToSeed(v.mnemonic, v.passphrase), '0x' + v.seed);
  }
  const fresh = bip39.generateMnemonic();
  b39 &&= fresh.split(' ').length === 24 && !(await throws(() => bip39.mnemonicToEntropy(fresh)));
  b39 &&= await throws(() => bip39.mnemonicToEntropy(fx.bip39[0].mnemonic.replace(/\S+$/, 'zoo')));
  report('BIP-39: bundled wordlist, official vectors, checksum', b39, `${fx.bip39.length} vectors`);

  const d = fx.derivation;
  const seed64 = await bip39.mnemonicToSeed(d.mnemonic);
  let dOk = eq(seed64, d.bip39Seed);
  for (const t of d.trees) {
    const r = await deriveTree(seed64, BigInt(t.chainId), t.accountIndex, t.epoch);
    const viaKeys = await keys.treeSecrets(d.mnemonic, { chainId: t.chainId, account: t.accountIndex, epoch: t.epoch });
    dOk &&= eq(r.seed, t.seed) && eq(r.I, t.I) && eq(viaKeys.seed, t.seed) && eq(viaKeys.I, t.I);
  }
  report('Key derivation (QRAC/v1 tags) vs Python', dOk, `${d.trees.length} trees`);

  const s = fx.lms_small;
  const Ts = lms.buildTree(s.lmsType, s.otsType, by(s.I), by(s.seed));
  const pkS = lms.publicKey(s.lmsType, s.otsType, by(s.I), Ts);
  let sOk = eq(pkS, s.publicKey);
  for (const sg of s.signatures) {
    const sig = lms.sign({ lmsType: s.lmsType, otsType: s.otsType, I: by(s.I), seed: by(s.seed), T: Ts }, sg.leaf, by(sg.message));
    sOk &&= eq(sig, sg.signature) && lms.verify(pkS, by(sg.message), sig);
  }
  const bad = by(s.signatures[1].signature); bad[100] ^= 1;
  report('LMS H5/W4 identical to Python, a changed signature fails', sOk && !lms.verify(pkS, by(s.signatures[1].message), bad));

  const b = fx.lms_h10;
  const r10 = await treeInWorker(b.lmsType, b.otsType, by(b.I), by(b.seed));
  const pk10 = lms.publicKey(b.lmsType, b.otsType, by(b.I), r10.T);
  const sig10 = lms.sign({ lmsType: 6, otsType: 3, I: by(b.I), seed: by(b.seed), T: r10.T }, b.signature.leaf, by(b.signature.message));
  report('LMS H10/W4 in the SDK worker identical to Python', eq(pk10, b.publicKey) && eq(sig10, b.signature.signature),
    `key tree ${(r10.ms / 1000).toFixed(2)} s`);

  // keys.lmsKey: the 24 words to a production key (tree from the worker, passed in as a cache)
  const where = { chainId: d.trees[0].chainId, account: d.trees[0].accountIndex, epoch: d.trees[0].epoch };
  const sec = await keys.treeSecrets(d.mnemonic, where);
  const built = await treeInWorker(keys.LMS_TYPE, keys.OTS_TYPE, sec.I, sec.seed);
  const k = await keys.lmsKey(d.mnemonic, where, { T: built.T });
  const msg = new TextEncoder().encode('a QRAC message');
  const kSig = k.sign(7, msg);
  report('keys.lmsKey: words to key, signs and verifies (H10/W4)',
    eq(k.publicKey, lms.publicKey(6, 3, sec.I, built.T)) && lms.verify(k.publicKey, msg, kSig) && lms.leafOf(kSig) === 7
      && k.publicKey.length === 56);

  const rfc = fx.rfc8554_tc2_top;
  const rr = await treeInWorker(6, 3, by(rfc.I), by(rfc.seed));
  const rpk = lms.publicKey(6, 3, by(rfc.I), rr.T);
  const rsig = lms.sign({ lmsType: 6, otsType: 3, I: by(rfc.I), seed: by(rfc.seed), T: rr.T }, 3, by(rfc.message));
  report('RFC 8554 Test Case 2 reproduced byte for byte', eq(rpk, rfc.publicKey) && eq(rsig, rfc.signature));

  const a = fx.authorization;
  const payload = A.executePayload(a.calls);
  report('Authorization (QRAC.Authorization.v1) identical to Python',
    payload === a.payload && A.authorizationMessage(BigInt(a.chainId), a.account, a.header, a.leaf, payload) === a.message
      && A.rotatePayload(fx.lms_small.publicKey, 3) === a.rotatePayload);
}

async function codecChecks() {
  const dz = await vectors('daisugi-vectors.json');
  const toTx = (t) => ({
    chainId: BigInt(t.chainId), sender: t.sender, nonceKeys: t.nonceKeys == null ? null : t.nonceKeys.map(BigInt),
    nonce: BigInt(t.nonce), frames: t.frames.map((f) => F.frame(f.mode, f.flags, f.target, f.execution, f.state, f.value, f.data)),
    signatures: t.signatures, maxFee: BigInt(t.maxFee), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas),
  });
  let cOk = true;
  for (const c of dz.cases) {
    const tx = toTx(c.tx);
    const signed = F.withSignature(tx, 0, c.signedSignature);
    cOk &&= F.raw(tx) === c.raw && F.sigHash(tx) === c.sigHash && F.raw(signed) === c.signedRaw && F.txHash(signed) === c.signedTxHash;
  }
  for (const t of dz.live) cOk &&= F.txHash(F.fromRpc(t.rpc)) === t.hash;
  const an = dz.anchor;
  const p = dz.predict;
  cOk &&= F.raw(F.anchorTx(dz.chainId, an.account, an.leaf, an.signatureLength)) === an.raw
    && F.predictAddress(p.factory, p.implementation, p.publicKey) === p.address;
  report('frame-sig-8250 (Daisugi) codec identical to Python and live transactions', cOk,
    `${dz.cases.length} built, ${dz.live.length} from the chain`);

  const hg = await vectors('hegota-vectors.json');
  const toPTx = (t) => ({
    chainId: BigInt(t.chainId), sender: t.sender, nonce: BigInt(t.nonce), blobVersionedHashes: [],
    frames: t.frames.map((f) => P.frame(f.mode, f.flags, f.target, f.execution, f.state, f.value, f.data)),
    maxFee: BigInt(t.maxFee), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas),
  });
  const same = (tx, e) => P.raw(tx) === e.raw && P.sigHash(tx) === e.sigHash && P.txHash(tx) === e.txHash
    && P.maxGas(tx).toString() === e.maxGas && P.fitsPublicMempool(tx) === e.fitsPublicMempool;
  const hq = hg.qrac;
  report('frame-proof (hegota-devnet-0) codec identical to Python',
    same(toPTx(hg.generic.tx), hg.generic) && same(toPTx(hq.unsigned.tx), hq.unsigned)
      && P.raw(P.withProof(toPTx(hq.unsigned.tx), 0, hq.proof)) === hq.signedRaw
      && hg.claimKeys.every((x) => P.claimKey(hq.publicKey, x.q) === x.key));
}

async function journalChecks() {
  const pk = '0x0000000600000003' + 'aa'.repeat(16) + 'bb'.repeat(32);
  const I = '0x' + 'aa'.repeat(16);
  const where = { chainId: 11155111, accountIndex: 0, epoch: 0, publicKey: pk, I };
  const id = J.accountId(11155111, 0);

  // reserve: persisted, forward only, never released, the renewal keys kept for ROTATE
  const store = J.memoryStore();
  const j = J.createJournal({ store, lockName: 'qrac-sdk-test-1' });
  await j.addTree(id, where);
  const e0 = await j.reserveLeaf(id, 0, J.KIND.EXECUTE, 1024);
  await j.updateEntry(e0.id, { status: 'failed' });
  const e1 = await j.reserveLeaf(id, 0, J.KIND.EXECUTE, 1024);
  const onDisk = await store.load();
  let ok = e0.leaf === 0 && e1.leaf === 1 && onDisk.accounts[id].trees[0].nextLeaf === 2 && onDisk.log.length === 2;
  // many reservations at once never share a leaf
  const many = await Promise.all(Array.from({ length: 30 }, () => j.reserveLeaf(id, 0, J.KIND.EXECUTE, 1024)));
  ok &&= new Set(many.map((e) => e.leaf)).size === 30 && Math.min(...many.map((e) => e.leaf)) === 2;
  // the last 8 keys are for ROTATE only
  await j.update((x) => { x.accounts[id].trees[0].nextLeaf = 1016; });
  ok &&= await throws(() => j.reserveLeaf(id, 0, J.KIND.EXECUTE, 1024));
  ok &&= (await j.reserveLeaf(id, 0, J.KIND.ROTATE, 1024)).leaf === 1016;
  report('Journal: reserved before signing, never released, no two reservations share a key', ok, '32 reservations, 30 at once');

  // another tree for the same account and epoch is refused; a damaged store is an error, never an empty journal
  let safe = await throws(() => j.addTree(id, { ...where, publicKey: '0x0000000600000003' + 'cc'.repeat(48) }));
  const damaged = J.createJournal({ store: { load: async () => ({ version: 2 }), save: async () => {} }, lockName: 'qrac-sdk-test-2' });
  safe &&= await throws(() => damaged.reserveLeaf(id, 0, 1, 1024)) && await throws(() => damaged.read());
  const mem = new Map();
  const fakeStorage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, v) };
  const web = J.createJournal({ store: J.webStorageStore(fakeStorage), lockName: 'qrac-sdk-test-3' });
  await web.addTree(id, where);
  await web.reserveLeaf(id, 0, J.KIND.EXECUTE, 1024);
  safe &&= JSON.parse(mem.get('qrac.v1.journal')).accounts[id].trees[0].nextLeaf === 1;
  mem.set('qrac.v1.journal', '{"version": 1, "accounts": {');
  safe &&= await throws(() => web.reserveLeaf(id, 0, J.KIND.EXECUTE, 1024));
  const exported = JSON.stringify(await j.export());
  safe &&= !/mnemonic|seed/i.test(exported.replace('Contains no secrets', ''));
  report('Journal: refuses another key tree, a damaged store, and exports no secret', safe, 'memory and Web Storage stores');

  // import: another device's activity locks; nothing is unlocked by a file
  const other = J.createJournal({ lockName: 'qrac-sdk-test-4' });
  await other.addTree(id, where);
  const newer = await other.read();
  newer.accounts[id].trees[0].nextLeaf = 5;
  newer.log.push({ id: `${id}:0:4`, accountId: id, epoch: 0, leaf: 4, kind: 1, status: 'signed', createdAt: '2026-12-11T00:00:00Z' });
  const mine = J.createJournal({ lockName: 'qrac-sdk-test-5' });
  await mine.addTree(id, where);
  const lockedIds = await mine.import(newer);
  const after = await mine.read();
  report('Journal import locks on another device\'s activity and moves counters forward only',
    lockedIds.join() === id && after.accounts[id].locked === J.IMPORT_LOCK && after.accounts[id].trees[0].nextLeaf === 5
      && await throws(() => mine.reserveLeaf(id, 0, 1, 1024)));
}

async function seedAndNetworkChecks() {
  const words = bip39.generateMnemonic();
  const file = await S.encryptSeed(words, 'correct horse battery staple', { rounds: 100_000 });
  let ok = file.qrac === 'seed-enc-v1' && !JSON.stringify(file).includes(words.split(' ')[0] + ' ')
    && (await S.openSeedFile(JSON.parse(JSON.stringify(file)), 'correct horse battery staple')) === words;
  ok &&= await throws(() => S.openSeedFile(file, 'wrong password'));
  ok &&= await throws(() => S.openSeedFile({ ...file, kdf: { ...file.kdf, rounds: 100_001 } }, 'correct horse battery staple'));
  const ct = file.ciphertext.slice(0, -2) + (file.ciphertext.endsWith('00') ? '01' : '00');
  ok &&= await throws(() => S.openSeedFile({ ...file, ciphertext: ct }, 'correct horse battery staple'));
  ok &&= (await S.openSeedFile(S.plainSeedFile(words))) === words;
  ok &&= await throws(() => S.encryptSeed(words.replace(/\S+$/, 'zoo'), 'pw-pw-pw-pw'));
  ok &&= await throws(() => S.encryptSeed(words, ''));
  report('Seed file: encrypted with a password (AES-GCM, PBKDF2), wrong password and changes refused', ok,
    'header and ciphertext tampering, plain seed-v1 files');

  report('Networks: profiles and contract addresses',
    N.network(11155111).profile === N.PROFILE.RELAY && N.network('701563864').profile === N.PROFILE.FRAME_SIG_8250
      && N.network(11155111).factory === '0xdD419ceF48230FF2694827Be8FF704ee2927960f' && await throws(() => N.network(1)),
    'Sepolia, Daisugi');
  report('Package entry point', typeof sdk.VERSION === 'string' && typeof sdk.lms.sign === 'function'
    && typeof sdk.frameProof.qracProofTx === 'function', `version ${sdk.VERSION}`);
}

(async () => {
  for (const group of [cryptoChecks, codecChecks, journalChecks, seedAndNetworkChecks]) {
    try {
      await group();
    } catch (e) {
      report(`${group.name} crashed`, false, String(e && e.stack ? e.stack : e).slice(0, 400));
    }
  }
  const failed = results.filter((r) => !r.ok).length;
  summary.textContent = failed ? `${failed} of ${results.length} checks FAILED` : `All ${results.length} checks passed`;
  window.SDK_TEST = { passed: results.length - failed, failed, results };
})();
