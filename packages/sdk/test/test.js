// @qrac/sdk browser tests. Vectors: the site's test/*.json (produced by the Python references, tools/gen_web_fixtures.py).
import * as sdk from '../src/index.js';
import { hexlify, getBytes, JsonRpcProvider, parseEther, getAddress, randomBytes, concat, toUtf8Bytes, toBeHex, SigningKey, computeAddress, keccak256 as ethersKeccak, Wallet } from 'ethers';

const { sha256, lms, bip39, deriveTree, keys, journal: J, seed: S, authorization: A, networks: N, frameSig: F,
  frameProof: P, relay: R, eip1193: X, daisugi: DS, rpc: RPC, hegota: HG, leanSphincs: LS, keccak: KC, hegota1: H1, frameClaim: FC } = sdk;

const rows = document.getElementById('rows');
const summary = document.getElementById('summary');
const results = [];

function report(name, ok, detail = '') {
  if (ok === null) { // skipped: not counted
    const tr = document.createElement('tr');
    for (const text of [name, 'SKIP', detail]) { const td = document.createElement('td'); td.textContent = text; tr.appendChild(td); }
    rows.appendChild(tr);
    return;
  }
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
// Against a real node a refusal counts only for the expected reason. `nodeRefuses`: the node's own verdict must match;
// an error with no verdict (unreachable, a gateway, a timeout) is inconclusive, never a pass. `refusesWith`: a refusal
// by the SDK itself, whose message must match (any other error, a transport one included, is not a pass).
async function nodeRefuses(fn, reason) {
  try { await fn(); } catch (e) {
    const v = RPC.verdict(e);
    if (!v) return { ok: false, inconclusive: true, msg: `inconclusive, no verdict from the node: ${String(e?.message || e).slice(0, 80)}` };
    return { ok: reason.test(v), msg: v };
  }
  return { ok: false, accepted: true, msg: 'accepted' };
}
async function refusesWith(fn, reason) {
  try { await fn(); } catch (e) { const m = String(e?.message || e); return { ok: reason.test(m), msg: m }; }
  return { ok: false, msg: 'accepted' };
}
// the reasons the live checks expect: from the node (geth of hegota-devnet-0) or from the SDK itself
const RE_OTHER_TRANSFER = /^nonce \d+ already has a signed transaction \(/; // SDK: those bytes go only for the same transfer
const RE_NOT_THE_WORDS = /^this leanSPHINCS key is not (the )?one the 24 words give/; // SDK
const RE_ECDSA_OFF = /^sender not an eoa/; // node: ECDSA off after the EIP-7851 migration
const RE_ECDSA_OFF_RETH = /^sender is not an eoa/i; // node (reth of hegota-devnet-1): the same
const RE_OLD_KEY_RETH = /^EIP-8141 public mempool policy: validation prefix/; // node (reth): the old key's claim fails validation
const RE_OLD_KEY = /^invalid frame execution: validation prefix frame failed/; // node: the old key's claim fails validation
const RE_KEY_GONE = /^the account's leanSPHINCS key is not this key/; // SDK, reading the key the account holds now
const RE_ROTATION_NEEDS_WORDS = /^a rotation needs the 24 words/; // SDK
const RE_LOCKED = /^signing is locked/; // SDK (relay): this device is behind the chain
const RE_PLAN_KIND = /^the plan's kind does not match its header/; // SDK (relay)
const RE_PLAN_HEADER = /^this plan is for another key epoch/; // SDK (relay)
const RE_FORGED = /LeafAlreadyUsed\(/; // node: the contract refuses a signature of a one-time key already used
const RE_TOO_MANY = /^rejected$/; // provider: the wallet's own refusal (4001), not a transport error
const RE_WAIT_RAN_OUT = /^transaction 0x[0-9a-f]{64} is not included yet$/; // SDK: no receipt within the tries given
const sleepMs = (ms) => new Promise((ok) => setTimeout(ok, ms));
// the first block the node shows at least `blocks` past `from`, within `ms` ({ number, hash }, read in one answer, so
// later reads can be pinned to it); null if the chain did not get there
async function chainMoved(rpc, from, blocks = 2, ms = 30_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleepMs(500)) {
    try {
      const b = await rpc('eth_getBlockByNumber', ['latest', false]);
      if (b && BigInt(b.number) >= from + BigInt(blocks)) return { number: BigInt(b.number), hash: b.hash };
    } catch { /* asked again */ }
  }
  return null;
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
  // two processes (two journals, separate locks) over one store: compare-and-swap keeps every key unique
  const shared = J.memoryStore();
  const p1 = J.createJournal({ store: shared, lockName: 'qrac-sdk-cas-1' });
  const p2 = J.createJournal({ store: shared, lockName: 'qrac-sdk-cas-2' });
  await p1.addTree(id, where);
  const both = await Promise.all(Array.from({ length: 24 }, (_, i) => (i % 2 ? p1 : p2).reserveLeaf(id, 0, J.KIND.EXECUTE, 1024)));
  ok &&= new Set(both.map((e) => e.leaf)).size === 24 && (await shared.load()).log.length === 24;
  report('Journal: reserved before signing, never released, no two reservations share a key', ok,
    '32 reservations in one journal, 24 from two journals over one store');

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

// ---- relay profile against the local dev node (tools/devnode.py: in-memory EVM with the verifier and the factory) ----
const DEVNODE = 'http://127.0.0.1:8545/rpc';

async function relayChecks() {
  let info;
  try {
    const res = await fetch(DEVNODE, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'qrac_devInfo', params: [] }) });
    info = (await res.json()).result;
  } catch { info = null; }
  if (!info) {
    report('Relay profile on the local dev node', null, 'start tools/devnode.py (port 8545) to run these');
    return;
  }
  const provider = new JsonRpcProvider(DEVNODE, undefined, { staticNetwork: true });
  provider.pollingInterval = 200;
  const chainId = Number(info.chainId);
  const signer = await provider.getSigner(info.accounts[1]);
  const words = bip39.generateMnemonic();
  const make = (journal) => R.relayAccount({ provider, chainId, factory: info.factory, mnemonic: words, journal, checkClock: false });
  const jA = J.createJournal({ lockName: 'qrac-sdk-relay-A' });
  const A1 = make(jA);

  // mint, fund, send: the wallet only delivers and pays
  const address = await A1.mint(signer);
  let ok = address === await A1.predictedAddress();
  await (await signer.sendTransaction({ to: address, value: parseEther('1') })).wait();
  const to = getAddress('0x' + '42'.repeat(20));
  const before = await provider.getBalance(to);
  const { entry, receipt } = await A1.send(signer, [{ target: to, value: parseEther('0.01'), data: '0x' }]);
  ok &&= receipt.status === 1 && (await provider.getBalance(to)) - before === parseEther('0.01');
  const st = await A1.refresh();
  ok &&= st.nonce === 1n && st.epoch === 0 && !st.locked && st.nextLeaf === 1 && st.how === 'factory account' && st.publicKeyMatches;
  const logged = (await jA.read()).log.find((e) => e.id === entry.id);
  ok &&= logged.status === 'confirmed' && logged.leaf === 0;
  // a signed CANCEL, delivered; then an expired authorization is refused before any gas
  await A1.submit(await A1.cancel(), signer);
  ok &&= (await A1.refresh()).nonce === 2n;
  report('Relay: mint, send and cancel on a local chain (the wallet only delivers and pays)', ok,
    `account ${address.slice(0, 10)}…, 2 actions, keys #0 and #1`);

  // another device with the same words: locked until it restores from the chain
  const jB = J.createJournal({ lockName: 'qrac-sdk-relay-B' });
  const B = make(jB);
  await B.attach(address);
  let dev = !!(await B.record()).locked;
  const lockedB = await refusesWith(() => B.execute([{ target: to, value: 1n, data: '0x' }]), RE_LOCKED);
  dev &&= lockedB.ok;
  const restored = await B.restore(signer);
  dev &&= restored.ok && restored.last === 1 && restored.leaf === 1 + 1 + R.RESTORE_GAP && !(await B.record()).locked;
  const afterB = await B.send(signer, [{ target: to, value: 1n, data: '0x' }]);
  dev &&= afterB.receipt.status === 1 && afterB.entry.leaf === restored.leaf + 1;
  // the first device is now behind the chain: it locks itself instead of signing an old key
  await A1.refresh();
  const lockedA = await refusesWith(() => A1.execute([{ target: to, value: 1n, data: '0x' }]), RE_LOCKED);
  dev &&= !!(await A1.record()).locked && lockedA.ok;
  // a caller cannot vouch for itself: there is no "createdHere" for attach
  const jC = J.createJournal({ lockName: 'qrac-sdk-relay-C' });
  const C = make(jC);
  await C.attach(address, { createdHere: true });
  dev &&= !!(await C.record()).locked;
  report('Relay: a second device is locked, restores from the chain, and the first one then locks itself', dev,
    `restoring key #${restored.leaf} after the last used #${restored.last}; locked: ${lockedA.msg.slice(0, 60)}`);

  // rotation: the next tree takes over; the old one no longer signs
  const rot = await B.rotate();
  await B.submit(rot, signer);
  const sb = await B.refresh();
  let r = sb.epoch === 1 && !sb.locked && sb.publicKeyMatches && sb.nextLeaf === 0;
  const next = await B.send(signer, [{ target: to, value: 1n, data: '0x' }]);
  r &&= next.receipt.status === 1 && next.entry.epoch === 1 && next.entry.leaf === 0;
  // a plan that does not match its header, or an entry that is not ours, never touches the journal
  const plan = await B.prepare({ kind: A.KIND.CANCEL, payload: '0x' });
  const before2 = (await jB.read()).log.length;
  const wrongKind = await refusesWith(() => B.sign({ ...plan, kind: A.KIND.ROTATE }), RE_PLAN_KIND);
  const wrongEpoch = await refusesWith(() => B.sign({ ...plan, header: { ...plan.header, epoch: '1' } }), RE_PLAN_HEADER);
  r &&= wrongKind.ok && wrongEpoch.ok;
  r &&= (await jB.read()).log.length === before2;
  const signedCancel = await B.sign(plan);
  const forged = { ...signedCancel, signature: next.entry.signature };
  const forgedR = await refusesWith(() => B.submit(forged, signer), RE_FORGED);
  r &&= forgedR.ok;
  r &&= (await jB.read()).log.find((e) => e.id === signedCancel.id).status === 'signed';
  await B.submit(signedCancel, signer);
  r &&= (await jB.read()).log.find((e) => e.id === signedCancel.id).status === 'confirmed';
  report('Relay: rotation to the next key tree, a send with it; mismatched plans and foreign entries refused', r,
    `epoch 0 to 1, key #0 of the new tree; forged entry: ${forgedR.msg.slice(0, 60)}`);
}

async function providerChecks() {
  let info;
  try {
    const res = await fetch(DEVNODE, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'qrac_devInfo', params: [] }) });
    info = (await res.json()).result;
  } catch { info = null; }
  if (!info) {
    report('EIP-1193 provider on the local dev node', null, 'start tools/devnode.py (port 8545) to run these');
    return;
  }
  const provider = new JsonRpcProvider(DEVNODE, undefined, { staticNetwork: true });
  provider.pollingInterval = 200;
  const chainId = Number(info.chainId);
  const signer = await provider.getSigner(info.accounts[2]);
  const account = R.relayAccount({ provider, chainId, factory: info.factory, mnemonic: bip39.generateMnemonic(),
    journal: J.createJournal({ lockName: 'qrac-sdk-1193' }), checkClock: false });
  const address = await account.mint(signer);
  await (await signer.sendTransaction({ to: address, value: parseEther('1') })).wait();
  const asked = [];
  const qp = X.qracProvider({ account, signer, provider, chainId, confirm: async (r) => { asked.push(r.method); return r.method !== 'wallet_sendCalls' || r.params[0].calls.length < 5; } });

  // the dApp side: discover it (EIP-6963), then talk EIP-1193
  let found = null;
  const onAnnounce = (ev) => { if (ev.detail.info.rdns === 'me.qrac') found = ev.detail; };
  window.addEventListener('eip6963:announceProvider', onAnnounce);
  const stop = X.announceProvider(qp);
  window.dispatchEvent(new Event('eip6963:requestProvider'));
  window.removeEventListener('eip6963:announceProvider', onAnnounce);
  stop();
  let ok = found?.provider === qp && found.info.name === 'QRAC.me' && found.info.icon.startsWith('data:image/svg+xml');
  const dapp = found.provider;
  ok &&= (await dapp.request({ method: 'eth_requestAccounts' }))[0] === address
    && BigInt(await dapp.request({ method: 'eth_chainId' })) === BigInt(chainId);
  const to = getAddress(hexlify(randomBytes(20))); // the local chain keeps its state between runs
  const hash = await dapp.request({ method: 'eth_sendTransaction', params: [{ from: address, to, value: '0x2386f26fc10000' }] });
  const receipt = await provider.getTransactionReceipt(hash);
  ok &&= receipt.status === 1 && (await provider.getBalance(to)) === 10n ** 16n
    && BigInt(await dapp.request({ method: 'eth_getBalance', params: [to, 'latest'] })) === 10n ** 16n; // a forwarded read
  report('EIP-1193 provider: found through EIP-6963, sends a transaction from the QRAC account, forwards reads', ok,
    `delivery ${hash.slice(0, 10)}…`);

  const { id } = await dapp.request({ method: 'wallet_sendCalls', params: [{ version: '2.0.0', from: address, chainId: toBeHexQ(chainId),
    atomicRequired: true, calls: [{ to, value: '0x1' }, { to, value: '0x2' }] }] });
  const status = await dapp.request({ method: 'wallet_getCallsStatus', params: [id] });
  let batch = status.status === 200 && status.atomic && (await provider.getBalance(to)) === 10n ** 16n + 3n;
  const tooMany = await refusesWith(() => dapp.request({ method: 'wallet_sendCalls', params: [{ from: address, calls: Array(5).fill({ to, value: '0x1' }) }] }), RE_TOO_MANY);
  batch &&= tooMany.ok;
  let refused = false;
  try { await dapp.request({ method: 'personal_sign', params: ['0x00', address] }); } catch (e) { refused = e.code === 4200; }
  let other = false;
  try { await dapp.request({ method: 'eth_sendTransaction', params: [{ from: info.accounts[3], to, value: '0x1' }] }); } catch (e) { other = e.code === 4100; }
  batch &&= refused && other && asked.join() === 'eth_sendTransaction,wallet_sendCalls,wallet_sendCalls';
  report('EIP-1193 provider: atomic batch (EIP-5792), the wallet\'s refusal, no ECDSA signing, only its own address', batch,
    '2 calls in one signed action');
}
const toBeHexQ = (n) => '0x' + BigInt(n).toString(16);

// ---- frame-sig-8250 profile on the Daisugi devnet (tools/sdk_test_server.py --daisugi: relay and a test sponsor) ----
const DAISUGI_CHAIN = 701563864n;
const SPONSOR_BITS = 16; // the test sponsor's proof of work (tools/sdk_test_server.py)
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));

/** The sponsor's proof of work: sha256("QRAC.Sponsor.v1" || chainId u64 || address || day u32 || nonce u64). */
function sponsorWork(address, day) {
  const prefix = getBytes(concat([toUtf8Bytes('QRAC.Sponsor.v1'), toBeHex(DAISUGI_CHAIN, 8), address, toBeHex(day, 4)]));
  const buf = new Uint8Array(prefix.length + 8);
  buf.set(prefix);
  const view = new DataView(buf.buffer);
  for (let n = 0; ; n++) {
    view.setUint32(prefix.length, Math.floor(n / 2 ** 32));
    view.setUint32(prefix.length + 4, n >>> 0);
    let z = 0;
    for (const b of sha256(buf)) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
    if (z >= SPONSOR_BITS) return n;
  }
}

/** Ask the test sponsor for devnet ETH and wait until the address shows it, plus two blocks. */
async function sponsorFund(rpc, address, publicKey) {
  const day = Math.floor(Date.now() / 86400000);
  const res = await fetch('/api/daisugi/fund', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ chainId: String(DAISUGI_CHAIN), publicKey, day, nonce: sponsorWork(address, day) }) });
  const j = await res.json();
  if (!res.ok || j.error) throw new Error(`sponsor: ${j.error || res.status}`);
  let seenAt = null;
  for (let i = 0; i < 90; i++) {
    const [bal, num] = await rpc.batch([['eth_getBalance', [address, 'latest']], ['eth_blockNumber', []]]);
    if (BigInt(bal) > 0n && seenAt == null) seenAt = BigInt(num);
    if (seenAt != null && BigInt(num) >= seenAt + 2n) return j;
    await wait(2000);
  }
  throw new Error('the sponsor transfer did not show up');
}

// Historical: Daisugi was shut down on 14 Dec 2026. These checks are kept for reference and run only if a Daisugi node
// answers through tools/sdk_test_server.py --daisugi; nothing asks the reader to start that retired network.
async function daisugiChecks() {
  const rpc = RPC.httpRpc(`${location.origin}/rpc/daisugi`);
  let live = false;
  try { live = BigInt(await rpc('eth_chainId')) === DAISUGI_CHAIN; } catch { live = false; } // no relay without --daisugi
  if (!live) {
    report('Frame profile (EIP-8141 + EIP-8250) on the Daisugi devnet', null, 'historical: Daisugi was shut down on 14 Dec 2026');
    return;
  }
  const words = bip39.generateMnemonic();
  const buildTree = async (I, seed) => (await treeInWorker(keys.LMS_TYPE, keys.OTS_TYPE, I, seed)).T;
  const make = (journal, mnemonic = words) => DS.frameSigAccount({ rpc, mnemonic, journal, buildTree, pollMs: 2000 });
  const jA = J.createJournal({ lockName: 'qrac-sdk-daisugi-A' });
  const A1 = make(jA);

  // open, expect the funds, fund, create: the first transaction creates the account and pays its own gas, no ECDSA
  const a = await A1.open();
  const net = N.network(Number(DAISUGI_CHAIN));
  let ok = a.address === F.predictAddress(net.factory, net.implementation, a.trees[0].publicKey) && !a.locked;
  ok &&= await A1.expectFunding('sponsor');
  const funded = await sponsorFund(rpc, a.address, a.trees[0].publicKey);
  await A1.noteFunding(funded.txHash, { repeat: !!funded.repeat });
  const created = await A1.create();
  let st = await A1.state();
  ok &&= created.ok && created.leaf === 0 && st.onChain && st.activated && st.nextLeaf === 1 && !st.locked && !st.inFlight;
  const to = getAddress(hexlify(randomBytes(20)));
  const sent = await A1.send({ to, value: 10n ** 15n });
  ok &&= sent.ok && sent.leaf === 1 && BigInt(await rpc('eth_getBalance', [to, 'latest'])) === 10n ** 15n;
  const logged = (await jA.read()).log.filter((e) => e.accountId === A1.id).map((e) => e.status).join();
  ok &&= logged === 'confirmed,confirmed';
  report('Daisugi: the account creates itself with its first frame transaction, then sends (LMS only, no ECDSA)', ok,
    `account ${a.address.slice(0, 10)}…, keys #0 and #1, gas per frame ${(await jA.read()).log.at(-1).frameGas?.join(' · ')}`);

  // another device with the same words: locked until it restores from the chain; then the first one locks itself
  const jB = J.createJournal({ lockName: 'qrac-sdk-daisugi-B' });
  const B = make(jB);
  let dev = !!(await B.open()).locked;
  dev &&= await throws(() => B.send({ to, value: 1n }));
  const restored = await B.restore();
  const lastB = (await jB.read()).log.find((e) => e.anchor);
  dev &&= restored.ok && restored.leaf === 1 + 1 + DS.RESTORE_GAP && lastB.last === 1 && !(await B.record()).locked;
  const afterB = await B.send({ to, value: 1n });
  dev &&= afterB.ok && afterB.leaf === restored.leaf + 1;
  dev &&= await throws(() => A1.send({ to, value: 1n }));
  dev &&= !!(await A1.record()).locked;
  // a plan that did not come from prepare() of this account is never signed, and touches nothing
  const plan = await B.prepare({ to, value: 1n });
  const before = (await jB.read()).log.length;
  dev &&= await throws(() => B.signAndSend({ ...plan })) && (await jB.read()).log.length === before;
  report('Daisugi: a second device is locked, restores from the chain (fixed restoring transaction), and the first one then locks itself', dev,
    `restoring key #${restored.leaf} after the last used #${lastB.last}; foreign plans refused`);

  // funds nobody asked for, on an address not created yet: locked (another device may be creating it); the user can lift it
  const jC = J.createJournal({ lockName: 'qrac-sdk-daisugi-C' });
  const C = make(jC, bip39.generateMnemonic());
  const c = await C.open();
  await sponsorFund(rpc, c.address, c.trees[0].publicKey);
  let funds = await throws(() => C.create());
  funds &&= (await C.record()).lockKind === 'unexpected-funds';
  await C.unlockOwnFunds();
  funds &&= !(await C.record()).locked && (await C.state()).balance > 0n;
  report('Daisugi: unexpected funds on an address not created yet lock it, until the user says they sent them', funds,
    `${c.address.slice(0, 10)}…`);
}

// ---- leanSPHINCS (EIP-8141's LEANSPHINCS_VERIFIER): the known answers of ethereum/lean-sphincs at e03316d ----
async function leanSphincsChecks() {
  const ramp = (n) => Uint8Array.from({ length: n }, (_, i) => i % 256);
  const utf = (s) => new TextEncoder().encode(s);
  let k = hx(KC.keccak256(new Uint8Array(0))) === '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    && hx(KC.keccak256(utf('abc'))) === '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45';
  for (const n of [0, 84, 135, 136, 137, 272, 300, 1000]) k &&= hx(KC.keccak256(ramp(n))) === ethersKeccak(ramp(n));
  k &&= hx(KC.shake256(new Uint8Array(0), 126)).startsWith('0x46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f')
    && hx(KC.shake256(utf('abc'), 126)).startsWith('0x483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739')
    && hx(KC.shake256(ramp(72), 126)).startsWith('0x2bb9aade91b40cfced14ad1fd7e26aa839b5140227fad20311d24db1578a8a55');
  report('Keccak-256 and SHAKE256 (keccak.js) vs known answers and ethers', k, 'empty, "abc", byte ramps across the 136-byte block');

  const kat = await (await fetch('/packages/sdk/test/leansphincs-kat.json')).json();
  const m = by('0x' + kat.message);
  const t0 = performance.now();
  const sk = LS.keygen(by('0x' + kat.seed), kat.profile_b);
  const keyMs = performance.now() - t0;
  let ok = hx(sk.P) === '0x' + kat.P && hx(sk.prf) === '0x' + kat.prf && hx(sk.publicKey) === '0x' + kat.publicKey;
  const sig = LS.sign(sk, m);
  ok &&= sig.length === LS.SIG && LS.SIG === 5646 && hx(sig) === '0x' + kat.signature;
  ok &&= LS.verify(sk.publicKey, m, sig) && LS.verify(by('0x' + kat.highPublicKey), m, by('0x' + kat.highSignature));
  const flipped = Uint8Array.from(sig); flipped[flipped.length - 1] ^= 1;
  ok &&= !LS.verify(sk.publicKey, m, flipped) && !LS.verify(sk.publicKey, m.slice().reverse(), sig)
    && !LS.verify(by('0x' + kat.rootBitPublicKey), m, by('0x' + kat.rootBitSignature));
  const msg = ramp(32);
  const claim = LS.signClaimMessage(sk, msg);
  ok &&= LS.verifier(new Uint8Array([...LS.claimKey(sk.publicKey), ...msg, ...sk.publicKey, ...claim]))
    && !LS.verifier(new Uint8Array([...new Uint8Array(32), ...msg, ...sk.publicKey, ...claim]));
  report('leanSPHINCS: key, signature and verification identical to the specification\'s known answers', ok,
    `key ${(keyMs / 1000).toFixed(2)} s, 5,646-byte signatures, EIP-8141 verifier input`);
}

// ---- hegota-devnet-0: the EIP-7851 migration, byte for byte against tools/qrac/frametx_proof.py ----
async function hegotaChecks() {
  const v = await (await fetch('/packages/sdk/test/hegota-migration-vectors.json')).json();
  const m = v.migration;
  const I = by(m.I);
  const seed = by(m.seed);
  const { T } = await treeInWorker(keys.LMS_TYPE, keys.OTS_TYPE, I, seed);
  const tree = { I, seed, T, publicKey: hx(lms.publicKey(keys.LMS_TYPE, keys.OTS_TYPE, I, T)) };
  let ok = tree.publicKey === m.publicKey.toLowerCase() && HG.initializeData(tree.publicKey) === m.initializeData.toLowerCase();
  const build = (limit) => {
    const tx = HG.migrationTx({ chainId: m.chainId, eoa: m.eoa, nonce: m.nonce, wallet: m.wallet, publicKey: tree.publicKey,
      verifier: m.verifier, claimGasLimit: limit, maxPriorityFeePerGas: BigInt(m.maxPriorityFeePerGas) });
    return { ...tx, maxFee: P.maxGas(tx) * BigInt(m.feeMultiplier) };
  };
  const { tx, steps } = P.fitClaimGas(build, tree, HG.POSSESSION_KEY);
  ok &&= steps === m.steps && tx.frames[1].execution === BigInt(m.claimGasLimit) && tx.maxFee === BigInt(m.maxFee);
  ok &&= P.raw(tx) === m.unsignedRaw.toLowerCase() && P.sigHash(tx) === m.sigHash.toLowerCase();
  ok &&= P.fitsPublicMempool(tx) === m.fitsPublicMempool && m.fitsPublicMempool === false;
  const key = new SigningKey(m.eoaKey);
  const withEcdsa = await HG.signSecp256k1(tx, key);
  ok &&= withEcdsa.frames[0].data.slice(130) === m.secp256k1Proof.slice(2).toLowerCase();
  const signed = HG.signClaim(withEcdsa, tree, HG.POSSESSION_KEY, 1);
  ok &&= P.raw(signed) === m.signedRaw.toLowerCase() && P.txHash(signed) === m.signedTxHash.toLowerCase();
  // a wrong ECDSA key, or a claim of another one-time key, is refused before anything is signed into the frame
  ok &&= await throws(() => HG.signSecp256k1(tx, new SigningKey('0x' + '08'.repeat(32))));
  ok &&= await throws(async () => HG.signClaim(tx, tree, 5, 1));
  ok &&= HG.FRAME_OPS_RUNTIME_KECCAK === v.frameOpsRuntimeKeccak && HG.CLAIM_VERIFIER_RUNTIME_KECCAK === v.claimVerifierRuntimeKeccak;
  ok &&= HG.keyWindow(0).join() === '0,1,2,3' && HG.keyWindow(255).join() === '1020,1021,1022,1023';
  report('hegota: EIP-7851 migration (ECDSA proof, LMS possession claim) identical to Python; over the mempool limit', ok,
    `${steps} chain steps, claim limit ${m.claimGasLimit} gas`);

  // the same EOA with a leanSPHINCS key: migration and a send, byte for byte, both under the mempool limit
  const lv = v.lean;
  const dv = lv.derivation;
  let derived = hx(await LS.deriveSeed(await bip39.mnemonicToSeed(dv.mnemonic), dv.chainId, dv.accountIndex, dv.epoch)) === dv.seed;
  derived &&= await throws(() => LS.keygen('0x' + '11'.repeat(32), 10)); // a hex string is refused, not read as characters
  const lk = LS.keygen(by(lv.seed), LS.PROFILES.standard.b);
  let lean = hx(lk.publicKey) === lv.publicKey.toLowerCase() && hx(LS.claimKey(lk.publicKey)) === lv.claimKey.toLowerCase();
  const fee = BigInt(m.feeMultiplier);
  const mig0 = HG.leanMigrationTx({ chainId: m.chainId, eoa: m.eoa, nonce: lv.migration.nonce, wallet: m.wallet, publicKey: lk.publicKey,
    maxPriorityFeePerGas: BigInt(m.maxPriorityFeePerGas) });
  const mig = { ...mig0, maxFee: P.maxGas(mig0) * fee };
  lean &&= mig.maxFee === BigInt(lv.migration.maxFee) && P.sigHash(mig) === lv.migration.sigHash && P.fitsPublicMempool(mig);
  const migSigned = HG.signLeanClaim(await HG.signSecp256k1(mig, key), lk, 1);
  lean &&= P.raw(migSigned) === lv.migration.signedRaw && P.txHash(migSigned) === lv.migration.signedTxHash;
  const action = P.frame(P.MODE.SENDER, 0, lv.send.to, P.SEND_GAS, P.NEW_ACCOUNT_STATE_GAS, BigInt(lv.send.value), '0x');
  const snd0 = HG.leanSendTx({ chainId: m.chainId, account: m.eoa, nonce: lv.send.nonce, publicKey: lk.publicKey, actions: [action],
    maxPriorityFeePerGas: BigInt(m.maxPriorityFeePerGas), deadline: BigInt(lv.send.deadline) });
  const snd = { ...snd0, maxFee: P.maxGas(snd0) * fee };
  lean &&= snd.maxFee === BigInt(lv.send.maxFee) && P.fitsPublicMempool(snd);
  const sndSigned = HG.signLeanClaim(snd, lk, 0);
  lean &&= P.raw(sndSigned) === lv.send.signedRaw && P.txHash(sndSigned) === lv.send.signedTxHash;
  lean &&= derived;
  report('hegota: leanSPHINCS seed derivation, migration and send identical to Python, both under MAX_VERIFY_GAS', lean,
    'validation prefix 37,400 and 71,300 gas');

  // a key rotation: both keys claim the same signature hash, validate() approves on the current one, and the last frame
  // installs the next one on the account itself; under the mempool limit even with the expiry frame
  const s2 = by(lv.seed).slice();
  s2[0] ^= 1;
  const lk2 = LS.keygen(s2, LS.PROFILES.standard.b);
  const rot0 = HG.leanRotationTx({ chainId: m.chainId, account: m.eoa, nonce: 9, publicKey: lk.publicKey, newPublicKey: lk2.publicKey,
    maxPriorityFeePerGas: BigInt(m.maxPriorityFeePerGas), deadline: BigInt(lv.send.deadline) });
  const rotTx = { ...rot0, maxFee: P.maxGas(rot0) * fee };
  const prefix = rotTx.frames.slice(0, 4).reduce((s, f) => s + f.execution, 0n);
  let rot = rotTx.frames.map((f) => f.mode).join() === [P.MODE.PROOF, P.MODE.PROOF, P.MODE.VERIFY, P.MODE.VERIFY, P.MODE.SENDER].join()
    && prefix === 92_600n && P.fitsPublicMempool(rotTx)
    && getAddress(rotTx.frames[4].target) === getAddress(m.eoa) && rotTx.frames[4].value === 0n
    && rotTx.frames[4].data === HG.ACCOUNT.encodeFunctionData('switchToLeanSphincs', [hx(LS.claimKey(lk2.publicKey))]);
  const rotSigned = HG.signLeanClaim(HG.signLeanClaim(rotTx, lk, 0), lk2, 1);
  const h = by(P.sigHash(rotTx));
  rot &&= P.sigHash(rotSigned) === P.sigHash(rotTx);
  for (const [i, k] of [[0, lk], [1, lk2]]) {
    const d = by(rotSigned.frames[i].data);
    rot &&= LS.verifier(by(concat([d.subarray(0, 32), h, d.subarray(64)]))) && eq(d.subarray(64, 100), k.publicKey);
  }
  rot &&= await throws(async () => HG.signLeanClaim(rotTx, lk, 1)); // the old key cannot sign for the new one
  rot &&= await throws(async () => HG.leanRotationTx({ chainId: m.chainId, account: m.eoa, nonce: 9, publicKey: lk.publicKey, newPublicKey: lk.publicKey }));
  // settlePlain: no receipt at first, then a reverted one while it waits after the re-send: classified as 'reverted'
  // (a stand-in node, no network)
  let reads = 0;
  let sends = 0;
  const stub = async (method) => {
    if (method === 'eth_chainId') return '0x539';
    if (method === 'eth_getTransactionReceipt') return reads++ === 0 ? null : { status: '0x0', blockNumber: '0x1' };
    if (method === 'eth_getTransactionCount') return '0x5';
    if (method === 'eth_sendRawTransaction') { sends += 1; return '0x' + '00'.repeat(32); }
    throw new Error(`unexpected ${method}`);
  };
  const raw0 = '0x02f86b8205390580843b9aca0082520894' + '11'.repeat(20) + '0180c0';
  const sentStub = { from: getAddress('0x' + '22'.repeat(20)), nonce: '5', to: null, value: '1', raw: raw0, hash: ethersKeccak(raw0) };
  const code16 = await HG.settlePlain({ rpc: stub, chainId: 1337, sent: sentStub, pollMs: 1, tries: 3 }).then(() => 'none', (e) => e.code || e.message);
  // what those results mean for a new funding transfer (no network): only unknown transfers to the same recipient need
  // consent, naming exactly them; a transfer to another recipient is kept and does not stop it; consent drops no record
  // (a failed replacement leaves them all to be checked again); an unknown transfer that was not shown is caught
  const X = getAddress('0x' + '33'.repeat(20));
  const Y = getAddress('0x' + '44'.repeat(20));
  const F = getAddress('0x' + '22'.repeat(20));
  const u = (hash, to, nonce) => ({ sent: { hash, to, nonce: String(nonce), from: F, value: '1', raw: '0x' }, code: 'unknown' });
  const two = [u('0xaa', X, 1), u('0xbb', Y, 2)];
  const fp = HG.plainFundingPlan({ results: two, to: X });
  let fund = fp.unknownSame.map((x) => x.hash).join() === '0xaa' && fp.unknownOther.map((x) => x.hash).join() === '0xbb'
    && fp.drop.length === 0 && fp.done === null;
  fund &&= HG.plainFundingPlan({ results: [...two, u('0xcc', X, 3)], to: X, shown: ['0xaa'] }).changed === true // one more appeared
    && HG.plainFundingPlan({ results: [...two, u('0xcc', X, 3)], to: X, shown: ['0xaa', '0xcc'] }).changed === false
    && HG.plainFundingPlan({ results: [two[1]], to: X, shown: ['0xaa'] }).changed === false; // one resolved meanwhile
  const after = HG.plainFundingPlan({ results: two, to: X }); // the next pass after a refused replacement: the same records
  fund &&= after.unknownSame.length === 1 && after.drop.length === 0;
  const inc = HG.plainFundingPlan({ results: [{ sent: { hash: '0xdd', to: X, nonce: '4', from: F, value: '7', raw: '0x' }, receipt: { status: '0x1' } }, u('0xaa', X, 1)], to: X });
  fund &&= inc.done?.hash === '0xdd' && inc.drop.join() === '0xdd';
  report('hegota: settlePlain classifies a revert seen while it waits after a re-send as reverted; funding asks only about unknown transfers to the same recipient, drops none by consent, catches a changed set (stand-in node)',
    code16 === 'reverted' && sends === 1 && fund, `${code16}, ${sends} re-send`);
  report('hegota: leanSPHINCS key rotation, both claims over one signature hash, possession checked, under MAX_VERIFY_GAS', rot,
    `validation prefix ${Number(prefix).toLocaleString()} gas with expiry, ${P.raw(rotSigned).length / 2 - 1} bytes`);
}

// ---- hegota-devnet-0 against a real client on this machine (tools/sdk_test_server.py --hegota URL, a local geth) ----
async function hegotaLiveChecks() {
  const rpc = RPC.httpRpc(`${location.origin}/rpc/hegota`);
  let live = false;
  try { live = BigInt(await rpc('eth_chainId')) === 1337n; } catch { live = false; } // no relay without --hegota
  if (!live) {
    report('hegota-devnet-0 on a local node', null, 'start tools/sdk_test_server.py --hegota http://127.0.0.1:8547 to run these');
    return;
  }
  const chainId = 1337;
  const words = bip39.generateMnemonic();
  const buildTree = async (I, seed) => (await treeInWorker(keys.LMS_TYPE, keys.OTS_TYPE, I, seed)).T;
  const { I, seed } = await keys.treeSecrets(words, { chainId, account: 0, epoch: 0 });
  const publicKey = hx(lms.publicKey(keys.LMS_TYPE, keys.OTS_TYPE, I, await buildTree(I, seed)));
  const eoaKey = new SigningKey(hx(randomBytes(32))); // a throwaway key of the local dev chain
  const eoa = computeAddress(eoaKey.publicKey);
  const res = await fetch('/api/hegota/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ publicKey, eoa }) });
  const env = await res.json();
  if (!res.ok) throw new Error(`setup: ${env.error}`);
  const journal = J.createJournal({ lockName: 'qrac-sdk-hegota' });
  const to = getAddress(hx(randomBytes(20)));

  // an account this journal did not create is locked; after adopt(), an LMS send is over the mempool limit: refused
  // before any key is reserved
  const A = HG.proofAccount({ rpc, chainId, address: env.account, mnemonic: words, journal, buildTree });
  let ok = !!(await A.open()).locked;
  await A.adopt();
  const st = await A.state();
  // a contract starts at nonce 1 (EIP-161) and the constructor installs base 0: the first window is keys 4 to 7
  ok &&= st.relativeNonce === 1 && st.window.join() === '4,5,6,7' && st.scheme === 1 && !st.locked;
  let why = '';
  try { await A.prepare({ to, value: 1n }); } catch (e) { why = e.message; }
  ok &&= /MAX_VERIFY_GAS/.test(why) && (await journal.read()).log.length === 0;
  // with overLimit the key is spent and the node's refusal recorded; sending again re-sends the same bytes
  const B = HG.proofAccount({ rpc, chainId, address: env.account, mnemonic: words, journal, buildTree, overLimit: true });
  let refusal = '';
  try { await B.send({ to, value: 1n }); } catch (e) { refusal = e.message; }
  const e0 = (await journal.read()).log[0];
  ok &&= e0.leaf === 4 && e0.status === 'refused' && /prefix|gas limit/i.test(e0.note) && !!e0.raw;
  const again = await B.prepare({ to, value: 1n });
  ok &&= again.resend === e0.id;
  // those bytes are re-sent only for the same transfer: another recipient or value is refused, no key reserved
  const otherTo = await refusesWith(() => B.prepare({ to: getAddress(hx(randomBytes(20))), value: 1n }), RE_OTHER_TRANSFER);
  const otherValue = await refusesWith(() => B.prepare({ to, value: 2n }), RE_OTHER_TRANSFER);
  ok &&= otherTo.ok && otherValue.ok && (await journal.read()).log.length === 1 && e0.to === to && e0.value === '1';
  report('hegota (local geth): proof account found and checked; an LMS send is refused before a key is used, or by the node with overLimit',
    ok, `node: ${(e0.note || refusal).slice(0, 90)}`);

  // EIP-7851 migration of a fresh EOA: the wallet, its opcode helper and verifier check out; no LMS send proved the helper
  // here, so it stops; vouching for the helper, it is over the limit and stops before signing; a wrong ECDSA key costs
  // no LMS key; the record stays locked until a migration of this journal is verified
  const migrate = (opts) => HG.migrateEoa({ rpc, chainId, eoa, signDigest: eoaKey, wallet: env.wallet, mnemonic: words, accountIndex: 1, journal, buildTree, ...opts });
  const tryMsg = async (fn) => { try { await fn(); return ''; } catch (e) { return e.message; } };
  const notProven = await tryMsg(() => migrate({}));
  const mig = await tryMsg(() => migrate({ helperProven: true }));
  const wrongKey = await tryMsg(() => migrate({ helperProven: true, overLimit: true, signDigest: new SigningKey(hx(randomBytes(32))) }));
  const j1 = await journal.read();
  let m = /first include one send/.test(notProven) && /MAX_VERIFY_GAS/.test(mig) && /ECDSA key/.test(wrongKey);
  m &&= !j1.log.some((e) => e.leaf === HG.POSSESSION_KEY) && j1.accounts['1337:1'].lockKind === 'migrating';
  m &&= (await rpc('eth_getCode', [eoa, 'latest'])) === '0x';
  report('hegota (local geth): EIP-7851 migration checks the wallet, helper and verifier, needs a proven helper, stops over the limit, a wrong ECDSA key costs no LMS key', m,
    mig.slice(0, 80));

  // leanSPHINCS end to end on the real client: an account deployed with a leanSPHINCS key sends through the public
  // mempool; then a fresh EOA migrates (EIP-7851, ECDSA off for good) and sends with leanSPHINCS; its old key is refused
  let e2eGuard = false; // a key the words do not give for that account number is refused
  const lk2 = await HG.leanKeyFromMnemonic(words, chainId, 2, 0);
  const lk3 = await HG.leanKeyFromMnemonic(words, chainId, 3, 0);
  const eoa2Key = new SigningKey(hx(randomBytes(32)));
  const eoa2 = computeAddress(eoa2Key.publicKey);
  // the dev node funds eoa2 only; eoa2 then deploys and funds the leanSPHINCS account itself (deployLeanAccount, sendPlain)
  const res2 = await fetch('/api/hegota/setup', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ eoa: eoa2 }) });
  const env2 = await res2.json();
  if (!res2.ok) throw new Error(`setup: ${env2.error}`);
  const funder = new Wallet(eoa2Key.privateKey);
  const g1 = await refusesWith(() => HG.deployLeanAccount({ rpc, chainId, wallet: funder, verifier: env2.verifier, frameOps: env2.frameOps,
    leanKey: lk3, mnemonic: words, accountIndex: 2, pollMs: 1000 }), RE_NOT_THE_WORDS); // a key the words do not give for that number
  e2eGuard = g1.ok;
  const dep = await HG.deployLeanAccount({ rpc, chainId, wallet: funder, verifier: env2.verifier, frameOps: env2.frameOps,
    mnemonic: words, accountIndex: 2, pollMs: 1000 });
  await HG.sendPlain({ rpc, chainId, wallet: funder, to: dep.address, value: 10n ** 17n, pollMs: 1000 });
  const LA = HG.leanAccount({ rpc, chainId, address: dep.address, leanKey: lk2, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  const g2 = await refusesWith(() => HG.leanAccount({ rpc, chainId, address: dep.address, leanKey: lk3, mnemonic: words, accountIndex: 2, journal }).open(), RE_NOT_THE_WORDS);
  e2eGuard &&= g2.ok;
  await LA.open();
  const to2 = getAddress(hx(randomBytes(20)));
  const sentA = await LA.send({ to: to2, value: 12345n });
  let e2e = e2eGuard && dep.publicKey === hx(lk2.publicKey) && sentA.ok === true && BigInt(await rpc('eth_getBalance', [to2, 'latest'])) === 12345n;
  const migL = await HG.migrateEoaLean({ rpc, chainId, eoa: eoa2, signDigest: eoa2Key, wallet: env2.wallet, leanKey: lk3, mnemonic: words, accountIndex: 3, journal, pollMs: 1000 });
  e2e &&= migL.ok === true && migL.ecdsaOff && migL.scheme === 2 && migL.keyMatches;
  e2e &&= (await rpc('eth_getCode', [eoa2, 'latest'])).toLowerCase() === ('0xef0101' + env2.wallet.slice(2)).toLowerCase();
  const LB = HG.leanAccount({ rpc, chainId, address: eoa2, leanKey: lk3, accountIndex: 3, journal, pollMs: 1000 });
  await LB.open();
  const sentB = await LB.send({ to: to2, value: 1n });
  e2e &&= sentB.ok === true && BigInt(await rpc('eth_getBalance', [to2, 'latest'])) === 12346n;
  const head = await rpc('eth_getBlockByNumber', ['latest', false]);
  const legacy = await new Wallet(eoa2Key.privateKey).signTransaction({ type: 2, chainId, nonce: Number(BigInt(await rpc('eth_getTransactionCount', [eoa2, 'latest']))),
    to: to2, value: 1n, gasLimit: 21000n, maxFeePerGas: 2n * BigInt(head.baseFeePerGas) + 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n });
  const ecdsa = await nodeRefuses(() => rpc('eth_sendRawTransaction', [legacy]), RE_ECDSA_OFF);
  const ecdsaRefused = ecdsa.msg;
  e2e &&= ecdsa.ok;
  report('hegota (local geth): leanSPHINCS end to end: an account deployed by a funding key, a send through the public mempool, an EOA migration with ECDSA off, a send from it', e2e,
    `deploy ${Number(dep.gasUsed).toLocaleString()} gas, send ${Number(sentA.receipt.gasUsed ?? 0).toLocaleString()}, migration ${Number(migL.receipt?.gasUsed ?? 0).toLocaleString()}; old key: ${ecdsaRefused.slice(0, 40)}`);

  // key rotation on the real client: account 2 moves to key 1 of the words in one transaction signed by both keys; key 0
  // is then refused, key 1 sends; a journal that never saw the rotation finds key 1 by itself; the migrated address
  // (account 3, a QRACDelegateWallet) rotates too, and a key given without the words can no longer send or rotate
  const rotA = await LA.rotate();
  const k21 = await HG.leanKeyFromMnemonic(words, chainId, 2, 1);
  const stA = await LA.state();
  let rk = rotA.ok === true && rotA.epoch === 1 && rotA.publicKey === hx(k21.publicKey)
    && stA.epoch === 1 && stA.keyKnown === true && stA.earlierKeys === 1 && stA.signed === 1
    && stA.signaturesLeft === HG.LEAN_SIGNATURE_LIMIT - HG.LEAN_ROTATION_RESERVE - 1
    && (await rpc('eth_call', [{ to: dep.address, data: HG.ACCOUNT.encodeFunctionData('leanPublicKey') }, 'latest'])) === hx(LS.claimKey(k21.publicKey));
  const nA = BigInt(await rpc('eth_getTransactionCount', [dep.address, 'latest']));
  const headA = await rpc('eth_getBlockByNumber', ['latest', false]);
  const old0 = HG.leanSendTx({ chainId, account: dep.address, nonce: nA, publicKey: lk2.publicKey, maxPriorityFeePerGas: HG.PRIORITY_FEE,
    actions: [P.frame(P.MODE.SENDER, 0, to2, P.SEND_GAS, P.NEW_ACCOUNT_STATE_GAS, 1n, '0x')] });
  const oldTx = HG.signLeanClaim({ ...old0, maxFee: P.maxGas(old0) * (2n * BigInt(headA.baseFeePerGas) + HG.PRIORITY_FEE) }, lk2, 0);
  const old = await nodeRefuses(() => rpc('eth_sendRawTransaction', [P.raw(oldTx)]), RE_OLD_KEY);
  let oldRefused = old.msg; // the node's verdict, or why there is none
  let oldOk = old.ok;
  if (old.accepted) {
    // taken into a pool: it must never be included. Counted from the block the node shows once it accepted the bytes:
    // three blocks later (one block read in one answer), no receipt, and the account's nonce read at that same block (by
    // its hash) still unused. Anything the node does not answer is inconclusive, never a pass
    let from = null;
    try { from = BigInt(await rpc('eth_blockNumber')); } catch { from = null; }
    if (from != null && from < BigInt(headA.number)) from = null; // a node behind the one read before signing: inconclusive
    const at = from == null ? null : await chainMoved(rpc, from, 3);
    let receipt;
    let nonceAt;
    try {
      receipt = at ? await rpc('eth_getTransactionReceipt', [P.txHash(oldTx)]) : undefined;
      nonceAt = at ? BigInt(await rpc('eth_getTransactionCount', [dep.address, { blockHash: at.hash, requireCanonical: true }])) : null;
    } catch { nonceAt = null; }
    oldOk = !!at && receipt === null && nonceAt === nA;
    oldRefused = receipt ? 'included'
      : (!at || nonceAt == null) ? 'inconclusive: the chain did not move, or the node did not answer for that block'
        : nonceAt === nA ? `taken into the pool, not included in the ${Number(at.number - from)} blocks after it was accepted` : 'nonce used by then';
  }
  rk &&= oldOk;
  const sentR = await LA.send({ to: to2, value: 7n });
  rk &&= sentR.ok === true;
  const fresh = HG.leanAccount({ rpc, chainId, address: dep.address, leanKey: lk2, mnemonic: words, accountIndex: 2,
    journal: J.createJournal({ lockName: 'qrac-sdk-hegota-fresh' }), pollMs: 1000 });
  rk &&= (await fresh.open()).epoch === 1;
  const LC = HG.leanAccount({ rpc, chainId, address: eoa2, mnemonic: words, accountIndex: 3, journal, pollMs: 1000 });
  const rotC = await LC.rotate();
  rk &&= rotC.ok === true && rotC.epoch === 1 && (await LC.send({ to: to2, value: 1n })).ok === true;
  const lbSend = await refusesWith(() => LB.send({ to: to2, value: 1n }), RE_KEY_GONE);
  const lbRotate = await refusesWith(() => LB.rotate(), RE_ROTATION_NEEDS_WORDS);
  rk &&= lbSend.ok && lbRotate.ok;
  rk &&= BigInt(await rpc('eth_getBalance', [to2, 'latest'])) === 12354n;
  report('hegota (local geth): leanSPHINCS key rotation through the public mempool: the old key is refused, the new one sends, another journal finds it, a migrated address rotates too', rk,
    `rotation ${Number(rotA.receipt?.gasUsed ?? 0).toLocaleString()} gas (migrated ${Number(rotC.receipt?.gasUsed ?? 0).toLocaleString()}); old key: ${oldRefused.slice(0, 50)}`);

  // lost answers are reported, never repeated: a send whose answer is lost (the node got it, the reply did not come back)
  // is included once, and asking for the same transfer again reports it instead of signing a second one; a plain transfer
  // whose wait ran out is settled with its own bytes; a migration whose record lost its mark is found again by open()
  let lostOnce = true;
  const flaky = async (method, params) => {
    const out = await rpc(method, params);
    if (method === 'eth_sendRawTransaction' && lostOnce) { lostOnce = false; throw new Error('network down (test)'); } // no node verdict
    return out;
  };
  const to3 = getAddress(hx(randomBytes(20)));
  const LF = HG.leanAccount({ rpc: flaky, chainId, address: dep.address, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  const lostMsg = await refusesWith(() => LF.send({ to: to3, value: 5n }), /network down \(test\)/);
  let lr = lostMsg.ok;
  // while its receipt cannot be read (every receipt lookup fails), no fresh plan for that transfer escapes, even once the
  // account's nonce has moved past it
  const lostHash = (await journal.read()).lean['1337:2'].pending.slice(-1)[0]?.txHash;
  for (let t = 0; t < 30 && lostHash && !(await rpc('eth_getTransactionReceipt', [lostHash])); t++) await new Promise((ok) => setTimeout(ok, 500));
  const noReceipts = async (method, params) => {
    if (method === 'eth_getTransactionReceipt') throw new Error('receipt lookup down (test)'); // no node verdict
    return rpc(method, params);
  };
  const LR = HG.leanAccount({ rpc: noReceipts, chainId, address: dep.address, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  const heldCode = async (A) => { try { const p = await A.prepare({ to: to3, value: 5n }); return p.tx ? 'a fresh plan escaped' : 'other plan'; } catch (e) { return e.code || e.message; } };
  lr &&= (await heldCode(LR)) === 'outcome-unknown';
  // the same when that send was already filed as nonce-passed more than 2 minutes ago: time alone does not release it
  // while its receipt cannot be read
  await journal.update((j) => {
    const x = j.lean['1337:2'].pending.find((y) => y.txHash === lostHash);
    if (x) Object.assign(x, { status: 'nonce-passed', raw: null, passedAt: Date.now() - 130_000 });
  });
  lr &&= (await journal.read()).lean['1337:2'].pending.find((y) => y.txHash === lostHash)?.status === 'nonce-passed';
  lr &&= (await heldCode(LR)) === 'outcome-unknown';
  // a receipt delayed beyond every limit: a node that answers "no receipt" (it is behind), for an entry filed
  // nonce-passed and signed more than a day ago. Still held; only the person's consent (sendAgain) plans a new send,
  // and that consent is recorded, so the earlier send holds no more
  const hidden = async (method, params) => (method === 'eth_getTransactionReceipt' && params[0] === lostHash ? null : rpc(method, params));
  const LH = HG.leanAccount({ rpc: hidden, chainId, address: dep.address, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  const lostEntry = () => journal.read().then((j) => j.lean['1337:2'].pending.find((y) => y.txHash === lostHash));
  const created0 = (await lostEntry())?.createdAt;
  await journal.update((j) => {
    const x = j.lean['1337:2'].pending.find((y) => y.txHash === lostHash);
    if (x) Object.assign(x, { createdAt: new Date(Date.now() - 25 * 3600_000).toISOString(), passedAt: Date.now() - 25 * 3600_000 });
  });
  let held3 = null;
  try { await LH.prepare({ to: to3, value: 5n }); } catch (e) { held3 = e; }
  const heldMarked = !!(await lostEntry())?.heldAt;
  // consent names exactly the sends shown: none, or another hash, is not consent
  const notCovered = async (list) => { try { await LH.prepare({ to: to3, value: 5n, sendAgain: list }); return false; } catch (e) { return e.code === 'outcome-unknown'; } };
  const partial = await notCovered([]) && await notCovered(['0x' + '12'.repeat(32)]);
  const consented = await LH.prepare({ to: to3, value: 5n, sendAgain: held3?.txHashes });
  // a plan is not a send: nothing is recorded until the agreed send is included, so the same transfer still asks
  const stillHeld = !(await lostEntry())?.sendAgainAt && (await heldCode(LH)) === 'outcome-unknown';
  lr &&= held3?.code === 'outcome-unknown' && held3.txHashes?.includes(lostHash) && heldMarked && partial
    && !!consented.tx && consented.sendAgain?.join() === held3.txHashes.join() && stillHeld;
  // a receipt first seen more than a day after the send was signed (never held before): reported, not signed again
  await journal.update((j) => {
    const x = j.lean['1337:2'].pending.find((y) => y.txHash === lostHash);
    if (x) { delete x.passedAt; delete x.heldAt; }
  });
  let late = null;
  for (let t = 0; t < 20 && !(late && late.reported); t++) {
    late = await LF.prepare({ to: to3, value: 5n });
    if (!late.reported) await new Promise((ok) => setTimeout(ok, 1000));
  }
  lr &&= late?.reported === lostHash;
  // the history cap never evicts a send whose outcome is not reconciled: here unresolved (nonce-passed, its receipt
  // hidden by a node behind) and the oldest of 51 entries when the cap acts. The account's real history is put back after
  const sentAHash = sentA.receipt.transactionHash;
  const sentANonce = BigInt((await rpc('eth_getTransactionByHash', [sentAHash])).nonce).toString();
  let realHistory = null;
  let lostSaved = null;
  await journal.update((j) => {
    const L = j.lean['1337:2'];
    realHistory = L.history.filter((y) => y.txHash !== lostHash);
    const x = L.history.find((y) => y.txHash === lostHash);
    lostSaved = { ...x };
    Object.assign(x, { status: 'nonce-passed', passedAt: Date.now() }); // unresolved again, as before its receipt was seen
    L.history = [x, ...Array.from({ length: 49 }, (_, n) => ({ nonce: '0', txHash: `0x${n.toString(16).padStart(64, '0')}`, status: 'included', summary: 'cap test filler' }))];
    L.pending.push({ nonce: sentANonce, raw: '0x01', txHash: sentAHash, status: 'signed', summary: 'cap test', createdAt: new Date().toISOString() });
  });
  await LH.settle(); // files 'cap test' included and moves it to the history: the cap acts (lostHash's receipt stays hidden)
  const capped = (await journal.read()).lean['1337:2'].history;
  lr &&= capped.length === 50 && capped.find((y) => y.txHash === lostHash)?.status === 'nonce-passed';
  await journal.update((j) => { // back as it was: the rest of this check reads the same entry
    const L = j.lean['1337:2'];
    L.history = [...realHistory, { ...lostSaved, createdAt: created0 }];
  });
  let rep = null;
  for (let t = 0; t < 20 && !(rep && rep.reported); t++) { // until the node shows it included
    await new Promise((ok) => setTimeout(ok, 1000));
    rep = await LF.prepare({ to: to3, value: 5n });
    if (rep.resend) rep = null; // still in the pool: the same bytes would go again, not a new transfer
  }
  lr &&= !!rep?.reported;
  const repR = rep?.reported ? await LF.signAndSend(rep) : null;
  lr &&= repR?.already === true && repR.ok === true && BigInt(await rpc('eth_getBalance', [to3, 'latest'])) === 5n;
  const second = await LF.prepare({ to: to3, value: 5n }); // the outcome was reported: a new call is a new transfer
  lr &&= !second.reported && !second.resend && !!second.tx;
  const eoa3Key = new SigningKey(hx(randomBytes(32))); // a fresh funded key: eoa2's ECDSA is off since its migration
  const res3 = await fetch('/api/hegota/setup', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ eoa: computeAddress(eoa3Key.publicKey) }) });
  if (!res3.ok) throw new Error(`setup: ${(await res3.json()).error}`);
  const funder3 = new Wallet(eoa3Key.privateKey);
  let sent = null;
  const plainLostR = await refusesWith(() => HG.sendPlain({ rpc, chainId, wallet: funder3, to: to3, value: 7n, pollMs: 1000, tries: 0,
    onSigned: (x) => { sent = x; } }), RE_WAIT_RAN_OUT);
  const plainLost = plainLostR.ok;
  const settled = sent ? await HG.settlePlain({ rpc, chainId, sent, pollMs: 1000 }) : null;
  lr &&= plainLost && settled?.status === '0x1' && BigInt(await rpc('eth_getBalance', [to3, 'latest'])) === 12n;
  const settledAgain = sent ? await HG.settlePlain({ rpc, chainId, sent, pollMs: 1000 }) : null; // asking again pays nothing more
  lr &&= settledAgain?.already === true && BigInt(await rpc('eth_getBalance', [to3, 'latest'])) === 12n;
  // bytes the node refuses (all the balance as value: no room for gas) while their nonce is free: settlePlain says
  // 'refused', a replacement at that same nonce goes in, and then the refused bytes read as 'nonce-used'
  let big = null;
  const all3 = BigInt(await rpc('eth_getBalance', [funder3.address, 'latest']));
  const bigRefused = await HG.sendPlain({ rpc, chainId, wallet: funder3, to: to3, value: all3, pollMs: 1000, tries: 3,
    onSigned: (x) => { big = x; } }).then(() => '', (e) => e.code || 'other');
  const bigSettle = big ? await HG.settlePlain({ rpc, chainId, sent: big, pollMs: 200, tries: 3 }).then(() => '', (e) => e.code || 'other') : 'none';
  let atSent = null;
  const atNonce = big ? await HG.sendPlain({ rpc, chainId, wallet: funder3, to: to3, value: 3n, pollMs: 1000, nonce: big.nonce,
    onSigned: (x) => { atSent = x; } }) : null;
  const bigAfter = big ? await HG.settlePlain({ rpc, chainId, sent: big, pollMs: 200 }).then(() => '', (e) => e.code || 'other') : 'none';
  lr &&= bigRefused === 'refused' && bigSettle === 'refused' && atNonce?.status === '0x1' && bigAfter === 'nonce-used'
    && BigInt(await rpc('eth_getBalance', [to3, 'latest'])) === 15n;
  // a used nonce alone does not say which transfer took it: settlePlainAll calls the refused bytes dead only next to the
  // transfer of that nonce that has a receipt; alone they are 'unknown'. So is a transfer that was included while a node
  // behind answers "no receipt" past every extra read (a receipt delayed beyond both limits)
  const codes = async (sents, r = rpc) => (await HG.settlePlainAll({ rpc: r, chainId, sents, pollMs: 200 })).map((o) => (o.receipt ? 'included' : o.code)).join();
  const alone = big ? await codes([big]) : 'none';
  const withEvidence = big && atSent ? await codes([big, atSent]) : 'none';
  const hideSent = async (method, params) => (method === 'eth_getTransactionReceipt' && params[0] === sent?.hash ? null : rpc(method, params));
  const delayed = sent ? await codes([sent], hideSent) : 'none';
  lr &&= alone === 'unknown' && withEvidence === 'nonce-used,included' && delayed === 'unknown'
    && BigInt(await rpc('eth_getBalance', [to3, 'latest'])) === 15n;
  await journal.update((j) => { delete j.lean['1337:3'].migrated; });
  const reopened = await HG.leanAccount({ rpc, chainId, address: eoa2, mnemonic: words, accountIndex: 3, journal, wallet: env2.wallet, pollMs: 1000 }).open();
  lr &&= reopened.migrated === true && (await journal.read()).lean['1337:3'].migrated === true;
  report('hegota (local geth): a lost answer is reported, not repeated (leanSPHINCS send and plain transfer), and open() marks a migration again', lr,
    `one transfer each to ${to3.slice(0, 10)}…; migration ${reopened.migrated ? 'marked' : 'not marked'}`);

  // a send past its deadline is filed expired only when a second read, the account's nonce at the head's own block,
  // agrees that its nonce is unused. Seen through a node behind (an old nonce, no receipt) with the head from one ahead,
  // an included send is filed nonce-passed; when that pinned read gets no answer nothing is decided; bytes whose nonce
  // really is unused expire. The same for the LMS account's entries.
  const exDone = await rpc('eth_getTransactionByHash', [sentR.receipt.transactionHash]); // included, nonce used
  const exNonce = BigInt(exDone.nonce);
  const freeNonce = BigInt(await rpc('eth_getTransactionCount', [dep.address, 'latest']));
  const fakeHash = (n) => ethersKeccak(toUtf8Bytes(`qrac expiry test ${n} ${words.slice(0, 12)}`));
  const exA = { nonce: exNonce.toString(), raw: '0x01', txHash: exDone.hash, status: 'signed', deadline: '1', createdAt: new Date().toISOString(), summary: 'expiry test A' };
  const exB = { ...exA, txHash: fakeHash('B'), summary: 'expiry test B' };
  const exC = { ...exA, nonce: freeNonce.toString(), txHash: fakeHash('C'), summary: 'expiry test C' };
  await journal.update((j) => { j.lean['1337:2'].pending.push(exB); });
  const quantity = (n) => '0x' + BigInt(n).toString(16);
  const behind = (hidden, pinnedDown = false) => async (method, params) => {
    if (method === 'eth_getTransactionReceipt' && hidden.includes(params[0])) return null; // a node behind: no receipt yet
    if (method === 'eth_getTransactionCount' && params[1] === 'latest') return quantity(exNonce); // behind: nonce not used yet
    if (method === 'eth_getTransactionCount' && pinnedDown) throw new Error('pinned read down (test)'); // no node verdict
    return rpc(method, params);
  };
  const lean = (r) => HG.leanAccount({ rpc: r, chainId, address: dep.address, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  const unreadB = await lean(behind([exB.txHash], true)).settle(); // B first: its pinned read fails
  // by summary: entry A shares its hash with the real send's own entry
  const findX = async (summary) => { const x = (await journal.read()).lean['1337:2']; return [...x.pending, ...(x.history || [])].find((y) => y.summary === summary); };
  let ex = (await findX(exB.summary))?.status === 'signed' && unreadB.has(exB.txHash);
  await journal.update((j) => {
    j.lean['1337:2'].pending = j.lean['1337:2'].pending.filter((y) => y.txHash !== exB.txHash);
    j.lean['1337:2'].pending.push(exA);
  });
  await lean(behind([exA.txHash])).settle();
  const stA2 = (await findX(exA.summary))?.status;
  ex &&= stA2 === 'nonce-passed';
  await journal.update((j) => { j.lean['1337:2'].pending.push(exC); });
  await lean(rpc).settle();
  const stC = (await findX(exC.summary))?.status;
  ex &&= stC === 'expired';
  // the LMS account (nonce 1, nothing included): a pinned read showing its nonce used files nonce-passed, a pinned read
  // with no answer decides nothing, and with the real node its unused nonce expires
  const pNonce = BigInt(await rpc('eth_getTransactionCount', [env.account, 'latest']));
  const lmsE = (n) => ({ ...e0, id: `expiry-test-${n}`, txHash: fakeHash(`L${n}`), raw: e0.raw || '0x01', status: 'signed', deadline: '1', nonce: pNonce.toString() });
  await journal.update((j) => { j.log.push(lmsE(1)); });
  const lmsAt = (pinned) => async (method, params) => {
    if (method === 'eth_getTransactionCount' && params[1] !== 'latest') { if (pinned === 'down') throw new Error('pinned read down (test)'); return quantity(pNonce + 1n); }
    return rpc(method, params);
  };
  const lmsAcct = (r) => HG.proofAccount({ rpc: r, chainId, address: env.account, mnemonic: words, journal, buildTree });
  const lmsSt = async (n) => (await journal.read()).log.find((y) => y.id === `expiry-test-${n}`)?.status;
  await lmsAcct(lmsAt('down')).settle();
  ex &&= (await lmsSt(1)) === 'signed';
  await lmsAcct(lmsAt('used')).settle();
  ex &&= (await lmsSt(1)) === 'nonce-passed';
  await journal.update((j) => { j.log.push(lmsE(2)); });
  await lmsAcct(rpc).settle();
  ex &&= (await lmsSt(2)) === 'expired';
  await journal.update((j) => { // the test entries leave the journal
    j.lean['1337:2'].pending = j.lean['1337:2'].pending.filter((y) => !String(y.summary).startsWith('expiry test'));
    j.lean['1337:2'].history = (j.lean['1337:2'].history || []).filter((y) => !String(y.summary).startsWith('expiry test'));
    j.log = j.log.filter((y) => !String(y.id).startsWith('expiry-test-'));
  });
  report('hegota (local geth): a send past its deadline is filed expired only when the nonce read at the head\'s own block agrees (leanSPHINCS and LMS)', ex,
    `included send seen through a node behind: ${stA2}; unused nonce: ${stC}`);
}

// ---- hegota-devnet-1 against a real client on this machine (tools/hegota1_node.py, a local reth; sdk_test_server.py
// --hegota1 URL): the flows of hegota.js with the frame-claim profile and the V2 contracts ----
async function hegota1LiveChecks() {
  const rpc = RPC.httpRpc(`${location.origin}/rpc/hegota1`);
  let live = false;
  try { live = BigInt(await rpc('eth_chainId')) === 1338n; } catch { live = false; } // no relay without --hegota1
  if (!live) {
    report('hegota-devnet-1 on a local node', null, 'start tools/hegota1_node.py and tools/sdk_test_server.py --hegota1 http://127.0.0.1:8548 to run these');
    return;
  }
  const chainId = 1338;
  const profile = H1.FRAME_CLAIM_PROFILE; // the witness hash of EIPs master: reth names these transactions by keccak256(raw)
  const words = bip39.generateMnemonic();
  const buildTree = async (I, seed) => (await treeInWorker(keys.LMS_TYPE, keys.OTS_TYPE, I, seed)).T;
  const lmsKeyOf = async (account) => {
    const { I, seed } = await keys.treeSecrets(words, { chainId, account, epoch: 0 });
    return hx(lms.publicKey(keys.LMS_TYPE, keys.OTS_TYPE, I, await buildTree(I, seed)));
  };
  const setup = async (body) => {
    const res = await fetch('/api/hegota1/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const env = await res.json();
    if (!res.ok) throw new Error(`setup: ${env.error}`);
    return env;
  };
  const journal = J.createJournal({ lockName: 'qrac-sdk-hegota1' });
  const to = getAddress(hx(randomBytes(20)));

  // LMS accounts with each claim size: found and checked; a send is refused before a key is used (over MAX_VERIFY_GAS);
  // with overLimit the key is spent and the node includes it or refuses it, and the outcome is recorded
  const lms0 = { ...await setup({ publicKey: await lmsKeyOf(0), eoa: getAddress(hx(randomBytes(20))), claimBytes: 40 }), m: 40, n: 0 };
  const lms1 = { ...await setup({ publicKey: await lmsKeyOf(1), eoa: getAddress(hx(randomBytes(20))), claimBytes: 32 }), m: 32, n: 1 };
  let ok = true;
  const lmsOut = [];
  for (const e of [lms0, lms1]) {
    const A = HG.proofAccount({ profile, rpc, chainId, address: e.account, mnemonic: words, accountIndex: e.n, journal, buildTree });
    ok &&= !!(await A.open()).locked;
    await A.adopt();
    const st = await A.state();
    ok &&= st.claimBytes === e.m && st.relativeNonce === 1 && st.window.join() === '4,5,6,7' && st.scheme === 1;
    let why = '';
    try { await A.prepare({ to, value: 1n }); } catch (x) { why = x.message; }
    ok &&= /MAX_VERIFY_GAS/.test(why) && !(await journal.read()).log.some((x) => x.accountId === `1338:${e.n}`);
    const B = HG.proofAccount({ profile, rpc, chainId, address: e.account, mnemonic: words, accountIndex: e.n, journal, buildTree, overLimit: true, pollMs: 1000 });
    let r = null;
    let msg = '';
    try { r = await B.send({ to, value: 1n }); } catch (x) { msg = x.message; }
    const x0 = (await journal.read()).log.find((x) => x.accountId === `1338:${e.n}`);
    lmsOut.push(`${e.m} bytes: ${r ? `included, frames ${r.statuses?.join('')}` : `${x0?.status}: ${(x0?.note || msg).slice(0, 60)}`}`);
    e.result = r;
    e.entry = x0;
    ok &&= x0?.leaf === 4 && (r ? r.ok === true : x0.status === 'refused');
  }
  report('hegota-devnet-1 (local reth): LMS accounts with 40- and 32-byte claims found and checked; a send is refused before a key is used, and with overLimit the outcome is recorded',
    ok, lmsOut.join('; '));

  // leanSPHINCS:160-v1 end to end: an account (claims of 40 for a later LMS switch) deployed by a funding key, a send to a
  // new address through the public mempool (state gas), an EOA migration with 32-byte claims and ECDSA off, a send from it
  const lk2 = await HG.leanKeyFromMnemonic(words, chainId, 2, 0, profile);
  const lk3 = await HG.leanKeyFromMnemonic(words, chainId, 3, 0, profile);
  const eoa2Key = new SigningKey(hx(randomBytes(32)));
  const eoa2 = computeAddress(eoa2Key.publicKey);
  const env2 = await setup({ eoa: eoa2 });
  const funder = new Wallet(eoa2Key.privateKey);
  const g1 = await refusesWith(() => HG.deployLeanAccount({ profile, rpc, chainId, wallet: funder, verifier: env2.verifier, frameOps: env2.frameOps,
    leanKey: lk3, mnemonic: words, accountIndex: 2, pollMs: 1000 }), RE_NOT_THE_WORDS);
  const g0 = await refusesWith(() => HG.deployLeanAccount({ rpc, chainId, wallet: funder, verifier: env2.verifier, frameOps: env2.frameOps,
    mnemonic: words, accountIndex: 2, pollMs: 1000 }), /^the opcode helper is not the one this SDK knows/); // devnet-0's profile: V1 code hashes
  const dep = await HG.deployLeanAccount({ profile, rpc, chainId, wallet: funder, verifier: env2.verifier, frameOps: env2.frameOps,
    mnemonic: words, accountIndex: 2, pollMs: 1000, claimBytes: 40 });
  await HG.sendPlain({ rpc, chainId, wallet: funder, to: dep.address, value: 10n ** 17n, pollMs: 1000 });
  const LA = HG.leanAccount({ profile, rpc, chainId, address: dep.address, leanKey: lk2, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  await LA.open();
  const to2 = getAddress(hx(randomBytes(20)));
  const sentA = await LA.send({ to: to2, value: 12345n });
  const eA = (({ pending, history }) => [...pending, ...(history || [])])((await journal.read()).lean['1338:2']).find((x) => x.txHash === sentA.hash);
  const parts = { guards: g1.ok && g0.ok, deploy: dep.publicKey === hx(lk2.publicKey) && dep.claimBytes === 40,
    send: sentA.ok === true && BigInt(await rpc('eth_getBalance', [to2, 'latest'])) === 12345n };
  // the node names it by keccak256 of its raw bytes, not the profile's witness hash: kept and read as well
  const nodeHash = sentA.receipt.transactionHash.toLowerCase();
  parts.nodeHash = nodeHash !== sentA.hash && !!eA?.altHashes?.includes(nodeHash);
  const migL = await HG.migrateEoaLean({ profile, rpc, chainId, eoa: eoa2, signDigest: eoa2Key, wallet: env2.wallet, leanKey: lk3, mnemonic: words,
    accountIndex: 3, journal, pollMs: 1000, claimBytes: 32 });
  parts.migration = migL.ok === true && migL.ecdsaOff && migL.scheme === 2 && migL.keyMatches && migL.claimBytes === 32
    && (await rpc('eth_getCode', [eoa2, 'latest'])).toLowerCase() === ('0xef0101' + env2.wallet.slice(2)).toLowerCase();
  const LB = HG.leanAccount({ profile, rpc, chainId, address: eoa2, leanKey: lk3, accountIndex: 3, journal, pollMs: 1000 });
  await LB.open();
  const sentB = await LB.send({ to: to2, value: 1n });
  parts.sendB = sentB.ok === true && BigInt(await rpc('eth_getBalance', [to2, 'latest'])) === 12346n;
  const head = await rpc('eth_getBlockByNumber', ['latest', false]);
  const legacy = await new Wallet(eoa2Key.privateKey).signTransaction({ type: 2, chainId, nonce: Number(BigInt(await rpc('eth_getTransactionCount', [eoa2, 'latest']))),
    to: to2, value: 1n, gasLimit: 21000n, maxFeePerGas: 2n * BigInt(head.baseFeePerGas) + 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n });
  const ecdsa = await nodeRefuses(() => rpc('eth_sendRawTransaction', [legacy]), RE_ECDSA_OFF_RETH);
  parts.ecdsaOff = ecdsa.ok;
  const failedParts = Object.entries(parts).filter(([, v]) => !v).map(([k]) => k);
  report('hegota-devnet-1 (local reth): leanSPHINCS:160-v1 end to end: an account deployed by a funding key, a send to a new address, an EOA migration with ECDSA off, a send from it; the node\'s hash is followed',
    !failedParts.length, `${failedParts.length ? `failed: ${failedParts.join(', ')}; ` : ''}deploy ${Number(dep.gasUsed).toLocaleString()} gas, send ${Number(sentA.receipt.gasUsed ?? 0).toLocaleString()}, migration ${Number(migL.receipt?.gasUsed ?? 0).toLocaleString()}; old key: ${ecdsa.msg.slice(0, 40)}`);

  // key rotation: account 2 moves to key 1 of the words; key 0 is then refused, key 1 sends, and a journal that never saw
  // the rotation finds key 1 by itself
  const rotA = await LA.rotate();
  const k21 = await HG.leanKeyFromMnemonic(words, chainId, 2, 1, profile);
  const stA = await LA.state();
  let rk = rotA.ok === true && rotA.epoch === 1 && rotA.publicKey === hx(k21.publicKey) && stA.epoch === 1 && stA.keyKnown === true
    && stA.signaturesLeft === profile.lean.limit - HG.LEAN_ROTATION_RESERVE - 1
    && (await rpc('eth_call', [{ to: dep.address, data: H1.ACCOUNT_V2.encodeFunctionData('leanPublicKey') }, 'latest'])).includes(hx(k21.publicKey).slice(2));
  const nA = BigInt(await rpc('eth_getTransactionCount', [dep.address, 'latest']));
  const headA = await rpc('eth_getBlockByNumber', ['latest', false]);
  const old0 = H1.leanSendTx({ chainId, account: dep.address, nonce: nA, publicKey: lk2.publicKey, maxPriorityFeePerGas: HG.PRIORITY_FEE,
    actions: [FC.frame(FC.MODE.SENDER, 0, to2, P.SEND_GAS, P.NEW_ACCOUNT_STATE_GAS, 1n, '0x')] });
  const oldTx = H1.signLeanClaim({ ...old0, maxFee: FC.maxGas(old0) * (2n * BigInt(headA.baseFeePerGas) + HG.PRIORITY_FEE) }, lk2, 0);
  const oldKey = await nodeRefuses(() => rpc('eth_sendRawTransaction', [FC.raw(oldTx)]), RE_OLD_KEY_RETH);
  rk &&= oldKey.ok;
  const sentR = await LA.send({ to: to2, value: 2n });
  const fresh = HG.leanAccount({ profile, rpc, chainId, address: dep.address, mnemonic: words, accountIndex: 2,
    journal: J.createJournal({ lockName: 'qrac-sdk-hegota1-fresh' }), pollMs: 1000 });
  rk &&= sentR.ok === true && (await fresh.open()).epoch === 1;
  report('hegota-devnet-1 (local reth): leanSPHINCS:160-v1 key rotation: the old key is refused, the new one sends, another journal finds it', rk,
    `rotation ${Number(rotA.receipt?.gasUsed ?? 0).toLocaleString()} gas; old key: ${oldKey.msg.slice(0, 60)}`);

  // a lost answer: the node got the send, the reply did not come back. The profile recorded its other hashes when it
  // signed, so the receipt the node files under keccak256(raw) is found, and the same transfer is reported, not signed again
  let lostOnce = true;
  const flaky = async (method, params) => {
    const out = await rpc(method, params);
    if (method === 'eth_sendRawTransaction' && lostOnce) { lostOnce = false; throw new Error('network down (test)'); } // no node verdict
    return out;
  };
  const to3 = getAddress(hx(randomBytes(20)));
  const LF = HG.leanAccount({ profile, rpc: flaky, chainId, address: dep.address, mnemonic: words, accountIndex: 2, journal, pollMs: 1000 });
  const lostMsg = await refusesWith(() => LF.send({ to: to3, value: 5n }), /network down \(test\)/);
  const lostHash = (await journal.read()).lean['1338:2'].pending.slice(-1)[0]?.txHash;
  let rep = null;
  for (let t = 0; t < 20 && !(rep && rep.reported); t++) {
    await sleepMs(1000);
    rep = await LF.prepare({ to: to3, value: 5n });
    if (rep.resend) rep = null; // still in the pool
  }
  const repR = rep?.reported ? await LF.signAndSend(rep) : null;
  const lr = lostMsg.ok && rep?.reported === lostHash && repR?.already === true && repR.ok === true
    && BigInt(await rpc('eth_getBalance', [to3, 'latest'])) === 5n;
  report('hegota-devnet-1 (local reth): a lost answer is found under the node\'s hash and reported, not signed again', lr,
    `reported ${String(rep?.reported).slice(0, 12)}…, found as ${String(repR?.receipt?.transactionHash).slice(0, 12)}…`);
}

(async () => {
  for (const group of [cryptoChecks, codecChecks, journalChecks, seedAndNetworkChecks, leanSphincsChecks, hegotaChecks, relayChecks, providerChecks, daisugiChecks, hegotaLiveChecks, hegota1LiveChecks]) {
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
