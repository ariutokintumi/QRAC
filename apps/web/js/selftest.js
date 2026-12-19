import { sha256 } from './sha256.js';
import * as lms from './lms.js';
import { loadWordlist, entropyToMnemonic, mnemonicToEntropy, mnemonicToSeed } from './bip39.js';
import { deriveTree } from './derive.js';
import { executePayload, rotatePayload, authorizationMessage } from './encoding.js';
import { hexlify, getBytes } from './eth.js';
import { mergeJournal, validateJournal, IMPORT_LOCK } from './journal.js';

const rows = document.getElementById('rows');
const summary = document.getElementById('summary');
let passed = 0, failed = 0;

function report(name, ok, detail = '') {
  ok ? passed++ : failed++;
  const tr = document.createElement('tr');
  tr.className = ok ? 'ok' : 'bad';
  tr.innerHTML = `<td>${name}</td><td>${ok ? 'PASS' : 'FAIL'}</td><td class="mono"></td>`;
  tr.lastChild.textContent = detail;
  rows.appendChild(tr);
}
const hx = (b) => hexlify(b);
const by = (h) => getBytes(h);

/** Load a User mode fixture in a hidden frame and wait for its result (at most 60 seconds: a background tab is slow). */
function userModeFixture(src = 'test/user-mode.html') {
  return new Promise((resolve) => {
    const f = document.createElement('iframe');
    f.hidden = true;
    f.title = 'User mode fixture';
    const done = (r) => { clearInterval(t); f.remove(); resolve(r); };
    const end = Date.now() + 60_000;
    const t = setInterval(() => {
      let r = null;
      try { r = f.contentWindow?.UA_RESULT; } catch { r = { ok: false, detail: 'the fixture cannot be read' }; }
      if (r) done(r);
      else if (Date.now() > end) done({ ok: false, detail: 'the fixture gave no result in 60 s' });
    }, 100);
    f.src = src;
    document.body.appendChild(f);
  });
}
const eq = (a, b) => hx(a) === (typeof b === 'string' ? b.toLowerCase() : hx(b));

function treeInWorker(lmsType, otsType, I, seed) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./lms-worker.js', import.meta.url), { type: 'module' });
    w.onmessage = (ev) => {
      if (ev.data.progress !== undefined) return;
      w.terminate();
      ev.data.error ? reject(new Error(ev.data.error)) : resolve(ev.data);
    };
    w.postMessage({ id: 1, lmsType, otsType, I, seed });
  });
}

async function run() {
  const fx = await (await fetch('test/fixtures.json')).json();

  // SHA-256
  let shaOk = true;
  for (const c of fx.sha256) shaOk &&= eq(sha256(by(c.data)), c.digest);
  for (const c of fx.sha256) {
    const web = new Uint8Array(await crypto.subtle.digest('SHA-256', by(c.data)));
    shaOk &&= eq(sha256(by(c.data)), web);
  }
  report('SHA-256 vs Python and WebCrypto', shaOk, `${fx.sha256.length} lengths around block boundaries`);

  // BIP-39
  const words = await loadWordlist();
  let b39 = true;
  for (const v of fx.bip39) {
    b39 &&= entropyToMnemonic(by('0x' + v.entropy), words) === v.mnemonic;
    b39 &&= eq(mnemonicToEntropy(v.mnemonic, words), '0x' + v.entropy);
    b39 &&= eq(await mnemonicToSeed(v.mnemonic, v.passphrase), '0x' + v.seed);
  }
  report('BIP-39 official vectors (24 words)', b39, `${fx.bip39.length} vectors: entropy, words, seed`);
  let badChecksum = false;
  try { mnemonicToEntropy(fx.bip39[0].mnemonic.replace(/\S+$/, 'zoo'), words); } catch { badChecksum = true; }
  report('BIP-39 rejects a wrong word / checksum', badChecksum);

  // Derivation
  const d = fx.derivation;
  const seed64 = await mnemonicToSeed(d.mnemonic);
  let dOk = eq(seed64, d.bip39Seed);
  for (const t of d.trees) {
    const r = await deriveTree(seed64, BigInt(t.chainId), t.accountIndex, t.epoch);
    dOk &&= eq(r.seed, t.seed) && eq(r.I, t.I);
  }
  report('QRAC key derivation vs Python', dOk, `${d.trees.length} (chain, account, epoch) trees`);

  // LMS small tree: full byte-for-byte
  const s = fx.lms_small;
  const Ts = lms.buildTree(s.lmsType, s.otsType, by(s.I), by(s.seed));
  const pkS = lms.publicKey(s.lmsType, s.otsType, by(s.I), Ts);
  let sOk = eq(pkS, s.publicKey);
  for (const sg of s.signatures) {
    const sig = lms.sign({ lmsType: s.lmsType, otsType: s.otsType, I: by(s.I), seed: by(s.seed), T: Ts }, sg.leaf,
      by(sg.message));
    sOk &&= eq(sig, sg.signature) && lms.verify(pkS, by(sg.message), sig);
  }
  report('LMS H5/W4: public key and signatures identical to Python', sOk, `${s.signatures.length} signatures`);
  const bad = by(s.signatures[1].signature); bad[100] ^= 1;
  report('LMS verify rejects a modified signature', !lms.verify(pkS, by(s.signatures[1].message), bad));

  // LMS H10 in a worker (production parameter set) + timing
  const b = fx.lms_h10;
  const r10 = await treeInWorker(b.lmsType, b.otsType, by(b.I), by(b.seed));
  const pk10 = lms.publicKey(b.lmsType, b.otsType, by(b.I), r10.T);
  const t0 = performance.now();
  const sig10 = lms.sign({ lmsType: 6, otsType: 3, I: by(b.I), seed: by(b.seed), T: r10.T }, b.signature.leaf,
    by(b.signature.message));
  const signMs = performance.now() - t0;
  report('LMS H10/W4 (1,024 keys) built in a Web Worker matches Python',
    eq(pk10, b.publicKey) && eq(sig10, b.signature.signature),
    `key tree ${(r10.ms / 1000).toFixed(2)} s, one signature ${signMs.toFixed(1)} ms`);

  // RFC 8554 Test Case 2 top tree
  const rfc = fx.rfc8554_tc2_top;
  const rr = await treeInWorker(6, 3, by(rfc.I), by(rfc.seed));
  const rpk = lms.publicKey(6, 3, by(rfc.I), rr.T);
  const rsig = lms.sign({ lmsType: 6, otsType: 3, I: by(rfc.I), seed: by(rfc.seed), T: rr.T }, 3, by(rfc.message));
  report('RFC 8554 Test Case 2: key tree and signature reproduced byte for byte',
    eq(rpk, rfc.publicKey) && eq(rsig, rfc.signature) && lms.verify(rpk, by(rfc.message), rsig));

  // Authorization encoding
  const a = fx.authorization;
  const payload = executePayload(a.calls);
  const msg = authorizationMessage(BigInt(a.chainId), a.account, a.header, a.leaf, payload);
  report('Authorization payload and message identical to Python', payload === a.payload && msg === a.message,
    `${getBytes(msg).length} bytes`);
  report('Rotation payload identical to Python', rotatePayload(fx.lms_small.publicKey, 3) === a.rotatePayload);

  // EIP-8141 frame transaction codec
  const ftx = await import('../legacy/js/frametx.js');
  const w = fx.frametx.tx;
  const jsTx = {
    chainId: BigInt(w.chainId), sender: w.sender, nonceKeys: w.nonceKeys.map(BigInt), nonceSeq: BigInt(w.nonceSeq),
    frames: w.frames.map((f) => ({ mode: f.mode, flags: f.flags, target: f.target, execution: BigInt(f.limits.execution),
      state: BigInt(f.limits.state), value: BigInt(f.value), data: f.data })),
    signatures: w.signatures, maxPriorityFeePerGas: BigInt(w.fees.maxPriorityFeePerGas),
    maxFeePerGas: BigInt(w.fees.maxFeePerGas), maxFeePerBlobGas: BigInt(w.fees.maxFeePerBlobGas),
  };
  const nk = fx.frametx.nonceKey;
  report('Legacy frame transaction (EIP-8141, Nov 2026 devnet) raw bytes, signature hash, tx hash and JSON identical to Python',
    ftx.raw(jsTx) === fx.frametx.raw && ftx.sigHash(jsTx) === fx.frametx.sigHash && ftx.txHash(jsTx) === fx.frametx.txHash
      && JSON.stringify(ftx.wire(jsTx)) === JSON.stringify(w)
      && ftx.frameNonceKey(nk.epoch, nk.leaf).toString() === nk.key,
    `${getBytes(fx.frametx.raw).length} bytes`);

  // Daisugi devnet codec (profile frame-sig-8250: EIP-8141 + EIP-8250)
  const dz = await (await fetch('test/daisugi-vectors.json')).json();
  const F = await import('./frametx-sig.js');
  const toTx = (t) => ({
    chainId: BigInt(t.chainId), sender: t.sender, nonceKeys: t.nonceKeys == null ? null : t.nonceKeys.map(BigInt),
    nonce: BigInt(t.nonce), frames: t.frames.map((f) => F.frame(f.mode, f.flags, f.target, f.execution, f.state, f.value, f.data)),
    signatures: t.signatures, maxFee: BigInt(t.maxFee), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas),
  });
  let cOk = true;
  let bOk = true;
  for (const c of dz.cases) {
    const tx = toTx(c.tx);
    const signed = F.withSignature(tx, 0, c.signedSignature);
    cOk &&= F.raw(tx) === c.raw && F.sigHash(tx) === c.sigHash && F.frameMessage(F.sigHash(tx)) === c.frameMessage
      && F.raw(signed) === c.signedRaw && F.txHash(signed) === c.signedTxHash && F.sigHash(signed) === c.signedSigHash;
    // The builders produce the same transaction as Python from the same inputs.
    const bd = c.builder;
    const actions = tx.frames.filter((f) => f.mode === F.MODE.SENDER);
    const built = bd.fn === 'qracTx'
      ? F.qracTx({ chainId: dz.chainId, account: c.tx.sender, epoch: bd.epoch, leaf: bd.leaf, actions,
        signatureLength: bd.signatureLength, maxFee: bd.maxFee, maxPriorityFeePerGas: bd.maxPriorityFeePerGas,
        deadline: bd.deadline, ...(bd.verifyGas ? { verifyGas: BigInt(bd.verifyGas), verifyStateGas: BigInt(bd.verifyStateGas) } : {}) })
      : F.selfDeployTx({ chainId: dz.chainId, account: c.tx.sender, factory: bd.factory, publicKey: bd.publicKey, leaf: bd.leaf,
        actions, signatureLength: bd.signatureLength, maxFee: bd.maxFee, maxPriorityFeePerGas: bd.maxPriorityFeePerGas,
        deadline: bd.deadline });
    bOk &&= F.raw(built) === c.raw;
  }
  report('Daisugi frame transaction codec identical to Python (raw, signature hash, tx hash, signed message)', cOk,
    `${dz.cases.length} transactions, with and without a deploy frame`);
  report('Daisugi transaction builders (send, self-deploy) identical to Python', bOk);
  let lOk = true;
  for (const t of dz.live) lOk &&= F.txHash(F.fromRpc(t.rpc)) === t.hash;
  report('Daisugi live transactions rebuilt byte for byte', lOk, `${dz.live.length} transactions from the chain`);
  const an = dz.anchor;
  const anTx = F.anchorTx(dz.chainId, an.account, an.leaf, an.signatureLength);
  report('Daisugi restoring transaction (frozen format ANCHOR_V1) identical to Python', F.raw(anTx) === an.raw && F.sigHash(anTx) === an.sigHash);
  const p = dz.predict;
  report('Daisugi account address (CREATE2 clone) and EIP-8250 nonce keys identical to Python',
    F.predictAddress(p.factory, p.implementation, p.publicKey) === p.address
      && dz.nonceKeys.every((k) => F.frameNonceKey(k.epoch, k.leaf).toString() === k.key)
      && F.nonceSlot(dz.nonceSlot.sender, BigInt(dz.nonceSlot.key)) === dz.nonceSlot.slot
      && F.FRAME_DOMAIN === dz.frameDomain && F.VALIDATE_SELECTOR === dz.validateSelector);

  // hegota-devnet-0 codec (EIP-8141 with PROOF frames, spec at EIPs commit 4ac9c0fd; no EIP-8250)
  const hg = await (await fetch('test/hegota-vectors.json')).json();
  const P = await import('./frametx-proof.js');
  const toPTx = (t) => ({
    chainId: BigInt(t.chainId), sender: t.sender, nonce: BigInt(t.nonce), blobVersionedHashes: [],
    frames: t.frames.map((f) => P.frame(f.mode, f.flags, f.target, f.execution, f.state, f.value, f.data)),
    maxFee: BigInt(t.maxFee), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas),
  });
  const sameTx = (tx, e) => P.raw(tx) === e.raw && P.sigHash(tx) === e.sigHash && P.txHash(tx) === e.txHash
    && P.intrinsicGas(tx).toString() === e.intrinsicGas && P.floorGas(tx).toString() === e.floorGas
    && P.maxGas(tx).toString() === e.maxGas && P.fitsPublicMempool(tx) === e.fitsPublicMempool;
  const hq = hg.qrac;
  report('hegota-devnet-0 PROOF-frame codec identical to Python (raw, signature hash, tx hash, gas)',
    sameTx(toPTx(hg.generic.tx), hg.generic) && P.raw(P.fromRaw(hg.generic.raw)) === hg.generic.raw
      && sameTx(toPTx(hq.unsigned.tx), hq.unsigned)
      && P.txHash(P.withProof(toPTx(hq.unsigned.tx), 0, hq.proof)) === hq.signedTxHash
      && P.raw(P.withProof(toPTx(hq.unsigned.tx), 0, hq.proof)) === hq.signedRaw,
    `${hg.generic.tx.frames.length} and ${hq.unsigned.tx.frames.length} frames, ${getBytes(hq.signedRaw).length} bytes signed`);
  const hqActions = [P.frame(P.MODE.SENDER, 0, hq.to, P.SEND_GAS, 0n, 10n ** 15n)];
  const fitted = P.fitClaimGas((limit) => {
    const tx = P.qracProofTx({ chainId: hq.unsigned.tx.chainId, account: hq.account, nonce: hq.nonce, q: hq.q,
      publicKey: hq.publicKey, verifier: hq.verifier, actions: hqActions, claimGasLimit: limit,
      maxPriorityFeePerGas: 10n ** 9n, deadline: hq.deadline });
    return { ...tx, maxFee: P.maxGas(tx) * BigInt(hq.feeMultiplier) };
  }, { I: hq.I, seed: hq.seed }, hq.q);
  report('hegota-devnet-0 QRAC transaction and PROOF frame gas identical to Python',
    P.raw(fitted.tx) === hq.unsigned.raw && fitted.steps === hq.steps
      && hg.claimKeys.every((k) => P.claimKey(hq.publicKey, k.q) === k.key)
      && P.CLAIM_DOMAIN === hg.claimDomain && P.VALIDATE_SELECTOR === hg.validateSelector,
    `${hq.steps} hash-chain steps, PROOF frame limit ${hq.claimGasLimit} gas`);

  // Journal import rules (in memory: this browser's own journal is not touched)
  const pkA = '0x0000000600000003' + 'aa'.repeat(16) + 'bb'.repeat(32);
  const pkB = '0x0000000600000003' + 'cc'.repeat(16) + 'dd'.repeat(32);
  const acct = (n, pk, nextLeaf, extra = {}) => ({ id: `11155111:${n}`, chainId: '11155111', accountIndex: n, address: null,
    currentEpoch: 0, trees: { 0: { I: '0x' + pk.slice(18, 50), publicKey: pk, nextLeaf } }, locked: null, ...extra });
  const entry = (n, leaf, status = 'confirmed') => ({ id: `11155111:${n}:0:${leaf}`, accountId: `11155111:${n}`, epoch: 0, leaf,
    kind: 1, status, nonce: String(leaf), createdAt: '2026-12-10T00:00:00Z' });
  const mine = () => ({ version: 1, accounts: { '11155111:0': acct(0, pkA, 2, { address: '0x' + '11'.repeat(20) }) },
    log: [entry(0, 0), entry(0, 1)] });
  const refuses = (data) => { try { validateJournal(data); return false; } catch { return true; } };
  const vOk = refuses({ version: 1, accounts: { x: acct(0, pkA, 0) }, log: [] })
    && refuses({ ...mine(), log: [{ ...entry(0, 2), nonce: '<b>2</b>' }] })
    && refuses({ ...mine(), log: [entry(0, 2), entry(0, 2)] })
    && refuses({ ...mine(), log: [{ ...entry(0, 2), id: 'x1' }] })
    && refuses({ ...mine(), accounts: { '11155111:4294967298': acct(4294967298, pkA, 0) } })
    && refuses({ ...mine(), log: [{ ...entry(0, 2), txHash: 'javascript:alert(1)' }] })
    && refuses({ ...mine(), log: [entry(5, 0)] }) // an entry whose account the file does not list
    && !refuses({ ...mine(), log: [{ ...entry(0, 2), status: 'not mined', nonce: 'n/a' }] }) // legacy page wording
    && !refuses(mine());
  report('Journal import refuses malformed files (ids, numbers, hashes, HTML)', vOk);
  let jOk = true;
  const own = mine();
  jOk &&= mergeJournal(own, mine()).length === 0 && !own.accounts['11155111:0'].locked; // its own backup: nothing new
  const stale = mine();
  stale.accounts['11155111:0'].locked = 'activity this browser does not know';
  const newer = mine();
  newer.accounts['11155111:0'].trees[0].nextLeaf = 3;
  newer.log.push(entry(0, 2, 'signed'));
  mergeJournal(stale, newer); // a file that knows more never lifts a lock
  jOk &&= stale.accounts['11155111:0'].locked === IMPORT_LOCK && stale.accounts['11155111:0'].trees[0].nextLeaf === 3;
  const active = mine();
  jOk &&= mergeJournal(active, newer).join() === '11155111:0' && active.accounts['11155111:0'].lockKind === 'unknown-activity';
  const fresh = { version: 1, accounts: {}, log: [] };
  mergeJournal(fresh, mine()); // another device's account, new to this browser
  jOk &&= fresh.accounts['11155111:0'].locked === IMPORT_LOCK && fresh.log.every((e) => e.imported === true);
  const bare = { version: 1, accounts: { '11155111:0': acct(0, pkA, 0) }, log: [] }; // a key tree, no address yet
  mergeJournal(bare, { version: 1, accounts: { '11155111:0': acct(0, pkA, 0, { address: '0x' + '11'.repeat(20) }) }, log: [] });
  jOk &&= bare.accounts['11155111:0'].lockKind === 'unknown-activity'; // the other device deployed it: it may have signed
  let other = false;
  try { mergeJournal(mine(), { version: 1, accounts: { '11155111:0': acct(0, pkB, 5) }, log: [] }); } catch { other = true; }
  let moved = false;
  try { mergeJournal(mine(), { version: 1, accounts: { '11155111:0': acct(0, pkA, 2, { address: '0x' + '22'.repeat(20) }) }, log: [] }); } catch { moved = true; }
  report('Journal import never unlocks, and locks on activity of another device', jOk && other && moved,
    'own backup, newer file, new account, another key, another address');

  // User mode of the hegota page over a stand-in API (test/user-mode.html, no network): answers in reverse order
  const ua = await userModeFixture();
  report('User mode: a late answer never shows another account, switching clears the previous wallet, Send goes from the account on screen, the stored mode is untouched', ua.ok, ua.detail);
  // the same for the Sepolia page (test/user-mode-sepolia.html): a delayed answer after another account loaded, and
  // actions that start only on the account shown (QRAC-20261219-01)
  const us = await userModeFixture('test/user-mode-sepolia.html');
  report('User mode, Sepolia: a delayed answer never repaints another account, and Send, Add funds and Restore start only on the account shown', us.ok, us.detail);

  summary.textContent = failed === 0 ? `All ${passed} checks passed` : `${failed} of ${passed + failed} checks FAILED`;
  summary.className = 'pill ' + (failed === 0 ? 'ok' : 'bad');
  window.QRAC_SELFTEST = { passed, failed };
}

run().catch((e) => {
  report('Self-test crashed', false, String(e && e.stack ? e.stack : e));
  summary.textContent = 'Self-test crashed';
  summary.className = 'pill bad';
  window.QRAC_SELFTEST = { passed, failed: failed || 1, error: String(e) };
});
