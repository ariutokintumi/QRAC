// Offline checks of the SDK under Node.js alone: no browser, no network, no install. From the repository root:
//
//   node packages/sdk/test/offline.mjs
//
// Node.js 22.7 or later (tested with 26.15.1): the SDK files are ES modules without a package.json "type", which
// Node detects by their syntax. It loads the site's copy of the SDK (apps/web/sdk/, identical to packages/sdk/src
// except eth.js, which imports the vendored ethers build), so no package has to be installed. Every node here is a
// stand-in in memory with synthetic fixtures. It covers, without a browser:
//   - lost answers on the SDK side (QRAC-20261215-01, QRAC-20261218-01): a leanSPHINCS send whose outcome is not known
//     is held until evidence or consent; consent names every send shown and is recorded only once the new send is
//     included with every frame successful, on the new-send path and the reported path (not after a refused send, a
//     failed frame, or a receipt with missing or empty frame statuses: QRAC-20261218-01); a send seen included long
//     after is reported, and a failed journal write around it keeps its reminder (QRAC-20261219-02); the history cap
//     keeps it; funding transfers: settlePlainAll and plainFundingPlan (two recipients, a changed set, a refused
//     replacement, evidence of a used nonce, a node behind the nonce that catches up later: QRAC-20261215-01);
//   - a revert seen while waiting after a re-send is 'reverted' (QRAC-20261216-02);
//   - the frame codec for EIP-8141 as of 18 Dec 2026 (frametx-claim.js, the text planned for hegota-devnet-1) against
//     the EIP's 11 test vectors, PR 12932's mixed-signature vector (open), and cross-vectors from the Python reference;
//   - leanSPHINCS:160-v1 (leansphincs160.js, the set of PR 12932) against ethereum/lean-sphincs's known answers;
//   - the transactions of the V2 contracts for hegota-devnet-1 (hegota1.js) against the Python reference's vectors
//     (test/hegota1-vectors.json): LMS sends in both claim forms, a leanSPHINCS send and rotation, both migrations.
// Not here, and why:
//   - the page's side of those findings: the funding loop that keeps the records and asks for consent, and the rotation
//     re-confirmation (QRAC-20261215-02), live in js/hegota-app.js and need a browser;
//   - the User mode views (QRAC-20261216-01, 17-01, 17-02): /test.html in a browser;
//   - the checks against a real client: the SDK test page with a local hegota-devnet-0 node;
//   - the sponsor (QRAC-20261215-10, 11): Python, tools/run_tests.py, also offline.

import { readFileSync } from 'node:fs';

const root = new URL('../../../', import.meta.url);
const sdk = (f) => import(new URL(`apps/web/sdk/${f}`, root));
const HG = await sdk('hegota.js');
const LS = await sdk('leansphincs.js');
const P = await sdk('frametx-proof.js');
const FC = await sdk('frametx-claim.js');
const L160 = await sdk('leansphincs160.js');
const H1 = await sdk('hegota1.js');
const LMS = await sdk('lms.js');
const J = await sdk('journal.js');
const E = await sdk('eth.js');

const results = [];
function report(name, ok, detail = '') {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}
async function guard(name, fn) {
  try { await fn(); } catch (e) { report(name, false, `crashed: ${String(e?.stack || e).slice(0, 300)}`); }
}
const json = (p) => JSON.parse(readFileSync(new URL(p, root), 'utf8'));
const addr = (n) => E.getAddress('0x' + n.repeat(20));
const h32 = (n) => '0x' + n.repeat(32);

// ---- the hegota-devnet-1 codec against EIP-8141's vectors (assets of ethereum/EIPs, CC0)
await guard('codec', async () => {
  const vec = [...json('tools/tests/data/eip8141-tx-hash-vectors-d2bd6d42.json'), json('tools/tests/data/eip8141-pr12932-mixed-signatures-4cebdca7.json')];
  let bad = [];
  for (const v of vec) {
    const tx = FC.fromRaw(v.rawTransaction);
    const ok = FC.raw(tx) === v.rawTransaction && FC.sigHash40(tx) === v.wideSigHash && FC.sigHash(tx) === v.sigHash
      && JSON.stringify(FC.proofDigests(tx)) === JSON.stringify(v.proofDigests) && FC.witnessHash(tx) === v.witnessHash
      && FC.txHash(tx) === v.txHash && FC.txHash(tx, 'raw') === E.keccak256(v.rawTransaction) && (!v.resolvedClaims || JSON.stringify(FC.resolvedClaims(tx)) === JSON.stringify(v.resolvedClaims));
    if (!ok) bad.push(v.name);
  }
  // cross-vectors from the Python reference (tools/gen_claim_vectors.py): gas, mempool fit and HASCLAIM answers too
  const cross = json('tools/tests/data/frametx-claim-cross.json');
  for (const c of cross) {
    const tx = FC.fromRaw(c.rawTransaction);
    const ok = FC.sigHash40(tx) === c.wideSigHash && FC.sigHash(tx) === c.sigHash && FC.txHash(tx) === c.txHash
      && FC.txHash(tx, 'sighash') === c.txHashSighash && FC.intrinsicGas(tx) === BigInt(c.intrinsicGas)
      && FC.floorGas(tx) === BigInt(c.floorGas) && FC.maxGas(tx) === BigInt(c.maxGas) && FC.fitsPublicMempool(tx) === c.fitsPublicMempool
      && c.hasClaim.every((p) => FC.hasClaim(tx, p.verifier, p.slice) === p.found);
    if (!ok) bad.push(`cross ${c.name}`);
  }
  let wrap = false; // a 288-byte key must not wrap its length byte into a short claim
  try { FC.encodeClaim('0x' + '01'.repeat(288)); } catch { wrap = true; }
  if (!wrap) bad.push('encodeClaim length');
  report('frame codec (EIP-8141 as of 18 Dec 2026): SHAKE256 signature hash, length-prefixed claims, hashes, gas and HASCLAIM match the EIP vectors and the Python reference', !bad.length,
    bad.length ? `wrong: ${bad.join(', ')}` : `${vec.length} vectors (11 of the EIP, 1 of PR 12932), ${cross.length} cross-vectors`);
});

// ---- leanSPHINCS:160-v1 (the set the open EIPs PR 12932 proposes) against lean-sphincs's known answers
await guard('lean160', async () => {
  const kat = json('packages/sdk/test/leansphincs160-kat.json');
  const hb = (x) => E.getBytes('0x' + x);
  const sk = L160.keygen(hb(kat.seed), kat.profile_b);
  let ok = E.hexlify(sk.publicKey).slice(2) === kat.publicKey && E.hexlify(sk.prf).slice(2) === kat.parts.prf
    && L160.PROFILES.standard.b === 10 && L160.PROFILES.standard.limit === 130_687 && L160.PROFILES.automated.b === 20
    && L160.PROFILES.automated.limit === 33_981_680 && L160.SIG === 6772;
  const sig = L160.sign(sk, hb(kat.message));
  ok &&= E.hexlify(sig).slice(2) === kat.signature;
  ok &&= L160.verify(hb(kat.publicKey), hb(kat.message), hb(kat.signature))
    && !L160.verify(hb(kat.publicKey), hb(kat.message).reverse(), hb(kat.signature))
    && L160.verify(hb(kat.highPublicKey), hb(kat.message), hb(kat.highSignature))
    && !L160.verify(hb(kat.rootBitPublicKey), hb(kat.message), hb(kat.rootBitSignature));
  const hs = hb(kat.highSignature);
  const at = L160.N + L160.K * (L160.A + 1) * L160.N + (4 + L160.V * L160.N + 5 * L160.N);
  const sum376 = E.getBytes(E.concat([hs.subarray(0, at), hb(kat.sum376Wots), hs.subarray(at + 804)]));
  ok &&= sum376.length === 6772 && !L160.verify(hb(kat.highPublicKey), hb(kat.message), sum376);
  // the verifier input of PR 12932: 40 || 40 || pk || msg || signature, the message signed as it is
  const msg = hb('ab'.repeat(40));
  const claimSig = L160.signClaimMessage(sk, msg);
  const input = E.getBytes(E.concat([Uint8Array.of(40, 40), sk.publicKey, msg, claimSig]));
  ok &&= input.length === 6854 && L160.verifier(input) && !L160.verifier(E.getBytes(E.concat([Uint8Array.of(40, 32), input.subarray(2)])));
  // the PR's own mixed-signature vector: its leanSPHINCS proof, made by the PR's reference, verifies here
  const mixed = json('tools/tests/data/eip8141-pr12932-mixed-signatures-4cebdca7.json');
  const ptx = FC.fromRaw(mixed.rawTransaction);
  const i = ptx.frames.findIndex((f) => f.mode === FC.MODE.PROOF && f.data.startsWith('0x2828'));
  const prSig = E.getBytes(FC.splitClaim(ptx.frames[i].data).proof);
  ok &&= L160.verifier(E.getBytes(E.concat([FC.resolvedClaims(ptx)[i], prSig])));
  // QRAC's own label: the same seed as the Python reference (tools/qrac/derive.py derive_leansphincs160_seed)
  const bip39 = hb('408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840');
  ok &&= E.hexlify(await L160.deriveSeed(bip39, 705632405, 2, 1)) === '0x16d437a083de285d8d43b57498143abcf5d27f2ea5fadf13d748438b46995731';
  report('leanSPHINCS:160-v1: key, signature and verification match lean-sphincs 27c690a byte for byte; the verifier input of PR 12932; QRAC\'s own seed label', ok,
    '40-byte key, 6,772-byte signature');
});

// ---- settlePlain: a revert seen while waiting after a re-send (QRAC-20261216-02)
await guard('revert', async () => {
  let reads = 0;
  let sends = 0;
  const stub = async (method) => {
    if (method === 'eth_chainId') return '0x539';
    if (method === 'eth_getTransactionReceipt') return reads++ === 0 ? null : { status: '0x0', blockNumber: '0x1' };
    if (method === 'eth_getTransactionCount') return '0x5';
    if (method === 'eth_sendRawTransaction') { sends += 1; return h32('00'); }
    throw new Error(`unexpected ${method}`);
  };
  const raw0 = '0x02f86b8205390580843b9aca0082520894' + '11'.repeat(20) + '0180c0';
  const sent = { from: addr('22'), nonce: '5', to: null, value: '1', raw: raw0, hash: E.keccak256(raw0) };
  const code = await HG.settlePlain({ rpc: stub, chainId: 1337, sent, pollMs: 1, tries: 3 }).then(() => 'none', (e) => e.code || e.message);
  report('settlePlain: a revert seen while waiting after a re-send is reverted, with one re-send', code === 'reverted' && sends === 1, `${code}, ${sends} re-send`);
});

// ---- funding transfers: a used nonce is evidence only next to the transfer that took it (QRAC-20261215-01, 18-01)
await guard('funding', async () => {
  // a stand-in node: the sender's nonce is 9; receipts only for the hashes in `included`
  const plainNode = (included) => async (method, params) => {
    if (method === 'eth_chainId') return '0x539';
    if (method === 'eth_getTransactionReceipt') return included.has(params[0]) ? { status: '0x1', blockNumber: '0x2' } : null;
    if (method === 'eth_getTransactionCount') return '0x9';
    throw new Error(`unexpected ${method}`);
  };
  const mk = (tag, nonce, to) => {
    const raw = '0x02f0' + tag; // bytes stand in for a signed transfer: only their hash is checked
    return { from: addr('22'), nonce: String(nonce), to, value: '1', raw, hash: E.keccak256(raw) };
  };
  const A = mk('aa', 3, addr('33'));
  const B = mk('bb', 3, addr('33')); // the transfer that took nonce 3
  const C = mk('cc', 4, addr('44'));
  const codes = async (sents, included) => (await HG.settlePlainAll({ rpc: plainNode(included), chainId: 1337, sents, pollMs: 1 }))
    .map((o) => (o.receipt ? 'included' : o.code)).join();
  const alone = await codes([A], new Set());
  const evidence = await codes([A, B], new Set([B.hash]));
  let ok = alone === 'unknown' && evidence === 'nonce-used,included';
  const u = (s) => ({ sent: s, code: 'unknown' });
  const two = [u(A), u(C)];
  const plan = HG.plainFundingPlan({ results: two, to: addr('33') });
  ok &&= plan.unknownSame.map((x) => x.hash).join() === A.hash && plan.unknownOther.map((x) => x.hash).join() === C.hash && plan.drop.length === 0;
  const D = mk('dd', 5, addr('33'));
  ok &&= HG.plainFundingPlan({ results: [...two, u(D)], to: addr('33'), shown: [A.hash] }).changed === true
    && HG.plainFundingPlan({ results: [...two, u(D)], to: addr('33'), shown: [A.hash, D.hash] }).changed === false
    && HG.plainFundingPlan({ results: [u(C)], to: addr('33'), shown: [A.hash] }).changed === false;
  // a replacement the node refused (its bytes may still be in a pool): the unknown records stay, and the next transfer
  // takes the refused one's nonce
  const R = mk('ee', 9, addr('33'));
  const again = HG.plainFundingPlan({ results: [...two, { sent: R, code: 'refused', error: new Error('refused') }], to: addr('33') });
  ok &&= again.unknownSame.map((x) => x.hash).join() === A.hash && again.unknownOther.map((x) => x.hash).join() === C.hash
    && again.drop.length === 0 && again.reuse === R.nonce;
  // a node behind the transfer's nonce (QRAC-20261215-01): the transfer is kept as unknown, never dropped, and once the
  // node catches up its receipt makes it the transfer already done
  const G = mk('ff', 12, addr('33'));
  let caughtUp = false;
  const lagging = async (method, params) => {
    if (method === 'eth_chainId') return '0x539';
    if (method === 'eth_getTransactionReceipt') return caughtUp && params[0] === G.hash ? { status: '0x1', blockNumber: '0x9' } : null;
    if (method === 'eth_getTransactionCount') return caughtUp ? '0xd' : '0x9'; // 9 < 12: behind; 13 after it caught up
    throw new Error(`unexpected ${method}`);
  };
  const behindRes = await HG.settlePlainAll({ rpc: lagging, chainId: 1337, sents: [G], pollMs: 1 });
  const behindPlan = HG.plainFundingPlan({ results: behindRes, to: addr('33') });
  caughtUp = true;
  const afterPlan = HG.plainFundingPlan({ results: await HG.settlePlainAll({ rpc: lagging, chainId: 1337, sents: [G], pollMs: 1 }), to: addr('33') });
  // bytes behind the node at a nonce another kept transfer of theirs took (its receipt shows): never to be included
  const G2 = mk('f2', 12, addr('33'));
  caughtUp = false;
  const lagWithEvidence = async (method, params) => (method === 'eth_getTransactionReceipt' && params[0] === G2.hash
    ? { status: '0x1', blockNumber: '0x8' } : lagging(method, params));
  const upgraded = (await HG.settlePlainAll({ rpc: lagWithEvidence, chainId: 1337, sents: [G, G2], pollMs: 1 })).map((o) => (o.receipt ? 'included' : o.code)).join();
  const lag = behindRes[0].code === 'nonce-gap' && behindPlan.drop.length === 0 && behindPlan.unknownSame[0]?.hash === G.hash
    && behindPlan.why[G.hash] === 'nonce-gap' && afterPlan.done?.hash === G.hash && upgraded === 'nonce-used,included';
  ok &&= lag;
  report('funding: a used nonce is evidence only next to the transfer with a receipt; only transfers to the same address need consent, none is dropped by it or by a refused replacement, a changed set is caught; a node behind the nonce drops nothing and the transfer counts once it catches up',
    ok, `alone ${alone}; with evidence ${evidence}; after a refused replacement ${again.unknownSame.length} kept; node behind: ${behindRes[0].code}, ${lag ? 'kept, then done' : 'not kept'}`);
});

// ---- leanSPHINCS sends with a lost answer (QRAC-20261215-01, 18-01): a stand-in account node and an in-memory journal
await guard('lean', async () => {
  const chainId = 1337;
  const address = addr('55');
  const to = addr('66');
  const key = LS.keygen(E.getBytes(h32('07')));
  const claim = E.hexlify(LS.claimKey(key.publicKey));
  let nonce = 9n;
  const receipts = new Map(); // hash -> receipt
  const sent = [];
  let nodeMode = 'include'; // what the stand-in does with the next raw transaction: include, refuse, or include with a failed frame
  const node = async (method, params) => {
    switch (method) {
      case 'eth_chainId': return '0x539';
      case 'eth_getTransactionCount': return '0x' + nonce.toString(16);
      case 'eth_getBlockByNumber': return { number: '0x20', hash: h32('ab'), timestamp: '0x' + Math.floor(Date.now() / 1000).toString(16), baseFeePerGas: '0x3b9aca00' };
      case 'eth_getBalance': return '0x' + (10n ** 20n).toString(16);
      case 'eth_getCode': return '0x';
      case 'eth_getTransactionReceipt': return receipts.get(params[0]) || null;
      case 'eth_call': {
        const f = HG.ACCOUNT.parseTransaction({ data: params[0].data });
        if (f.name === 'scheme') return HG.ACCOUNT.encodeFunctionResult('scheme', [2]);
        if (f.name === 'leanPublicKey') return HG.ACCOUNT.encodeFunctionResult('leanPublicKey', [claim]);
        throw new Error(`unexpected call ${f.name}`);
      }
      case 'eth_sendRawTransaction': {
        const h = P.txHash(P.fromRaw(params[0]));
        sent.push(h);
        if (nodeMode === 'refuse') throw Object.assign(new Error('rejected (test)'), { rpc: { message: 'rejected (test)' } }); // a node verdict
        receipts.set(h, nodeMode === 'fail'
          ? { status: '0x1', blockNumber: '0x21', frameReceipts: [{ status: '0x1' }, { status: '0x1' }, { status: '0x0' }] } // a frame failed
          : nodeMode === 'nostatus' ? { status: '0x1', blockNumber: '0x21' } // a client that reports no frame statuses
            : nodeMode === 'empty' ? { status: '0x1', blockNumber: '0x21', frameReceipts: [] }
              : { status: '0x1', blockNumber: '0x21', frameReceipts: [{ status: '0x1' }, { status: '0x1' }, { status: '0x1' }] }); // included at once
        nonce += 1n;
        return h;
      }
      default: throw new Error(`unexpected ${method}`);
    }
  };
  const journal = J.createJournal();
  const id = '1337:0';
  const day = 25 * 3600_000;
  const entry = (h, n, extra = {}) => ({ nonce: String(n), raw: null, txHash: h, status: 'nonce-passed', unreported: true, to, value: '5', data: '0x',
    summary: 'send 5 wei', createdAt: new Date(Date.now() - day).toISOString(), passedAt: Date.now() - day, ...extra });
  const H1 = h32('a1');
  await journal.update((j) => {
    j.lean = { [id]: { id, chainId: String(chainId), accountIndex: 0, address, publicKey: E.hexlify(key.publicKey), signed: 0, pending: [entry(H1, 3)] } };
  });
  const A = HG.leanAccount({ rpc: node, chainId, address, leanKey: key, journal, pollMs: 1 });
  const tryPrep = async (opts = {}) => { try { return { plan: await A.prepare({ to, value: 5n, ...opts }) }; } catch (e) { return { error: e }; } };
  const rec = async () => (await journal.read()).lean[id];
  const find = async (h) => { const r = await rec(); return [...r.pending, ...(r.history || [])].find((x) => x.txHash === h); };

  // held, signed more than a day ago, whose receipt no node shows: no time limit releases it
  const held = await tryPrep();
  let ok = held.error?.code === 'outcome-unknown' && held.error.txHashes?.join() === H1;
  // consent names every send shown: none, or another hash, is not consent
  ok &&= (await tryPrep({ sendAgain: [] })).error?.code === 'outcome-unknown' && (await tryPrep({ sendAgain: [h32('99')] })).error?.code === 'outcome-unknown';
  // a second unknown send appears: the answer given for the first one does not cover it
  const H2 = h32('a2');
  await journal.update((j) => { j.lean[id].pending.push(entry(H2, 4)); });
  const changed = await tryPrep({ sendAgain: [H1] });
  ok &&= changed.error?.code === 'outcome-unknown' && [...changed.error.txHashes].sort().join() === [H1, H2].sort().join();
  ok &&= sent.length === 0 && (await rec()).signed === 0; // nothing was signed while the sends were held
  const agreed = await tryPrep({ sendAgain: [H1, H2] });
  ok &&= !!agreed.plan?.tx && agreed.plan.sendAgain?.length === 2 && !(await find(H1)).sendAgainAt; // a plan records nothing
  // the agreed send refused by the node, then included with a failed frame: neither records the consent
  nodeMode = 'refuse';
  const refused = await A.signAndSend(agreed.plan).then(() => 'sent', (e) => e.message);
  const afterRefused = !(await find(H1)).sendAgainAt && !(await find(H2)).sendAgainAt && (await tryPrep()).error?.code === 'outcome-unknown';
  nodeMode = 'fail';
  const failedPlan = (await tryPrep({ sendAgain: [H1, H2], replace: true })).plan;
  const failed = failedPlan ? await A.signAndSend(failedPlan) : null;
  const afterFailed = failed?.ok === false && !(await find(H1)).sendAgainAt && (await tryPrep()).error?.code === 'outcome-unknown';
  ok &&= /refused/.test(refused) && afterRefused && afterFailed;
  // included, but the receipt names no frame statuses (missing, or an empty list): the action is not known to have
  // happened, so the consent is not recorded and the earlier sends stay held (QRAC-20261218-01)
  for (const mode of ['nostatus', 'empty']) {
    nodeMode = mode;
    const p = (await tryPrep({ sendAgain: [H1, H2] })).plan;
    const res = p ? await A.signAndSend(p) : null;
    ok &&= res?.ok === null && !(await find(H1)).sendAgainAt && !(await find(H2)).sendAgainAt && (await tryPrep()).error?.code === 'outcome-unknown';
  }
  const consentHeld = ok;
  // the agreed send is signed and included: only then is the consent recorded, with the send that covered it
  nodeMode = 'include';
  const r = await A.signAndSend((await tryPrep({ sendAgain: [H1, H2] })).plan);
  const c1 = await find(H1);
  ok &&= r.receipt && c1.sendAgainAt && c1.sendAgainFor === r.hash && !(await tryPrep()).error;
  // a send first seen included more than a day after it was signed, never held before: reported, not signed again
  const H3 = h32('a3');
  await journal.update((j) => { j.lean[id].pending.push(entry(H3, 6, { passedAt: undefined, status: 'signed', raw: '0x01' })); });
  receipts.set(H3, { status: '0x1', blockNumber: '0x22' });
  const late = await tryPrep({ value: 5n });
  ok &&= late.plan?.reported === H3;
  // QRAC-20261219-02: an agreed send whose answer was lost is seen included; the journal write that clears its reminder
  // fails once. The caller gets an error, the reminder stays, and the next prepare() reports the same transaction again
  // (nothing new is signed); the consent it carried is recorded only with that later, successful write.
  const H5 = h32('a5');
  const H6 = h32('a6');
  await journal.update((j) => {
    j.lean[id].pending.push(entry(H6, 7, { status: 'nonce-passed' }));
    j.lean[id].pending.push(entry(H5, 8, { passedAt: undefined, status: 'signed', raw: '0x01', value: '7', summary: 'send 7 wei', consentFor: [H6] }));
  });
  receipts.set(H5, { status: '0x1', blockNumber: '0x24', frameReceipts: [{ status: '0x1' }, { status: '0x1' }, { status: '0x1' }] });
  let failNote = false;
  let failReadsAfterWrite = false; // reads fail from the next successful write on (the case the finding describes)
  let readsDown = false;
  const flaky = {
    read: () => (readsDown ? Promise.reject(new Error('storage read failed (test)')) : journal.read()),
    update: async (fn) => {
      if (failNote) throw new Error('storage failed (test)');
      const out = await journal.update(fn);
      if (failReadsAfterWrite) readsDown = true;
      return out;
    },
  };
  const A2 = HG.leanAccount({ rpc: node, chainId, address, leanKey: key, journal: flaky, pollMs: 1 });
  const before = sent.length;
  const p5 = await A2.prepare({ to, value: 7n });
  failNote = true;
  const crashed = await A2.signAndSend(p5).then(() => 'returned', (e) => e.message);
  failNote = false;
  const still = (await find(H5)).unreported === true && !(await find(H6)).sendAgainAt;
  const p5b = await A2.prepare({ to, value: 7n });
  const r5 = await A2.signAndSend(p5b);
  let kept = p5.reported === H5 && /storage failed/.test(crashed) && still && p5b.reported === H5 && r5.ok === true && r5.already
    && !(await find(H5)).unreported && (await find(H6)).sendAgainFor === H5 && sent.length === before;
  // reads that fail right after the write that clears the reminder: the outcome still reaches the caller
  const H7 = h32('a7');
  await journal.update((j) => { j.lean[id].pending.push(entry(H7, 10, { passedAt: undefined, status: 'signed', raw: '0x01', value: '9', summary: 'send 9 wei' })); });
  receipts.set(H7, { status: '0x1', blockNumber: '0x25', frameReceipts: [{ status: '0x1' }, { status: '0x1' }, { status: '0x1' }] });
  const p7 = await A2.prepare({ to, value: 9n });
  failReadsAfterWrite = true;
  const r7 = await A2.signAndSend(p7).then((x) => x, (e) => ({ error: e.message }));
  failReadsAfterWrite = false;
  readsDown = false;
  kept &&= p7.reported === H7 && r7.ok === true && r7.hash === H7 && !(await find(H7)).unreported && sent.length === before;
  // the reported path with a receipt that lists no frame statuses, or an empty list: the outcome is reported (the
  // reminder goes), but the consent the send carried is not recorded: the earlier send stays held (QRAC-20261218-01)
  for (const [n, frames] of [[11, undefined], [12, []]]) {
    const Hl = h32(`b${n}`);
    const Hh = h32(`c${n}`);
    await journal.update((j) => {
      j.lean[id].pending.push(entry(Hh, n, { status: 'nonce-passed' }));
      j.lean[id].pending.push(entry(Hl, n + 20, { passedAt: undefined, status: 'signed', raw: '0x01', value: String(n), summary: `send ${n} wei`, consentFor: [Hh] }));
    });
    receipts.set(Hl, { status: '0x1', blockNumber: '0x26', ...(frames ? { frameReceipts: frames } : {}) });
    const pl = await A2.prepare({ to, value: BigInt(n) });
    const rl = await A2.signAndSend(pl);
    kept &&= pl.reported === Hl && rl.ok === null && !(await find(Hl)).unreported && !(await find(Hh)).sendAgainAt;
  }
  ok &&= kept;
  // the history cap keeps an unresolved send that is the oldest of 51 entries
  const H4 = h32('a4');
  await journal.update((j) => {
    const L = j.lean[id];
    L.history = [entry(H4, 2), ...Array.from({ length: 49 }, (_, n) => ({ nonce: '0', txHash: '0x' + n.toString(16).padStart(64, '0'), status: 'included' }))];
    L.pending.push({ nonce: '1', raw: '0x01', txHash: h32('c1'), status: 'signed', summary: 'cap test' });
  });
  receipts.set(h32('c1'), { status: '0x1', blockNumber: '0x23' });
  await A.settle();
  const hist = (await rec()).history;
  ok &&= hist.length === 50 && hist.some((x) => x.txHash === H4 && x.status === 'nonce-passed');
  report('leanSPHINCS: a send with no known outcome is held at any age; consent names every send shown and is recorded only once the new send is included with every frame successful (not after a refusal, a failed frame or a receipt without statuses); a late receipt is reported, and a failed journal write keeps its reminder; the cap keeps it',
    ok, `held ${held.error?.code}; consent kept back until a successful inclusion: ${consentHeld}; late ${late.plan?.reported === H3 ? 'reported' : 'not reported'}; reminder kept through a failed write: ${kept}; ${sent.length} sends signed`);
});

// ---- the V2 contracts' transactions (hegota-devnet-1) against the Python reference (tools/gen_hegota1_vectors.py)
await guard('hegota1', async () => {
  const v = json('packages/sdk/test/hegota1-vectors.json');
  const I = E.getBytes(v.lmsI), seed = E.getBytes(v.lmsSeed);
  const T = LMS.buildTree(LMS.LMS_SHA256_M32_H10, LMS.LMOTS_SHA256_N32_W4, I, seed);
  const tree = { I, seed, T, publicKey: LMS.publicKey(LMS.LMS_SHA256_M32_H10, LMS.LMOTS_SHA256_N32_W4, I, T) };
  const [lean, lean2] = v.leanSeeds.map((s) => L160.keygen(E.getBytes(s), v.leanB));
  const eoaKey = new E.SigningKey(v.eoaKey);
  const send = [FC.frame(FC.MODE.SENDER, 0, v.to, P.SEND_GAS, 0n, BigInt(v.sendValue), '0x')];
  const fee = { maxFee: BigInt(v.maxFee), maxPriorityFeePerGas: BigInt(v.priority) };
  const bad = [];
  const same = (name, unsigned, signed, want) => {
    if (FC.raw(unsigned) !== want.unsignedRaw || FC.sigHash40(unsigned) !== want.sigHash40 || FC.raw(signed) !== want.signedRaw
      || FC.txHash(signed) !== want.txHash || FC.txHash(signed, 'sighash') !== want.txHashSigHash
      || FC.fitsPublicMempool(signed) !== want.fitsPublicMempool) bad.push(name);
  };
  if (E.hexlify(tree.publicKey) !== v.lmsPublicKey || E.hexlify(lean.publicKey) !== v.leanPublicKeys[0]) bad.push('keys');
  for (const m of [32, 40]) {
    const w = v[`lmsSend${m}`];
    const { tx, steps } = H1.fitClaimGas((limit) => H1.lmsSendTx({ chainId: v.chainId, account: v.account, nonce: w.nonce, q: w.q,
      publicKey: tree.publicKey, verifier: v.verifier, actions: send, claimGasLimit: limit, ...fee, claimBytes: m, deadline: BigInt(v.deadline) }),
    tree, w.q, m);
    if (steps !== w.steps || tx.frames[0].execution !== BigInt(w.claimGasLimit)) bad.push(`lmsSend${m} gas`);
    same(`lmsSend${m}`, tx, H1.signLmsClaim(tx, tree, w.q), w);
  }
  let tx = H1.leanSendTx({ chainId: v.chainId, account: v.account, nonce: v.leanSend.nonce, publicKey: lean.publicKey, actions: send, ...fee, deadline: BigInt(v.deadline) });
  same('leanSend', tx, H1.signLeanClaim(tx, lean), v.leanSend);
  tx = H1.leanRotationTx({ chainId: v.chainId, account: v.account, nonce: v.leanRotation.nonce, publicKey: lean.publicKey, newPublicKey: lean2.publicKey, ...fee });
  same('leanRotation', tx, H1.signLeanClaim(H1.signLeanClaim(tx, lean, 0), lean2, 1), v.leanRotation);
  const w = v.lmsMigration40;
  ({ tx } = H1.fitClaimGas((limit) => H1.lmsMigrationTx({ chainId: v.chainId, eoa: v.eoa, nonce: w.nonce, wallet: v.wallet, publicKey: tree.publicKey,
    verifier: v.verifier, claimGasLimit: limit, ...fee, claimBytes: 40 }), tree, H1.POSSESSION_KEY, 40));
  same('lmsMigration40', tx, H1.signLmsClaim(await H1.signSecp256k1(tx, eoaKey, 0), tree, H1.POSSESSION_KEY, 1), w);
  tx = H1.leanMigrationTx({ chainId: v.chainId, eoa: v.eoa, nonce: v.leanMigration32.nonce, wallet: v.wallet, publicKey: lean.publicKey, ...fee, claimBytes: 32 });
  same('leanMigration32', tx, H1.signLeanClaim(await H1.signSecp256k1(tx, eoaKey, 0), lean, 1), v.leanMigration32);
  if (H1.accountCreationArgs(v.verifier, v.frameOps, tree.publicKey, 32) !== v.creationArgs.lms32
    || H1.accountCreationArgs(v.verifier, v.frameOps, lean.publicKey, 40) !== v.creationArgs.lean40
    || H1.initializeData(tree.publicKey, 40) !== v.initializeData.lms40 || H1.initializeData(lean.publicKey, 32) !== v.initializeData.lean32) bad.push('arguments');
  // the leanSPHINCS proof verifies the way the protocol will run it (PR 12932's verifier on the resolved claim)
  const signed = H1.signLeanClaim(H1.leanSendTx({ chainId: v.chainId, account: v.account, nonce: 1, publicKey: lean.publicKey, actions: send, ...fee }), lean);
  const d = E.getBytes(signed.frames[0].data);
  if (!L160.verifier(E.getBytes(E.concat([FC.resolveClaim(d, FC.sigHash40(signed)), d.subarray(82)])))) bad.push('verifier');
  let refused = 0;
  const lmsTx = H1.lmsSendTx({ chainId: v.chainId, account: v.account, nonce: 1, q: 25, publicKey: tree.publicKey, verifier: v.verifier,
    actions: send, claimGasLimit: 300_000n, ...fee });
  const literal = { ...lmsTx, frames: [FC.proofFrame(v.verifier, P.claimKey(tree.publicKey, 25), E.concat([tree.publicKey, new Uint8Array(P.SIGNATURE_LENGTH)]),
    300_000n, new Uint8Array(40).fill(1)), FC.proofFrame(FC.SECP256K1_VERIFIER, E.zeroPadValue(v.eoa, 32), new Uint8Array(65), 6_100n, new Uint8Array(32).fill(1))] };
  for (const f of [() => H1.signLmsClaim(lmsTx, tree, 26, 0), () => H1.signLeanClaim(tx, lean2, 1), () => H1.initializeData(tree.publicKey, 36),
    () => H1.signLmsClaim(literal, tree, 25, 0), () => H1.lmsSendTx({ ...lmsTx, q: 1023, publicKey: tree.publicKey, verifier: v.verifier, actions: [], claimGasLimit: 1n })]) {
    try { f(); } catch { refused++; }
  }
  for (const f of [() => H1.signSecp256k1(tx, new E.SigningKey('0x' + '08'.repeat(32)), 0), () => H1.signSecp256k1(literal, eoaKey, 1)]) {
    try { await f(); } catch { refused++; }
  }
  report('hegota-devnet-1 transactions (V2 contracts): LMS sends in both claim forms, a leanSPHINCS:160-v1 send and rotation and both migrations match the Python reference byte for byte',
    !bad.length && refused === 7, bad.length ? `differ: ${bad.join(', ')}` : `${refused} of 7 wrong uses refused`);
});

// ---- the frame-claim profile (hegota-devnet-1) through hegota.js's flows: a stand-in V2 account node that names a
// transaction by keccak256 of its raw bytes, as reth's hegota-devnet-1 image does, while the profile records the witness
// hash of EIPs master
await guard('profile', async () => {
  const chainId = 7000041;
  const address = addr('57');
  const to = addr('68');
  const key = L160.keygen(E.getBytes(h32('09')), L160.PROFILES.standard.b);
  const receipts = new Map();
  const sent = [];
  let nonce = 4n;
  let lose = false; // include the next transaction but lose the node's answer
  const node = async (method, params) => {
    switch (method) {
      case 'eth_chainId': return '0x' + chainId.toString(16);
      case 'eth_getTransactionCount': return '0x' + nonce.toString(16);
      case 'eth_getBlockByNumber': return { number: '0x20', hash: h32('ac'), timestamp: '0x' + Math.floor(Date.now() / 1000).toString(16), baseFeePerGas: '0x3b9aca00' };
      case 'eth_getBalance': return '0x' + (10n ** 20n).toString(16);
      case 'eth_getCode': return '0x';
      case 'eth_getTransactionReceipt': return receipts.get(params[0]) || null;
      case 'eth_call': {
        const f = H1.ACCOUNT_V2.parseTransaction({ data: params[0].data });
        if (f.name === 'scheme') return H1.ACCOUNT_V2.encodeFunctionResult('scheme', [2]);
        if (f.name === 'leanPublicKey') return H1.ACCOUNT_V2.encodeFunctionResult('leanPublicKey', [key.publicKey]);
        if (f.name === 'lmsClaimBytes') return H1.ACCOUNT_V2.encodeFunctionResult('lmsClaimBytes', [40]);
        throw new Error(`unexpected call ${f.name}`);
      }
      case 'eth_sendRawTransaction': {
        const h = E.keccak256(params[0]);
        sent.push(FC.fromRaw(params[0]));
        receipts.set(h, { status: '0x1', blockNumber: '0x21', frameReceipts: [{ status: '0x1' }, { status: '0x1' }, { status: '0x1' }] });
        nonce += 1n;
        if (lose) throw new Error('connection reset (test)'); // no verdict: the answer is lost
        return h;
      }
      default: throw new Error(`unexpected ${method}`);
    }
  };
  const journal = J.createJournal();
  const A = HG.leanAccount({ profile: H1.FRAME_CLAIM_PROFILE, rpc: node, chainId, address, leanKey: key, journal, pollMs: 1 });
  const all = async () => { const r = (await journal.read()).lean['7000041:0']; return [...r.pending, ...(r.history || [])]; };
  const opened = await A.open();
  const r1 = await A.send({ to, value: 5n });
  const tx1 = sent[0];
  const e1 = (await all()).find((x) => x.txHash === r1.hash);
  // the profile's own hash (witness) is the record's; the node's (keccak of the raw bytes) is read too, and kept
  let ok = opened.publicKey === E.hexlify(key.publicKey) && r1.ok === true && r1.hash === FC.txHash(tx1, 'witness')
    && e1?.altHashes?.includes(E.keccak256(FC.raw(tx1))) && e1.status === 'included'
    && tx1.frames[0].target.toLowerCase() === FC.LEANSPHINCS_VERIFIER.toLowerCase() && FC.claimLength(tx1.frames[0].data) === 82
    && tx1.frames.at(-1).state === P.NEW_ACCOUNT_STATE_GAS && FC.fitsPublicMempool(tx1);
  // the answer is lost: the profile's other hashes were recorded at signing, so the receipt under keccak(raw) is found,
  // and the same transfer is reported, not signed again
  lose = true;
  const lost = await A.send({ to, value: 6n }).then(() => 'returned', (e) => e.message);
  lose = false;
  const before = sent.length;
  const plan = await A.prepare({ to, value: 6n });
  const again = plan.reported ? await A.signAndSend(plan) : null;
  ok &&= /did not confirm/.test(lost) && plan.reported === FC.txHash(sent[1], 'witness') && again?.ok === true && again.already === true
    && sent.length === before && !(await all()).find((x) => x.txHash === plan.reported).unreported;
  // a node that names the transaction by a hash none of the profile's three: recorded from its answer, and read
  const other = h32('e7');
  const nodeAnswer = node;
  const node2 = async (method, params) => {
    if (method !== 'eth_sendRawTransaction') return nodeAnswer(method, params);
    const real = await nodeAnswer(method, params);
    receipts.set(other, receipts.get(real));
    receipts.delete(real);
    return other;
  };
  const A3 = HG.leanAccount({ profile: H1.FRAME_CLAIM_PROFILE, rpc: node2, chainId, address, leanKey: key, journal, pollMs: 1 });
  const r3 = await A3.send({ to, value: 7n });
  ok &&= r3.ok === true && (await all()).find((x) => x.txHash === r3.hash)?.altHashes?.includes(other);
  // an account object of another address never files this record's sends against its own nonce
  const wrong = await HG.leanAccount({ profile: H1.FRAME_CLAIM_PROFILE, rpc: node, chainId, address: addr('99'), leanKey: key, journal, pollMs: 1 })
    .settle().then(() => 'settled', (e) => e.message);
  ok &&= /^account 7000041:0 of this seed is 0x/.test(wrong);
  // hegota-devnet-0's profile is unchanged: one hash, frametx-proof.js
  ok &&= HG.FRAME_PROOF_PROFILE.txHashes(tx1).length === 1 && HG.FRAME_PROOF_PROFILE.codec === P && H1.FRAME_CLAIM_PROFILE.txHashes(tx1).length === 3
    && H1.frameClaimProfile({ txHash: 'raw' }).codec.txHash(tx1) === E.keccak256(FC.raw(tx1));
  report('frame-claim profile (hegota-devnet-1) through the hegota.js flows: a leanSPHINCS:160-v1 send to a new address, a node that names the transaction by another hash is followed, a lost answer is reported and not signed again, a record of another address is not settled',
    !!ok, `${sent.length} transactions signed, hashes ${r1.hash.slice(0, 10)} (witness) and ${E.keccak256(FC.raw(tx1)).slice(0, 10)} (node)`);
});

// ---- an LMS migration (EIP-7851, ECDSA off) with the frame-claim profile: a stand-in node and V2 wallet. The answer of
// the first call is lost; a second call that asks for the other claim size finds it included and checks the size it was
// signed with, and key 1023 was reserved once
await guard('lmsMigrationV2', async () => {
  const B = await sdk('bip39.js');
  const chainId = 7000041;
  const words = B.generateMnemonic();
  const eoaKey = new E.SigningKey(h32('0e'));
  const eoa = E.computeAddress(eoaKey.publicKey);
  const wallet = addr('3c');
  const frameOps = addr('3d');
  const verifier = addr('3e');
  const codeOf = { [frameOps.toLowerCase()]: '0x6001600101', [verifier.toLowerCase()]: '0x6002600201', [wallet.toLowerCase()]: '0x60006000f3' };
  const receipts = new Map();
  let nonce = 0n;
  let code = '0x';
  let installed = null; // [publicKey, claimBytes] from the migration's initialize frame
  let signedTx = null;
  let lose = true;
  const A2 = H1.ACCOUNT_V2;
  const node = async (method, params) => {
    switch (method) {
      case 'eth_chainId': return '0x' + chainId.toString(16);
      case 'eth_getTransactionCount': return '0x' + nonce.toString(16);
      case 'eth_getBlockByNumber': return { number: '0x20', hash: h32('ad'), timestamp: '0x' + Math.floor(Date.now() / 1000).toString(16), baseFeePerGas: '0x3b9aca00' };
      case 'eth_getBalance': return '0x' + (10n ** 20n).toString(16);
      case 'eth_getCode': return params[0].toLowerCase() === eoa.toLowerCase() ? code : (codeOf[params[0].toLowerCase()] || '0x');
      case 'eth_getTransactionReceipt': return receipts.get(params[0]) || null;
      case 'eth_call': {
        const to = params[0].to.toLowerCase();
        const f = A2.parseTransaction({ data: params[0].data });
        const out = to === wallet.toLowerCase()
          ? { scheme: 255, lmsClaimVerifier: verifier, frameOps, implementation: wallet }[f.name]
          : { scheme: 1, lmsPublicKey: installed?.[0], epochNonceBase: nonce, lmsClaimBytes: installed?.[1] }[f.name];
        if (out == null) throw new Error(`unexpected call ${f.name}`);
        return A2.encodeFunctionResult(f.name, [out]);
      }
      case 'eth_sendRawTransaction': {
        signedTx = FC.fromRaw(params[0]);
        const init = A2.decodeFunctionData('initialize', signedTx.frames.at(-1).data);
        installed = [init[0], Number(init[1])];
        code = '0xef0101' + wallet.slice(2).toLowerCase();
        nonce += 1n;
        const h = E.keccak256(params[0]);
        receipts.set(h, { status: '0x1', blockNumber: '0x21', frameReceipts: signedTx.frames.map(() => ({ status: '0x1' })) });
        if (lose) { lose = false; throw new Error('connection reset (test)'); }
        return h;
      }
      default: throw new Error(`unexpected ${method}`);
    }
  };
  const journal = J.createJournal();
  const opts = { profile: H1.FRAME_CLAIM_PROFILE, rpc: node, chainId, eoa, signDigest: eoaKey, wallet, mnemonic: words, accountIndex: 0, journal,
    helperProven: true, overLimit: true, pollMs: 1, frameOpsRuntimeKeccak: E.keccak256(codeOf[frameOps.toLowerCase()]),
    claimVerifierRuntimeKeccak: E.keccak256(codeOf[verifier.toLowerCase()]) };
  const first = await HG.migrateEoa({ ...opts, claimBytes: 32 }).then(() => 'returned', (e) => e.message);
  const again = await HG.migrateEoa({ ...opts, claimBytes: 40 });
  const log = (await journal.read()).log;
  const entry = log.find((x) => x.leaf === HG.POSSESSION_KEY);
  // the possession claim verifies over the 32-byte form, under QRAC.FrameClaim.v1
  const d = E.getBytes(signedTx.frames[1].data);
  const proof = d.subarray(FC.claimLength(d));
  const lmsOk = LMS.verify(proof.subarray(0, 56), E.getBytes(H1.lmsClaimMessage(FC.sigHash40(signedTx), 32)), proof.subarray(56));
  const ok = /did not confirm/.test(first) && again.already === true && again.ok === true && again.claimBytes === 32 && installed[1] === 32
    && log.length === 1 && entry?.claimBytes === 32 && lmsOk && (await journal.read()).accounts['7000041:0'].profile === 'frame-claim';
  report('frame-claim profile: an LMS EIP-7851 migration reserves key 1023 once, signs the size asked (32), and a later call asking 40 after a lost answer checks the size it was signed with',
    !!ok, `first call: ${first.slice(0, 40)}…; then ${again.already ? 'already migrated' : 'not migrated'}, claims of ${again.claimBytes} bytes, possession claim ${lmsOk ? 'valid' : 'invalid'}`);
});

const failed = results.filter((x) => !x).length;
console.log(failed ? `${failed} of ${results.length} checks FAILED` : `All ${results.length} checks passed`);
process.exit(failed ? 1 : 0);
