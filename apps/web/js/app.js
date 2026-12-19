// QRAC.me wallet (Sepolia page): plain ES modules, no build step, no backend.
import * as E from './eth.js';
import { loadWordlist, generateMnemonic, mnemonicToEntropy, mnemonicToSeed, normalizeMnemonic } from './bip39.js';
import { deriveTree } from './derive.js';
import * as lms from './lms.js';
import * as enc from './encoding.js';
import * as J from './journal.js';

const $ = (id) => document.getElementById(id);
const LMS_TYPE = lms.LMS_SHA256_M32_H10;
const OTS_TYPE = lms.LMOTS_SHA256_N32_W4;
const CAPACITY = 1024;
const EXPLORERS = { '11155111': 'https://sepolia.etherscan.io' };
// Never sign a one-time key more than MAX_AHEAD keys past the last one the chain shows as used (finding A-01). A browser
// without the latest journal then restores from the chain: it skips to key last + MAX_AHEAD + 1, which no page can have
// signed, and signs there a CANCEL whose bytes depend only on the chain state (LMS signatures are deterministic), so
// restoring twice from the same state signs the same message twice, never two different ones.
const MAX_AHEAD = 64;
const RESTORE_GAP = MAX_AHEAD;
const USED_LEAVES_SLOT = 4n; // storage slot of QRACAccount._usedLeaves: key (epoch << 32) | word, 256 keys per word
const NOT_SIGNED = ['reserved', 'aborted', 'burned'];
const LOCK_TEXT = 'Restore it from the chain to continue (Status panel), or use another account number.';
const RESTORE_CONFIRM = 'Restore this account from the chain?\n\nDo it only if no other browser or device is still '
  + 'signing for it. The chain shows which one-time keys were used; those, and 64 more for safety, are retired for '
  + 'good, and your wallet delivers a small restoring action (a CANCEL of the current nonce; the wallet pays the gas). '
  + 'Nothing else is signed until it is confirmed, so no one-time key is ever used twice.\n\nIf it does not go through, '
  + 'restore again from this same browser before signing from any other device.';

const ERC20_ABI = [
  'function transfer(address to, uint256 amount) returns (bool)',
  'function approve(address spender, uint256 amount) returns (bool)',
  'function balanceOf(address) view returns (uint256)',
  'function decimals() view returns (uint8)',
  'function symbol() view returns (string)',
];
const erc20 = new E.Interface(ERC20_ABI);

const S = {
  words: null, mnemonic: null, bip39Seed: null,
  provider: null, signer: null, submitter: null, chainId: null, mode: null,
  art: {}, accountIface: null,
  current: null, batch: [], pending: null, signed: null,
  trees: new Map(), bound: new Map(), settings: J.loadSettings(),
};

// ---------------------------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------------------------

function log(msg) {
  const line = `[${new Date().toLocaleTimeString()}] ${msg}\n`;
  $('log').textContent = line + $('log').textContent;
}
function revertData(e) {
  return e?.data ?? e?.info?.error?.data ?? e?.error?.data ?? e?.revert?.data ?? null;
}
function explain(e) {
  const data = revertData(e);
  if (typeof data === 'string' && data.length >= 10 && S.accountIface) {
    try {
      const pe = S.accountIface.parseError(data);
      if (pe) return `${pe.name}(${pe.args.map((a) => String(a)).join(', ')})`;
    } catch { /* not an account error */ }
    try { return 'reverted: ' + E.AbiCoder.defaultAbiCoder().decode(['string'], '0x' + data.slice(10))[0]; } catch { /* raw */ }
  }
  // Wallet errors that ethers cannot classify ("could not coalesce error") keep the wallet's own
  // message nested inside; show that instead.
  const inner = e?.error?.message || e?.info?.error?.message || e?.cause?.message || e?.payload?.error?.message;
  const outer = e?.shortMessage || e?.reason || e?.message || String(e);
  if (inner && /coalesce/i.test(outer)) return `wallet error: ${inner}`;
  return outer;
}
async function guard(label, fn) {
  try {
    return await fn();
  } catch (e) {
    console.error(e);
    log(`${label} failed: ${explain(e)}`);
    alert(`${label} failed:\n${explain(e)}`);
    return undefined;
  }
}
function short(a) {
  return a ? `${a.slice(0, 8)}…${a.slice(-6)}` : '';
}
function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}
// Journal fields can come from an imported file: only well-formed hashes and addresses reach the page as links.
function txLink(hash) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(hash))) return '';
  const base = EXPLORERS[S.chainId];
  return base ? `<a href="${base}/tx/${hash}" target="_blank" rel="noopener">${short(hash)}</a>` : `<code>${short(hash)}</code>`;
}
function addrLink(a) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(a))) return `<code>${esc(a)}</code>`;
  const base = EXPLORERS[S.chainId];
  return base ? `<a href="${base}/address/${a}" target="_blank" rel="noopener"><code>${a}</code></a>` : `<code>${a}</code>`;
}
function jsonable(header) {
  return Object.fromEntries(Object.entries(header).map(([k, v]) => [k, typeof v === 'bigint' ? v.toString() : v]));
}
function currentAccount() {
  return S.current ? J.loadJournal().accounts[S.current] : null;
}
function accountContract(address, runner) {
  return new E.Contract(address, S.art.QRACAccount.abi, runner || S.provider);
}
function requireConnected() {
  if (!S.provider || !S.chainId) throw new Error('connect a network first (Setup tab → Connect)');
}
function requireSeed() {
  if (!S.bip39Seed) throw new Error('load or create your 24-word seed first (Setup tab)');
}
function requireAttached() {
  const a = currentAccount();
  if (!a || !a.address) throw new Error('select a deployed QRAC.me account first (Account tab)');
  return a;
}
async function chainNow() {
  return Number((await S.provider.getBlock('latest')).timestamp);
}

// ---------------------------------------------------------------------------------------------
// tabs
// ---------------------------------------------------------------------------------------------

function showTab(name) {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('[data-panel]').forEach((p) => p.classList.toggle('hidden', p.dataset.panel !== name));
  if (name === 'activity') renderActivity();
}
$('tabs').addEventListener('click', (e) => e.target.dataset.tab && showTab(e.target.dataset.tab));

// ---------------------------------------------------------------------------------------------
// seed
// ---------------------------------------------------------------------------------------------

function renderWords(el, mnemonic) {
  el.innerHTML = mnemonic.split(' ').map((w, i) => `<span><i>${i + 1}</i>${esc(w)}</span>`).join('');
}

async function loadSeed(m) {
  S.mnemonic = m;
  S.trees.clear(); // trees of the previous seed must never be reused
  S.bound.clear();
  S.bip39Seed = await mnemonicToSeed(m);
  $('seedFp').textContent = E.keccak256(S.bip39Seed).slice(0, 18);
  $('seedNone').classList.add('hidden');
  $('seedSome').classList.remove('hidden');
}

function downloadSeedFile() {
  const fp = $('seedFp').textContent;
  const out = {
    qrac: 'seed-v1',
    warning: 'SECRET. Whoever has this file controls the QRAC.me accounts derived from it. Test networks only.',
    mnemonic: S.mnemonic,
    words: 24,
    bip39Passphrase: '',
    fingerprint: fp,
    createdAt: new Date().toISOString(),
  };
  J.downloadBlob(new Blob([JSON.stringify(out, null, 1)], { type: 'application/json' }), `qrac-seed-${fp.slice(2, 10)}.json`);
}

async function useSeed(m, how) {
  m = normalizeMnemonic(m);
  mnemonicToEntropy(m, S.words); // validates count, words and checksum
  J.saveMnemonic(m);
  await loadSeed(m);
  log(`${how}. Stored in this browser (developer mode).`);
}

async function newSeed() {
  if (S.mnemonic && !confirm('Replace the current seed in this browser?')) return;
  await useSeed(generateMnemonic(S.words), 'New 24-word seed created');
  downloadSeedFile();
  log('Seed file downloaded (keep it secret; you need it to restore).');
}
$('btnNewSeed').onclick = () => guard('Create seed', newSeed);
$('btnDownloadSeed').onclick = () => downloadSeedFile();
$('btnShowImport').onclick = () => $('importBox').classList.toggle('hidden');
$('btnImportSeed').onclick = () => guard('Import', async () => {
  await useSeed($('importWords').value, 'Seed imported from typed words');
  $('importWords').value = '';
  log('Accounts with past activity are locked until you restore them from the chain (Account tab, Status).');
});
async function importSeedFile(f) {
  const text = (await f.text()).trim();
  let m = text;
  if (text.startsWith('{')) {
    const data = JSON.parse(text);
    if (data.qrac !== 'seed-v1' || !data.mnemonic) throw new Error('not a QRAC.me seed file');
    m = data.mnemonic;
  }
  await useSeed(m, `Seed imported from ${f.name}`);
  log('Accounts with past activity are locked until you restore them from the chain (Account tab, Status).');
}
$('fileSeed').onchange = (ev) => guard('Import seed file', async () => {
  const f = ev.target.files[0];
  if (!f) return;
  ev.target.value = '';
  await importSeedFile(f);
});
$('btnRevealSeed').onclick = () => {
  const el = $('revealWords');
  if (el.classList.toggle('hidden')) el.innerHTML = '';
  else renderWords(el, S.mnemonic);
};
$('btnForgetSeed').onclick = () => {
  if (!confirm('Remove the 24 words from this browser? Without them (or a backup) you lose control of your QRAC.me accounts.')) return;
  J.forgetMnemonic();
  location.reload();
};

// ---------------------------------------------------------------------------------------------
// network
// ---------------------------------------------------------------------------------------------

$('netMode').onchange = () => $('localSignerBox').classList.toggle('hidden', $('netMode').value !== 'local');

/** Wallet events are a convenience only. Some wallets (e.g. Brave) expose a locked Proxy whose
 *  `on` property throws when read, so failures here must never break the connection. */
let walletEventsHooked = false;
function subscribeWalletEvents() {
  if (walletEventsHooked) return;
  walletEventsHooked = true;
  try {
    const eth = window.ethereum;
    const on = eth && typeof eth.on === 'function' ? eth.on.bind(eth) : null;
    if (!on) return;
    on('chainChanged', () => location.reload());
    on('accountsChanged', () => connect().catch((e) => log(explain(e))));
  } catch (e) {
    log('Wallet change events unavailable in this wallet (switching account or network needs a manual "Connect").');
  }
}

async function connect() {
  S.chainId = null; // only set once the connection fully succeeded
  S.mode = $('netMode').value;
  if (S.mode === 'injected') {
    if (!window.ethereum) throw new Error('no browser wallet found (install MetaMask or use the local dev node)');
    S.provider = new E.BrowserProvider(window.ethereum);
    await S.provider.send('eth_requestAccounts', []);
    S.signer = await S.provider.getSigner();
    subscribeWalletEvents();
  } else {
    S.provider = new E.JsonRpcProvider(location.origin + '/rpc', undefined, { batchMaxCount: 1 });
    const info = await S.provider.send('qrac_devInfo', []);
    const sel = $('localSigner');
    if (!sel.options.length) {
      const names = ['deployer / funder', 'relayer', 'recipient', 'attacker', 'fresh EOA'];
      sel.innerHTML = info.accounts.map((a, i) => `<option value="${a}">#${i} ${names[i] || 'test EOA'} · ${short(a)}</option>`).join('');
      sel.onchange = () => connect().catch((e) => log(explain(e)));
    }
    S.signer = await S.provider.getSigner(sel.value);
    S.devInfo = info;
    // the dev node is a fresh chain: always use its pre-deployed shared contracts
    S.settings.verifiers = { ...(S.settings.verifiers || {}), [info.chainId]: info.verifier };
    if (info.factory) S.settings.factories = { ...(S.settings.factories || {}), [info.chainId]: info.factory };
    J.saveSettings(S.settings);
  }
  S.submitter = await S.signer.getAddress();
  const chainId = (await S.provider.getNetwork()).chainId.toString();
  const known = S.known?.[chainId] || {};
  if (known.profile) { // decided before the page counts as connected: nothing may be prepared for that chain here
    S.chainId = null;
    throw new Error(`chain ${chainId} (${known.name || 'frame transactions'}) has its own page: open daisugi/ (its accounts must not be used from here)`);
  }
  S.chainId = chainId;
  if (known.verifier && !S.settings.verifiers?.[S.chainId]) {
    S.settings.verifiers = { ...(S.settings.verifiers || {}), [S.chainId]: known.verifier };
  }
  if (known.factory && !S.settings.factories?.[S.chainId]) {
    S.settings.factories = { ...(S.settings.factories || {}), [S.chainId]: known.factory };
  }
  J.saveSettings(S.settings);
  const bal = await S.provider.getBalance(S.submitter);
  $('netPill').textContent = `chain ${S.chainId} · ${short(S.submitter)}`;
  $('netPill').className = 'pill ok';
  $('netInfo').innerHTML = `
    <dt>Chain ID</dt><dd>${S.chainId}${S.mode === 'local' ? ' (local dev node)' : ''}</dd>
    <dt>Gas-paying wallet</dt><dd>${addrLink(S.submitter)}</dd>
    <dt>Its balance</dt><dd>${E.formatEther(bal)} ETH</dd>`;
  $('verifierAddr').value = S.settings.verifiers?.[S.chainId] || '';
  $('factoryAddr').value = S.settings.factories?.[S.chainId] || '';
  log(`Connected: chain ${S.chainId}, gas payer ${S.submitter}`);
  renderAccountSelect();
  await refresh();
}
$('btnConnect').onclick = () => guard('Connect', connect);

$('btnSaveVerifier').onclick = () => guard('Save verifier', async () => {
  requireConnected();
  const a = E.getAddress($('verifierAddr').value.trim());
  if ((await S.provider.getCode(a)) === '0x') throw new Error('no contract at that address on this chain');
  S.settings.verifiers = { ...(S.settings.verifiers || {}), [S.chainId]: a };
  J.saveSettings(S.settings);
  log(`Verifier for chain ${S.chainId}: ${a}`);
});
$('btnDeployVerifier').onclick = () => guard('Deploy verifier', async () => {
  requireConnected();
  const f = new E.ContractFactory(S.art.LMSVerifier.abi, S.art.LMSVerifier.bytecode, S.signer);
  log('Deploying LMSVerifier… confirm in your wallet.');
  const c = await f.deploy();
  await c.waitForDeployment();
  const a = await c.getAddress();
  $('verifierAddr').value = a;
  S.settings.verifiers = { ...(S.settings.verifiers || {}), [S.chainId]: a };
  J.saveSettings(S.settings);
  log(`LMSVerifier deployed at ${a}`);
});

function factoryAddress() {
  return S.settings.factories?.[S.chainId] || null;
}
function factoryContract(runner) {
  const f = factoryAddress();
  if (!f) throw new Error('set or deploy the factory first (Setup tab)');
  return new E.Contract(f, S.art.QRACFactory.abi, runner || S.provider);
}

$('btnSaveFactory').onclick = () => guard('Save factory', async () => {
  requireConnected();
  const a = E.getAddress($('factoryAddr').value.trim());
  if ((await S.provider.getCode(a)) === '0x') throw new Error('no contract at that address on this chain');
  const v = await new E.Contract(a, S.art.QRACFactory.abi, S.provider).verifier();
  const mine = S.settings.verifiers?.[S.chainId];
  if (mine && v.toLowerCase() !== mine.toLowerCase()) log(`Note: this factory uses verifier ${v}, not ${mine}.`);
  S.settings.factories = { ...(S.settings.factories || {}), [S.chainId]: a };
  J.saveSettings(S.settings);
  log(`Factory for chain ${S.chainId}: ${a}`);
  await updatePredicted();
});
$('btnDeployFactory').onclick = () => guard('Deploy factory', async () => {
  requireConnected();
  const verifier = S.settings.verifiers?.[S.chainId];
  if (!verifier) throw new Error('set or deploy the verifier first');
  const f = new E.ContractFactory(S.art.QRACFactory.abi, S.art.QRACFactory.bytecode, S.signer);
  log('Deploying QRACFactory (it also deploys the shared, locked account logic)… confirm in your wallet.');
  const c = await f.deploy(verifier);
  await c.waitForDeployment();
  const a = await c.getAddress();
  $('factoryAddr').value = a;
  S.settings.factories = { ...(S.settings.factories || {}), [S.chainId]: a };
  J.saveSettings(S.settings);
  log(`QRACFactory deployed at ${a} (implementation ${await c.implementation()})`);
  await updatePredicted();
});

/** Show the account's address before it exists (CREATE2 prediction from the public key). */
async function updatePredicted() {
  const el = $('predictedAddr');
  const a = currentAccount();
  if (!a || a.address) return;
  if (!S.provider || !factoryAddress()) {
    el.textContent = 'connect and set the factory to see it';
    return;
  }
  const f = factoryContract();
  const pk = (await getTree(S.chainId, a.accountIndex, 0)).publicKey; // from the seed, never from the journal (M-01)
  if (pk.toLowerCase() !== String(a.trees?.[0]?.publicKey).toLowerCase()) {
    el.textContent = 'this journal record is not of the 24-word key loaded: no address shown';
    return;
  }
  const [addr, minted] = await Promise.all([f.predictAddress(pk), f.isMinted(pk)]);
  const balance = await S.provider.getBalance(addr);
  el.innerHTML = `${addrLink(addr)} ${minted ? '<span class="pill ok">minted</span>' : '<span class="pill warn">not minted yet</span>'}
    <span class="small muted">· balance ${E.formatEther(balance)} ETH</span>`;
}

// ---------------------------------------------------------------------------------------------
// key trees
// ---------------------------------------------------------------------------------------------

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

/** Secret-bearing tree material for (chain, index, epoch). Tree nodes are cached; secrets stay in memory. */
async function getTree(chainId, idx, epoch, progressEl) {
  requireSeed();
  const key = `${chainId}.${idx}.${epoch}`;
  if (S.trees.has(key)) return S.trees.get(key);
  const { seed, I } = await deriveTree(S.bip39Seed, BigInt(chainId), idx, epoch);
  let T = J.cachedTree(chainId, idx, epoch, S.mnemonic);
  if (!T) {
    const bar = progressEl?.querySelector('div');
    progressEl?.classList.remove('hidden');
    const res = await buildInWorker(I, seed, (p) => { if (bar) bar.style.width = `${(p * 100).toFixed(0)}%`; });
    T = res.T;
    J.cacheTree(chainId, idx, epoch, T, S.mnemonic);
    log(`Key tree (chain ${chainId}, account #${idx}, epoch ${epoch}) built in ${(res.ms / 1000).toFixed(2)} s.`);
    progressEl?.classList.add('hidden');
  }
  const publicKey = E.hexlify(lms.publicKey(LMS_TYPE, OTS_TYPE, I, T));
  const tree = { seed, I, T, publicKey };
  S.trees.set(key, tree);
  return tree;
}

// ---------------------------------------------------------------------------------------------
// accounts
// ---------------------------------------------------------------------------------------------

function renderAccountSelect() {
  const j = J.loadJournal();
  const list = Object.values(j.accounts).filter((a) => a.chainId === S.chainId).sort((a, b) => a.accountIndex - b.accountIndex);
  const sel = $('acctSelect');
  sel.innerHTML = list.length
    ? list.map((a) => `<option value="${esc(a.id)}">#${Number(a.accountIndex)} · ${a.address ? esc(short(a.address)) : 'not deployed yet'}${a.locked ? ' (locked)' : ''}</option>`).join('')
    : '<option value="">(none yet)</option>';
  if (S.current && list.some((a) => a.id === S.current)) sel.value = S.current;
  else S.current = list[0]?.id || null;
  $('acctIndex').value = list.length ? Math.max(...list.map((a) => a.accountIndex)) + 1 : 0;
  const a = currentAccount();
  $('deployBox').classList.toggle('hidden', !a || !!a.address);
  if (a && !a.address) {
    $('pubKeyOut').value = a.trees[0].publicKey;
    updatePredicted().catch((e) => log('Address prediction failed: ' + explain(e)));
  }
}
$('acctSelect').onchange = () => {
  S.current = $('acctSelect').value || null;
  renderAccountSelect();
  refresh().catch((e) => log('Refresh failed: ' + explain(e)));
};

async function genTree(idx) {
  requireConnected();
  requireSeed();
  if (!Number.isSafeInteger(idx) || idx < 0 || idx > 0xffffffff) throw new Error('account number must be a whole number from 0 to 4294967295');
  const id = J.accountId(S.chainId, idx);
  $('treeStatus').textContent = 'Building 1,024 one-time keys in a background worker…';
  const tree = await getTree(S.chainId, idx, 0, $('treeProgress'));
  const old = J.loadJournal().accounts[id];
  if (old?.trees?.[0]?.publicKey && old.trees[0].publicKey.toLowerCase() !== tree.publicKey.toLowerCase()) {
    throw new Error(`account number ${idx} on this chain belongs to another 24-word key in this browser's journal: use another number`);
  }
  await J.withJournal((j) => {
    j.accounts[id] ??= {
      id, chainId: S.chainId, accountIndex: idx, address: null, lmsType: LMS_TYPE, otsType: OTS_TYPE,
      currentEpoch: 0, trees: { 0: { I: E.hexlify(tree.I), publicKey: tree.publicKey, nextLeaf: 0 } }, locked: null,
    };
  });
  S.current = id;
  $('treeStatus').textContent = `Account #${idx}: key tree ready. Public key below.`;
  renderAccountSelect();
  $('pubKeyOut').value = tree.publicKey;
  return id;
}
$('btnGenTree').onclick = () => guard('Key generation', () => genTree(Number($('acctIndex').value)));

$('btnDeployAccount').onclick = () => guard('Deploy account', async () => {
  requireConnected();
  const a = currentAccount();
  if (!a) throw new Error('generate a key tree first');
  const verifier = S.settings.verifiers?.[S.chainId];
  if (!verifier) throw new Error('set or deploy the shared verifier first (Setup tab)');
  const pk = (await getTree(S.chainId, a.accountIndex, 0, $('treeProgress'))).publicKey;
  if (pk.toLowerCase() !== String(a.trees?.[0]?.publicKey).toLowerCase()) throw new Error('this journal record is not of the 24-word key loaded');
  // one key tree, one account: two contracts accepting the same keys would see one key sign two messages
  if (a.address && (await checkBinding(a)).ok) throw new Error(`account #${a.accountIndex} already has an account (${a.address}): use another number`);
  if (factoryAddress() && (await factoryContract().isMinted(pk))) {
    throw new Error(`account #${a.accountIndex} of this key already has a factory account: use another number`);
  }
  const f = new E.ContractFactory(S.art.QRACAccount.abi, S.art.QRACAccount.bytecode, S.signer);
  log('Deploying QRACAccount… confirm in your wallet. The deploying wallet gets no rights over it.');
  const c = await f.deploy(verifier, pk);
  await c.waitForDeployment();
  const address = await c.getAddress();
  recordStandalone(address);
  await attach(address, { createdHere: true });
});

/** Standalone accounts this browser deployed, or that the user confirmed in Dev mode (finding M-01, F-3). */
function recordStandalone(address) {
  const list = S.settings.standalone?.[S.chainId] || [];
  S.settings.standalone = { ...(S.settings.standalone || {}), [S.chainId]: [...new Set([...list, address.toLowerCase()])] };
  J.saveSettings(S.settings);
  S.bound.clear();
}
const isRecordedStandalone = (address) => !!(S.settings.standalone?.[S.chainId] || []).includes(String(address).toLowerCase());

async function mintCurrent() {
  requireConnected();
  requireSeed();
  const a = currentAccount();
  if (!a) throw new Error('generate a key tree first');
  const pk = (await getTree(S.chainId, a.accountIndex, 0, $('treeProgress'))).publicKey; // from the seed (M-01)
  if (pk.toLowerCase() !== String(a.trees?.[0]?.publicKey).toLowerCase()) throw new Error('this journal record is not of the 24-word key loaded');
  const f = factoryContract(S.signer);
  const predicted = await f.predictAddress(pk);
  if (a.address && E.getAddress(a.address) !== E.getAddress(predicted) && (await checkBinding(a)).ok) {
    throw new Error(`account #${a.accountIndex} already has a standalone account (${a.address}): use another number`);
  }
  let createdHere = false;
  if (!(await f.isMinted(pk))) {
    log('Minting your QRAC.me account… confirm in your wallet. The minting wallet gets no rights over it.');
    const tx = await f.mint(pk);
    const r = await tx.wait();
    createdHere = r.status === 1;
    log(`Minted ${predicted} in block ${r.blockNumber}, gas used ${r.gasUsed} (tx ${tx.hash}).`);
  } else {
    log(`Account ${predicted} was already minted (not by this browser); attaching.`);
  }
  await attach(predicted, { createdHere });
  return predicted;
}

// ---------------------------------------------------------------------------------------------
// key safety on chain (finding A-01): which keys the chain shows as used, locks, restore
// ---------------------------------------------------------------------------------------------

/** One-time keys of `epoch` the account marks as used, read from its storage (4 words of 256 bits) at one block. */
async function usedLeaves(address, epoch, blockTag = 'latest') {
  const coder = E.AbiCoder.defaultAbiCoder();
  const words = await Promise.all([0n, 1n, 2n, 3n].map((w) => S.provider.getStorage(address,
    E.keccak256(coder.encode(['uint256', 'uint256'], [(BigInt(epoch) << 32n) | w, USED_LEAVES_SLOT])), blockTag)));
  const used = [];
  words.forEach((v, w) => {
    const bits = BigInt(v);
    for (let i = 0; i < 256; i++) if ((bits >> BigInt(i)) & 1n) used.push(w * 256 + i);
  });
  const last = used.length ? used[used.length - 1] : -1;
  // the storage layout is the contract's: cross-check with the contract's own views (a wrong slot, or a node answering
  // zero, must not read as "no key used"): a set bit must be used, and at epoch 0 every nonce step used one key
  const c = accountContract(address);
  const fine = last >= 0 ? await c.isLeafUsed(epoch, last, { blockTag })
    : Number(epoch) !== 0 || (await c.nonce({ blockTag })) === 0n;
  if (!fine) throw new Error('the account\'s storage does not read as expected: refusing to sign');
  return { used, last };
}

async function lockAccount(a, reason, kind = 'unknown-activity') {
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (!acct || (acct.locked && acct.lockKind !== 'restoring')) return; // keep the first reason
    [acct.locked, acct.lockKind] = [reason, kind];
  });
  log(`Account #${a.accountIndex} locked: ${reason}`);
}

/**
 * The account must be the one this seed's key creates (finding M-01): the factory's clone for the epoch-0 key derived
 * from the seed, or a standalone account this browser deployed (or the user confirmed in Dev mode) that installed that
 * key and runs the key of the seed for its current epoch. Anyone can deploy the account code with someone else's public
 * key, so code and key alone never make an account the user's. The journal's copy of the address or key never counts.
 */
async function checkBinding(a) {
  const key = `${S.chainId}|${a.id}|${a.address}|${factoryAddress()}`;
  if (S.bound.has(key)) return S.bound.get(key);
  const pk0 = (await getTree(S.chainId, a.accountIndex, 0, $('treeProgress'))).publicKey;
  let res;
  if (String(a.trees?.[0]?.publicKey).toLowerCase() !== pk0.toLowerCase()) {
    res = { ok: false, why: 'this journal record is not of the 24-word key loaded (another key for this account number)' };
  } else if (!a.address) {
    res = { ok: false, why: 'the account is not deployed yet' };
  } else if (factoryAddress() && E.getAddress(await factoryContract().predictAddress(pk0)) === E.getAddress(a.address)) {
    res = { ok: true, how: 'factory account' };
  } else if (isRecordedStandalone(a.address)) {
    const c = accountContract(a.address);
    const code = await S.provider.getCode(a.address);
    const [used0, ep, pk] = code === '0x' ? [false, null, null]
      : await Promise.all([c.keyFingerprintUsed(E.keccak256(pk0)), c.epoch(), c.publicKey()]); // a node error is thrown, not cached
    const seedPk = ep === null ? null : (await getTree(S.chainId, a.accountIndex, Number(ep), $('treeProgress'))).publicKey;
    res = used0 && pk && seedPk && pk.toLowerCase() === seedPk.toLowerCase()
      ? { ok: true, how: 'standalone account' }
      : { ok: false, why: `the standalone account ${a.address} does not run this seed's keys` };
  } else {
    res = { ok: false, why: `the address ${a.address} is not this key's factory account. If you deployed it yourself, attach it in Dev mode (Account tab) and confirm` };
  }
  S.bound.set(key, res);
  return res;
}

/** This browser signed a rotation into `ep`, and one of its rotations is the one that landed (its key is marked used). */
async function ownRotation(a, ep) {
  const rots = J.loadJournal().log.filter((e) => e.accountId === a.id && !e.imported && e.kind === enc.KIND.ROTATE
    && e.epoch === ep - 1 && e.signature && !NOT_SIGNED.includes(e.status));
  for (const rot of rots) if (await accountContract(a.address).isLeafUsed(ep - 1, rot.leaf)) return true;
  return false;
}

/**
 * Before reserving a key: the chain must show no key at or past it as used (else another device is ahead), and the
 * last used key must be at most MAX_AHEAD keys behind (that is what makes restoring safe). Either way: lock.
 */
async function checkAhead(a, epoch, leaf) {
  const { used } = await usedLeaves(a.address, epoch);
  const ahead = used.filter((l) => l >= leaf);
  if (ahead.length) {
    await lockAccount(a, `one-time keys from #${ahead[0]} on (epoch ${epoch}) were used by another browser or device. ${LOCK_TEXT}`);
    throw new Error('another browser or device used this account ahead of this one: restore it from the chain');
  }
  if (leaf < MAX_AHEAD || used.some((l) => l >= leaf - MAX_AHEAD)) return;
  await lockAccount(a, `${MAX_AHEAD} one-time keys in a row were spent without a confirmed action. ${LOCK_TEXT}`);
  throw new Error(`${MAX_AHEAD} one-time keys in a row were spent without a confirmed action: restore the account from the chain`);
}

/**
 * Restore an account whose journal is behind or lost (another browser, an old backup). Every page signs at most
 * MAX_AHEAD keys past the last one used on chain, so keys up to last + MAX_AHEAD may hold signatures that never landed:
 * they are retired. Key last + MAX_AHEAD + 1 signs the restoring action: a CANCEL of the current nonce (a ROTATE to the
 * next key tree when that key is one of the last 8, kept for rotations), open to any submitter and with no expiry, so
 * its bytes depend only on the chain state (account, epoch, nonce, key). The account unlocks only when a delivery that
 * carries this browser's own tag is confirmed: a twin browser restoring at the same time, even with the same wallet,
 * stays locked.
 *
 * Limit of the account contract (a sequential nonce, no key floor): a restoring action that does not land (another
 * device used the nonce first) leaves a signature of its key that the chain does not show. Another device that keeps
 * signing reaches that key after about 64 actions. So a restore that did not go through must be finished from the same
 * browser before any other device signs again; the page says so and keeps saying it until a restore lands.
 */
async function restoreFromChain(onStep = () => {}) {
  requireConnected();
  requireSeed();
  let a = requireAttached();
  if (a.lockKind === 'restoring') {
    await settleRestore(a);
    a = J.loadJournal().accounts[a.id]; // the same account, even if the selection moved meanwhile
    const pending = J.loadJournal().log.find((e) => e.id === a.restoreId && e.txHash);
    if (!a.locked) return { ok: true, settled: true, leaf: pending?.leaf, last: pending?.last }; // confirmed meanwhile
    if (a.lockKind === 'restoring' && pending && pending.status === 'submitted'
      && !(await S.provider.getTransactionReceipt(pending.txHash)) && (await S.provider.getTransaction(pending.txHash))) {
      throw new Error('the restoring action is still waiting to be included: check again in a minute');
    }
  }
  const bind = await checkBinding(a);
  if (!bind.ok) throw new Error(bind.why);
  const blk = await S.provider.getBlock('latest');
  if (S.mode !== 'local' && Math.abs(Number(blk.timestamp) - Date.now() / 1000) > 120) {
    throw new Error('the network view is not fresh (a node behind, or this computer\'s clock is off): try again in a minute');
  }
  const tag = blk.number;
  const c = accountContract(a.address);
  const [epochBn, nonceBn, pk] = await Promise.all([c.epoch({ blockTag: tag }), c.nonce({ blockTag: tag }), c.publicKey({ blockTag: tag })]);
  const ep = Number(epochBn);
  onStep('scan');
  const { last } = await usedLeaves(a.address, ep, tag);
  if ((await S.provider.getBlockNumber()) < tag) throw new Error('the network view went backwards during the scan: try again');
  const leaf = last + 1 + RESTORE_GAP;
  if (leaf >= CAPACITY) {
    throw new Error(`no one-time key of this key tree is left past the safety gap (last used #${last}): this account cannot be restored safely; use another account number`);
  }
  const tree = await getTree(S.chainId, a.accountIndex, ep, $('treeProgress'));
  if (tree.publicKey.toLowerCase() !== pk.toLowerCase()) throw new Error(`the account's key (epoch ${ep}) is not this seed's`);
  if (await c.isLeafUsed(ep, leaf, { blockTag: tag })) throw new Error('the account\'s storage does not read as expected: refusing to sign');
  // the last keys of a tree are kept for rotations: a restore that lands there rotates to the next tree instead
  const rotate = leaf >= CAPACITY - J.RENEWAL_RESERVE;
  const next = rotate ? await getTree(S.chainId, a.accountIndex, ep + 1, $('treeProgress')) : null;
  const kind = rotate ? enc.KIND.ROTATE : enc.KIND.CANCEL;
  const payload = rotate ? enc.rotatePayload(next.publicKey, ep + 1) : '0x';
  const header = { epoch: ep, nonce: nonceBn.toString(), kind, allowedSubmitter: E.ZeroAddress, validAfter: 0, validUntil: 0 };
  const message = enc.authorizationMessage(S.chainId, a.address, header, leaf, payload);
  const remote = await c.authorizationMessage(enc.headerTuple(header), leaf, payload);
  if (remote.toLowerCase() !== message.toLowerCase()) throw new Error('local encoding differs from the contract: refusing to sign');
  const id = `${a.id}:${ep}:${leaf}`;
  // a signature of this browser with the same key for another message (or past it) must never get a twin
  const conflict = (j) => j.log.find((e) => e.accountId === a.id && e.epoch === ep && e.leaf >= leaf && !NOT_SIGNED.includes(e.status)
    && !(e.anchor && e.id === id && e.message === message));
  if (conflict(J.loadJournal())) {
    throw new Error(`this browser already holds a signature of one-time key #${leaf} or later for another message (the `
      + 'account\'s nonce moved without a newer key being used). Restoring unblocks once any action of an up-to-date device '
      + 'lands; or use another account number');
  }
  const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree.I, seed: tree.seed, T: tree.T }, leaf, E.getBytes(message));
  if (!lms.verify(E.getBytes(tree.publicKey), E.getBytes(message), sig)) throw new Error('self-verification failed');
  const signature = E.hexlify(sig);
  const at = new Date().toISOString();
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (!acct || acct.address !== a.address || String(acct.trees?.[0]?.publicKey).toLowerCase() !== String(a.trees?.[0]?.publicKey).toLowerCase()) {
      throw new Error('this account changed in another tab: try again');
    }
    if (conflict(j)) throw new Error('this browser signed one-time keys at or past the restore point');
    // the seed's own keys, whatever an imported file wrote for these epochs (counters only move forward)
    acct.trees[ep] = { ...(acct.trees[ep] || { nextLeaf: 0 }), I: E.hexlify(tree.I), publicKey: tree.publicKey };
    acct.trees[ep].nextLeaf = Math.max(acct.trees[ep].nextLeaf, leaf + 1);
    if (rotate) acct.trees[ep + 1] = { ...(acct.trees[ep + 1] || { nextLeaf: 0 }), I: E.hexlify(next.I), publicKey: next.publicKey };
    acct.currentEpoch = ep;
    acct.locked = 'restoring from the chain: waiting for the restoring action to be confirmed';
    acct.lockKind = 'restoring';
    acct.restoreId = id;
    acct.restorePending = { leaf, epoch: ep, at };
    // the entry is always written from what was just computed: an entry with this id from an imported file (another
    // device's account, payload or delivery mark) is never reused; only this browser's own mark is kept on a re-send
    const prior = j.log.find((e) => e.id === id);
    const ownTag = prior && prior.anchor && !prior.imported && prior.message === message ? prior.tag : null;
    j.log = j.log.filter((e) => e.id !== id);
    j.log.push({ id, accountId: a.id, chainId: S.chainId, account: a.address, epoch: ep, leaf, kind, nonce: header.nonce,
      header: jsonable(header), payload, anchor: true, last, status: 'signed', message, signature, signedBlock: tag,
      tag: ownTag || E.hexlify(E.randomBytes(16)), // marks this browser's deliveries (calldata suffix the contract ignores)
      summary: `restore from the chain: keys up to #${leaf - 1} retired, restoring ${rotate ? `ROTATE to key epoch ${ep + 1}` : 'CANCEL'} with key #${leaf}`,
      createdAt: at });
  });
  log(`Account #${a.accountIndex}: restoring ${rotate ? 'ROTATE' : 'CANCEL'} signed with one-time key #${leaf} (last used on chain: #${last}).`);
  onStep('signed', { leaf, last });
  const entry = J.loadJournal().log.find((e) => e.id === id);
  try {
    await submitAuthorization(entry, entry.id);
  } catch (e) {
    if (J.loadJournal().accounts[a.id]?.lockKind === 'restoring' && J.loadJournal().log.find((x) => x.id === id)?.status !== 'submitted') {
      await failRestore(a, `the restoring action did not go through (${explain(e)})`);
    }
    await refresh().catch(() => {});
    throw e;
  }
  const done = J.loadJournal().accounts[a.id];
  return { ok: !done.locked, leaf, last };
}

/**
 * The restoring action failed or was overtaken: back to the restore lock (restoring again skips further). Its signature
 * may be public, so the account keeps a warning until a restore of this browser lands (see restoreFromChain).
 */
async function failRestore(a, why) {
  await J.withJournal((j) => {
    const acct = j.accounts[a.id];
    if (acct?.lockKind === 'restoring') {
      acct.locked = `${why}. Restore again from this browser before signing from any other device: the restoring `
        + `signature of one-time key #${acct.restorePending?.leaf ?? '?'} may be public, and another device could reach that key. ${LOCK_TEXT}`;
      acct.lockKind = 'unknown-activity';
    }
  });
  log(`Account #${a.accountIndex}: ${why}.`);
}

/** The anchor landed through a transaction that carries this browser's tag (its own, or a copy someone delivered). */
async function landedWithMyTag(entry, fromBlock) {
  if (!entry.tag || entry.imported) return null;
  if (!(await accountContract(entry.account).isLeafUsed(entry.epoch, entry.leaf))) return null; // the anchor never landed
  const ev = S.accountIface.getEvent('AuthorizationUsed');
  const start = Math.max(0, Math.min(Number(entry.signedBlock ?? fromBlock), fromBlock) - 5);
  // a copy that landed did so before this browser's delivery reverted: the range ends at that block
  const logs = await S.provider.getLogs({
    address: entry.account, fromBlock: start, toBlock: fromBlock,
    topics: [ev.topicHash, E.zeroPadValue(E.toBeHex(BigInt(entry.nonce)), 32), E.zeroPadValue(E.toBeHex(entry.epoch), 32)],
  });
  for (const l of logs) {
    // the authorization that landed must be this anchor (its key), not any action of that nonce wrapped with the mark
    const parsed = S.accountIface.parseLog(l);
    if (!parsed || BigInt(parsed.args.leaf) !== BigInt(entry.leaf) || Number(parsed.args.kind) !== Number(entry.kind)) continue;
    const tx = await S.provider.getTransaction(l.transactionHash);
    if (tx && String(tx.data).toLowerCase().endsWith(entry.tag.slice(2).toLowerCase())
      && (await accountContract(entry.account).isLeafUsed(entry.epoch, entry.leaf))) {
      return S.provider.getTransactionReceipt(l.transactionHash);
    }
  }
  return null;
}

/** A restore whose delivery this browser sent: settle it from its receipt (the page may have closed meanwhile). */
async function settleRestore(a) {
  if (a.lockKind !== 'restoring' || !a.restoreId) return;
  const e = J.loadJournal().log.find((x) => x.id === a.restoreId && !x.imported);
  if (!e || e.status !== 'submitted' || !e.txHash) return;
  const r = await S.provider.getTransactionReceipt(e.txHash);
  if (!r) return;
  if (r.status === 1) { await confirmed(e, r); return; }
  let mine = null;
  let note = 'reverted on-chain';
  try { mine = await landedWithMyTag(e, r.blockNumber); } catch (err) { // fail closed: restore again (65 keys more)
    note = `reverted on-chain; whether a copy of it landed could not be checked (${explain(err)})`;
  }
  if (mine?.status === 1) { await confirmed(e, mine); return; }
  await J.updateEntry(e.id, { status: 'reverted', note });
  await failRestore(a, 'the restoring action reverted on-chain (another action used the nonce first)');
}

/** Settle a pending restore without signing anything: confirmed, still waiting, or not included (then restore again). */
async function checkRestore() {
  requireConnected();
  let a = requireAttached();
  if (a.lockKind !== 'restoring') return { state: a.locked ? 'locked' : 'unlocked' };
  await settleRestore(a);
  a = J.loadJournal().accounts[a.id]; // the same account, even if the selection moved meanwhile
  if (a.lockKind !== 'restoring') return { state: a.locked ? 'locked' : 'unlocked' };
  const e = J.loadJournal().log.find((x) => x.id === a.restoreId);
  if (e?.txHash && ((await S.provider.getTransactionReceipt(e.txHash))?.status === 1 || (await S.provider.getTransaction(e.txHash)))) {
    return { state: 'waiting' }; // not mined yet, or mined and not readable from this node yet
  }
  await failRestore(a, 'the restoring action was not included');
  return { state: 'locked' };
}

/** Own deliveries still 'submitted' (the page closed, or the node gave no answer): settle them from their receipts. */
async function settleSubmitted(a) {
  const open = J.loadJournal().log.filter((e) => e.accountId === a.id && !e.imported && !e.anchor && e.status === 'submitted' && e.txHash);
  for (const e of open) {
    const r = await S.provider.getTransactionReceipt(e.txHash).catch(() => null);
    if (!r) continue;
    if (r.status === 1) await confirmed(e, r);
    else await J.updateEntry(e.id, { status: 'reverted', note: 'reverted on-chain' });
  }
}

/** A delivery of this browser was confirmed: record it; a rotation moves the epoch; a restore unlocks the account. */
async function confirmed(entry, r) {
  const cur = J.loadJournal().log.find((x) => x.id === entry.id);
  if (cur?.anchor) {
    // only a transaction with this browser's tag counts: a twin's identical restoring action does not unlock this one
    const tx = await S.provider.getTransaction(r.hash);
    if (!tx) throw new Error('the restoring transaction is not readable from this node yet: press Refresh in a minute');
    if (cur.imported || !cur.tag || !String(tx.data).toLowerCase().endsWith(cur.tag.slice(2).toLowerCase())) {
      await J.updateEntry(entry.id, { status: 'superseded', note: 'the restoring action landed without this browser\'s mark' });
      await failRestore(J.loadJournal().accounts[cur.accountId], 'the restoring action landed without this browser\'s mark '
        + '(another browser delivered it first, or the wallet wraps transactions: restoring needs an ordinary wallet account)');
      return cur;
    }
  }
  const e = await J.updateEntry(entry.id, { status: 'confirmed', gasUsed: String(r.gasUsed), block: r.blockNumber, txHash: r.hash });
  if (e.kind === enc.KIND.ROTATE) {
    await J.withJournal((j) => { j.accounts[e.accountId].currentEpoch = Math.max(j.accounts[e.accountId].currentEpoch || 0, e.epoch + 1); });
    log(`Rotation confirmed: now using key epoch ${e.epoch + 1}.`);
  }
  if (e.anchor) {
    await J.withJournal((j) => {
      const acct = j.accounts[e.accountId];
      if (acct.lockKind === 'restoring' && acct.restoreId === e.id) {
        [acct.locked, acct.lockKind] = [null, null];
        delete acct.restorePending;
      }
    });
    log(`Restored from the chain: the restoring action with key #${e.leaf} is confirmed. Signing is available again.`);
  }
  return e;
}
$('btnMint').onclick = () => guard('Mint', mintCurrent);

/**
 * Attach a deployed account to the selected journal record. It must be this seed's account (M-01). It is locked when
 * this browser did not create it and never used it, when the chain is at a key epoch this browser did not rotate to,
 * or when the chain shows keys at or past this browser's next key as used: another device may hold signatures this
 * journal does not know (A-01). Restoring from the chain unlocks it.
 */
async function attach(address, { createdHere = false, askStandalone = false } = {}) {
  requireConnected();
  requireSeed();
  const a = currentAccount();
  if (!a) throw new Error('generate (or select) the matching local account first');
  address = E.getAddress(address);
  if ((await S.provider.getCode(address)) === '0x') throw new Error('no contract at that address');
  if (a.address && E.getAddress(a.address) !== address && (await checkBinding(a)).ok) {
    throw new Error(`account #${a.accountIndex} already has an account (${a.address}): one key tree serves one account only`);
  }
  const pk0 = (await getTree(S.chainId, a.accountIndex, 0, $('treeProgress'))).publicKey;
  const clone = factoryAddress() && E.getAddress(await factoryContract().predictAddress(pk0)) === address;
  if (!clone && factoryAddress() && (await factoryContract().isMinted(pk0))) {
    throw new Error(`account #${a.accountIndex} of this key already has a factory account: a second account with the same one-time keys is refused`);
  }
  if (!clone && !isRecordedStandalone(address) && askStandalone) {
    const verifier = await accountContract(address).verifier().catch(() => '?');
    if (!confirm(`${address} is not the factory account of this key. Attach it only if YOU deployed it from this seed.

`
      + `Anyone can deploy the account code with your public key and a verifier of their choice (this one uses ${verifier}). `
      + 'Funds sent to such an account may be lost. Did you deploy it yourself?')) return;
    recordStandalone(address);
  }
  const bind = await checkBinding({ ...a, address });
  if (!bind.ok) throw new Error(`refusing to attach ${address}: ${bind.why}`);
  const c = accountContract(address);
  const [pk, epoch] = await Promise.all([c.publicKey(), c.epoch()]);
  const ep = Number(epoch);
  const tree = await getTree(S.chainId, a.accountIndex, ep, $('treeProgress'));
  if (pk.toLowerCase() !== tree.publicKey.toLowerCase()) {
    throw new Error(`this contract is not controlled by your seed's account #${a.accountIndex} (epoch ${ep})`);
  }
  const { used } = await usedLeaves(address, ep);
  const rotatedHere = ep > (a.currentEpoch || 0) && (await ownRotation({ ...a, address }, ep));
  let reason = null;
  await J.withJournal((j) => {
    const acc = j.accounts[a.id];
    acc.address = address;
    acc.trees[ep] = { ...(acc.trees[ep] || { nextLeaf: 0 }), I: E.hexlify(tree.I), publicKey: tree.publicKey }; // the seed's key
    if (createdHere) acc.createdHere = true; // created by this browser: attaching it again later is not a stranger's
    const known = acc.createdHere || j.log.some((e) => e.accountId === a.id && !e.imported);
    if (ep !== (acc.currentEpoch || 0)) {
      if (rotatedHere) acc.currentEpoch = ep;
      else reason = `the account is at key epoch ${ep} on chain, a rotation this browser did not make. ${LOCK_TEXT}`;
    }
    if (!reason && !createdHere && !known) {
      reason = `this account was created by another browser or device, which may hold signatures this browser does not know. ${LOCK_TEXT}`;
    }
    if (!reason && used.some((l) => l >= acc.trees[ep].nextLeaf)) {
      reason = `the chain shows one-time keys of this account used past this browser's journal. ${LOCK_TEXT}`;
    }
    if (reason && !acc.locked) [acc.locked, acc.lockKind] = [reason, 'unknown-activity'];
  });
  log(`Attached QRAC.me account ${address}${reason ? ` (locked: ${reason})` : ''}`);
  renderAccountSelect();
  await refresh();
}
$('btnAttach').onclick = () => guard('Attach', () => attach($('attachAddr').value.trim(), { askStandalone: true }));

async function refresh() {
  // bound to the account selected when it starts: if the selection moves while it reads, it stops without locking or
  // painting anything for the account now in use (QRAC-20261219-01)
  let a = currentAccount();
  const id = S.current;
  const own = () => J.loadJournal().accounts[id];
  const moved = () => S.current !== id;
  if (!S.provider || !a) {
    $('acctInfo').innerHTML = '<dt>Account</dt><dd class="muted">none selected</dd>';
    $('btnRestore').classList.add('hidden');
    return;
  }
  $('btnRestore').classList.add('hidden');
  if (!a.address) {
    $('acctInfo').innerHTML = `<dt>Account</dt><dd>#${Number(a.accountIndex)} · key tree ready, not deployed yet</dd>`;
    return;
  }
  // M-01: an address the seed's key does not control is never shown as the user's account
  let bind;
  try {
    bind = S.bip39Seed ? await checkBinding(a) : { ok: false, why: 'load the 24-word seed to check this account', unknown: true };
  } catch (e) {
    bind = { ok: false, why: `could not check this account right now (${explain(e)}): press Refresh`, unknown: true };
  }
  if (moved()) return;
  if (!bind.ok) {
    const pill = bind.unknown ? '<span class="pill warn">not checked</span>' : '<span class="pill bad">not your account</span>';
    $('acctInfo').innerHTML = `<dt>Account</dt><dd>#${Number(a.accountIndex)} · ${pill} ${esc(bind.why)}</dd>`;
    $('predictedAddr').textContent = '';
    $('tokenTable').innerHTML = '';
    return;
  }
  if (a.locked && !a.lockKind) { // locked by the previous version, whose way out (importing a journal) no longer unlocks
    await J.withJournal((j) => {
      const acct = j.accounts[a.id];
      if (acct.locked && !acct.lockKind) {
        acct.locked = `this browser saw activity of this account it did not know about. ${LOCK_TEXT}`;
        acct.lockKind = 'unknown-activity';
      }
    });
    a = own();
  }
  await settleRestore(a).catch((e) => log(`Restore check: ${explain(e)}`));
  await settleSubmitted(a).catch((e) => log(`Pending actions check: ${explain(e)}`));
  const c = accountContract(a.address);
  const [bal, epoch, nonce, verifier, pk] = await Promise.all([
    S.provider.getBalance(a.address), c.epoch(), c.nonce(), c.verifier(), c.publicKey(),
  ]);
  if (moved()) return;
  const ep = Number(epoch);
  if (ep !== (own().currentEpoch || 0)) {
    // only a rotation this browser signed, and the one that landed, is adopted (A-01); any other means another device
    if (ep > (own().currentEpoch || 0) && (await ownRotation(a, ep)) && own().trees[ep]) {
      await J.withJournal((j) => { j.accounts[a.id].currentEpoch = ep; });
    } else {
      await lockAccount(a, `the account is at key epoch ${ep} on chain, a rotation this browser did not make. ${LOCK_TEXT}`);
    }
  }
  if (ep === (own().currentEpoch || 0)) {
    const { used } = await usedLeaves(a.address, ep);
    const next = J.loadJournal().accounts[a.id].trees[ep]?.nextLeaf ?? 0;
    const ahead = used.filter((l) => l >= next);
    if (ahead.length) await lockAccount(a, `the chain shows one-time key #${ahead[0]} used, past this browser's journal (another browser or device). ${LOCK_TEXT}`);
  }
  a = own();
  const t = a.trees[a.currentEpoch];
  const left = Math.max(0, CAPACITY - J.RENEWAL_RESERVE - (t?.nextLeaf || 0));
  const seedPk = (await getTree(S.chainId, a.accountIndex, ep, $('treeProgress'))).publicKey; // the seed's, not the journal's
  if (moved()) return;
  const pkOk = seedPk.toLowerCase() === pk.toLowerCase();
  $('acctInfo').innerHTML = `
    <dt>Account address</dt><dd>${addrLink(a.address)} <span class="small muted">(${esc(bind.how)} of your key)</span></dd>
    <dt>Balance</dt><dd>${E.formatEther(bal)} ETH</dd>
    <dt>Key epoch (on-chain)</dt><dd>${ep}${ep !== a.currentEpoch ? ' <span class="pill bad">differs from local journal</span>' : ''}</dd>
    <dt>Action nonce</dt><dd>${nonce}</dd>
    <dt>One-time keys left</dt><dd>${left} for actions + ${J.RENEWAL_RESERVE} reserved for rotation (next key #${Number(t?.nextLeaf ?? NaN)})${(t?.nextLeaf ?? 0) >= 940 ? ' <span class="pill warn">rotate soon</span> past key #958 this account can no longer be restored from the chain' : ''}</dd>
    <dt>Public key matches seed</dt><dd>${pkOk ? '<span class="pill ok">yes</span>' : '<span class="pill bad">NO</span>'} (epoch ${ep})</dd>
    ${a.restorePending && a.lockKind !== 'restoring' ? `<dt>Restore</dt><dd><span class="pill warn">not finished</span> A restore started in this browser did not go through. Finish it here before any other device signs for this account.</dd>` : ''}
    <dt>Signing</dt><dd>${a.locked ? `<span class="pill bad">locked</span> ${esc(a.locked)}` : '<span class="pill ok">available</span>'}</dd>
    <dt>Verifier</dt><dd>${addrLink(verifier)}</dd>`;
  $('btnRestore').classList.toggle('hidden', !a.locked);
  // step 2 showed this line before the account existed; keep it current once it is on chain
  $('predictedAddr').innerHTML = `${addrLink(a.address)} <span class="pill ok">on chain</span>
    <span class="small muted">· balance ${E.formatEther(bal)} ETH</span>`;
  await renderTokens(a);
}
$('btnRefresh').onclick = () => guard('Refresh', refresh);
$('btnRestore').onclick = () => guard('Restore', async () => {
  if (!confirm(RESTORE_CONFIRM)) return;
  const r = await restoreFromChain();
  log(r.ok ? `Restored: one-time key #${r.leaf ?? '?'} signed the restoring action.` : 'Restore sent: not confirmed yet.');
});
async function fundCurrent(amount) {
  requireSeed();
  const a = requireAttached();
  const bind = await checkBinding(a);
  if (!bind.ok) throw new Error(`not funding ${a.address}: ${bind.why}`);
  const tx = await S.signer.sendTransaction({ to: a.address, value: E.parseEther(amount || '0') });
  log(`Funding tx ${tx.hash}`);
  await tx.wait();
  await refresh();
  return tx.hash;
}
$('btnFund').onclick = () => guard('Funding', () => fundCurrent($('fundAmount').value.trim() || '0'));

async function renderTokens(a) {
  const list = S.settings.tokens?.[a.id] || [];
  if (!list.length) { $('tokenTable').innerHTML = ''; return; }
  const rows = await Promise.all(list.map(async (t) => {
    const c = new E.Contract(t, ERC20_ABI, S.provider);
    const [sym, dec, bal] = await Promise.all([c.symbol().catch(() => '?'), c.decimals().catch(() => 18n), c.balanceOf(a.address).catch(() => 0n)]);
    return `<tr><td>${esc(sym)}</td><td>${addrLink(t)}</td><td>${E.formatUnits(bal, dec)}</td></tr>`;
  }));
  $('tokenTable').innerHTML = `<tr><th>Token</th><th>Address</th><th>Balance</th></tr>${rows.join('')}`;
}
$('btnAddToken').onclick = () => guard('Track token', async () => {
  const a = requireAttached();
  const t = E.getAddress($('tokenAddr').value.trim());
  S.settings.tokens = { ...(S.settings.tokens || {}) };
  S.settings.tokens[a.id] = [...new Set([...(S.settings.tokens[a.id] || []), t])];
  J.saveSettings(S.settings);
  $('tokenAddr').value = '';
  await renderTokens(a);
});

// ---------------------------------------------------------------------------------------------
// compose
// ---------------------------------------------------------------------------------------------

function syncCallFields() {
  const t = $('callType').value;
  document.querySelectorAll('[data-for]').forEach((el) => el.classList.toggle('hidden', !el.dataset.for.split(' ').includes(t)));
}
$('callType').onchange = syncCallFields;
syncCallFields();
$('submitPolicy').onchange = () => { $('customSubmitter').disabled = $('submitPolicy').value !== 'custom'; };

async function tokenDecimals(token) {
  try { return Number(await new E.Contract(token, ERC20_ABI, S.provider).decimals()); } catch { return 18; }
}

$('btnAddCall').onclick = () => guard('Add call', async () => {
  requireConnected();
  const t = $('callType').value;
  let call;
  if (t === 'eth') {
    const to = E.getAddress($('cTo').value.trim());
    const v = E.parseEther($('cAmount').value.trim() || '0');
    call = { target: to, value: v, data: '0x', checkReturn: false, label: `Send ${E.formatEther(v)} ETH to ${to}` };
  } else if (t === 'erc20transfer' || t === 'erc20approve') {
    const token = E.getAddress($('cToken').value.trim());
    const who = E.getAddress((t === 'erc20transfer' ? $('cTo') : $('cSpender')).value.trim());
    const dec = await tokenDecimals(token);
    const amt = E.parseUnits($('cAmount').value.trim() || '0', dec);
    const fn = t === 'erc20transfer' ? 'transfer' : 'approve';
    call = {
      target: token, value: 0n, data: erc20.encodeFunctionData(fn, [who, amt]), checkReturn: true,
      label: `${fn === 'transfer' ? 'Transfer' : amt === 0n ? 'Revoke approval of' : 'Approve'} ${E.formatUnits(amt, dec)} of token ${token} ${fn === 'transfer' ? 'to' : 'for spender'} ${who}`,
    };
  } else {
    const target = E.getAddress($('cTarget').value.trim());
    const data = $('cData').value.trim() || '0x';
    if (!E.isHexString(data) || data.length % 2) throw new Error('calldata must be 0x-prefixed hex');
    const v = E.parseEther($('cValue').value.trim() || '0');
    call = { target, value: v, data, checkReturn: $('cCheck').checked, label: `Raw call to ${target}` };
  }
  S.batch.push(call);
  renderBatch();
});

function describeCall(c) {
  let decoded = '';
  try {
    const d = erc20.parseTransaction({ data: c.data });
    if (d) decoded = `${d.name}(${d.args.map(String).join(', ')})`;
  } catch { /* unknown calldata stays raw */ }
  return `<div><b>${esc(c.label)}</b>
    <div class="small mono">target ${esc(c.target)} · value ${E.formatEther(c.value)} ETH · data ${esc(c.data.length > 74 ? c.data.slice(0, 74) + '…' : c.data)}${decoded ? ` · decoded ${esc(decoded)}` : ' · not decoded (raw)'} · return check ${c.checkReturn ? 'ON' : 'off'}</div></div>`;
}

function renderBatch() {
  if (!S.batch.length) { $('batchList').innerHTML = '<p class="muted small">No calls yet.</p>'; return; }
  $('batchList').innerHTML = S.batch.map((c, i) => `<div class="call">${describeCall(c)}
    <div class="row"><button class="secondary" data-up="${i}">↑</button><button class="secondary" data-del="${i}">✕</button></div></div>`).join('');
}
$('batchList').onclick = (e) => {
  const up = e.target.dataset.up, del = e.target.dataset.del;
  if (up !== undefined && +up > 0) [S.batch[+up - 1], S.batch[+up]] = [S.batch[+up], S.batch[+up - 1]];
  if (del !== undefined) S.batch.splice(+del, 1);
  renderBatch();
};

async function buildHeader(kind) {
  const a = requireAttached();
  if (a.locked) throw new Error('signing is locked: ' + a.locked);
  const c = accountContract(a.address);
  const [epoch, nonce] = await Promise.all([c.epoch(), c.nonce()]);
  if (Number(epoch) !== a.currentEpoch) throw new Error(`on-chain epoch ${epoch} differs from the local journal (${a.currentEpoch}); restore the account from the chain`);
  const policy = $('submitPolicy').value;
  let allowedSubmitter = E.ZeroAddress;
  if (policy === 'connected') allowedSubmitter = S.submitter;
  if (policy === 'custom') allowedSubmitter = E.getAddress($('customSubmitter').value.trim());
  const minutes = Number($('validMinutes').value || 0);
  const validUntil = minutes > 0 ? (await chainNow()) + minutes * 60 : 0;
  return { a, c, header: { epoch: Number(epoch), nonce: nonce.toString(), kind, allowedSubmitter, validAfter: 0, validUntil } };
}

/** Prepare an action for review: encoding cross-checked against the live contract, calls simulated. */
async function prepare(kind, payload, summary, calls = []) {
  const { a, c, header } = await buildHeader(kind);
  const candidate = a.trees[a.currentEpoch].nextLeaf;
  const local = enc.authorizationMessage(S.chainId, a.address, header, candidate, payload);
  const remote = await c.authorizationMessage(enc.headerTuple(header), candidate, payload);
  if (local.toLowerCase() !== remote.toLowerCase()) throw new Error('local encoding differs from the contract: refusing to sign');
  const sims = [];
  let simError = null;
  for (const call of calls) {
    try {
      await S.provider.call({ from: a.address, to: call.target, value: call.value, data: call.data });
      sims.push('<span class="pill ok">simulated OK</span>');
    } catch (e) {
      simError ??= explain(e);
      sims.push(`<span class="pill warn">simulation reverted: ${esc(explain(e))}</span>`);
    }
  }
  S.pending = { kind, header, payload, summary, accountId: a.id, account: a.address };
  $('reviewBody').innerHTML = `
    <dl class="kv">
      <dt>Chain / account</dt><dd>${S.chainId} · ${addrLink(a.address)}</dd>
      <dt>Action</dt><dd><b>${enc.KIND_NAME[kind]}</b>: ${esc(summary)}</dd>
      <dt>Key epoch / nonce</dt><dd>${header.epoch} / ${header.nonce}</dd>
      <dt>Allowed submitter</dt><dd>${header.allowedSubmitter === E.ZeroAddress ? 'anyone (open)' : `<code>${header.allowedSubmitter}</code> only`}</dd>
      <dt>Valid until</dt><dd>${header.validUntil ? new Date(header.validUntil * 1000).toLocaleString() : 'no expiry'}</dd>
      <dt>One-time key</dt><dd>#${candidate} of ${CAPACITY} (reserved permanently when you sign)</dd>
      <dt>Signed bytes</dt><dd>${E.getBytes(local).length} bytes · <span class="pill ok">identical to the contract's authorizationMessage()</span></dd>
    </dl>
    ${calls.length ? `<h3>Calls, in order (all-or-nothing)</h3>${calls.map((cl, i) => `<div class="call">${describeCall(cl)}<div>${sims[i]}</div></div>`).join('')}
    <p class="small muted">Simulation runs each call separately from the account's address. A successful call means only that it did not revert.</p>` : ''}`;
  $('reviewPanel').classList.remove('hidden');
  $('signedPanel').classList.add('hidden');
  showTab('compose');
  $('reviewPanel').scrollIntoView({ behavior: 'smooth' });
  return { simOk: !simError, simError };
}

$('btnReview').onclick = () => guard('Review', async () => {
  if (!S.batch.length) throw new Error('add at least one call');
  const payload = enc.executePayload(S.batch);
  await prepare(enc.KIND.EXECUTE, payload, S.batch.map((c) => c.label).join('; '), S.batch);
});
$('btnCancelReview').onclick = () => { $('reviewPanel').classList.add('hidden'); S.pending = null; };

// ---------------------------------------------------------------------------------------------
// sign & submit
// ---------------------------------------------------------------------------------------------

async function signPending() {
  const p = S.pending;
  if (!p) throw new Error('nothing to sign');
  const a = J.loadJournal().accounts[p.accountId];
  if (a.locked) throw new Error('signing is locked for this account: ' + a.locked);
  const epoch = p.header.epoch;
  // 0) the tree must be this account's: same public key (another seed may be loaded now), and the account the seed's
  const tree0 = await getTree(S.chainId, a.accountIndex, epoch, $('treeProgress'));
  if (tree0.publicKey.toLowerCase() !== String(a.trees?.[epoch]?.publicKey || '').toLowerCase()) {
    throw new Error('this account belongs to another 24-word key than the one loaded: load that key to sign for it');
  }
  const bind = await checkBinding(a);
  if (!bind.ok) throw new Error(bind.why);
  // 1) never sign past what the chain allows (A-01): checked before reserving, so a refusal burns no key
  const leaf = a.trees[epoch].nextLeaf;
  await checkAhead(a, epoch, leaf);
  // 2) reserve and persist the leaf BEFORE signing
  const entry = await J.reserveLeaf(a.id, epoch, p.kind, CAPACITY, {
    chainId: S.chainId, account: p.account, nonce: p.header.nonce, header: jsonable(p.header),
    payload: p.payload, summary: p.summary,
  });
  try {
    if (entry.leaf !== leaf) throw new Error('another tab signed for this account meanwhile: review again');
    const message = enc.authorizationMessage(S.chainId, p.account, p.header, entry.leaf, p.payload);
    // 2) on-chain guard: never sign with a leaf the contract already saw
    if (await accountContract(p.account).isLeafUsed(epoch, entry.leaf)) {
      await J.updateEntry(entry.id, { status: 'burned', note: 'leaf already used on-chain (journal was behind)' });
      await lockAccount(a, `one-time key #${entry.leaf} was used on chain by another browser or device. ${LOCK_TEXT}`);
      throw new Error(`one-time key #${entry.leaf} was already used on-chain: this journal is behind the chain. Restore the account from the chain.`);
    }
    // 3) sign and self-verify
    const tree = await getTree(S.chainId, a.accountIndex, epoch);
    const t0 = performance.now();
    const sig = lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I: tree.I, seed: tree.seed, T: tree.T }, entry.leaf, E.getBytes(message));
    if (!lms.verify(E.getBytes(tree.publicKey), E.getBytes(message), sig)) throw new Error('self-verification failed');
    const signed = await J.updateEntry(entry.id, { status: 'signed', message, signature: E.hexlify(sig) });
    log(`Signed ${enc.KIND_NAME[p.kind]} nonce ${p.header.nonce} with one-time key #${entry.leaf} (${(performance.now() - t0).toFixed(0)} ms).`);
    if (S.settings.autoDownload) J.downloadJournal();
    return signed;
  } catch (e) {
    const cur = J.loadJournal().log.find((x) => x.id === entry.id);
    if (cur && cur.status === 'reserved') await J.updateEntry(entry.id, { status: 'aborted', note: explain(e) });
    throw e;
  }
}

function showSigned(entry) {
  S.signed = entry;
  $('reviewPanel').classList.add('hidden');
  $('signedPanel').classList.remove('hidden');
  $('signedBody').innerHTML = `
    <dl class="kv">
      <dt>Action</dt><dd>${enc.KIND_NAME[entry.kind]}: ${esc(entry.summary)}</dd>
      <dt>Nonce / key</dt><dd>${entry.nonce} / one-time key #${entry.leaf} (epoch ${entry.epoch})</dd>
      <dt>Signature</dt><dd>${E.getBytes(entry.signature).length} bytes · <code>${entry.signature.slice(0, 42)}…</code></dd>
      <dt>Status</dt><dd id="signedStatus">${entry.status}</dd>
    </dl>
    <p class="small muted">If submission fails, this exact signed authorization can be retried while its nonce and
      validity window allow it. A changed action needs a new signature with a new one-time key.</p>`;
  showTab('compose');
}

$('btnSign').onclick = () => guard('Signing', async () => {
  const entry = await signPending();
  S.pending = null;
  S.batch = [];
  renderBatch();
  showSigned(entry);
  await refresh();
});

async function submitAuthorization({ account, header, payload, signature }, entryId) {
  requireConnected();
  const c = accountContract(account, S.signer);
  const args = [enc.headerTuple(header), payload, signature];
  await c.submit.staticCall(...args); // fail early with a decoded reason, without spending gas
  // a restoring action carries this browser's tag after the ABI data (the contract ignores trailing bytes): a twin
  // browser's identical action then has other bytes, even sent from the same wallet
  const tag = entryId ? J.loadJournal().log.find((x) => x.id === entryId && x.anchor && !x.imported)?.tag : null;
  const tx = tag
    ? await S.signer.sendTransaction({ to: account, data: c.interface.encodeFunctionData('submit', args) + tag.slice(2) })
    : await c.submit(...args);
  log(`Submitted by ${S.submitter}: tx ${tx.hash}`);
  if (entryId) await J.updateEntry(entryId, { status: 'submitted', txHash: tx.hash, submitter: S.submitter });
  let r;
  try {
    r = await tx.wait();
  } catch (e) {
    // the wallet sped it up: the same transaction with a higher fee counts as this one (finding B-04)
    if (e?.code === 'TRANSACTION_REPLACED' && e.reason === 'repriced' && e.receipt?.status === 1) {
      r = e.receipt;
    } else if (!(e?.code === 'CALL_EXCEPTION' || e?.code === 'TRANSACTION_REPLACED' || e?.receipt)) {
      // no verdict (a node or network error): it may still land; Refresh settles it from its receipt
      if (entryId) await J.updateEntry(entryId, { note: `no receipt yet: ${explain(e)}` });
      throw new Error(`no receipt yet (${explain(e)}): press Refresh in a minute (it settles from the chain)`);
    } else {
      // A mined revert carries no reason; re-simulate now to explain it (e.g. another action used the nonce first).
      let why = e?.code === 'TRANSACTION_REPLACED' ? `replaced in the wallet (${e.reason})` : explain(e);
      try { await c.submit.staticCall(...args); } catch (e2) { why = `did not go through; re-simulating now gives ${explain(e2)}`; }
      if (entryId) {
        const ent = J.loadJournal().log.find((x) => x.id === entryId);
        const mine = ent?.anchor ? await landedWithMyTag(ent, e?.receipt?.blockNumber ?? (await S.provider.getBlockNumber())) : null;
        if (mine?.status === 1) {
          r = mine; // someone delivered this browser's own restoring transaction first
        } else {
          await J.updateEntry(entryId, { status: 'reverted', note: why });
          if (ent?.anchor) await failRestore(J.loadJournal().accounts[ent.accountId], 'the restoring action did not go through');
          await refresh().catch(() => {});
          throw new Error(why);
        }
      } else {
        await refresh().catch(() => {});
        throw new Error(why);
      }
    }
    if (entryId && r.hash !== tx.hash) await J.updateEntry(entryId, { txHash: r.hash });
  }
  log(`Confirmed in block ${r.blockNumber}, gas used ${r.gasUsed}.`);
  if (entryId) await confirmed({ id: entryId }, r);
  await refresh().catch((e) => log(`Refresh after the delivery failed: ${explain(e)}`));
}

$('btnSubmit').onclick = () => guard('Submit', async () => {
  const e = S.signed;
  if (!e) throw new Error('nothing signed');
  await submitAuthorization(e, e.id);
  $('signedStatus').textContent = J.loadJournal().log.find((x) => x.id === e.id)?.status;
});

$('btnExportAuth').onclick = () => {
  const e = S.signed;
  if (!e) return;
  const out = { qrac: 'authorization-v1', chainId: e.chainId, account: e.account, header: e.header, payload: e.payload, signature: e.signature, summary: e.summary };
  J.downloadBlob(new Blob([JSON.stringify(out, null, 1)], { type: 'application/json' }), `qrac-authorization-nonce${e.nonce}-key${e.leaf}.json`);
  J.updateEntry(e.id, { exported: true });
  log('Authorization exported. Anyone allowed by its submitter policy can deliver it unchanged.');
};

$('btnSubmitImported').onclick = () => guard('Submit pasted authorization', async () => {
  const data = JSON.parse($('authImport').value);
  if (data.qrac !== 'authorization-v1') throw new Error('not a QRAC.me authorization');
  if (String(data.chainId) !== S.chainId) throw new Error(`authorization is for chain ${data.chainId}, connected to ${S.chainId}`);
  const own = J.loadJournal().log.find((x) => !x.imported && x.account === data.account && x.signature === data.signature);
  await submitAuthorization(data, own?.id);
});

// ---------------------------------------------------------------------------------------------
// manage
// ---------------------------------------------------------------------------------------------

$('btnCancelNonce').onclick = () => guard('Cancel', async () => {
  await prepare(enc.KIND.CANCEL, '0x', 'cancel whatever was signed for this nonce');
});

$('btnRotate').onclick = () => guard('Rotation', async () => {
  const a = requireAttached();
  const next = a.currentEpoch + 1;
  const tree = await getTree(S.chainId, a.accountIndex, next, $('rotProgress'));
  await J.withJournal((j) => {
    j.accounts[a.id].trees[next] = { ...(j.accounts[a.id].trees[next] || { nextLeaf: 0 }), I: E.hexlify(tree.I), publicKey: tree.publicKey };
  });
  await prepare(enc.KIND.ROTATE, enc.rotatePayload(tree.publicKey, next), `rotate to key epoch ${next} (new public key ${tree.publicKey.slice(0, 18)}…)`);
});

$('chkAutoDownload').checked = !!S.settings.autoDownload;
$('chkAutoDownload').onchange = (e) => { S.settings.autoDownload = e.target.checked; J.saveSettings(S.settings); };
$('btnDownloadJournal').onclick = () => J.downloadJournal();
$('fileJournal').onchange = (ev) => guard('Import journal', async () => {
  const f = ev.target.files[0];
  if (!f) return;
  ev.target.value = '';
  const locked = await J.importJournal(JSON.parse(await f.text()));
  log('Journal imported and merged (key counters only move forward). Importing never unlocks an account: it shows '
    + 'history only.' + (locked.length ? ` Locked, because the file shows activity of another device: ${locked.join(', ')}. `
    + 'Restore them from the chain before signing here.' : ''));
  renderAccountSelect();
  await refresh();
});
$('btnWipe').onclick = () => {
  if (!confirm('Erase the 24 words, the journal and all cached data from this browser?')) return;
  if (!confirm('Really? Without a backup of your words and journal you lose control of your QRAC.me accounts.')) return;
  J.wipeAll();
  location.reload();
};

// ---------------------------------------------------------------------------------------------
// activity
// ---------------------------------------------------------------------------------------------

async function renderActivity() {
  const a = currentAccount();
  const list = J.loadJournal().log.filter((e) => !a || e.accountId === a.id).slice().reverse();
  let nonce = null;
  if (a?.address && S.provider) nonce = await accountContract(a.address).nonce().catch(() => null);
  $('activityTable').innerHTML = `<tr><th>When</th><th>Key</th><th>Nonce</th><th>Action</th><th>Status</th><th>Tx</th></tr>` +
    list.map((e) => {
      let st = e.status;
      if (st === 'signed' && nonce !== null && /^\d+$/.test(String(e.nonce)) && BigInt(e.nonce) < nonce) st = 'superseded (nonce used by another action)';
      const cls = { confirmed: 'ok', reverted: 'bad', aborted: 'bad', burned: 'bad' }[e.status] || 'warn';
      return `<tr><td class="small">${esc(new Date(e.createdAt).toLocaleString())}</td><td>#${Number(e.leaf)} (ep ${Number(e.epoch)})</td>
        <td>${esc(e.nonce ?? '')}</td><td>${enc.KIND_NAME[e.kind] || esc(e.kind)}: ${esc(e.summary || '')}</td>
        <td><span class="pill ${cls}">${esc(st)}</span>${e.note ? `<div class="small muted">${esc(e.note)}</div>` : ''}</td>
        <td>${e.txHash ? txLink(e.txHash) : ''}</td></tr>`;
    }).join('');
}

// ---------------------------------------------------------------------------------------------
// boot
// ---------------------------------------------------------------------------------------------

(async () => {
  const [w, v, acc, known] = await Promise.all([
    loadWordlist(),
    fetch('artifacts/LMSVerifier.json').then((r) => r.json()),
    fetch('artifacts/QRACAccount.json').then((r) => r.json()),
    fetch('deployments.json', { cache: 'no-store' }).then((r) => r.json()).catch(() => ({})),
  ]);
  S.known = known;
  S.artFactory = await fetch('artifacts/QRACFactory.json').then((r) => r.json());
  // drop a verifier saved under an unknown chain by the earlier connect bug
  if (S.settings.verifiers?.null) { delete S.settings.verifiers.null; J.saveSettings(S.settings); }
  S.words = w;
  S.art = { LMSVerifier: v, QRACAccount: acc, QRACFactory: S.artFactory };
  // account + factory errors decode in one place
  S.accountIface = new E.Interface([...acc.abi, ...S.artFactory.abi.filter((x) => x.type === 'error')]);
  const m = J.loadMnemonic();
  if (m) await loadSeed(m);
  if (location.port === '8545' && !window.ethereum) {
    $('netMode').value = 'local';
    $('localSignerBox').classList.remove('hidden');
  }
  window.QRAC = { S, J }; // for debugging in the console
  window.QRACAPI = {
    state: async () => {
      const a = currentAccount();
      const j = J.loadJournal();
      const accounts = S.chainId ? Object.values(j.accounts).filter((x) => x.chainId === S.chainId) : [];
      let balance = null;
      if (S.provider && a?.address) balance = await S.provider.getBalance(a.address).catch(() => null);
      const t = a?.trees?.[a.currentEpoch];
      let bound = null;
      if (S.provider && S.chainId && S.bip39Seed && a?.address) bound = await checkBinding(a).catch(() => null); // a node error is not a verdict
      return {
        // the account selected when the reads above ended: if it is not `account`, this answer is stale (QRAC-20261219-01)
        currentId: currentAccount()?.id ?? null,
        hasSeed: !!S.bip39Seed, connected: !!(S.provider && S.chainId), chainId: S.chainId, submitter: S.submitter,
        hasWallet: !!window.ethereum, factory: factoryAddress(), account: a, accounts, balance, bound,
        keysLeft: t ? Math.max(0, CAPACITY - J.RENEWAL_RESERVE - t.nextLeaf) : null,
        log: j.log.filter((e) => a && e.accountId === a.id).slice().reverse(),
      };
    },
    newSeed, importSeedFile, downloadSeedFile,
    connectWallet: async () => {
      $('netMode').value = window.ethereum ? 'injected' : (location.port === '8545' ? 'local' : 'injected');
      $('netMode').dispatchEvent(new Event('change'));
      await connect();
    },
    nextIndex: () => {
      const used = Object.values(J.loadJournal().accounts).filter((x) => x.chainId === S.chainId).map((x) => x.accountIndex);
      return used.length ? Math.max(...used) + 1 : 0;
    },
    selectAccount: async (id) => { S.current = id; renderAccountSelect(); await refresh(); },
    /** Throw unless `id` is still the account in use: an action started from a view of one account never runs on another. */
    expectAccount: (id) => {
      if (!id || currentAccount()?.id !== id) throw new Error('the account in use changed: nothing was sent. Check the account shown and try again');
    },
    genTree, mintCurrent, fundCurrent, refresh, explain,
    restore: (onStep) => restoreFromChain(onStep),
    checkRestore,
    restoreConfirmText: RESTORE_CONFIRM,
    /** Send ETH from the current account: review (encoding checked against the contract), sign, submit. */
    sendEth: async (to, amountEth, onStep = () => {}) => {
      const target = E.getAddress(to);
      const value = E.parseEther(String(amountEth));
      const call = { target, value, data: '0x', checkReturn: false, label: `Send ${E.formatEther(value)} ETH to ${target}` };
      onStep('review');
      // B-03: a transfer that cannot work is refused before a one-time key is spent on it
      const from = requireAttached();
      const bal = await S.provider.getBalance(from.address);
      if (bal < value) throw new Error(`the account holds ${E.formatEther(bal)} ETH, less than ${E.formatEther(value)}: nothing was signed`);
      const review = await prepare(enc.KIND.EXECUTE, enc.executePayload([call]), call.label, [call]);
      if (S.pending?.accountId !== from.id || S.current !== from.id) { // the selection moved while it was prepared
        S.pending = null;
        throw new Error('the account in use changed: nothing was sent. Check the account shown and try again');
      }
      if (!review.simOk) throw new Error(`this transfer would fail (${review.simError}): nothing was signed`);
      onStep('sign');
      const entry = await signPending();
      S.pending = null;
      onStep('submit', entry);
      await submitAuthorization(entry, entry.id);
      const done = J.loadJournal().log.find((x) => x.id === entry.id);
      onStep('done', done);
      return done;
    },
    explorerTx: (h) => (EXPLORERS[S.chainId] ? `${EXPLORERS[S.chainId]}/tx/${h}` : null),
    explorerAddress: (a) => (EXPLORERS[S.chainId] ? `${EXPLORERS[S.chainId]}/address/${a}` : null),
  };
  window.dispatchEvent(new Event('qrac:ready'));
  log('Ready.');
})().catch((e) => log('Startup failed: ' + explain(e)));

// The seed changed in another tab or page: reload, so nothing here keeps using the previous one.
window.addEventListener('storage', (e) => { if (e.key === 'qrac.v1.mnemonic') location.reload(); });
