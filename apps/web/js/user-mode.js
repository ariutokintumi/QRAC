// QRAC.me User mode: a minimal, wallet-style UI over the same logic as Dev mode (window.QRACAPI on the Sepolia
// page, window.QRACHAPI on the hegota page, window.QRACDAPI on the Daisugi page, window.QRACFAPI on the legacy
// frame-transaction page). Pure frontend: one site, a body class switches the views.
import * as E from './eth.js';

const PAGE = document.body.dataset.page; // 'sepolia' | 'hegota' | 'daisugi' | 'frame' (all but sepolia one folder down)
const UP = document.body.dataset.up ?? (PAGE === 'sepolia' ? '' : '../'); // a page may name its own prefix (the test fixtures)
const API_NAME = { sepolia: 'QRACAPI', hegota: 'QRACHAPI', daisugi: 'QRACDAPI', frame: 'QRACFAPI' }[PAGE] || 'QRACAPI';
const MODE_KEY = 'qrac.v1.uimode';
const DEFAULT_TO = '0x8943545177806ED17B9F23F0a21ee5948eCaa776';
let API = null;
let busy = false;
let panel = null; // 'send' | 'receive' | 'fund' | null

// ------------------------------------------------------------------------------------------- helpers

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const short = (a) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : '');
function eth(v, digits = 4) {
  if (v == null) return '0';
  const n = Number(E.formatEther(v));
  if (n === 0) return '0';
  if (n < 0.0001) return '<0.0001';
  return n.toLocaleString(undefined, { maximumFractionDigits: digits });
}
// the self-test fixture (test/user-mode.html, body data-mode-store="memory") keeps the mode in memory: a test never
// reads or writes the visitor's stored choice
const MEMORY_MODE = document.body.dataset.modeStore === 'memory';
let memoryMode = 'user';
const getMode = () => {
  if (MEMORY_MODE) return memoryMode;
  try { return localStorage.getItem(MODE_KEY) || 'user'; } catch { return 'user'; }
};
const view = () => document.getElementById('uaView');
const errorBox = (e) => `<div class="ua-error">${esc(API?.explain ? API.explain(e) : (e?.message || e))}</div>`;
const steps = (n) => `<div class="ua-steps">${[1, 2, 3].map((i) => `<i class="${i <= n ? 'on' : ''}"></i>`).join('')}</div>`;

function progress(items) {
  return `<ul class="ua-progress" role="status">${items.map((it) => `<li class="${it.s || ''}"><span class="dot">${it.s === 'ok' ? '✓' : it.s === 'bad' ? '✕' : ''}</span>
    <span>${it.t}${it.sub ? `<small>${it.sub}</small>` : ''}</span></li>`).join('')}</ul>`;
}

async function withBusy(btn, fn) {
  if (busy) return;
  busy = true;
  const label = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="ua-spin"></span>'; }
  try { await fn(); } finally {
    busy = false;
    if (btn && document.body.contains(btn)) { btn.disabled = false; btn.innerHTML = label; }
  }
}

function copy(text, el) {
  navigator.clipboard?.writeText(text).then(() => {
    if (!el) return;
    const old = el.innerHTML;
    el.innerHTML = 'Copied ✓';
    setTimeout(() => { el.innerHTML = old; }, 1200);
  }).catch(() => {});
}

// ------------------------------------------------------------------------------------------- shell

function shell() {
  const app = document.createElement('div');
  app.id = 'userApp';
  app.className = 'user-only';
  app.innerHTML = `<div class="ua">
    <div class="ua-card">
      <div class="ua-top">
        <div class="ua-brand"><img src="${UP}assets/brand/logo-192.png" alt=""><span>QRAC<b>.me</b></span></div>
        <div class="ua-net">
          <a href="${UP}index.html" class="${PAGE === 'sepolia' ? 'on' : ''}">Sepolia</a>
          <a href="${UP}hegota/" class="${PAGE === 'hegota' ? 'on' : ''}">PQ devnet</a>
          <a href="${UP}daisugi/" class="${PAGE === 'daisugi' ? 'on' : ''}">Daisugi</a>
          <a href="${UP}legacy/" class="${PAGE === 'frame' ? 'on' : ''}">Legacy</a>
        </div>
      </div>
      <div id="uaView"><p class="ua-empty">Loading…</p></div>
    </div>
    <p class="ua-foot">Post-quantum accounts for Ethereum · testnets only · <a data-go-dev>Advanced options (Dev mode)</a></p>
    <p class="ua-foot ua-credit">Open source (MIT) · <a href="https://github.com/ariutokintumi/QRAC" target="_blank" rel="noopener">GitHub</a> · Built by <a href="https://x.com/ariutokintumi" target="_blank" rel="noopener">Germán Abal (@ariutokintumi)</a></p>
    <a class="ua-evvm" href="https://evvm.org" target="_blank" rel="noopener"><span>SDK &amp; Project by:</span><img src="${UP}assets/brand/evvm-logo-white.svg" alt="EVVM" width="168" height="42"></a>
  </div>`;
  document.body.prepend(app);
  app.querySelector('[data-go-dev]').onclick = () => setMode('dev');

  const sw = document.createElement('div');
  sw.className = 'mode-switch';
  sw.innerHTML = `<span data-l="dev">Dev</span><label class="switch"><input type="checkbox" id="modeToggle" aria-label="User mode"><span class="slider"></span></label><span data-l="user">User</span>`;
  document.body.appendChild(sw);
  sw.querySelector('#modeToggle').onchange = (e) => setMode(e.target.checked ? 'user' : 'dev');
}

function setMode(m) {
  if (MEMORY_MODE) memoryMode = m;
  else try { localStorage.setItem(MODE_KEY, m); } catch { /* private mode */ }
  apply(m);
}

function apply(m) {
  document.body.classList.toggle('mode-user', m === 'user');
  document.body.classList.toggle('mode-dev', m !== 'user');
  const t = document.getElementById('modeToggle');
  if (t) t.checked = m === 'user';
  document.querySelectorAll('.mode-switch [data-l]').forEach((s) => s.classList.toggle('on', s.dataset.l === m));
  if (m === 'user') render();
}

// ------------------------------------------------------------------------------------------- shared step: key

/** On the Sepolia page, the way for someone without a browser wallet: the hegota page needs none. */
const hegotaHint = () => (PAGE === 'sepolia'
  ? `<a class="ua-btn ghost ua-alt" href="${UP}hegota/">No wallet? Try a free post-quantum account</a>` : '');

function viewKey(note = '') {
  view().innerHTML = `${steps(1)}
    <img class="ua-hero" src="${UP}assets/brand/logo-192.png" alt="">
    <h1>Your quantum-safe key</h1>
    <p>24 words that only you hold, from 256 bits of fresh randomness. They become 1,024 hash-based one-time keys:
      nothing a quantum computer can break.</p>
    <button class="ua-btn" id="uaNewKey">Create my key</button>
    <label class="ua-link">I already have a key file<input type="file" id="uaKeyFile" accept=".json,.txt"></label>
    <p class="ua-note">A secret file downloads. Keep it safe: with it you can restore your account anywhere.</p>
    ${hegotaHint()}${note}`;
  document.getElementById('uaNewKey').onclick = (ev) => withBusy(ev.currentTarget, async () => {
    try { await API.newSeed(); await render(); } catch (e) { viewKey(errorBox(e)); }
  });
  document.getElementById('uaKeyFile').onchange = (ev) => withBusy(null, async () => {
    const f = ev.target.files[0];
    if (!f) return;
    try { await API.importSeedFile(f); await render(); } catch (e) { viewKey(errorBox(e)); }
  });
}

// ------------------------------------------------------------------------------------------- Sepolia (today)

// Sepolia views are drawn from one API.state() answer; a later render or account switch makes an earlier answer stale,
// and a stale answer or error never paints (QRAC-20261219-01). Actions check the account again when they start.
let sepoliaRenders = 0;
async function renderSepolia(redraws = 0) {
  const mine = ++sepoliaRenders;
  let st;
  try {
    st = await API.state();
  } catch (e) {
    if (mine !== sepoliaRenders) return;
    throw e;
  }
  if (mine !== sepoliaRenders) return;
  // the selection moved while it was read: read again for the account in use (a few times at most, then say so)
  if (st.account && st.currentId !== undefined && (st.account.id ?? null) !== (st.currentId ?? null)) {
    if (redraws < 3) return renderSepolia(redraws + 1);
    view().innerHTML = '<h1>Checking your account</h1><p>The account in use kept changing while it loaded. Nothing is shown or sent until it settles.</p><button class="ua-btn" id="uaRetry">Try again</button>';
    document.getElementById('uaRetry').onclick = (ev) => withBusy(ev.currentTarget, () => render());
    return;
  }
  if (!st.hasSeed) return viewKey();
  if (!st.connected) {
    // reconnect silently if the wallet already authorized this site
    if (window.ethereum && !renderSepolia.tried) {
      renderSepolia.tried = true;
      try {
        const accts = await window.ethereum.request({ method: 'eth_accounts' });
        if (mine !== sepoliaRenders) return;
        if (accts && accts.length) { await API.connectWallet(); return renderSepolia(); } // a new render is never stale
      } catch { /* ask below */ }
      if (mine !== sepoliaRenders) return;
    }
    return viewConnect(st);
  }
  if (st.chainId !== '11155111' && st.chainId !== '131277322940537') {
    view().innerHTML = `<h1>Switch to Sepolia</h1><p>Your wallet is on chain ${esc(st.chainId)}. QRAC.me "Today" runs on the Sepolia test network.</p>
      <button class="ua-btn" id="uaReconnect">I switched, reconnect</button>`;
    document.getElementById('uaReconnect').onclick = (ev) => withBusy(ev.currentTarget, async () => { await API.connectWallet(); await render(); });
    return;
  }
  const minted = st.accounts.filter((a) => a.address).sort((a, b) => b.accountIndex - a.accountIndex);
  if (!minted.length) return viewCreateSepolia(st);
  if (!st.account?.address || (!renderSepolia.picked && st.account.id !== minted[0].id)) {
    renderSepolia.picked = true;
    try {
      await API.selectAccount(minted[0].id);
    } catch (e) {
      if (mine !== sepoliaRenders) return;
      throw e;
    }
    if (mine !== sepoliaRenders) return;
    return renderSepolia();
  }
  renderSepolia.picked = true; // the newest account is picked on the first view only: a later choice is never undone
  return viewWalletSepolia(st, minted);
}

function viewConnect(st, note = '') {
  view().innerHTML = `${steps(2)}
    <h1>Connect a wallet to pay gas</h1>
    <p>Your wallet only pays the network fees and delivers your signed actions. It never controls your QRAC.me account:
      even if its key leaks, it can't move your funds.</p>
    <button class="ua-btn" id="uaConnect">Connect wallet</button>
    ${st.hasWallet ? '' : '<p class="ua-note">No browser wallet found. Install Brave Wallet or MetaMask and select Sepolia.</p>'}
    ${hegotaHint()}${note}`;
  document.getElementById('uaConnect').onclick = (ev) => withBusy(ev.currentTarget, async () => {
    try { await API.connectWallet(); await render(); } catch (e) { viewConnect(st, errorBox(e)); }
  });
}

function viewCreateSepolia(st, note = '', prog = null) {
  view().innerHTML = `${steps(3)}
    <h1>Create your account</h1>
    <p>Your browser generates 1,024 one-time post-quantum keys, then your account is minted on Sepolia.
      It is a tiny contract whose only owner is your key.</p>
    ${prog ? progress(prog) : '<button class="ua-btn" id="uaCreate">Create my account</button><p class="ua-note">Your wallet pays the mint (about 740k gas).</p>'}
    ${note}`;
  const b = document.getElementById('uaCreate');
  if (!b) return;
  b.onclick = (ev) => withBusy(ev.currentTarget, async () => {
    const items = [{ t: 'Generating 1,024 one-time keys', s: 'run' }, { t: 'Minting your account', sub: 'confirm in your wallet' }];
    viewCreateSepolia(st, '', items);
    try {
      await API.genTree(API.nextIndex());
      items[0].s = 'ok'; items[1].s = 'run'; viewCreateSepolia(st, '', items);
      await API.mintCurrent();
      items[1].s = 'ok'; viewCreateSepolia(st, '', items);
      panel = 'fund';
      await render();
    } catch (e) { viewCreateSepolia(st, errorBox(e)); }
  });
}

function activityHtml(log, explorerTx) {
  const rows = log.slice(0, 5).map((e) => {
    const cls = { confirmed: 'ok', included: 'ok', reverted: 'bad', rejected: 'bad', refused: 'bad', aborted: 'bad', burned: 'bad',
      failed: 'bad', expired: 'bad', dead: 'bad' }[e.status] || 'warn';
    const what = (e.summary || '').replace(/ to (0x[0-9a-fA-F]{40})/, (m, a) => ` to ${short(a)}`);
    const onChain = !['rejected', 'refused', 'expired', 'burned', 'aborted', 'dead'].includes(e.status); // never reached a block: nothing to view
    const url = onChain && e.txHash ? explorerTx(e.txHash) : '';
    const link = url ? ` · <a href="${esc(url)}" target="_blank" rel="noopener">view</a>` : '';
    return `<div class="row"><span class="what">${esc(what)}</span><span class="st ${cls}">${esc(e.status)}${link}</span></div>`;
  }).join('');
  return `<div class="ua-activity"><h3>Activity</h3>${rows || '<p class="ua-empty">No activity yet.</p>'}</div>`;
}

function walletHead(balance, address, badges, selectHtml = '') {
  return `${selectHtml}<div class="ua-balance">
      <div class="label">Balance</div>
      <div class="amount">${eth(balance)}<small>ETH</small></div>
      <button type="button" class="ua-addr" id="uaAddr" title="Copy address">${short(address)} ⧉</button>
    </div>
    <div class="ua-badges">${badges}</div>
    <div class="ua-actions">
      <button data-p="send" class="${panel === 'send' ? 'on' : ''}"><span class="ic">↗</span>Send</button>
      <button data-p="receive" class="${panel === 'receive' ? 'on' : ''}"><span class="ic">↙</span>Receive</button>
      <button data-p="fund" class="${panel === 'fund' ? 'on' : ''}"><span class="ic">＋</span>Add funds</button>
    </div>
    <div id="uaPanel"></div>`;
}

function bindWalletHead(address, onPanel) {
  document.getElementById('uaAddr').onclick = (ev) => copy(address, ev.currentTarget);
  view().querySelectorAll('.ua-actions button').forEach((b) => {
    b.onclick = () => { if (busy) return; panel = panel === b.dataset.p ? null : b.dataset.p; render(); }; // not under an action
  });
  if (panel) onPanel(panel);
}

function selectSepolia(st, minted) {
  const a = st.account;
  return minted.length > 1
    ? `<select class="ua-select" id="uaAcct" aria-label="Account">${minted.map((m) => `<option value="${esc(m.id)}" ${m.id === a.id ? 'selected' : ''}>Account #${Number(m.accountIndex)} · ${esc(short(m.address))}${m.locked ? ' (locked)' : ''}</option>`).join('')}</select>`
    : '';
}
/** Switching accounts: the previous account's whole wallet goes away at once (Copy, Finish, Send and every other action);
 *  only the selector stays, so nothing can act on that account while the new one loads. Under an action the switch waits. */
function switchAccount(sel, label, select) {
  sel.onchange = async () => {
    if (busy) { const d = [...sel.options].find((o) => o.defaultSelected); if (d) sel.value = d.value; return; } // not under an action
    panel = null;
    for (const el of [...view().children]) if (el !== sel) el.remove();
    view().insertAdjacentHTML('beforeend', `<p class="ua-empty" role="status">Loading ${esc(label(sel))}…</p>`);
    try { await select(sel.value); } finally {
      await render();
      // the keyboard comes back to the selector only if the new view took focus away (not from a field in use)
      if (!document.activeElement || document.activeElement === document.body) document.getElementById(sel.id)?.focus();
    }
  };
}

function bindSelectSepolia() {
  const sel = document.getElementById('uaAcct');
  if (sel) switchAccount(sel, () => 'the account', (v) => API.selectAccount(v));
}

function viewWalletSepolia(st, minted) {
  const a = st.account;
  if (st.bound && !st.bound.ok) return viewNotOwnSepolia(st, minted);
  if (!st.bound) { // the node did not answer the check: nothing is shown as yours until it does
    view().innerHTML = `${selectSepolia(st, minted)}<h1>Checking your account</h1>
      <p>This page could not confirm right now that account #${Number(a.accountIndex)} belongs to your key (the network did not
        answer). Nothing is shown or sent until it does.</p><button class="ua-btn" id="uaRetry">Try again</button>`;
    bindSelectSepolia();
    document.getElementById('uaRetry').onclick = (ev) => withBusy(ev.currentTarget, () => render());
    return;
  }
  if (a.locked) return viewLockedSepolia(st, minted);
  const badges = `<span class="ua-badge">Post-quantum protected</span><span class="ua-badge v">${st.keysLeft ?? '?'} one-time keys left</span>`;
  view().innerHTML = walletHead(st.balance, a.address, badges, selectSepolia(st, minted)) + activityHtml(st.log, API.explorerTx);
  bindSelectSepolia();
  bindWalletHead(a.address, (p) => panelSepolia(p, st));
}

/** A journal record whose address this seed's key does not control (an edited journal, finding M-01): never shown as yours. */
function viewNotOwnSepolia(st, minted) {
  view().innerHTML = `${selectSepolia(st, minted)}<h1>Not your account</h1>
    <p>This browser's journal lists an account #${Number(st.account.accountIndex)} that your 24-word key does not control.
      The journal may have been edited. Its address is not shown here, and nothing can be sent to it from this page.</p>
    <div class="ua-error">${esc(st.bound.why)}</div>`;
  bindSelectSepolia();
}

/** An account with activity this browser has not seen (another device, an old backup): restore it from the chain. */
function viewLockedSepolia(st, minted) {
  const a = st.account;
  const restoring = a.lockKind === 'restoring';
  view().innerHTML = `${selectSepolia(st, minted)}${steps(3)}
    <h1>${restoring ? 'Restoring your account' : 'Welcome back'}</h1>
    <p>${restoring
    ? 'Your account is being restored: this browser signed the restoring action and waits for it to be confirmed on Sepolia.'
    : `Account #${Number(a.accountIndex)} of your key has activity on Sepolia that this browser has not seen, maybe from
      another device or an older journal. So that a one-time key is never used twice, this browser will not sign for it
      until you restore it from the chain. Your funds are safe meanwhile.`}</p>
    ${a.restorePending && !restoring ? `<div class="ua-error">A restore started in this browser did not go through. Restore
      again here before you sign from any other device: its signature may be public.</div>` : ''}
    <button class="ua-btn" id="uaRestore">${restoring ? 'Check again' : 'Restore it from the chain'}</button>
    <p class="ua-note">Only if no other browser or device is still sending from it. The one-time keys the chain shows as
      used, and 64 more for safety, are retired for good, and your wallet delivers a small restoring action (it pays the
      gas, like a transfer).</p>
    <div id="uaRestoreNote"></div>`;
  bindSelectSepolia();
  document.getElementById('uaRestore').onclick = (ev) => withBusy(ev.currentTarget, async () => {
    const note = document.getElementById('uaRestoreNote');
    if (restoring) { // check only: never signs anything new
      try {
        API.expectAccount(a.id);
        const r = await API.checkRestore();
        if (r.state === 'waiting') note.innerHTML = '<p class="ua-note">Still waiting for it to be included. Check again in a minute.</p>';
        else await render();
      } catch (e) { note.innerHTML = errorBox(e); }
      return;
    }
    try { API.expectAccount(a.id); } catch (e) { note.innerHTML = errorBox(e); return; }
    if (!confirm(API.restoreConfirmText)) return;
    try { API.expectAccount(a.id); } catch (e) { note.innerHTML = errorBox(e); return; } // the question may have been open a while
    const items = [{ t: 'Reading which one-time keys the chain shows as used', s: 'run' }, { t: 'Signing the restoring action' },
      { t: 'Delivering it', sub: 'confirm in your wallet' }, { t: 'Confirmed on Sepolia' }];
    const draw = () => { note.innerHTML = progress(items); };
    draw();
    try {
      const r = await API.restore((step, info) => {
        if (step === 'signed') {
          items[0].s = 'ok';
          items[0].sub = info.last >= 0 ? `last used: #${Number(info.last)}` : 'none';
          items[1].s = 'ok';
          items[1].sub = `one-time key #${Number(info.leaf)}`;
          items[2].s = 'run';
          draw();
        }
      });
      items.forEach((it) => { it.s = 'ok'; });
      if (!r.ok) items[3].s = 'bad';
      draw();
      setTimeout(() => { render(); }, 1500);
    } catch (e) {
      const i = items.findIndex((it) => it.s === 'run');
      if (i >= 0) items[i].s = 'bad';
      draw();
      note.insertAdjacentHTML('beforeend', errorBox(e));
    }
  });
}

function panelSepolia(p, st, note = '') {
  const el = document.getElementById('uaPanel');
  const a = st.account;
  if (p === 'receive') {
    el.innerHTML = `<div class="ua-panel"><label>Your account address (Sepolia)</label><div class="ua-big-addr">${esc(a.address)}</div>
      <button class="ua-btn ghost" id="uaCopy">Copy address</button>
      <p class="ua-note">Send Sepolia ETH or tokens here. Only your post-quantum key can move them.</p></div>`;
    document.getElementById('uaCopy').onclick = (ev) => copy(a.address, ev.currentTarget);
  } else if (p === 'fund') {
    el.innerHTML = `<div class="ua-panel"><label for="uaFundAmt">Amount from your wallet (ETH)</label><input id="uaFundAmt" value="0.02">
      <button class="ua-btn" id="uaFund">Add funds</button>${note}</div>`;
    document.getElementById('uaFund').onclick = (ev) => withBusy(ev.currentTarget, async () => {
      try {
        API.expectAccount(a.id);
        await API.fundCurrent(document.getElementById('uaFundAmt').value.trim()); panel = null; await render();
      } catch (e) { panelSepolia('fund', st, errorBox(e)); }
    });
  } else if (p === 'send') {
    el.innerHTML = `<div class="ua-panel"><label for="uaTo">To</label><input id="uaTo" placeholder="0x…">
      <label for="uaAmt">Amount (ETH)</label><input id="uaAmt" placeholder="0.001">
      <button class="ua-btn" id="uaSend">Sign and send</button>
      <p class="ua-note">Signed with a fresh one-time post-quantum key. Your wallet only delivers it (you will confirm the gas).</p>
      ${note}<div id="uaSendProg"></div></div>`;
    document.getElementById('uaSend').onclick = (ev) => withBusy(ev.currentTarget, async () => {
      const to = document.getElementById('uaTo').value.trim();
      const amt = document.getElementById('uaAmt').value.trim();
      const items = [
        { t: 'Checking the exact message with your account contract' },
        { t: 'Signing with a one-time post-quantum key' },
        { t: 'Delivering it', sub: 'confirm in your wallet' },
        { t: 'Confirmed on Sepolia' },
      ];
      const prog = document.getElementById('uaSendProg');
      const draw = () => { prog.innerHTML = progress(items); };
      const order = { review: 0, sign: 1, submit: 2, done: 3 };
      try {
        API.expectAccount(a.id);
        const done = await API.sendEth(to, amt, (step, info) => {
          const i = order[step];
          items.forEach((it, k) => { if (k < i) it.s = 'ok'; });
          if (step === 'sign' && info?.leaf != null) items[1].sub = `one-time key #${info.leaf}`;
          if (step === 'submit' && info?.leaf != null) items[1].sub = `one-time key #${info.leaf}, 2,508-byte LMS signature`;
          items[i].s = step === 'done' ? 'ok' : 'run';
          draw();
        });
        items.forEach((it) => { it.s = 'ok'; });
        const link = done?.txHash ? API.explorerTx(done.txHash) : null;
        items[3].sub = link ? `<a href="${esc(link)}" target="_blank" rel="noopener">view on Etherscan</a>` : '';
        draw();
        setTimeout(() => { panel = null; render(); }, 2500);
      } catch (e) {
        const i = items.findIndex((it) => it.s === 'run');
        if (i >= 0) items[i].s = 'bad';
        draw();
        prog.insertAdjacentHTML('beforeend', errorBox(e));
      }
    });
  }
}

// ------------------------------------------------------------------------------------------- networks that are gone

const REPO = 'https://github.com/ariutokintumi/QRAC/';
/** The page of a network that no longer runs: what ran there, where the records are, and the way to the live one. */
function offlineView(title, intro, when, facts, links) {
  view().innerHTML = `<h1>${title}</h1><p>${intro}</p>
    <a class="ua-btn" href="${UP}hegota/">Create your account on hegota-devnet-0</a>
    <div class="ua-panel ua-facts"><h2>What ran here, ${when}</h2>
      <ul>${facts.map((f) => `<li>${f}</li>`).join('')}</ul>
      <p class="ua-records">${links.map(([t, u]) => `<a href="${u}" target="_blank" rel="noopener">${t}</a>`).join(' · ')}</p>
    </div>`;
}

// ------------------------------------------------------------------------------------------- Frame transactions (future)

async function renderFrame() {
  if (API.offline) {
    offlineView('This devnet is offline',
      'The November 2026 EIP-8141 devnet no longer runs, so this page is kept for reference. The live post-quantum network '
        + 'is hegota-devnet-0, free and in one click.',
      'November 2026',
      ['A QRAC.me account validated its own EIP-8141 frame transaction: it checked its post-quantum signature (LMS) and '
        + 'approved the payment itself. No ECDSA signature at all, and the account paid its own gas.',
      'Each one-time key was bound to an EIP-8250 nonce key, so the protocol itself refused a second use.',
      'The post-quantum check (about 250k gas) was too big for the public mempool (100k), so the transaction went through '
        + 'the ERC-8421 alternative mempool and was mined.'],
      [['Contracts and transactions', `${REPO}blob/main/legacy/erc8421-devnet-2026-11/deployments/1337.md`],
        ['Code and notes', `${REPO}tree/main/legacy/erc8421-devnet-2026-11`],
        ['ETHGlobal showcase', 'https://ethglobal.com/showcase/qrac-me-byztf']]);
    return;
  }
  if (!renderFrame.picked) {
    renderFrame.picked = true;
    const accts = (await API.state()).accounts.sort((x, y) => y.accountIndex - x.accountIndex);
    const best = accts.find((x) => x.address) || accts[0];
    if (best) await API.selectIndex(best.accountIndex);
  }
  const st = await API.state();
  if (!st.hasSeed) return viewKey();
  if (!st.minted && (!st.burner || st.burnerBalance === 0n)) return viewGas(st);
  if (!st.minted) return viewCreateFrame(st);
  return viewWalletFrame(st);
}

function viewGas(st, note = '', prog = null) {
  view().innerHTML = `${steps(2)}
    <h1>Free devnet gas</h1>
    <p>Frame transactions run on the EIP-8141 devnet. We create a throwaway setup key in your browser and get free
      devnet ETH from the faucet. It only pays for creating your account. It never controls it.</p>
    ${prog ? progress(prog) : '<button class="ua-btn" id="uaGas">Get free devnet gas</button><p class="ua-note">No wallet extension needed on this tab.</p>'}
    ${note}`;
  const b = document.getElementById('uaGas');
  if (!b) return;
  b.onclick = (ev) => withBusy(ev.currentTarget, async () => {
    const items = [{ t: 'Creating a devnet setup key', s: 'run' }, { t: 'Asking the faucet' }];
    viewGas(st, '', items);
    try {
      if (!st.burner) await API.createBurner(false);
      items[0].s = 'ok'; items[1].s = 'run'; viewGas(st, '', items);
      await API.faucet();
      items[1].s = 'ok'; viewGas(st, '', items);
      await render();
    } catch (e) { viewGas(st, errorBox(e)); }
  });
}

function viewCreateFrame(st, note = '', prog = null) {
  view().innerHTML = `${steps(3)}
    <h1>Create your account</h1>
    <p>Same idea as today, without the wallet: the account checks your post-quantum signature itself and pays its own gas.</p>
    ${prog ? progress(prog) : '<button class="ua-btn" id="uaCreateF">Create my account</button><p class="ua-note">Generates your keys, mints the account and adds 0.05 devnet ETH to it.</p>'}
    ${note}`;
  const b = document.getElementById('uaCreateF');
  if (!b) return;
  b.onclick = (ev) => withBusy(ev.currentTarget, async () => {
    const items = [{ t: 'Generating 1,024 one-time keys', s: 'run' }, { t: 'Minting your account' }, { t: 'Adding 0.05 devnet ETH' }];
    viewCreateFrame(st, '', items);
    try {
      const idx = st.account && !st.minted ? st.account.accountIndex : API.nextIndex();
      await API.treeFor(idx);
      items[0].s = 'ok'; items[1].s = 'run'; viewCreateFrame(st, '', items);
      await API.mint();
      items[1].s = 'ok'; items[2].s = 'run'; viewCreateFrame(st, '', items);
      await API.fund('0.05');
      items[2].s = 'ok'; viewCreateFrame(st, '', items);
      await render();
    } catch (e) { viewCreateFrame(st, errorBox(e)); }
  });
}

function viewWalletFrame(st) {
  const badges = `<span class="ua-badge">Post-quantum protected</span><span class="ua-badge p">Zero ECDSA</span>
    <span class="ua-badge v">Pays its own gas</span>${st.staked ? '<span class="ua-badge">Staked</span>' : ''}`;
  view().innerHTML = walletHead(st.balance, st.address, badges) + activityHtml(st.log, API.explorerTx) +
    (st.staked ? '' : '<a class="ua-link" id="uaStake">Stake 0.012 ETH for the alternative mempool</a>');
  const sk = document.getElementById('uaStake');
  if (sk) sk.onclick = () => withBusy(null, async () => {
    sk.textContent = 'Staking (signed with your post-quantum key)…';
    try { await API.stake(); await render(); } catch (e) { sk.insertAdjacentHTML('afterend', errorBox(e)); sk.textContent = 'Stake 0.012 ETH for the alternative mempool'; }
  });
  bindWalletHead(st.address, (p) => panelFrame(p, st));
}

function panelFrame(p, st, note = '') {
  const el = document.getElementById('uaPanel');
  if (p === 'receive') {
    el.innerHTML = `<div class="ua-panel"><label>Your account address (devnet, chain 1337)</label><div class="ua-big-addr">${st.address}</div>
      <button class="ua-btn ghost" id="uaCopy">Copy address</button></div>`;
    document.getElementById('uaCopy').onclick = (ev) => copy(st.address, ev.currentTarget);
  } else if (p === 'fund') {
    el.innerHTML = `<div class="ua-panel"><label for="uaFundAmt">Amount from the devnet setup key (ETH)</label><input id="uaFundAmt" value="0.05">
      <button class="ua-btn" id="uaFund">Add funds</button>${note}</div>`;
    document.getElementById('uaFund').onclick = (ev) => withBusy(ev.currentTarget, async () => {
      try { await API.fund(document.getElementById('uaFundAmt').value.trim()); panel = null; await render(); } catch (e) { panelFrame('fund', st, errorBox(e)); }
    });
  } else if (p === 'send') {
    el.innerHTML = `<div class="ua-panel"><label for="uaTo">To</label><input id="uaTo" value="${DEFAULT_TO}">
      <label for="uaAmt">Amount (ETH)</label><input id="uaAmt" value="0.000001">
      <button class="ua-btn" id="uaSendF">Sign and send</button>
      <p class="ua-note">No wallet: the transaction carries only your post-quantum signature, and your account pays the gas.</p>
      ${note}<div id="uaSendProg"></div></div>`;
    document.getElementById('uaSendF').onclick = (ev) => withBusy(ev.currentTarget, async () => {
      const items = [
        { t: 'Signing with a one-time post-quantum key' },
        { t: 'Simulating the post-quantum check' },
        { t: 'Public mempool' },
        { t: 'Alternative mempool (ERC-8421)' },
        { t: 'On chain' },
      ];
      const prog = document.getElementById('uaSendProg');
      const draw = () => { prog.innerHTML = progress(items); };
      let i = 0;
      const run = (k) => { i = k; items[k].s = 'run'; draw(); };
      try {
        run(0);
        const r = await API.signFrame(document.getElementById('uaTo').value, document.getElementById('uaAmt').value);
        items[0].s = 'ok';
        items[0].sub = `one-time key #${r.leaf} · ${r.sigBytes.toLocaleString()}-byte LMS signature · 0 ECDSA`;
        run(1);
        const f = r.sim?.frames || [];
        if (r.sim?.executionStatus !== 'success') throw new Error(r.sim?.error || r.sim?.executionError || 'simulation failed');
        items[1].s = 'ok';
        items[1].sub = `${Number(f[0]?.gasUsed || 0).toLocaleString()} gas of validation, approved by your account`;
        run(2);
        const c = await API.submitCanonical();
        items[2].s = c.rejected ? 'bad' : 'ok';
        items[2].sub = c.rejected ? 'rejected: it only allows 100,000 gas of validation' : 'accepted';
        run(3);
        const res = await API.submitAlt((step) => { if (step === 'admitted') { items[3].s = 'ok'; run(4); } });
        items[3].s = 'ok';
        items[3].sub = res.checks ? `admitted · ${res.passed}/${res.checks} rules passed` : 'admitted';
        items[4].s = res.receipt && res.receipt.status === '0x1' ? 'ok' : 'bad';
        items[4].sub = `${res.receipt ? `block ${Number(res.receipt.blockNumber)} · ` : ''}<a href="${esc(res.explorer)}" target="_blank" rel="noopener">view on the explorer</a>`;
        draw();
        setTimeout(() => { render(); }, 6000);
      } catch (e) {
        items[i].s = 'bad';
        draw();
        prog.insertAdjacentHTML('beforeend', errorBox(e));
      }
    });
  }
}

// ------------------------------------------------------------------------------------------- Daisugi (PQ devnet)

async function renderDaisugi() {
  if (!renderDaisugi.picked) {
    renderDaisugi.picked = true;
    const s0 = await API.state();
    if (!s0.account && s0.accounts.length) {
      const sorted = s0.accounts.slice().sort((x, y) => y.accountIndex - x.accountIndex);
      await API.selectIndex((sorted.find((x) => x.activated) || sorted[0]).accountIndex);
    }
  }
  const st = await API.state();
  if (!st.relayOk) {
    offlineView('Daisugi is offline',
      'The Daisugi devnet was shut down on 14 Dec 2026, so accounts on it no longer run. The live post-quantum network is '
        + 'hegota-devnet-0, free and in one click.',
      '9 to 14 Dec 2026',
      ['QRAC.me accounts checked their own post-quantum signature (LMS) inside each EIP-8141 frame transaction, paid their '
        + 'own gas and created themselves with their first transaction.',
      'Each one-time key was bound to an EIP-8250 nonce key, so the protocol itself refused a second use.',
      'New accounts got 0.1 devnet ETH from QRAC.me, so nobody needed a faucet or a wallet extension.'],
      [['Contracts and transactions', `${REPO}blob/main/deployments/701563864.md`],
        ['Account contracts', `${REPO}tree/main/legacy/erc8421-devnet-2026-11/contracts`],
        ['Command-line tool', `${REPO}blob/main/tools/daisugi.py`]]);
    return;
  }
  if (!st.hasSeed) return viewKey();
  if (!st.accounts.length && !renderDaisugi.scanned) return viewFindDaisugi();
  if (st.locked) return viewLockedDaisugi(st);
  if (!st.account || !st.activated) return viewCreateDaisugi(st);
  return viewWalletDaisugi(st);
}

/** A seed this browser has no Daisugi account for (new, or imported from a file): look for its accounts first. */
async function viewFindDaisugi() {
  renderDaisugi.scanned = true;
  const items = [{ t: 'Preparing your one-time keys', s: 'run' }, { t: 'Looking for accounts of this key on Daisugi' }];
  const draw = () => { view().innerHTML = `${steps(2)}<h1>Your key</h1>${progress(items)}`; };
  draw();
  let last = 0;
  try {
    const r = await API.findAccounts((step, info) => {
      if (step === 'keys-progress' && Date.now() - last > 200) { last = Date.now(); items[0].sub = `${Math.round(info * 100)}%`; draw(); }
      if (step === 'scan') { items[0].s = 'ok'; items[0].sub = ''; items[1].s = 'run'; items[1].sub = `account #${info}`; draw(); }
    });
    items[1].s = 'ok';
    items[1].sub = r.found.length ? `found ${r.found.length}` : 'none yet';
    draw();
  } catch (e) {
    view().innerHTML = errorBox(e);
    return;
  }
  await render();
}

function accountSelect(st) {
  if (st.accounts.length < 2) return '';
  const opts = st.accounts.slice().sort((x, y) => x.accountIndex - y.accountIndex).map((m) => `<option value="${Number(m.accountIndex)}"
    ${m.id === st.account?.id ? 'selected' : ''}>Account #${Number(m.accountIndex)} · ${esc(short(m.address))}${m.locked ? ' (locked)' : ''}</option>`).join('');
  return `<select class="ua-select" id="uaAcctD" aria-label="Account">${opts}</select>`;
}
function bindAccountSelect() {
  const sel = document.getElementById('uaAcctD');
  if (sel) switchAccount(sel, (x) => `account #${Number(x.value)}`, (v) => API.selectIndex(Number(v)));
}

function viewLockedDaisugi(st) {
  const why = st.lockKind === 'unexpected-funds'
    ? `Account #${Number(st.account.accountIndex)} of your key is not created yet, and its address received funds that
      this browser did not ask for. Another device with the same 24 words may be creating it.`
    : `Account #${Number(st.account.accountIndex)} of your key already has activity on Daisugi that this browser has
      never seen, maybe from another device.`;
  const own = st.lockKind === 'unexpected-funds'
    ? '<p class="ua-note">Did you send those funds yourself? Dev mode can unlock it after you confirm.</p>' : '';
  const canRestore = st.lockKind !== 'unexpected-funds' && st.onChain;
  view().innerHTML = `${accountSelect(st)}${steps(2)}
    <h1>${canRestore ? 'Welcome back' : 'This account is locked'}</h1>
    <p>${why} So that a one-time key is never used twice, this browser will not sign for it until you
      restore it from the chain${canRestore ? '' : ', which works once the other device has created it'}. Your funds
      are safe meanwhile.</p>
    ${canRestore ? `<button class="ua-btn" id="uaRestoreD">Restore it from the chain</button>
      <p class="ua-note">Only if no other browser or device is still sending from it. The one-time keys the chain shows
        as used, and 64 more for safety, are retired for good, and the account sends itself a small restoring transaction
        (it pays its gas, about 0.001 devnet ETH).</p>` : ''}
    <button class="ua-btn ${canRestore ? 'ghost' : ''}" id="uaNextD">Use a different account</button>
    ${own}${otherKey(st)}<div id="uaRestoreNote"></div>`;
  bindAccountSelect();
  bindOtherKey();
  const rb = document.getElementById('uaRestoreD');
  if (rb) rb.onclick = (ev) => withBusy(ev.currentTarget, async () => {
    if (!confirm(API.restoreConfirmText)) return;
    const items = [{ t: 'Reading which one-time keys the chain shows as used', s: 'run' }, { t: 'Signing the restoring transaction' },
      { t: 'On chain' }];
    const note = document.getElementById('uaRestoreNote');
    const draw = () => { note.innerHTML = progress(items); };
    draw();
    try {
      const r = await API.restore((step, info) => {
        if (step === 'signed') {
          items[0].s = 'ok';
          items[0].sub = info.last >= 0 ? `last used: #${info.last}` : 'none';
          items[1].s = 'ok';
          items[1].sub = `one-time key #${info.leaf}`;
          items[2].s = 'run';
          draw();
        }
      });
      items[2].s = r.ok ? 'ok' : 'bad';
      draw();
      setTimeout(() => { render(); }, 1500);
    } catch (e) {
      note.insertAdjacentHTML('beforeend', errorBox(e));
    }
  });
  document.getElementById('uaNextD').onclick = (ev) => withBusy(ev.currentTarget, async () => { await API.useNextIndex(); await render(); });
}

function viewCreateDaisugi(st, note = '', prog = null, extra = '') {
  view().innerHTML = `${prog ? '' : accountSelect(st)}${steps(2)}
    <h1>Create your account</h1>
    <p>On Daisugi, the Ethereum Foundation's post-quantum devnet, your account checks its own post-quantum signature,
      pays its own gas and even creates itself. No wallet, no ECDSA key.</p>
    ${prog ? progress(prog) : `<button class="ua-btn" id="uaCreateD">Create my account</button>
      <p class="ua-note">Builds your keys in this browser, adds 0.1 devnet ETH from QRAC.me, and sends your account's
        first transaction, which creates it.</p>${otherKey(st)}`}
    ${extra}${note}`;
  const b = document.getElementById('uaCreateD');
  if (b) b.onclick = (ev) => withBusy(ev.currentTarget, () => createDaisugi(st));
  bindOtherKey();
  bindAccountSelect();
}

/** Which key this browser holds (the id in its file name), and a way to load another key file instead. */
function otherKey(st) {
  return `<p class="ua-note">Using key <b>${esc(st.seedId || '')}</b> (file qrac-seed-${esc(st.seedId || '')}.json).</p>
    <label class="ua-link">Use another key file<input type="file" id="uaKeyFileD" accept=".json,.txt"></label>`;
}
function bindOtherKey() {
  const k = document.getElementById('uaKeyFileD');
  if (!k) return;
  k.onchange = (ev) => withBusy(null, async () => {
    const f = ev.target.files[0];
    ev.target.value = '';
    if (!f) return;
    if (!confirm('Use the key in this file instead of the one in this browser? A copy of the current key file downloads '
      + 'first, so you can switch back (it may control your accounts on the other pages).')) return;
    try {
      await API.importSeedFile(f);
      renderDaisugi.scanned = false;
      panel = null;
      await render();
    } catch (e) { view().insertAdjacentHTML('beforeend', errorBox(e)); }
  });
}

async function createDaisugi(st) {
  const items = [
    { t: 'Generating 1,024 one-time keys' },
    { t: 'Your account address' },
    { t: 'Adding 0.1 devnet ETH' },
    { t: 'Your account creates itself' },
  ];
  let cur = 0;
  let hash = null;
  let address = st.address;
  let last = 0;
  const draw = (force = true) => {
    if (!force && Date.now() - last < 200) return;
    last = Date.now();
    viewCreateDaisugi(st, '', items);
  };
  const run = (k, sub) => { cur = k; items[k].s = 'run'; if (sub !== undefined) items[k].sub = sub; draw(); };
  try {
    await API.create((step, info) => {
      if (step === 'keys') run(0);
      if (step === 'keys-progress') { items[0].sub = `${Math.round(info * 100)}%`; draw(false); }
      if (step === 'address') { address = info; items[0].s = 'ok'; items[0].sub = ''; items[1].s = 'ok'; items[1].sub = `${short(info)} · it exists before the account does`; draw(); }
      if (step === 'waiting') run(3, `a previous transaction (one-time key #${info.leaf}) is still in flight…`);
      if (step === 'fund') run(2);
      if (step === 'pow') { items[2].sub = 'a small proof of work in your browser…'; draw(); }
      if (step === 'request') { items[2].sub = 'asking the QRAC.me sponsor…'; draw(); }
      if (step === 'sent') { items[2].sub = 'sent, waiting for the next blocks…'; draw(); }
      if (step === 'funded') { items[2].s = 'ok'; items[2].sub = info ? 'from the QRAC.me sponsor' : 'already funded'; draw(); }
      if (step === 'activate') run(3);
      if (step === 'signed') { hash = info.hash; items[3].sub = `one-time key #${info.leaf} · ${info.sigBytes.toLocaleString()}-byte LMS signature · 0 ECDSA`; draw(); }
      if (step === 'submitted') { items[3].sub += ' · accepted by the public mempool'; draw(); }
      if (step === 'confirmed') {
        items[3].s = 'ok';
        items[3].sub = `created in block ${Number(info.receipt.blockNumber)} · it paid its own gas · <a href="${API.explorerTx(hash)}" target="_blank" rel="noopener">view on the explorer</a>`;
        draw();
      }
      if (step === 'failed') { items[3].s = 'bad'; items[3].sub = 'included, but the account was not created'; draw(); }
      if (step === 'done') { items.forEach((it) => { it.s = 'ok'; }); draw(); }
    });
    setTimeout(() => { render(); }, 4000);
  } catch (e) {
    items[cur].s = 'bad';
    let extra = '';
    if (cur === 2 && address) {
      await API.expectFunding('faucet').catch(() => {}); // the funds that arrive next are the ones asked for here
      extra = `<div class="ua-panel"><label>Fund it from the devnet faucet instead</label>
        <div class="ua-big-addr">${esc(address)}</div>
        <button class="ua-btn ghost" id="uaCopyD">Copy address</button>
        ${st.faucet ? `<a class="ua-btn ghost" href="${esc(st.faucet)}" target="_blank" rel="noopener">Open the Daisugi faucet</a>` : ''}
        <button class="ua-btn" id="uaContinueD">Continue</button>
        <p class="ua-note">Paste the address in the faucet, wait for the funds, then continue. Your account creates itself from them.</p></div>`;
    }
    if (!extra) extra = '<button class="ua-btn" id="uaContinueD">Try again</button>';
    viewCreateDaisugi(st, errorBox(e), items, extra);
    const c = document.getElementById('uaCopyD');
    if (c) c.onclick = (ev) => copy(address, ev.currentTarget);
    const k = document.getElementById('uaContinueD');
    if (k) k.onclick = (ev) => withBusy(ev.currentTarget, () => createDaisugi(st));
  }
}

function viewWalletDaisugi(st) {
  const badges = `<span class="ua-badge">Post-quantum protected</span><span class="ua-badge p">Zero ECDSA</span>
    <span class="ua-badge v">Pays its own gas</span><span class="ua-badge">Created itself</span>
    <span class="ua-badge v">${st.keysLeft ?? '?'} one-time keys left</span>`;
  const pending = st.inFlight
    ? `<p class="ua-note">A transaction is in flight (one-time key #${Number(st.inFlight.leaf)}). A new one can be signed once it is included or expires.</p>`
    : '';
  view().innerHTML = walletHead(st.balance, st.address, badges, accountSelect(st)) + pending + activityHtml(st.log, API.explorerTx)
    + otherKey(st);
  bindAccountSelect();
  bindOtherKey();
  bindWalletHead(st.address, (p) => panelDaisugi(p, st));
}

function panelDaisugi(p, st, note = '') {
  const el = document.getElementById('uaPanel');
  if (p === 'receive') {
    el.innerHTML = `<div class="ua-panel"><label>Your account address (Daisugi devnet, chain 701563864)</label><div class="ua-big-addr">${esc(st.address)}</div>
      <button class="ua-btn ghost" id="uaCopy">Copy address</button></div>`;
    document.getElementById('uaCopy').onclick = (ev) => copy(st.address, ev.currentTarget);
  } else if (p === 'fund') {
    el.innerHTML = `<div class="ua-panel"><label>Add devnet ETH</label>
      <p class="ua-note">Paste your address in the Daisugi faucet, or send devnet ETH to it from anywhere.</p>
      <div class="ua-big-addr">${esc(st.address)}</div>
      <button class="ua-btn ghost" id="uaCopy">Copy address</button>
      ${st.faucet ? `<a class="ua-btn ghost" href="${esc(st.faucet)}" target="_blank" rel="noopener">Open the Daisugi faucet</a>` : ''}</div>`;
    document.getElementById('uaCopy').onclick = (ev) => copy(st.address, ev.currentTarget);
  } else if (p === 'send') {
    el.innerHTML = `<div class="ua-panel"><label for="uaTo">To</label><input id="uaTo" value="${DEFAULT_TO}">
      <label for="uaAmt">Amount (ETH)</label><input id="uaAmt" value="0.000001">
      <button class="ua-btn" id="uaSendD">Sign and send</button>
      <p class="ua-note">No wallet: the transaction carries only your post-quantum signature, and your account pays the gas.</p>
      ${note}<div id="uaSendProg"></div></div>`;
    document.getElementById('uaSendD').onclick = (ev) => withBusy(ev.currentTarget, async () => {
      const items = [
        { t: 'Checking it (simulation and balance)' },
        { t: 'Signing with a one-time post-quantum key' },
        { t: 'Public mempool' },
        { t: 'On chain' },
      ];
      const prog = document.getElementById('uaSendProg');
      const draw = () => { prog.innerHTML = progress(items); };
      let i = 0;
      let hash = null;
      const run = (k) => { i = k; items[k].s = 'run'; draw(); };
      try {
        run(0);
        const plan = await API.prepareSend({ to: document.getElementById('uaTo').value, amount: document.getElementById('uaAmt').value });
        items[0].s = 'ok';
        items[0].sub = `gas budget up to ${eth(plan.maxFee, 6)} ETH, only what is used is charged`;
        run(1);
        await API.signAndSend(plan, (step, info) => {
          if (step === 'signed') {
            hash = info.hash;
            items[1].s = 'ok';
            items[1].sub = `one-time key #${info.leaf} · ${info.sigBytes.toLocaleString()}-byte LMS signature · 0 ECDSA`;
            run(2);
          }
          if (step === 'submitted') { items[2].s = 'ok'; items[2].sub = 'accepted: the pool ran your account\'s post-quantum check'; run(3); }
          if (step === 'rejected') { items[2].s = 'bad'; items[2].sub = esc(info); draw(); }
          if (step === 'confirmed' || step === 'failed') {
            items[3].s = step === 'confirmed' ? 'ok' : 'bad';
            items[3].sub = `${step === 'failed' ? 'included, but the transfer failed (gas was paid) · ' : ''}block ${Number(info.receipt.blockNumber)} · <a href="${API.explorerTx(hash)}" target="_blank" rel="noopener">view on the explorer</a>`;
            draw();
          }
        });
        setTimeout(() => { if (!busy) { panel = null; render(); } }, 6000); // not over another action started meanwhile
      } catch (e) {
        items[i].s = 'bad';
        draw();
        prog.insertAdjacentHTML('beforeend', errorBox(e));
      }
    });
  }
}

// ------------------------------------------------------------------------------------------- hegota-devnet-0 (live)

let hegotaNote = ''; // shown once on the wallet, right after the account was created
let hegotaRenders = 0; // a render whose state comes back after a later one started is dropped (out-of-order replies)

async function renderHegota() {
  const mine = ++hegotaRenders;
  let st;
  try {
    st = await API.state();
  } catch (e) {
    if (mine !== hegotaRenders) return; // a later render already drew: an old failure does not paint over it
    throw e;
  }
  if (mine !== hegotaRenders) return;
  if (!st.live) return viewDownHegota();
  if (st.unreadable) return viewDownHegota(true);
  if (!st.account) return viewCreateHegota(st);
  return viewWalletHegota(st);
}

/** The devnet does not answer (no relay), or it did not answer for an account this browser knows (`known`). */
function viewDownHegota(known = false) {
  view().innerHTML = known
    ? `<h1>Your account did not load</h1>
      <p>The devnet did not answer for your account just now. Nothing is lost: your account is on chain and your 24 words
        stay in this browser. Try again in a minute.</p>`
    : `<h1>hegota-devnet-0 is not answering</h1>
      <p>This page reaches the devnet through QRAC.me's relay, and it does not answer right now. Your 24 words stay in this
        browser. Try again in a minute.</p>`;
  view().insertAdjacentHTML('beforeend', '<button class="ua-btn" id="uaRetryH">Try again</button>');
  document.getElementById('uaRetryH').onclick = (ev) => withBusy(ev.currentTarget, async () => { await API.retry(); await render(); });
}

/** Errors of the create steps can point at Dev mode sections: a way there. */
function devModeLink() {
  return '<button class="ua-link" id="uaDevH">Open Dev mode</button>';
}
function bindDevModeLink() {
  const d = document.getElementById('uaDevH');
  if (d) d.onclick = () => setMode('dev');
}

/** The key file input of the hegota views: the current words download first when they are replaced. */
function keyFileH(st) {
  return `<label class="ua-link">${st.hasSeed ? 'Use another key file' : 'I already have a key file'}<input type="file" id="uaKeyFileH" accept=".json,.txt"></label>`;
}
function bindKeyFileH() {
  const k = document.getElementById('uaKeyFileH');
  if (!k) return;
  k.onchange = (ev) => withBusy(null, async () => {
    const f = ev.target.files[0];
    ev.target.value = '';
    if (!f) return;
    try {
      await API.importSeedFile(f);
      panel = null;
      await render();
    } catch (e) { view().insertAdjacentHTML('beforeend', errorBox(e)); }
  });
}

function viewCreateHegota(st, note = '', prog = null, extra = '') {
  view().innerHTML = `${steps(prog ? 2 : 1)}
    <img class="ua-hero" src="${UP}assets/brand/logo-192.png" alt="">
    <h1>Your post-quantum account</h1>
    <p>Free, on hegota-devnet-0, the Ethereum Foundation's devnet for the Hegotá upgrade. Your account signs with
      leanSPHINCS, a hash-based signature that the protocol itself checks. No wallet, no faucet, and no ECDSA key
      controls it.</p>
    ${prog ? progress(prog) : `<button class="ua-btn" id="uaStartH">Create my post-quantum account</button>
      <p class="ua-note">${st.hasSeed ? `It uses the key already in this browser (file qrac-seed-${esc(st.seedId)}.json).`
        : 'Your 24 words are made here and a secret key file downloads: keep it, it is the only way back to your account.'}
        QRAC.me adds the devnet ETH. It takes about a minute.</p>
      ${keyFileH(st)}
      <p class="ua-note">Made an account on another device? Add it with its address in Dev mode, section 2.</p>`}
    ${extra}${note}`;
  const b = document.getElementById('uaStartH');
  if (b) b.onclick = (ev) => withBusy(ev.currentTarget, () => createHegota(st));
  bindKeyFileH();
  bindDevModeLink();
}

/** The one-click setup, or with `finish` (the account on screen, pinned: chain, number and address) only its funding
 *  steps, for an account deployed and never funded. Continue keeps the same pinned account. */
async function createHegota(st, finish = null) {
  const items = [
    { t: 'Your 24 words', s: st.hasSeed ? 'ok' : 'run', sub: st.hasSeed ? 'already in this browser' : '' },
    { t: 'Free devnet ETH from QRAC.me' },
    { t: 'Your leanSPHINCS key and account', ...(finish ? { s: 'ok', sub: 'already on the devnet' } : {}) },
    { t: 'Putting devnet ETH in it' }, // the amount shows once the page knows it
  ];
  let cur = st.hasSeed ? 1 : 0;
  let last = 0;
  const draw = (force = true) => {
    if (!force && Date.now() - last < 200) return;
    last = Date.now();
    viewCreateHegota(st, '', items);
  };
  const run = (k, sub) => {
    for (let j = 0; j < k; j++) if (items[j].s !== 'ok') { items[j].s = 'ok'; items[j].sub = items[j].sub || 'already done'; }
    cur = k;
    items[k].s = 'run';
    if (sub !== undefined) items[k].sub = sub;
    draw();
  };
  draw();
  try {
    const onStep = (s, p) => {
      if (s === 'seed') run(0, 'your key file downloads: keep it');
      if (s === 'sponsor') { if (items[0].sub === '') items[0].sub = 'key file downloaded'; run(1, 'a few seconds of proof of work in your browser, then a transfer'); }
      if (s === 'deploy') run(2, 'building your key in this browser…');
      if (s === 'key-progress' && cur === 2) {
        items[2].sub = p >= 1 ? 'deploying your account on the devnet (up to a minute)…' : `building your key in this browser… ${Math.round(p * 100)}%`;
        draw(p >= 1);
      }
      if (s === 'fund') run(3);
      if (s === 'fund-amount') { items[3].sub = `sending ${esc(eth(p, 6))} devnet ETH…`; draw(); }
      if (s === 'funded') { items[3].sub = p != null ? `${esc(eth(p, 6))} devnet ETH added` : 'it already holds devnet ETH'; draw(); }
      if (s === 'ready') { items.forEach((it) => { it.s = 'ok'; }); draw(); }
    };
    await (finish ? API.finish(onStep, finish) : API.start(onStep));
    hegotaNote = '<p class="ua-note">Your account is ready. Keep your key file: it is the only way back to this account. Some '
      + 'phone browsers block the download: "Download my key file" below gives it again.</p>';
    panel = null;
    setTimeout(() => { if (!busy) render(); }, 1500); // not over another action started meanwhile
  } catch (e) {
    items[cur].s = 'bad';
    if (cur === 3 && /^sending /.test(items[3].sub || '')) items[3].sub = 'stopped: see below (Continue checks first whether it went in)';
    viewCreateHegota(st, errorBox(e), items, `<button class="ua-btn" id="uaContinueH">Continue</button>${devModeLink()}`);
    const k = document.getElementById('uaContinueH');
    if (k) {
      k.onclick = (ev) => withBusy(ev.currentTarget, async () => {
        const now = await API.state();
        // the account in use is no longer the one this setup was finishing: back to its wallet, nothing is sent
        if (finish && now.account && Number(now.account.accountIndex) !== Number(finish.accountIndex)) {
          hegotaNote = `<p class="ua-note">The account in use changed: the setup of account #${Number(finish.accountIndex)} was not continued.</p>`;
          panel = null;
          await render();
          return;
        }
        await createHegota(now, finish);
      });
    }
  }
}

function selectHegota(st) {
  if (st.accounts.length < 2) return '';
  const opts = st.accounts.slice().sort((x, y) => x.accountIndex - y.accountIndex).map((m) => `<option value="${Number(m.accountIndex)}"
    ${m.accountIndex === st.account.accountIndex ? 'selected' : ''}>Account #${Number(m.accountIndex)} · ${esc(short(m.address))}${m.migrated ? ' (migrated)' : ''}</option>`).join('');
  return `<select class="ua-select" id="uaAcctH" aria-label="Account">${opts}</select>`;
}

function viewWalletHegota(st) {
  const a = st.account;
  const badges = `<span class="ua-badge">Post-quantum protected</span><span class="ua-badge p">Zero ECDSA</span>
    <span class="ua-badge v">leanSPHINCS</span><span class="ua-badge">Checked by the protocol</span>
    ${a.migrated ? '<span class="ua-badge warn">Migrated address (EIP-7851)</span>' : ''}`;
  // deployed but never funded (the page closed during setup, or the last step failed): finish it from here
  const unfinished = st.balance === 0n && !st.log.length;
  const finish = unfinished ? `<div class="ua-panel"><label>Your account has no devnet ETH yet</label>
      <p class="ua-note">The setup stopped before its last step. Finishing it puts devnet ETH in the account.</p>
      <button class="ua-btn" id="uaFinishH">Finish setup</button></div>` : '';
  view().innerHTML = walletHead(st.balance, a.address, badges, selectHegota(st)) + hegotaNote + finish
    + activityHtml(st.log, API.explorerTx)
    + `<button class="ua-link" id="uaSeedH">Download my key file</button>
      <button class="ua-link" id="uaMigH">Try moving a test address to post-quantum keys (EIP-7851, in Dev mode)</button>
      ${keyFileH(st)}`;
  hegotaNote = '';
  const f = document.getElementById('uaFinishH');
  if (f) f.onclick = (ev) => withBusy(ev.currentTarget, () => createHegota(st, { chainId: st.chainId, accountIndex: a.accountIndex, address: a.address }));
  const sel = document.getElementById('uaAcctH');
  if (sel) {
    switchAccount(sel, (x) => `account #${Number(x.value)}`, (v) => API.selectIndex(Number(v)));
  }
  document.getElementById('uaSeedH').onclick = () => API.downloadSeed().catch((e) => view().insertAdjacentHTML('beforeend', errorBox(e)));
  document.getElementById('uaMigH').onclick = () => {
    setMode('dev');
    document.getElementById('hMigIndex')?.closest('section')?.scrollIntoView({ block: 'start' });
  };
  bindKeyFileH();
  bindWalletHead(a.address, (p) => panelHegota(p, st));
}

function panelHegota(p, st) {
  const el = document.getElementById('uaPanel');
  const a = st.account;
  if (p === 'receive' || p === 'fund') {
    el.innerHTML = `<div class="ua-panel"><label>Your account address (hegota-devnet-0, chain ${Number(st.chainId)})</label>
      <div class="ua-big-addr">${esc(a.address)}</div>
      <button class="ua-btn ghost" id="uaCopy">Copy address</button>
      ${p === 'fund' ? `<p class="ua-note">Send devnet ETH to this address from anywhere${st.faucet ? ', or paste it in the devnet faucet' : ''}.</p>
        ${st.faucet ? `<a class="ua-btn ghost ua-alt" href="${esc(st.faucet)}" target="_blank" rel="noopener">Open the hegota-devnet-0 faucet</a>` : ''}` : ''}</div>`;
    document.getElementById('uaCopy').onclick = (ev) => copy(a.address, ev.currentTarget);
    return;
  }
  if (p !== 'send') return;
  el.innerHTML = `<div class="ua-panel"><label for="uaTo">To</label><input id="uaTo" value="${DEFAULT_TO}">
    <label for="uaAmt">Amount (ETH)</label><input id="uaAmt" value="0.0001">
    <button class="ua-btn" id="uaSendH">Sign and send</button>
    <p class="ua-note">No wallet: the transaction carries only your leanSPHINCS signature, the protocol checks it, and your
      account pays the gas.</p><div id="uaSendProg"></div></div>`;
  document.getElementById('uaSendH').onclick = (ev) => withBusy(ev.currentTarget, async () => {
    const items = [
      { t: 'Your leanSPHINCS key' },
      { t: 'Checking it (balance and fees)' },
      { t: 'Signing: leanSPHINCS, no ECDSA' },
      { t: 'Public mempool and block' },
    ];
    const prog = document.getElementById('uaSendProg');
    let i = 0;
    let last = 0;
    const draw = (force = true) => {
      if (!force && Date.now() - last < 200) return;
      last = Date.now();
      prog.innerHTML = progress(items);
    };
    const run = (k, sub) => { for (let j = 0; j < k; j++) items[j].s = 'ok'; i = k; items[k].s = 'run'; if (sub !== undefined) items[k].sub = sub; draw(); };
    try {
      // the account on screen is the one that sends: chain, number and address go with the request
      const target = { chainId: st.chainId, accountIndex: a.accountIndex, address: a.address };
      const r = await API.send(document.getElementById('uaTo').value, document.getElementById('uaAmt').value, (s, info) => {
        if (s === 'key') run(0, 'in this browser, a few seconds the first time');
        if (s === 'key-progress') { items[0].sub = `building it in this browser… ${Math.round(info * 100)}%`; draw(info >= 1); }
        if (s === 'check') { items[0].sub = ''; run(1); }
        if (s === 'sign') {
          run(2, info === 'already' ? 'your earlier send of this transfer went through: nothing new is signed'
            : info === 'already-failed' ? 'your earlier send of this transfer reached a block but failed: nothing new is signed'
              : info ? 're-sending the transaction already signed for this nonce' : '');
        }
        if (s === 'signed') { items[2].sub = '5,646-byte leanSPHINCS signature · 0 ECDSA'; run(3, 'sending it, then waiting for a block…'); }
      }, target);
      const url = API.explorerTx(r.hash);
      const link = url ? ` · <a href="${esc(url)}" target="_blank" rel="noopener">view on the explorer</a>` : '';
      items.forEach((it) => { it.s = 'ok'; });
      items[3].s = r.ok === false ? 'bad' : 'ok';
      items[3].sub = (r.ok === false ? 'included, but the transfer failed (gas was paid) · '
        : r.ok == null ? 'included; this node does not report each step, open it to check · '
          : r.already ? 'your earlier send, whose outcome had not been shown, was included; nothing new was sent · ' : '')
        + `block ${Number(r.block)}${link}`;
      draw();
      setTimeout(() => { if (!busy) { panel = null; render(); } }, 6000); // not over another action started meanwhile
    } catch (e) {
      items[i].s = 'bad';
      draw();
      prog.insertAdjacentHTML('beforeend', errorBox(e));
    }
  });
}

// ------------------------------------------------------------------------------------------- render loop

async function render() {
  if (getMode() !== 'user' || !API) return;
  try {
    if (PAGE === 'frame') await renderFrame();
    else if (PAGE === 'hegota') await renderHegota();
    else if (PAGE === 'daisugi') await renderDaisugi();
    else await renderSepolia();
  } catch (e) {
    view().innerHTML = errorBox(e);
  }
}

function boot() {
  API = window[API_NAME];
  render();
}

shell();
apply(getMode());
if (window[API_NAME]) boot();
else window.addEventListener('qrac:ready', boot, { once: true });
