// A fixture of the site self-test (test.html): User mode of the Sepolia page over a stand-in API, with no network
// (QRAC-20261219-01). It checks that a delayed answer for one account, arriving after another account has loaded, never
// repaints the first one (a late failure included); that an answer read while the selection moved is drawn again for
// the account in use; and that Send, Add funds and Restore refuse to start when the account in use is no longer the one
// on screen. The result is left in window.UA_RESULT ({ ok, detail }).
const ACCTS = [0, 1, 2].map((i) => ({ id: `11155111:${i}`, chainId: '11155111', accountIndex: i, address: `0x${String(i + 4).repeat(40)}` }));
let cur = 2; // the account in use, as the page keeps it
const delays = []; // one per state() call, in order: { ms, fail, moveTo }
const sent = [];
const funded = [];
const restored = [];
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
window.confirm = () => true; // a question the page asks must not open a dialog in the hidden frame: the checks decide

window.QRACAPI = {
  async state() {
    const at = cur; // the account in use when the request starts
    const d = delays.shift() || { ms: 0 };
    if (d.moveTo != null) cur = d.moveTo; // the selection moves while this answer is read (another tab, Dev mode)
    await wait(d.ms);
    if (d.fail) throw new Error('state failed (test)');
    return { currentId: ACCTS[cur].id, hasSeed: true, connected: true, chainId: '11155111', hasWallet: true, accounts: ACCTS,
      account: ACCTS[at], balance: 10n ** 17n, bound: { ok: true }, keysLeft: 900, log: [] };
  },
  async selectAccount(id) { cur = ACCTS.findIndex((a) => a.id === id); },
  expectAccount(id) {
    if (!id || ACCTS[cur].id !== id) throw new Error('the account in use changed: nothing was sent. Check the account shown and try again');
  },
  async sendEth(to, amount, onStep) { sent.push(ACCTS[cur].id); onStep('done'); return { txHash: `0x${'0'.repeat(64)}` }; },
  async fundCurrent() { funded.push(ACCTS[cur].id); },
  async restore() { restored.push(ACCTS[cur].id); return { ok: true }; },
  async checkRestore() { restored.push(ACCTS[cur].id); return { state: 'waiting' }; },
  restoreConfirmText: 'Restore (test)?',
  explorerTx: () => '',
  explain: (e) => e?.message || String(e),
  async connectWallet() {},
  async newSeed() {},
  async importSeedFile() {},
  async downloadSeedFile() {},
};

const short = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const shows = (i) => {
  const s = document.getElementById('uaAcct');
  const a = document.getElementById('uaAddr');
  return !!(s && a && s.value === ACCTS[i].id && a.textContent.startsWith(short(ACCTS[i].address)));
};
const onScreen = () => {
  const s = document.getElementById('uaAcct');
  return s ? `account ${s.value}` : document.querySelector('.ua-error') ? 'an error' : 'no account';
};
const choose = (i) => {
  const s = document.getElementById('uaAcct');
  if (!s) return false;
  s.value = ACCTS[i].id;
  s.dispatchEvent(new Event('change'));
  return true;
};
const press = (el) => { if (!el) return false; el.click(); return true; };
const panelButton = (p) => document.querySelector(`.ua-actions button[data-p="${p}"]`);
async function until(fn, ms = 5000) {
  for (const end = Date.now() + ms; Date.now() < end; await wait(20)) if (fn()) return true;
  return false;
}

async function run() {
  const out = [];
  let ok = await until(() => shows(2));
  out.push(`first view ${ok ? 'account 2' : 'missing'}`);
  // account 0's answer is 600 ms late; account 1 is chosen and loads meanwhile: account 0 never repaints
  delays.push({ ms: 600 }, { ms: 0 });
  choose(0);
  await wait(30);
  choose(1);
  await wait(900);
  const late = shows(1);
  ok &&= late;
  out.push(`delayed answer for account 0 after account 1 loaded: ${onScreen()} shown${late ? '' : ', not account 1'}`);
  // the same with the late answer a failure: nothing paints over the account shown
  delays.push({ ms: 600, fail: true }, { ms: 0 });
  choose(2);
  await wait(30);
  choose(1);
  await wait(900);
  const failure = shows(1) && !document.querySelector('.ua-error');
  ok &&= failure;
  out.push(`late failure: ${failure ? 'dropped' : `${onScreen()} shown`}`);
  // an answer read while the selection moved to account 0 is not drawn: the account in use is read and drawn instead
  delays.push({ ms: 100, moveTo: 0 }, { ms: 0 });
  choose(2);
  const moved = await until(() => shows(0));
  ok &&= moved;
  out.push(`selection moved during the read: ${moved ? 'account 0 drawn' : `${onScreen()} shown`}`);
  if (!ok) return { ok, detail: out.join('; ') };
  // Send and Add funds start only on the account shown: the account in use moves without a redraw, both refuse
  ok &&= press(panelButton('send')) && await until(() => document.getElementById('uaSend'));
  cur = 1;
  document.getElementById('uaTo').value = `0x${'7'.repeat(40)}`;
  document.getElementById('uaAmt').value = '0.001';
  press(document.getElementById('uaSend'));
  const sendRefused = await until(() => /account in use changed/.test(document.getElementById('uaView').textContent), 2000) && sent.length === 0;
  ok &&= sendRefused;
  out.push(`Send after the account in use moved: ${sendRefused ? 'refused' : `sent from ${sent.join() || 'nothing'}`}`);
  cur = 0;
  ok &&= press(panelButton('fund')) && await until(() => document.getElementById('uaFund'));
  cur = 2;
  press(document.getElementById('uaFund'));
  const fundRefused = await until(() => /account in use changed/.test(document.getElementById('uaView').textContent), 2000) && funded.length === 0;
  ok &&= fundRefused;
  out.push(`Add funds after the account in use moved: ${fundRefused ? 'refused' : `funded ${funded.join() || 'nothing'}`}`);
  // a locked account's Restore: the account in use moves without a redraw, and nothing is restored or checked
  ACCTS[0].locked = 'locked (test)';
  cur = 2;
  choose(0);
  const lockedShown = await until(() => document.getElementById('uaRestore'));
  cur = 1;
  press(document.getElementById('uaRestore'));
  const restoreRefused = lockedShown && await until(() => /account in use changed/.test(document.getElementById('uaRestoreNote')?.textContent || ''), 2000)
    && restored.length === 0;
  ok &&= restoreRefused;
  out.push(`Restore after the account in use moved: ${restoreRefused ? 'refused' : lockedShown ? `restored ${restored.join() || 'nothing'}` : 'locked view not shown'}`);
  return { ok, detail: out.join('; ') };
}

import('../js/user-mode.js')
  .then(() => {
    const note = document.getElementById('fixtureNote');
    if (note) document.querySelector('.ua')?.prepend(note);
    return run();
  })
  .catch((e) => ({ ok: false, detail: String(e?.message || e) }))
  .then((r) => { window.UA_RESULT = r; });
