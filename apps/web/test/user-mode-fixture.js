// A fixture of the site self-test (test.html): User mode of the hegota page over a stand-in API, with no network. It
// checks that answers coming back in reverse order never leave on screen an account other than the last one chosen (a
// late failure included), that switching accounts removes the previous account's whole wallet at once (Send, Copy and
// Finish setup) while the new one loads, that Send goes with the chain, number and address on screen, and that the
// visitor's stored mode choice is never written (the page keeps it in memory: body data-mode-store="memory"). The
// result is left in window.UA_RESULT ({ ok, detail }).
const MODE_KEY = 'qrac.v1.uimode';
const CHAIN = 705632405;
const ACCTS = [0, 1, 2].map((i) => ({ accountIndex: i, address: `0x${String(i + 1).repeat(40)}`, migrated: false }));
let cur = 0;
const BALANCES = [10n ** 17n, 10n ** 17n, 0n]; // account 2 holds nothing: its wallet shows "Finish setup"
const delays = []; // one per state() call, in order: { ms, fail }
const sent = [];
const finished = [];
// any read or write of the stored mode choice is recorded (writes are blocked): the test must make none, so a test left
// early or a change in another tab has nothing to undo
const modeWrites = [];
const modeReads = [];
const realGet = Storage.prototype.getItem;
const realSet = Storage.prototype.setItem;
const realRemove = Storage.prototype.removeItem;
Storage.prototype.getItem = function getItem(k) { if (k === MODE_KEY) modeReads.push(k); return realGet.call(this, k); };
Storage.prototype.setItem = function setItem(k, v) { if (k === MODE_KEY) { modeWrites.push(k); return undefined; } return realSet.call(this, k, v); };
Storage.prototype.removeItem = function removeItem(k) { if (k === MODE_KEY) { modeWrites.push(k); return undefined; } return realRemove.call(this, k); };
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));

window.QRACHAPI = {
  async state() {
    const at = cur; // the account in use when the request starts
    const d = delays.shift() || { ms: 0 };
    await wait(d.ms);
    if (d.fail) throw new Error('state failed (test)');
    return { live: true, chainId: CHAIN, hasSeed: true, seedId: 'test', accounts: ACCTS, account: ACCTS[at], balance: BALANCES[at],
      log: [], faucet: '' };
  },
  async selectIndex(i) { cur = i; },
  async finish(onStep, pin) { finished.push(pin); },
  async send(to, amount, onStep, pin) {
    sent.push(pin);
    return { hash: `0x${'0'.repeat(64)}`, block: 1n, ok: true };
  },
  explorerTx: () => '',
  explain: (e) => e?.message || String(e),
  async downloadSeed() {},
  async importSeedFile() {},
  async retry() {},
};

const short = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const shows = (i) => {
  const s = document.getElementById('uaAcctH');
  const a = document.getElementById('uaAddr');
  return !!(s && a && s.value === String(i) && a.textContent.startsWith(short(ACCTS[i].address)));
};
// what is on screen now, for the result's detail
const onScreen = () => {
  const s = document.getElementById('uaAcctH');
  return s ? `account ${s.value}` : document.querySelector('.ua-error') ? 'an error' : 'no account';
};
const choose = (i) => {
  const s = document.getElementById('uaAcctH');
  if (!s) return false;
  s.value = String(i);
  s.dispatchEvent(new Event('change'));
  return true;
};
const press = (el) => { if (!el) return false; el.click(); return true; };
const sendButton = () => document.querySelector('.ua-actions button[data-p="send"]');
async function until(fn, ms = 5000) {
  for (const end = Date.now() + ms; Date.now() < end; await wait(20)) if (fn()) return true;
  return false;
}

async function run() {
  const out = [];
  let ok = await until(() => shows(0));
  out.push(`first view ${ok ? 'account 0' : 'missing'}`);
  // two quick changes, the first answer 600 ms late: the view ends on the last account chosen
  delays.push({ ms: 600 }, { ms: 0 });
  choose(1);
  await wait(30);
  choose(2);
  await wait(900);
  const reverse = shows(2);
  ok &&= reverse;
  out.push(`answers in reverse order: ${onScreen()} shown${reverse ? '' : ', not account 2'}`);
  // the same with the late answer a failure: nothing paints over the account shown
  delays.push({ ms: 600, fail: true }, { ms: 0 });
  choose(0);
  await wait(30);
  choose(1);
  await wait(900);
  const failure = shows(1) && !document.querySelector('.ua-error');
  ok &&= failure;
  out.push(`late failure: ${failure ? 'dropped' : `${onScreen()} shown`}`);
  if (!ok) return { ok, detail: out.join('; ') };
  // an open Send form goes away at once when the account changes, before the new account's answer
  const opened = press(sendButton()) && await until(() => document.getElementById('uaSendH'));
  delays.push({ ms: 400 });
  const removed = opened && choose(2) && !document.getElementById('uaSendH');
  ok &&= removed && await until(() => shows(2));
  out.push(`Send form ${removed ? 'removed on switching' : 'left open'}`);
  // Send carries the account on screen
  ok &&= press(sendButton()) && await until(() => document.getElementById('uaSendH'));
  if (press(document.getElementById('uaSendH'))) await until(() => sent.length && !document.getElementById('uaSendH')?.disabled); // the send is over
  const pin = sent[0];
  const pinned = !!pin && String(pin.chainId) === String(CHAIN) && pin.accountIndex === 2 && pin.address === ACCTS[2].address;
  ok &&= pinned;
  out.push(`Send pinned to ${pin ? `account ${pin.accountIndex}` : 'nothing'}`);
  // account 2 shows Copy (the address chip) and Finish setup; while a switch to account 0 loads, neither is there to press
  const before = !!document.getElementById('uaAddr') && !!document.getElementById('uaFinishH');
  delays.push({ ms: 400 });
  const gone = before && choose(0) && !document.getElementById('uaAddr') && !document.getElementById('uaFinishH')
    && !document.getElementById('uaPanel') && /Loading account #0/.test(document.getElementById('uaView').textContent);
  const loaded = await until(() => shows(0));
  ok &&= gone && loaded && finished.length === 0;
  out.push(`Copy and Finish ${!before ? 'not shown before switching' : gone ? 'gone while switching' : 'still there while switching'}`);
  // the Dev/User switch changes the mode in memory only: the stored choice is never written
  const t = document.getElementById('modeToggle');
  let switched = false;
  if (t) {
    t.click();
    const dev = document.body.classList.contains('mode-dev');
    t.click();
    switched = dev && document.body.classList.contains('mode-user');
  }
  ok &&= switched && modeWrites.length === 0 && modeReads.length === 0;
  out.push(`stored mode reads ${modeReads.length}, writes ${modeWrites.length}`);
  return { ok, detail: out.join('; ') };
}

import('../js/user-mode.js')
  .then(() => {
    const note = document.getElementById('fixtureNote'); // the "nothing here is real" line goes on top of the wallet view
    if (note) document.querySelector('.ua')?.prepend(note);
    return run();
  })
  .catch((e) => ({ ok: false, detail: String(e?.message || e) }))
  .then((r) => { window.UA_RESULT = r; });
