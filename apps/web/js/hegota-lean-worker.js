// Builds a leanSPHINCS key (about two seconds) off the page's main thread: the standard-profile key of (chain, account
// number) from the 24 words, as the SDK's leanKeyFromMnemonic does. The page checks the key again before it signs.
import * as LS from '../sdk/leansphincs.js';
import { mnemonicToSeed } from '../sdk/bip39.js';

self.onmessage = async ({ data }) => {
  try {
    const seed = await LS.deriveSeed(await mnemonicToSeed(data.mnemonic), data.chainId, data.accountIndex, 0);
    const key = LS.keygen(seed, LS.PROFILES.standard.b, (done, total) => self.postMessage({ progress: done / total }));
    seed.fill(0);
    self.postMessage({ key });
  } catch (e) {
    self.postMessage({ error: String(e?.message || e) });
  }
};
