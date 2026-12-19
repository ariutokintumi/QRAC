// Builds a leanSPHINCS key (about two seconds; leanSPHINCS:160-v1, about four) off the page's main thread: the
// standard-profile key of (chain, account number, key epoch) from the 24 words, as the SDK's leanKeyFromMnemonic does
// for the network's profile (set '144' on hegota-devnet-0, '160' on hegota-devnet-1). The SDK checks it again before use.
import * as LS from '../sdk/leansphincs.js';
import * as L160 from '../sdk/leansphincs160.js';
import { mnemonicToSeed } from '../sdk/bip39.js';

self.onmessage = async ({ data }) => {
  try {
    const M = data.set === '160' ? L160 : LS;
    const seed = await M.deriveSeed(await mnemonicToSeed(data.mnemonic), data.chainId, data.accountIndex, data.epoch ?? 0);
    const key = M.keygen(seed, M.PROFILES.standard.b, (done, total) => self.postMessage({ progress: done / total }));
    seed.fill(0);
    self.postMessage({ key });
  } catch (e) {
    self.postMessage({ error: String(e?.message || e) });
  }
};
