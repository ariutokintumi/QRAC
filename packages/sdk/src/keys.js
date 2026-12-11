// From the 24 words to an account's LMS key tree (H10/W4: 1,024 one-time keys), as the site does.
//
// Building a tree takes about a second of hashing: in a browser, prefer a Web Worker (lms-worker.js runs buildTree).
// The tree's nodes (T) are public; the secret is the 24 words (and the per-tree seed derived from them).

import { mnemonicToSeed } from './bip39.js';
import { deriveTree } from './derive.js';
import * as lms from './lms.js';

export const LMS_TYPE = lms.LMS_SHA256_M32_H10;
export const OTS_TYPE = lms.LMOTS_SHA256_N32_W4;
export const CAPACITY = 1024;

/** The tree's secrets (seed, I) for (chain, account number, key epoch). */
export async function treeSecrets(mnemonic, { chainId, account = 0, epoch = 0 }) {
  return deriveTree(await mnemonicToSeed(mnemonic), BigInt(chainId), account, epoch);
}

/**
 * Build the key: { I, seed, T, publicKey (56 bytes), sign(q, message) }. `T` may come from a cache (it is public),
 * which skips the build. sign() does NOT record anything: reserve the leaf in the journal first (journal.reserveLeaf).
 */
export async function lmsKey(mnemonic, where, { T = null, onProgress } = {}) {
  const { I, seed } = await treeSecrets(mnemonic, where);
  const tree = T ?? lms.buildTree(LMS_TYPE, OTS_TYPE, I, seed, onProgress);
  const publicKey = lms.publicKey(LMS_TYPE, OTS_TYPE, I, tree);
  return {
    I, seed, T: tree, publicKey, lmsType: LMS_TYPE, otsType: OTS_TYPE,
    sign: (q, message) => lms.sign({ lmsType: LMS_TYPE, otsType: OTS_TYPE, I, seed, T: tree }, q, message),
  };
}
