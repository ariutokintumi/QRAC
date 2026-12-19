// @qrac/sdk: post-quantum (LMS, RFC 8554) accounts for Ethereum, without a build step.
//
//   import { bip39, keys, journal, seed, authorization, networks, relay, daisugi, hegota, frameSig, frameProof, frameClaim, leanSphincs160,
//     hegota1 } from '@qrac/sdk';
//
// The signed domains ('QRAC.Authorization.v1', 'QRAC.FrameTx.v1', 'QRAC.FrameClaim.v1', 'QRAC.FrameClaim.v2'), the derivation tags
// ('QRAC/v1/...') and the seed file labels are frozen: changing them would change every account.

export const VERSION = '0.1.0';

export { sha256 } from './sha256.js';
export * as lms from './lms.js';
export * as bip39 from './bip39.js';
export { deriveTree } from './derive.js';
export * as keys from './keys.js';
export * as journal from './journal.js';
export * as seed from './seed.js';
export * as authorization from './encoding.js';
export * as networks from './networks.js';
export * as relay from './relay.js';
export * as daisugi from './daisugi.js';
export * as hegota from './hegota.js';
export * as leanSphincs from './leansphincs.js';
export * as keccak from './keccak.js';
export * as rpc from './rpc.js';
export * as eip1193 from './eip1193.js';
export * as frameSig from './frametx-sig.js';
export * as frameProof from './frametx-proof.js';
export * as frameClaim from './frametx-claim.js'; // EIP-8141 as of 18 Dec 2026, planned for hegota-devnet-1
export * as leanSphincs160 from './leansphincs160.js'; // leanSPHINCS:160-v1, the set the open EIPs PR 12932 proposes
export * as hegota1 from './hegota1.js'; // transactions of the V2 contracts (contracts/hegota/v2), planned for hegota-devnet-1
