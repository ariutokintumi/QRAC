// Networks with QRAC contracts, and the transaction profile each one uses. Test networks only.
// Addresses come from apps/web/deployments.json (evidence in deployments/<chainId>.md); tools/tests/test_sdk.py
// checks that they match.
//
//   relay           Sepolia: an ordinary wallet delivers the LMS-signed action and pays gas (QRACAccount.execute).
//   frame-sig-8250  Daisugi: EIP-8141 frame transaction, signature inside the VERIFY frame, EIP-8250 keyed nonces.
//   frame-proof     hegota-devnet-0: EIP-8141 PROOF frames, no EIP-8250 (frametx-proof.js, hegota.js).
//   frame-claim     hegota-devnet-1 (planned): EIP-8141 claims with lengths and a 40-byte signature hash, the V2
//                   contracts (frametx-claim.js, hegota1.js FRAME_CLAIM_PROFILE with the flows of hegota.js).

export const PROFILE = { RELAY: 'relay', FRAME_SIG_8250: 'frame-sig-8250', FRAME_PROOF: 'frame-proof', FRAME_CLAIM: 'frame-claim' };

export const NETWORKS = Object.freeze({
  11155111: Object.freeze({
    chainId: 11155111,
    name: 'Sepolia',
    profile: PROFILE.RELAY,
    explorer: 'https://sepolia.etherscan.io',
    verifier: '0x64791efC129BA3cc1FD75562Eeefe3fCDb3d3bfC',
    factory: '0xdD419ceF48230FF2694827Be8FF704ee2927960f',
    implementation: '0xfc9e6012776876E7D8874f070f4d55818A920B87',
  }),
  701563864: Object.freeze({
    chainId: 701563864,
    name: 'Daisugi devnet',
    profile: PROFILE.FRAME_SIG_8250,
    rpc: 'https://rpc.daisugi-devnet-0.ethpandaops.io',
    explorer: 'https://explorer.daisugi.fyi',
    faucet: 'https://faucet.daisugi-devnet-0.ethpandaops.io',
    verifier: '0x8AdF0e9Ef0739a4D502B54E5a44a834F96a82485',
    implementation: '0xb5683737d311F71b7a78d0eC59ab09bCCB044fab',
    factory: '0x96F12dA4773144d23cb5ECea18C97921f11DaE1D',
  }),
  705632405: Object.freeze({
    chainId: 705632405,
    name: 'hegota-devnet-0',
    profile: PROFILE.FRAME_PROOF,
    rpc: 'https://rpc.hegota-devnet-0.ethpandaops.io',
    explorer: 'https://dora.hegota-devnet-0.ethpandaops.io',
    faucet: 'https://faucet.hegota-devnet-0.ethpandaops.io',
    verifier: '0x959187C2Afd232835c568Ab0097F45aEb51f7481',
    frameOps: '0xb303D3A879C7FEDE97fD1C023ce4decc634C8295',
    wallet: '0xd00281746013ae5B6c748Dca8e921Ed4066d67b6',
  }),
});

/** The network record for a chain id, or an error naming the known ones. */
export function network(chainId) {
  const n = NETWORKS[Number(chainId)];
  if (!n) throw new Error(`no QRAC network with chain id ${chainId} (known: ${Object.keys(NETWORKS).join(', ')})`);
  return n;
}
