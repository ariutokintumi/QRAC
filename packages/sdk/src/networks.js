// Networks with QRAC contracts, and the transaction profile each one uses. Test networks only.
// Addresses come from apps/web/deployments.json (evidence in deployments/<chainId>.md); tools/tests/test_sdk.py
// checks that they match.
//
//   relay           Sepolia: an ordinary wallet delivers the LMS-signed action and pays gas (QRACAccount.execute).
//   frame-sig-8250  Daisugi: EIP-8141 frame transaction, signature inside the VERIFY frame, EIP-8250 keyed nonces.
//   frame-proof     hegota-devnet-0: EIP-8141 PROOF frames, no EIP-8250 (frametx-proof.js). Not deployed yet.

export const PROFILE = { RELAY: 'relay', FRAME_SIG_8250: 'frame-sig-8250', FRAME_PROOF: 'frame-proof' };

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
});

/** The network record for a chain id, or an error naming the known ones. */
export function network(chainId) {
  const n = NETWORKS[Number(chainId)];
  if (!n) throw new Error(`no QRAC network with chain id ${chainId} (known: ${Object.keys(NETWORKS).join(', ')})`);
  return n;
}
