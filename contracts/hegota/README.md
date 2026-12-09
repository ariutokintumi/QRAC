# QRAC on hegota-devnet-0 (draft, not deployed)

hegota-devnet-0 (launch planned for 11 Dec 2026) runs EIP-8141 with **PROOF frames** and without EIP-8250. A signature
can no longer travel in the data of a VERIFY frame (that data is covered by the signature hash). It travels in a PROOF
frame instead, checked by a verifier contract in pure context, and the account asks the protocol whether the claim
exists.

| File | What it is |
|---|---|
| `QRACLMSClaimVerifier.sol` | The PROOF-frame verifier for one LMS signature. Raw frame data `key (32) \|\| msg (32) \|\| publicKey (56) \|\| signature`. The claim holds only if the call does not revert: exact lengths, `key == keccak256(publicKey \|\| u32 q)` (the claim names its one-time key), and a valid signature over `abi.encode(keccak256("QRAC.FrameClaim.v1"), msg)`. No functions (only a fallback), so no calldata can take another code path. Pure context: no storage, no CALL, only STATICCALL to the SHA-256 precompile. |
| `QRACProofAccountCore.sol` | The account logic. VERIFY data is `validate(uint32 q)`. It requires `q` in the window `[4r, 4r + 4)` for relative nonce `r` (the account nonce is consumed once, at approval: up to three re-sends with a higher fee, each with a fresh one-time key), then `HASCLAIM(verifier, claimKey(q), sigHash)` and `APPROVE(0x3)`. Only LMS H10/W4 keys. It can switch to a protocol leanSPHINCS claim (`0x81a3`, stateless; the switch needs a claim by the new key in the same transaction) and rotate its LMS key tree (never to the same key), only through a transaction its current scheme approved. |
| `test/QRACProofAccountHarness.sol` | Test only: stands in for `TXPARAM`, `HASCLAIM` and `APPROVE` so the logic runs on a local EVM. |

Tests: `tools/tests/test_hegota_proof.py`.

## Status and open points

- **Opcodes:** the EIP-8141 opcode numbers (`TXPARAM 0xb0`, `HASCLAIM 0xb4`, `APPROVE 0xaa` at spec `d44d2fd4`) are
  confirmed only at launch, and solc does not know them. The account keeps them behind four virtual functions; the
  network build adds them once the client is out.
- **Gas:** one LMS H10/W4 claim costs about 46,300 gas plus 291 per hash-chain step: about 193,000 on average, under
  230,000 for 99.9% of messages, 334,000 in the worst case (plus 2,600 for the cold access). The PROOF frame's gas limit
  is signed and charged in full, so the wallet computes the steps before signing (the randomizer C is deterministic)
  and sets the limit from them. This is above the public mempool's `MAX_VERIFY_GAS` of 100,000: until that limit rises
  (EIPs PR 12644 proposes 300,000), these transactions go straight to a block producer. A protocol leanSPHINCS claim
  costs about 13,200 gas and fits.
- **Keys per nonce:** the four keys of a nonce are its whole margin (re-sends, mistakes). The wallet checks the
  signature hash against the spec's vectors and a throwaway account before spending LMS keys, and rotates the key tree
  well before relative nonce 255 (the first key epoch has at most 255 transactions: a new contract's nonce starts at
  1). This design needs TXPARAM(0x01) to be the account nonce: networks without EIP-8250 only.
- **Signature hash:** EIPs PR 12845 (SSZ with tree hashes) is still open; if it lands, the client-side hash changes,
  not these contracts.
- The PROOF frame carries `msg = 0`, which the protocol resolves to the signature hash (an explicit hash could never
  match: the hash covers the frame); the account asks `HASCLAIM` for `TXPARAM(0x08)`. To confirm on the live client.
