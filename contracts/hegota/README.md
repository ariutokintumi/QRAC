# QRAC on hegota-devnet-0 (draft, not deployed)

hegota-devnet-0 (launch planned for 11 Dec 2026) runs EIP-8141 with **PROOF frames** and without EIP-8250. A signature
can no longer travel in the data of a VERIFY frame (that data is covered by the signature hash). It travels in a PROOF
frame instead, checked by a verifier contract in pure context, and the account asks the protocol whether the claim
exists. Everything here follows the EIP-8141 text at EIPs commit `4ac9c0fd`.

| File | What it is |
|---|---|
| `QRACLMSClaimVerifier.sol` | The PROOF-frame verifier for one LMS signature. Raw frame data `key (32) \|\| msg (32) \|\| publicKey (56) \|\| signature`. The claim holds only if the call does not revert: exact lengths, `key == keccak256(publicKey \|\| u32 q)` (the claim names its one-time key), and a valid signature over `abi.encode(keccak256("QRAC.FrameClaim.v1"), msg)`. No functions (only a fallback), so no calldata can take another code path. Pure context: no storage, no CALL, only STATICCALL to the SHA-256 precompile. |
| `QRACProofAccountCore.sol` | The account logic. VERIFY data is `validate(uint32 q)`. It requires `q` in the window `[4r, 4r + 4)` for relative nonce `r` (the account nonce is consumed once, at approval: up to three re-sends with a higher fee, each with a fresh one-time key), then `HASCLAIM(verifier, claimKey(q), sigHash)` and `APPROVE(0x3)`. Only LMS H10/W4 keys. It can switch to a protocol leanSPHINCS claim (`0x81a3`, stateless; the switch needs a claim by the new key in the same transaction) and rotate its LMS key tree, only through a transaction its current scheme approved. A rotation needs proof of possession (a claim by the new tree's key 1023 over the same transaction, so a wrong key can never be installed) and never reinstalls a tree it used before (`lmsKeyUsed`). Key 1023 is reserved for that proof: `validate` never accepts it. |
| `QRACProofAccount.sol` | The network build: the core with `TXPARAM` and `HASCLAIM` reached by STATICCALL and `APPROVE` by DELEGATECALL into `QRACFrameOps`, so `ADDRESS` is the account, as `APPROVE` requires. The spec's canonical paymaster runs its pay path the same way, and the mempool rules allow helpers during validation, DELEGATECALL included. |
| `QRACFrameOps.yul` | The opcode helper (83 bytes): `op \|\| arguments` in, the three instructions emitted with Yul `verbatim`. No storage, no calls, no owner. If the client uses other opcode numbers, only these three bytes change (`tools/hegota.py deploy --txparam .. --hasclaim .. --approve ..`). |
| `test/QRACProofAccountHarness.sol`, `test/QRACFrameOpsMock.sol` | Test only: stand in for the instructions so the logic and the network build run on a local EVM. |

Transactions: `tools/qrac/frametx_proof.py` (Python) and `apps/web/js/frametx-proof.js` (browser), identical byte for
byte (checked in `test.html`). Command line: `tools/hegota.py` (`init`, `status`, `deploy`, `send`, `inspect`).
Tests: `tools/tests/test_hegota_proof.py` and `tools/tests/test_frametx_proof.py`; the helper's operand order is checked
on a local EVM with stand-in opcodes of the same stack shape.

## Status and open points

- **Opcodes:** `TXPARAM 0xb0`, `HASCLAIM 0xb4` and `APPROVE 0xaa` at spec `4ac9c0fd`, confirmed only when the client is
  out. solc cannot emit them, so they live in the helper.
- **Claim gas:** one LMS H10/W4 claim costs about 46,300 gas plus 291 per hash-chain step: about 193,500 on average,
  under 230,000 for 99.9% of messages, 334,000 in the worst case (plus 2,600 for the cold access). The PROOF frame's gas
  limit is signed and charged in full, so the wallet computes the steps before signing (the randomizer C is
  deterministic) and sets the limit from them (`fit_claim_gas`). This is above the public mempool's `MAX_VERIFY_GAS` of
  100,000: until that limit rises (EIPs PR 12644 proposes 300,000), these transactions need a node that includes them
  directly. A protocol leanSPHINCS claim costs about 13,200 gas and fits.
- **Transaction gas:** since `4ac9c0fd` the floor charges 64 gas per encoded byte of every frame, not only data. A QRAC
  transfer is about 2.8 KB, so its floor is about 188,000 gas, below the standard total (about 355,000 with the claim
  limit), and the claim dominates the cost.
- **Limits for the first sends:** the gas model comes from a Cancun EVM and the devnet prices differently (EIP-8038 makes
  a contract verifier's cold access 3,000). Until the first receipts show the real cost, the PROOF frame gets a fixed
  450,000 (the worst case is about 347,000), VERIFY 60,000 (measured 19,000 to 26,000; a leanSPHINCS prefix still fits
  the mempool limit), the expiry frame 10,000, and a transfer 50,000 plus 183,600 state gas in case the recipient does
  not exist yet. Unused gas is refunded. The tool prints each frame's status: a failed SENDER frame still consumes the
  nonce and the key.
- **Keys per nonce:** the four keys of a nonce are its whole margin (re-sends, mistakes); four burnt keys at one nonce lock the account for good. `tools/hegota.py send` therefore checks everything before it reserves a key, keeps the signed bytes and re-sends them for the same nonce until they are included or expire, signs a replacement only with `--new-key` (fees 10% higher, the mempool's replacement rule), and signs the last key of a nonce only with `--last-key`, without expiry. Its journal is local only: nothing read from the RPC can make a used key look free. The wallet checks the
  signature hash against the spec's vectors and a throwaway account before spending LMS keys, and rotates the key tree
  well before relative nonce 255 (the first key epoch has at most 255 transactions: a new contract's nonce starts at
  1). This design needs TXPARAM(0x01) to be the account nonce: networks without EIP-8250 only.
- **Signature hash:** keccak over RLP on devnet-0. The SSZ hash of EIPs PR 12845 moved to devnet-1; if it lands, the
  client-side hash changes, not these contracts.
- The PROOF frame carries `msg = 0`, which the protocol resolves to the signature hash (an explicit hash could never
  match: the hash covers the frame); the account asks `HASCLAIM` for `TXPARAM(0x08)`. To confirm on the live client.
- **Set-delegate (new at `4ac9c0fd`):** an account without code can move to a wallet and turn ECDSA off (EIP-7851) in
  one frame transaction, keeping its address. A QRAC wallet for that path needs a setup call that stores the LMS key
  after testing a claim by it; it is not written yet.
