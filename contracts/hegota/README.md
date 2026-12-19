# QRAC on hegota-devnet-0

Live since 14 Dec 2026: addresses and transactions in [deployments/705632405.md](../../deployments/705632405.md). Not
audited, test network only.

hegota-devnet-0 runs EIP-8141 with **PROOF frames** and without EIP-8250. A signature
can no longer travel in the data of a VERIFY frame (that data is covered by the signature hash). It travels in a PROOF
frame instead, checked by a verifier contract in pure context, and the account asks the protocol whether the claim
exists. Everything here follows the EIP-8141 text at EIPs commit `4ac9c0fd` and EIP-7851 at `7620737a`.

| File | What it is |
|---|---|
| `QRACLMSClaimVerifier.sol` | The PROOF-frame verifier for one LMS signature. Raw frame data `key (32) \|\| msg (32) \|\| publicKey (56) \|\| signature`. The claim holds only if the call does not revert: exact lengths, `key == keccak256(publicKey \|\| u32 q)` (the claim names its one-time key), and a valid signature over `abi.encode(keccak256("QRAC.FrameClaim.v1"), msg)`. No functions (only a fallback), so no calldata can take another code path. Pure context: no storage, no CALL, only STATICCALL to the SHA-256 precompile. |
| `QRACProofAccountCore.sol` | The account logic. VERIFY data is `validate(uint32 q)`. It requires `q` in the window `[4r, 4r + 4)` for relative nonce `r` (the account nonce is consumed once, at approval: up to three re-sends with a higher fee, each with a fresh one-time key), then `HASCLAIM(verifier, claimKey(q), sigHash)` and `APPROVE(0x3)`. Only LMS H10/W4 keys. It can switch to a protocol leanSPHINCS claim (`0x81a3`, stateless; the switch needs a claim by the new key in the same transaction) and rotate its LMS key tree, only through a transaction its current scheme approved. A rotation needs proof of possession (a claim by the new tree's key 1023 over the same transaction, so a wrong key can never be installed) and never reinstalls a tree it used before (`lmsKeyUsed`). Key 1023 is reserved for that proof: `validate` never accepts it. Its storage lives in one ERC-7201 namespace (`qrac.proofaccount.v1`), so the same logic also runs as delegated code. |
| `QRACFrameOpsClient.sol` | The instructions for the network builds: `TXPARAM` and `HASCLAIM` reached by STATICCALL, `APPROVE` and `SETSELFDELEGATE` by DELEGATECALL into `QRACFrameOps`, so `ADDRESS` is the account, as both require. The spec's canonical paymaster runs its pay path the same way, and the mempool rules allow helpers during validation, DELEGATECALL included. |
| `QRACProofAccount.sol` | The network build of a new account at its own address: its constructor installs the first key tree. |
| `QRACDelegateWalletCore.sol`, `QRACDelegateWallet.sol` | The code an existing EOA delegates to, to keep its address and move from ECDSA to LMS for good (see below). Deployed once per network; the deployed contract itself is locked. |
| `QRACFrameOps.yul` | The opcode helper (105 bytes): `op \|\| arguments` in, the four instructions emitted with Yul `verbatim`. No storage, no calls, no owner. If the client uses other opcode numbers, only these bytes change (`tools/hegota.py deploy --txparam .. --hasclaim .. --approve .. --setselfdelegate ..`). |
| `test/QRACProofAccountHarness.sol`, `test/QRACDelegateWalletHarness.sol`, `test/QRACFrameOpsMock.sol` | Test only: stand in for the instructions (and for the account's delegation indicator) so the logic and the network builds run on a local EVM. |

Transactions: `tools/qrac/frametx_proof.py` (Python) and `apps/web/js/frametx-proof.js` (browser), identical byte for
byte (checked in `test.html`); the migration transaction is in Python only for now. Command line: `tools/hegota.py`
(`init`, `status`, `deploy`, `deploy-lean`, `send`, `deploy-wallet`, `migrate`, `inspect`). Tests:
`tools/tests/test_hegota_proof.py`, `tools/tests/test_hegota_delegate.py`, `tools/tests/test_frametx_proof.py` and
`tools/tests/test_hegota_lean_cli.py`; the helper's operand order is checked on a local EVM with stand-in opcodes of
the same stack shape.

## Drafts for hegota-devnet-1 (`v2/`)

Not deployed. The same account, delegate wallet, LMS verifier and opcode helper, as new contracts with a V2 suffix, for
EIP-8141 as of EIPs master `d2bd6d42` (18 Dec 2026) plus the open PR 12932, which hegota-devnet-1 plans to include.
The contracts above are not changed.

- **Claims with lengths:** a claim is `k || m || key || msg`, and `HASCLAIM(verifier, offset, length)` reads it from
  memory (`QRACFrameOpsV2.yul` copies it there). A zero msg of 32 or 40 bytes stands for the signature hash, so the
  account never reads the hash (`TXPARAM(0x08)` is gone).
- **LMS, two forms, chosen per account at creation:** the one-time keys sign the 32-byte signature hash under
  `QRAC.FrameClaim.v1` (the same bytes as above) or the full 40-byte hash under `QRAC.FrameClaim.v2` (recommended).
  `QRACLMSClaimVerifierV2` checks both; an account accepts only its own form. An LMS claim stays over the public
  mempool's 100,000 gas limit (about 47,000 + 291 per Winternitz chain step, at most about 335,000).
- **leanSPHINCS:** the 40-byte key of the 160-bit set, kept in two slots, with the protocol claim
  `0x28 || 0x28 || key || 40 zero bytes`.
- **Storage:** a new ERC-7201 namespace, `qrac.proofaccount.v2`.
- **Delegate wallet:** `initialize(newPublicKey, lmsClaimBytes)`. A call from the account to itself that reaches the
  fallback, or `receive()` before set-up, reverts, so a migration whose last frame misses `initialize` is undone
  instead of leaving the account with ECDSA off and no key.

Tests: `tools/tests/test_hegota_v2.py` (20, on a local EVM with stand-ins for the new instructions). On a local node of
the reth image for hegota-devnet-1 (`tools/hegota1_node.py`, 19 Dec 2026) the account deploys in 10,470,981 gas and
the wallet in about 15.1 million (90% of the 16,777,216 one transaction may use); leanSPHINCS sends, a rotation and an
EIP-7851 migration land with every frame successful through the SDK's flows (`FRAME_CLAIM_PROFILE`), and reth's mempool
refuses an LMS send for its validation gas, as geth does on devnet-0.

## Status and open points

- **Opcodes:** `TXPARAM 0xb0`, `HASCLAIM 0xb4` and `APPROVE 0xaa` at spec `4ac9c0fd`, `SETSELFDELEGATE 0xa7` (EIP-7851),
  confirmed only when the client is out. solc cannot emit them, so they live in the helper.
- **Claim gas:** one LMS H10/W4 claim costs about 46,300 gas plus 291 per hash-chain step: about 193,500 on average,
  under 230,000 for 99.9% of messages, 334,000 in the worst case (plus 2,600 for the cold access). The PROOF frame's gas
  limit is signed and charged in full, so the wallet computes the steps before signing (the randomizer C is
  deterministic) and sets the limit from them (`fit_claim_gas`). This is above the public mempool's `MAX_VERIFY_GAS` of
  100,000: until that limit rises (EIPs PR 12644 proposes 300,000), these transactions need a node that includes them
  directly. Measured on geth hegota-devnet-0 (12 Dec 2026): 181,653 to 212,188 gas, and geth refuses such a
  transaction at `eth_sendRawTransaction`. A protocol leanSPHINCS claim costs 21,200 gas and fits (EIPs commit 2a8d5a46: the proof is the 36-byte
  public key and a 5,646-byte signature, and the claim key, which the account stores, is the key's keccak256).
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

## leanSPHINCS from the start

`QRACProofAccount`'s constructor and the wallet's `initialize` take either an LMS public key (56 bytes) or a leanSPHINCS
claim key (32 bytes: keccak256 of the 36-byte public key). With leanSPHINCS the protocol checks the claim itself
(`LEANSPHINCS_VERIFIER`, 21,200 gas), so the validation prefix fits the public mempool: 71,300 gas for a send
(`[proof 21,300, expiry 10,000, validate 40,000]`) and 37,400 for a migration, whose frame 1 is then the leanSPHINCS
claim and frame 4 `initialize(claimKey)`. The scheme is stateless: no one-time key window, `validate`'s `q` is ignored.
Run end to end on hegota-devnet-0 (14 Dec 2026), and before on local geth and Nethermind nodes with the same gas: a send from an account deployed with a
leanSPHINCS key, an EIP-7851 migration of a fresh EOA, a send from it, and its old ECDSA key refused ("sender not an
eoa"). The SDK has the flows (`packages/sdk`: `deployLeanAccount`, `leanAccount`, `migrateEoaLean`) and the scheme
(`leansphincs.js`; Python reference `tools/qrac/leansphincs.py`). The site's page `/hegota/` runs them in the browser:
a throwaway funding key deploys and funds the account (about 8.5 million gas for the deployment on the local node), the
account sends, and a throwaway address moves to the wallet with EIP-7851; its network is the
`frame-proof` entry of `apps/web/deployments.json`.

The command line has the same path. `tools/hegota.py deploy-lean` deploys a `QRACProofAccount` with a new leanSPHINCS
key (and the opcode helper and claim verifier, if the chain has none) and funds it; its state is
`.devnet/hegota/lean.json`, so `tools/hegota.py --state lean send --to ADDRESS` sends from it. `migrate --lean` moves a
fresh throwaway EOA to the wallet with a leanSPHINCS key (state `migrated-lean.json`), and `--state migrated-lean send`
sends from it. There are no one-time keys, but the standard profile signs at most 340,000 times per key, so the count
goes on disk before each signature. Like the LMS path, the tool keeps the signed bytes and re-sends them for the same
nonce; `--replace` signs a new transaction with fees 10% higher (for a migration, with the same key, so whichever copy is
included installs the key the state holds). Signed bytes are re-sent only for the same `--to` and `--value`, and every
run first asks the node for the receipts of earlier sends, so a run after a timeout reports the inclusion instead of
paying twice. Contracts whose code is gone (a dev chain that restarted, or an RPC behind the chain) are replaced only
with `--force`. Measured with the tool on the local geth node (12 Dec 2026): a send 573,712 gas when the recipient is
new (390,112, the frame-byte floor, when it exists) and a migration 634,006.

## Moving an existing EOA to QRAC (EIP-7851)

An account without code can move to a wallet and turn ECDSA off for good, keeping its address and its funds, in one
frame transaction signed by its ECDSA key (EIP-8141 example 1c):

| Frame | Mode | Target | What it does |
|---|---|---|---|
| 0 | PROOF | `SECP256K1_VERIFIER` | the EOA's signature over the signature hash |
| 1 | PROOF | `QRACLMSClaimVerifier` | the new tree's key 1023 over the same hash: proof of possession |
| 2 | VERIFY | the EOA (default code) | approves execution and payment on frame 0's claim |
| 3 | SENDER, atomic batch | the EOA | set-delegate operation to `QRACDelegateWallet`: code `0xef0101 \|\| wallet`, ECDSA off |
| 4 | SENDER | the EOA | `initialize(newPublicKey)`, already running the wallet (56 bytes LMS, or a 32-byte leanSPHINCS claim key whose proof frame 1 targets `LEANSPHINCS_VERIFIER`) |

`initialize` runs only when the account calls itself, holds an ECDSA-disabled delegation to this very wallet (so a
plain EIP-7702 delegation, ECDSA still on, cannot set it up), has no scheme yet, and the transaction carries the
possession claim. If it fails, the batch undoes the delegation and ECDSA stays on. From the next nonce on the account
works exactly as a `QRACProofAccount`: four keys per nonce, rotation, leanSPHINCS. `changeDelegate` moves the account to
other wallet code with `SETSELFDELEGATE`, only in a transaction its post-quantum key approved: it is the highest
privilege, and the new code must exist and must not be a delegation indicator.

Before migrating: the ECDSA key is not erased, and with EIP-8151 `ecRecover` returns nothing for the account, so
`permit()` signatures and any contract that checks the account's ECDSA signature stop working for it. Move such assets,
and withdraw from contracts that accept the key (a canonical paymaster the EOA owns, for example), first. The migration
writes five new storage slots (about 490,000 state gas; the tool gives one slot of margin) and the delegation
indicator. Once the EOA has code, `safeTransferFrom` calls receiver hooks: the wallet accepts ERC-721 and ERC-1155
transfers, and ETH sent with any calldata, as the EOA did; the locked implementation refuses all of them. It does not
implement ERC-1271 (a claim can only be checked inside a transaction). A key tree lasts 255 transactions: rotate
before the end (`rotateLms`; the tool warns from relative nonce 240 and cannot rotate yet).

`tools/hegota.py deploy-wallet` deploys the wallet; `migrate` creates a second throwaway EOA, funds it, and migrates it
with a new LMS key (its own state file, `.devnet/hegota/migrated.json`; `--lean` for a leanSPHINCS key, see above). It
refuses to migrate until one send from an account that uses the same opcode helper was included with every frame
successful, confirmed by the node's receipt and not only by the local journal (the helper is proven on that network,
and a local dev chain that restarted proves nothing), and the helper on chain is the one it compiles: a helper that
read the nonce wrong would leave an account with ECDSA off and a key it can never use. It reserves key 1023 on disk before signing, re-sends the same signed bytes until they are
included (no expiry: only the EOA's own nonce can invalidate them), and signs another migration only with `--new-tree`,
a new tree and fees 10% higher, keeping the old state. Afterwards it checks the account's code, key, scheme and first
nonce; `--check-ecdsa` also asks the node to take an ordinary ECDSA transaction from the EOA, which EIP-7851 makes
invalid. Then `tools/hegota.py --state migrated send` sends from the migrated account with LMS. Every command that writes
a state file takes its lock, and a stale copy can never overwrite a reservation another command wrote.
