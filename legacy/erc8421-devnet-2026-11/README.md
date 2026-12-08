# Legacy: QRAC.me on the EIP-8141 devnet (November 2026)

Kept for reference. This is the version of QRAC.me that ran native EIP-8141 frame transactions on the public
frame-transaction devnet (chain 1337) with the ERC-8421 alternative mempool, built and tested on 6 and 7 November 2026.

- **The devnet is offline.** Nothing here can be sent today.
- **EIP-8141 has changed since** (December 2026): proof frames replaced the signature list, the opcode numbers moved, and
  EIP-8250 keyed nonces are not part of every network. `QRACFrameAccount` matches the November devnet only. New account
  versions for the current spec live outside this folder.

## What it showed

- A QRAC.me account validated its own frame transaction: frame 0 (VERIFY) checked the LMS signature over the
  transaction's signature hash and called APPROVE, frame 1 (SENDER) did the action. Zero ECDSA signatures, and the
  account paid its own gas.
- Each one-time key was bound to an EIP-8250 nonce key, so the protocol itself refused a second use.
- The ~250k gas of post-quantum validation was rejected by the public mempool (limit 100k) and admitted by the
  alternative mempool, then mined.
- Replay, tampering, wrong nonce key and ECDSA-only drain attempts were all rejected.

Records with transaction links: [deployments/1337.md](deployments/1337.md). Feedback sent to the alt-mempool team during
the run: [FEEDBACK-ALT-MEMPOOL.md (archived)](https://github.com/ariutokintumi/QRAC/blob/6655848f13a987bfd0fedd745dfb160db37b5469/docs/FEEDBACK-ALT-MEMPOOL.md).

## Files

| Path | What it is |
|---|---|
| `contracts/QRACFrameAccount.sol` | QRACAccount plus `validateFrameTx()` for VERIFY frames |
| `contracts/QRACFrameFactory.sol` | ERC-1167 clone factory for frame accounts |
| `contracts/vendor/hegota-support/` | Helpers for the devnet's EIP-8141 opcodes (MIT, unmodified) |
| `tools/devnet.py` | The whole flow from the command line (`init`, `fund`, `deploy`, `mint`, `send`, `stake`, `attacks`, `status`) |
| `tools/frametx.py` | Frame transaction codec of the devnet (Python) |
| `deployments/1337.md` | Addresses, transactions and measurements |
| `apps/web/legacy/` (in the site) | The frame page: `index.html`, `js/frame-app.js`, `js/frametx.js`, `artifacts/` |

The contracts keep their original import paths (`./QRACAccount.sol`, `./vendor/...`), so they compile as if they sat next
to `contracts/QRACAccount.sol`. `tools/qrac/evm.py` resolves them that way, and the test suite still runs the account
tests against `QRACFrameAccount` clones (its `submit()` path) on a local EVM. The browser self-test still checks the
frame transaction codec against the Python one.

## How it was tested (November 2026)

These steps need the devnet, which is offline. They are kept as a record.

### Frame page, User mode (no wallet extension)

1. Same key as the other tab (or create one).
2. "Free devnet gas": click "Get free devnet gas". It creates the throwaway setup key and uses the faucet.
3. "Create your account": click "Create my account". It builds the keys, mints the account and adds 0.05 devnet ETH.
4. The wallet shows the badges "Zero ECDSA" and "Pays its own gas". Send 0.001 with "Sign and send". The progress shows: signed (0 ECDSA signatures), simulated validation gas, public mempool rejected, alternative mempool admitted (17/17), and on chain with the block number and the explorer link. It takes 10 to 40 seconds.
5. Optional: "Stake 0.012 ETH for the alternative mempool". The badge "Staked" appears.

### Frame page, Dev mode

The page is now at `/legacy/` on the site.

Brave Wallet is not used on this page, on purpose. No wallet can sign EIP-8141 frame transactions yet, and QRAC.me does not need one: the post-quantum key in the dApp signs and the account pays its own gas. The only ECDSA key involved is a throwaway devnet "setup key" that the page creates to pay for minting, funding and the staking transaction. It has no rights over the account.

1. Seed and setup wallet. The seed shows "loaded" (same seed as the Sepolia page; chain 1337 gets its own keys). Click "Create devnet setup key", then "Get devnet ETH (faucet)". After a few seconds the setup key shows 1.0 ETH. The faucet gives once per hour per address, and each new setup key is a new address.
2. Your frame account. Account number 0 (or any number you have not used on this page in this browser). Click "Generate key tree", then "Mint account". The address shows "minted", "Public key matches seed: yes" and "not staked". Click "Fund" with 0.05.
3. Send a post-quantum frame transaction. Keep the default recipient and amount and click "Sign with a one-time key and simulate". You should see:
   - Signatures in the transaction: 1 post-quantum (LMS, 2,508 bytes), 0 ECDSA.
   - One-time key #0 (epoch 0), nonce key 1, sequence 0.
   - Simulation: success. VERIFY frame (PQ check): about 250,000 gas, approved. SENDER frame: 3,000 gas, ok.
   - Public mempool verdict: not allowed (prefix gas budget over 100000).
   - Gas paid by the account itself.
4. Click "Try the public (canonical) mempool". It is rejected ("exceeds MAX_VERIFY_GAS").
5. Click "Submit to the alternative mempool (ERC-8421)". It is admitted with 17/17 admission checks passed, and after 10 to 20 seconds it shows "On chain", block number and success. Open the Explorer link: "On chain", frame 0 "self-verification, payer", and "Admission report: Every rule passed".
6. Optional: "Stake 0.012 ETH". The status changes to staked (0.012 ETH, unstake delay 86400s). The stake is signed with the PQ key and delivered through the account's `submit()` path by the setup key. Then repeat steps 3 and 5.
7. Activity lists every one-time key used, including the one sent to the public mempool (it is spent too, as it should be).

This shows that with frame transactions the same kind of account needs no ECDSA at all, pays its own gas, and that the protocol enforces its one-time keys. The 250k-gas post-quantum check only fits in the alternative mempool.

### Command line

The devnet state of the original runs is in `.devnet/` (git-ignored) on this computer.

```bash
.venv\Scripts\python legacy\erc8421-devnet-2026-11\tools\devnet.py status
```

```bash
.venv\Scripts\python legacy\erc8421-devnet-2026-11\tools\devnet.py send --route canonical
```

Expected: `REJECTED by the canonical mempool: … exceeds MAX_VERIFY_GAS`.

```bash
.venv\Scripts\python legacy\erc8421-devnet-2026-11\tools\devnet.py send
```

Expected: `ACCEPTED by the alt mempool …`, then `mined in block …`.

```bash
.venv\Scripts\python legacy\erc8421-devnet-2026-11\tools\devnet.py attacks
```

Expected: four attacks (replay, tampering, wrong nonce key, ECDSA-only drain), then `ALL ATTACKS REJECTED`.

If the devnet was reset (contracts gone), run `fund` and then `deploy`. `deploy` also updated `apps/web/deployments.json`, so the frame page followed. Then `mint`, `send`, and so on.
