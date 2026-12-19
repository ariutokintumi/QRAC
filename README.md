<p align="center"><img src="apps/web/assets/brand/logo-192.png" width="120" alt="QRAC.me logo"></p>

# QRAC.me (QR Accounts)

A post-quantum wallet for Ethereum that runs 100% in your browser, and an open SDK (in progress) so any wallet, dApp or agent can add post-quantum accounts.

Website: **[qrac.me](https://qrac.me)** · An [EVVM](https://evvm.org) project · Born at [ETHGlobal Mumbai 2026](https://ethglobal.com/showcase/qrac-me-byztf) in November 2026.

Testnets only. Not audited.

## What it is

Today every Ethereum account depends on one ECDSA key. If it leaks, or once a quantum computer can derive it from the public key, the funds are gone.

QRAC.me gives you a smart account whose only owner is a post-quantum key. You create a 24-word seed, the wallet turns it into 1,024 one-time keys (LMS, RFC 8554, hash based: its security rests on SHA-256 alone), and you mint a small account that holds your funds. To move them you sign the exact action with a one-time key, and the account checks that signature on-chain before doing anything.

- **100% in the browser.** The site is static files. Keys are created and used in your browser, which talks only to the blockchain. No server, no backend, no custody.
- **One-time keys, used once.** A local journal reserves each key before it signs and never hands it out again. The account also refuses a key it has already seen.
- **No ECDSA escape hatch.** No wallet, deployer or admin can move funds out of an account.

## Where it runs

| Network | Status | How a transaction gets on-chain |
|---|---|---|
| Sepolia (and any EVM chain today) | **Live** | You sign the action with a one-time post-quantum key. Any wallet (Brave, MetaMask) delivers it and pays the gas, with no power over the account. |
| Daisugi devnet (EIP-8141 with EIP-8250 keyed nonces) | **Offline** since 14 Dec 2026 (devnet shut down); it ran there from 9 Dec | Native frame transactions: the account verifies its own post-quantum signature and pays its own gas, and a new account creates itself with its first transaction. No ECDSA anywhere in the account. Records: [deployments/701563864.md](deployments/701563864.md). |
| hegota-devnet-0 (EIP-8141 with proof frames, no EIP-8250) | **Live** (test network), in the browser at [qrac.me/hegota](https://qrac.me/hegota/) | The network closest to the Hegota upgrade: the signature travels in a proof frame and the account approves when the protocol confirms the claim. The accounts sign with leanSPHINCS, which the protocol verifies itself, so sends go through the public mempool. An existing EOA can also keep its address and move to a post-quantum key for good (EIP-7851). An LMS claim checked by a contract is over the mempool's validation limit for now. Evidence: [deployments/705632405.md](deployments/705632405.md). Contracts, transaction encoder and command-line tool: [contracts/hegota](contracts/hegota/README.md). |
| EIP-8141 devnet, November 2026 | **Legacy** (offline) | The first working frame-transaction version, kept for reference in [legacy/erc8421-devnet-2026-11](legacy/erc8421-devnet-2026-11/README.md). |

## Roadmap

- **Wallet:** one site with a simple User mode and a full Developer mode, and one version per network (Sepolia and each post-quantum test network, with and without EIP-8250).
- **SDK:** [@qrac/sdk](packages/sdk/README.md) 0.1.0 has the core: LMS keys from 24 words, the one-time-key journal with pluggable storage, password-encrypted seed files, the Sepolia account flows (send, rotate, restore from the chain), the Daisugi account flows (an account that creates itself and pays its own gas, no ECDSA), the hegota-devnet-0 flows (including moving an existing address to QRAC with EIP-7851, with LMS or leanSPHINCS, and rotating a leanSPHINCS key), leanSPHINCS keys, an EIP-1193 provider for dApps, and the transaction formats of each network. Next: Node agents and MetaMask Snaps.
- **Second signature scheme:** leanSPHINCS (stateless, verified natively by EIP-8141 networks) next to LMS: in Python, in the SDK and in the hegota-devnet-0 page, matching its specification's known answers.
- **Seed encryption:** an optional password to encrypt the seed stored in the browser (the format is in the SDK).

## Live evidence

| What | Where |
|---|---|
| PQ-signed transfer from a QRAC.me account on Sepolia | [0x0538b564…abb5c](https://sepolia.etherscan.io/tx/0x0538b564be006bfb5d70cd8b0d1d2fa60045863fc53fa41ef6d60735005abb5c) |
| Account minted through the factory on Sepolia (738k gas instead of 10.5M) | [records](deployments/11155111.md) |
| First QRAC account on hegota-devnet-0 sends a leanSPHINCS-signed frame transaction through the public mempool | [0x60b5613c…8bcfc2f](https://dora.hegota-devnet-0.ethpandaops.io/tx/0x60b5613c07e88c27aa2f2ae489f0eb743b220a3900e71f852eca9032c8bcfc2f), [records](deployments/705632405.md) |
| An ordinary address moves to a post-quantum key for good and keeps its address (EIP-7851, hegota-devnet-0) | [0x3586df45…c02b7ee8](https://dora.hegota-devnet-0.ethpandaops.io/tx/0x3586df45986df26b3c20963d77858099565f9d49bc9802962740cb6dc02b7ee8) |
| Accounts that create themselves and pay their own gas on Daisugi | [records](deployments/701563864.md) |
| Frame transactions on the November 2026 devnet (legacy) | [records](legacy/erc8421-devnet-2026-11/deployments/1337.md) |

## How it works

```mermaid
flowchart LR
  U[Browser wallet: 24-word seed, 1,024 one-time PQ keys] -->|signs the exact action| A[Signed authorization]
  A --> G[Any wallet delivers it and pays gas]
  G --> C[QRAC.me account: holds the funds]
  C -->|checks the PQ signature| V[Shared LMS verifier]
  C -->|normal calls| P[Tokens and apps]
```

1. The seed is 256 bits of fresh randomness (24 BIP-39 words). It has nothing to do with your Ethereum wallet.
2. From the seed the wallet derives a separate key tree for each chain, account number and key epoch. The tree root is the account's public key.
3. You mint the account through the factory. It is a 45-byte clone of shared logic, and you know its address before it exists.
4. To act, the wallet reserves a fresh one-time key (saved before signing, never reused), signs the full action (chain, account, nonce, calls, optional allowed sender, expiry) and sends it.
5. The account verifies the signature with the shared verifier, marks the key and the nonce as used, and runs the calls all-or-nothing.
6. Before the 1,024 keys run out, the current key authorizes a new tree (rotation).

With EIP-8141 frame transactions, steps 4 and 5 happen inside one native transaction: the account's VERIFY frame checks the signature and approves, and the account pays its own gas. EIP-8141 changed in December 2026 (proof frames replaced the signature list), so the new account versions follow the current spec; the November version stays in `legacy/`.

What QRAC.me does not claim: privacy, MEV protection, compatibility with apps that only accept EOAs or ECDSA permits, or audited security.

## Numbers

| | |
|---|---|
| Post-quantum signature check (LMS H10/W4) | 172k to 220k gas, signature of 2,508 bytes |
| Account action on Sepolia (one transfer) | about 507k gas |
| Creating an account on Sepolia | 10.5M gas standalone, 738k gas minted (14x cheaper) |
| Key tree in the browser | 1,024 keys in 1 to 3.5 s, one signature in a few ms |
| Tests | 268 Python tests, 22 browser checks, 37 SDK browser checks that run today (3 more kept for the retired Daisugi devnet), and 8 offline SDK checks under Node.js |

## Try it

Use it at [qrac.me](https://qrac.me), or run the same site locally:

```bash
py -m http.server 8080 --directory apps/web
```

Open http://localhost:8080. It opens in User mode, a simple wallet with a short wizard. The Dev / User switch at the top right shows the full interface (Dev mode) with every option; both share the same seed and accounts. You need Brave Wallet or MetaMask on Sepolia with a little test ETH to pay gas.

Step by step, with what you should see at each step: [docs/TEST-GUIDE.md](docs/TEST-GUIDE.md). Browser self-test: `/test.html`.

## Security notes

- The site loads no code from other domains. Libraries are vendored with their hashes in [apps/web/vendor](apps/web/vendor/README.md), and every page sets a strict Content-Security-Policy.
- The 24 words are kept in the browser's storage (an optional password to encrypt them is on the roadmap) and in the seed file you download. Keep that file safe.
- The journal file (downloaded after each signature) has no secrets, but you need it, together with the seed file, to keep signing from another browser without reusing a one-time key.

## Repository

```text
contracts/       LMSVerifier, QRACAccount, QRACFactory (deployed on Sepolia), test helpers
apps/web/        the wallet: plain HTML, CSS and JavaScript, no build step, no backend
  vendor/        pinned third-party code (ethers), with hashes
  legacy/        the November 2026 frame-transaction page (offline)
tools/           Python: reference LMS signer, key derivation, authorization encoding, tests, local node
deployments/     what is deployed where, with transaction links
docs/            test guide
legacy/          earlier versions kept for reference
AGENTS.md        technical context for AI coding assistants and contributors
```

Contracts compile with default Remix settings (solc 0.8.28). The wallet can also deploy them itself.

## Development

Tools needed: Python 3 and a browser. No Foundry or Hardhat; Node.js is optional, for the offline SDK checks.

```bash
py -m venv .venv
```

```bash
.venv\Scripts\python -m pip install -r tools/requirements.txt
```

```bash
.venv\Scripts\python tools/run_tests.py
```

Other scripts:

- `tools/devnode.py`: local chain plus the wallet on port 8545, for offline demos.
- `tools/build_web_artifacts.py` and `tools/gen_web_fixtures.py`: run them after changing a contract or a Python reference.
- `tools/chain_check.py`: read-only check that the deployed contracts are still there.

Working with an AI coding assistant? Point it to [AGENTS.md](AGENTS.md).

## Built with AI

QRAC.me is designed and maintained by one person, with AI coding assistants (Claude Code, ChatGPT, Gemini). The LMS code is checked against the RFC 8554 test vectors and an independent Python reference, and the contracts and the wallet have automated tests: 267 Python tests, 22 browser checks, 33 SDK browser checks that run today (3 more, for the retired Daisugi devnet, are kept for reference) and 6 offline SDK checks under Node.js.

## Support the project

QRAC.me is an open-source (MIT) [EVVM](https://evvm.org) project, built by one person, and is open to grants and support. If you run a wallet, an event or a grant program and want to work on post-quantum accounts, contact ariutokintumi.eth.

## References

- [RFC 8554: Leighton-Micali hash-based signatures](https://www.rfc-editor.org/rfc/rfc8554.html)
- [BIP-39: mnemonic code](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [EIP-8141: Frame Transaction](https://eips.ethereum.org/EIPS/eip-8141)
- [EIP-8250: keyed nonces for frame transactions](https://eips.ethereum.org/EIPS/eip-8250)
- [ERC-1167: minimal proxy](https://eips.ethereum.org/EIPS/eip-1167)

## SDK & Project by

<a href="https://evvm.org"><picture><source media="(prefers-color-scheme: dark)" srcset="apps/web/assets/brand/evvm-logo-white.svg"><img src="apps/web/assets/brand/evvm-logo-black.png" width="160" alt="EVVM"></picture></a>

QRAC.me, with its SDK (`@qrac/sdk`), is an [EVVM](https://evvm.org) project.

## License

[MIT](LICENSE)
