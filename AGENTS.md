# AGENTS.md

Technical context for AI coding assistants and contributors working on QRAC.me. Read [README.md](README.md) first for
what the project is. This file covers how the code is organized and the rules a change must not break.

## The project in one paragraph

QRAC.me, an [EVVM](https://evvm.org) project, is a post-quantum wallet for Ethereum that runs 100% in the browser, plus
smart-account contracts and (in progress) an SDK. A 24-word BIP-39 seed derives LMS key trees (RFC 8554, H10/W4:
1,024 one-time keys per tree). Each
account is a smart account whose only owner is the tree root. Actions are signed with a one-time key and verified
on-chain by `LMSVerifier`. On today's chains (Sepolia) any ECDSA wallet relays the signed action and pays gas through
`QRACAccount.submit()`. On EIP-8141 networks the account validates its own frame transaction.

## Layout

| Path | Contents |
|---|---|
| `contracts/LMSVerifier.sol` | Stateless LMS verifier (SHA-256 precompile, Yul core). 172k to 220k gas per check |
| `contracts/QRACAccount.sol` | The account: authorization message, one-time key and nonce tracking, rotation, cancel, batched calls |
| `contracts/QRACFactory.sol` | ERC-1167 clones via CREATE2, salt derived from the public key |
| `contracts/test/` | Mocks and gas benchmarks used by the Python tests |
| `contracts/hegota/` | hegota-devnet-0 (EIP-8141 PROOF frames, no EIP-8250): LMS claim verifier, account logic, the network build (`QRACProofAccount` with the `QRACFrameOps.yul` opcode helper), and `QRACDelegateWallet`, which an existing EOA delegates to (EIP-7851) to keep its address and turn ECDSA off for good. Ready, not deployed |
| `apps/web/` | The wallet: static HTML, CSS and ES modules, no build step. Keys, signatures and the journal stay in the browser |
| `apps/web/js/` | `lms.js`, `lms-worker.js` (key trees in a Web Worker), `derive.js`, `bip39.js`, `sha256.js`, `encoding.js` (authorization encoding), `journal.js` (one-time key journal), `app.js` (Dev mode, Sepolia), `frametx-sig.js` (EIP-8141 + EIP-8250 codec), `frametx-proof.js` (EIP-8141 PROOF-frame codec, hegota-devnet-0), `daisugi-app.js` (Daisugi page), `user-mode.js` (User mode), `selftest.js` |
| `apps/web/vendor/` | Pinned third-party code (ethers 6.13.4) with hashes |
| `packages/sdk/` | `@qrac/sdk` 0.1.0: the wallet's core as a library (LMS, BIP-39, derivation, keys, journal with pluggable storage, encrypted seed files, authorization encoding, the Sepolia account flows in `relay.js`, the Daisugi account flows in `daisugi.js`, the hegota-devnet-0 flows and EIP-7851 migration in `hegota.js` (LMS and leanSPHINCS), leanSPHINCS in `leansphincs.js`, an EIP-1193 provider, frame transaction codecs, networks). ES modules, no build, ethers as the only dependency. The shared modules are byte-identical copies of `apps/web/js` (checked by `tools/tests/test_sdk.py`); browser tests in `packages/sdk/test/` via `tools/sdk_test_server.py` |
| `apps/web/daisugi/` | The Daisugi devnet page: accounts that check their own signature, pay their own gas and create themselves |
| `apps/web/hegota/` | The hegota page (`js/hegota-app.js`, keys built in `js/hegota-lean-worker.js`): leanSPHINCS accounts deployed by a throwaway funding key, sends, and the EIP-7851 move of a throwaway address; it runs on the SDK copy in `apps/web/sdk/` and finds its networks in `deployments.json` (profile `frame-proof` for hegota-devnet-0, `frame-claim` for hegota-devnet-1 with two buttons for the LMS claim size of new accounts) |
| `apps/web/sdk/` | A copy of `packages/sdk/src` the site serves (`tools/sync_site_sdk.py`; only `eth.js` differs: it loads the vendored ethers). Do not edit it: change the SDK and sync |
| `apps/web/legacy/` | The November 2026 frame-transaction page (offline network) |
| `tools/qrac/` | Python references: `lms.py`, `derive.py`, `authorization.py`, `frametx_sig.py`, `frametx_proof.py` and `frametx_claim.py` (frame transaction codecs; the last one is EIP-8141 as of 18 Dec 2026, planned for hegota-devnet-1), `leansphincs.py` and `leansphincs160.py` (the 144-bit set of hegota-devnet-0 and the 160-bit set the open EIPs PR 12932 proposes), `hegota1.py` (transactions of the V2 contracts for hegota-devnet-1, reference of the SDK's `hegota1.js`), `evm.py` (solc + local EVM) |
| `tools/tests/` | 268 tests: RFC 8554 vectors, leanSPHINCS known answers, derivation, LMS on-chain, every account behaviour, the frame transaction codecs (the one for EIP-8141 as of 18 Dec 2026 against the EIP's own vectors), the Daisugi sponsor, the hegota-devnet-0 contracts (account and delegate wallet) and tool, the draft contracts for hegota-devnet-1 (`contracts/hegota/v2/`) and their transactions (`tools/qrac/hegota1.py`), the SDK's copies and registry |
| `tools/daisugi.py`, `tools/daisugi_sponsor.py` | Daisugi command line (deploy, send, attacks, self-deploy) and the sponsor / local relay for the site |
| `tools/hegota.py` | hegota-devnet-0 command line (init, status, deploy, deploy-lean, send, deploy-wallet, migrate with LMS or leanSPHINCS, inspect) |
| `tools/hegota1_node.py` | A local hegota-devnet-1 node for tests (the devnet-1 reth image in `--dev`, chain id 1338, genesis in `tools/data/`) |
| `tools/vectors/` | RFC 8554 and BIP-39 test vectors, live Daisugi transactions |
| `deployments/` | Deployed addresses and transactions per chain |
| `legacy/` | Earlier versions kept for reference (`erc8421-devnet-2026-11`: the first EIP-8141 frame account) |

## Commands

From the repository root (Windows paths shown; use `/` elsewhere):

```bash
.venv\Scripts\python tools/run_tests.py            # all Python and EVM tests (2 to 4 minutes)
node packages/sdk/test/offline.mjs                 # offline SDK checks, Node.js 22.7+ (no browser, network or install)
.venv\Scripts\python tools/build_web_artifacts.py  # after changing a contract
.venv\Scripts\python tools/gen_web_fixtures.py     # after changing a Python reference or an encoding
py -m http.server 8080 --directory apps/web        # local site; open /test.html for the 22 browser checks
.venv\Scripts\python tools/daisugi_sponsor.py dev  # local site with the Daisugi relay and sponsor on port 8093 (--network hegota: hegota-devnet-0's)
.venv\Scripts\python tools/hegota_site.py         # local site for /hegota/ against a local hegota-devnet-0 node, port 8098 (--node1: devnet-1 too)
.venv\Scripts\python tools/hegota1_node.py start   # a local hegota-devnet-1 node (reth, port 8548) for sdk_test_server.py --hegota1
.venv\Scripts\python tools/sync_site_sdk.py       # after changing packages/sdk/src: copy it to apps/web/sdk
.venv\Scripts\python tools/gen_hegota1_vectors.py  # after changing contracts/hegota/v2 or tools/qrac/hegota1.py: the SDK's vectors and bytecode
.venv\Scripts\python tools/devnode.py              # local chain plus the site on port 8545
```

## Rules a change must not break

1. **Never reuse a one-time key.** A leaf is reserved and persisted in the journal before anything is signed with it,
   and it is never released: not on failure, revert, timeout or reload. `nextLeaf` only moves forward; importing an
   older journal never moves it back. Any new transport (relayer, bundler, frame transaction, fee bump) must take a
   fresh leaf for every new message.
2. **Frozen identifiers.** Do not change deployed contract names, the signed domains `QRAC.Authorization.v1` and
   `QRAC.FrameTx.v1`, the derivation tags `QRAC/v1/lms-seed` and `QRAC/v1/lms-I`, the authorization kinds
   (EXECUTE = 1, ROTATE = 2, CANCEL = 3) or the seed file tag `qrac: 'seed-v1'`. New behaviour gets new names.
3. **Deployed sources stay byte-identical.** Do not edit `contracts/*.sol` files that are deployed, not even comments:
   their bytecode metadata must keep matching the chain. Changes go into new contracts.
4. **No ECDSA escape hatch.** The post-quantum key is the only owner of an account. No admin, guardian or upgrade path.
5. **Three implementations agree byte for byte.** Solidity, Python and JavaScript must produce identical encodings,
   keys and signatures. After a change, regenerate the fixtures and run both the Python tests and `/test.html`.
6. **The site stays 100% frontend.** Static files only, no backend, no build step. No code from other domains at
   runtime: vendor libraries into `apps/web/vendor/` with a recorded hash. Every page has a Content-Security-Policy
   `<meta>`: no inline scripts or styles, and only the RPC hosts a page needs in `connect-src`.
7. **Testnets only.** Never point code, docs or tests at mainnet or real funds.
8. **No secrets in the repo.** Seeds, journals and deployer keys stay out of git (`.devnet/` and the seed and journal
   files are ignored).

## Key formats

- Derivation, per (chain id, account number, epoch): `treeSeed = HMAC-SHA256(bip39Seed, "QRAC/v1/lms-seed" || 0x00 || ctx)`
  and `I = HMAC-SHA256(bip39Seed, "QRAC/v1/lms-I" || 0x00 || ctx)[0:16]`.
- LMS: H10/W4, signature 2,508 bytes. The last 8 leaves of each tree are reserved for ROTATE.
- Authorization: the account verifies one LMS signature over the full action (chain, account, epoch, nonce, leaf, kind,
  allowed submitter, validity window, calls). See `encoding.js`, `tools/qrac/authorization.py` and `QRACAccount.sol`.

## Networks

Each network has a profile that decides how a signed action reaches the chain:

| Profile | Networks | Delivery |
|---|---|---|
| `relay` | Sepolia, any EVM chain today | `submit()` called by any ECDSA wallet that pays gas |
| `frame-sig-8250` | Daisugi | EIP-8141 transaction with the signature inside, one EIP-8250 nonce key per leaf |
| `frame-proof` | hegota-devnet-0 | EIP-8141 transaction with a proof frame; no EIP-8250 |
| `frame-claim` | hegota-devnet-1 (planned) | EIP-8141 transaction with length-prefixed claims over a 40-byte signature hash; no EIP-8250 |

`frame-sig-8250` ran on Daisugi until the devnet was shut down on 14 Dec 2026 (`tools/daisugi.py`, `tools/qrac/frametx_sig.py`, `apps/web/js/frametx-sig.js`,
`apps/web/js/daisugi-app.js`, `deployments/701563864.md`);
`frame-proof` is live on hegota-devnet-0 (`tools/hegota.py`, `tools/qrac/frametx_proof.py`, `apps/web/js/hegota-app.js`,
`contracts/hegota/`, `deployments/705632405.md`, spec at EIPs commit `2a8d5a46`). `frame-claim` is the text planned for
hegota-devnet-1 (`tools/qrac/frametx_claim.py` and `hegota1.py`, `contracts/hegota/v2/`, the SDK's `hegota1.js`
`FRAME_CLAIM_PROFILE` through the flows of `hegota.js`), tested on a local node only. Specs move fast: check the current
EIP-8141 and EIP-8250 texts before changing frame code.

## Style

- Public texts in plain English. No em dashes or en dashes; use "to" for ranges.
- Small, focused changes, each with tests.
- Explain security-relevant choices in code comments, briefly.
