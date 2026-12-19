# QRAC.me test guide

How to test everything by hand, from the website. Also works as the script for the demo video. Each step says what you should see.

## 0. Start

From the repository folder:

```bash
py -m http.server 8080 --directory apps/web
```

Open http://localhost:8080. The site opens in **User mode**, a simple wallet. The switch at the top right (Dev / User) changes to **Dev mode**, which shows every step and every option. Both modes share the same seed, journal and accounts, and the choice is remembered. Sections 4 and 5 use Dev mode. The same site is online at https://qrac.me, where you can follow the same steps.

(Optional: `.venv\Scripts\python tools/devnode.py` serves the same dApp on port 8545 with an offline local chain, for the "Local dev node" option of the Sepolia page.)

## 1. Self-test (30 seconds)

Open `/test.html`. You should see "All 22 checks passed". It checks that this browser computes SHA-256, LMS (including the official RFC 8554 Test Case 2), BIP-39, key derivation, the authorization message and the frame transaction encodings (Daisugi, and hegota-devnet-0 with proof frames) exactly like the Python references, and that importing a journal follows the key-safety rules (malformed files are refused, an import never unlocks an account, and activity of another device locks it). The last two checks run User mode over stand-ins with no network. The first is the hegota-devnet-0 page (`test/user-mode.html`): when answers come back in reverse order, the page never leaves on screen an account other than the last one chosen; while another account loads, the previous one's wallet (Send, Copy, Finish setup) is gone; Send goes from the account on screen; and the visitor's stored Dev/User choice is never read or written (the fixture keeps it in memory). The second is the Sepolia page (`test/user-mode-sepolia.html`): a delayed answer for one account, arriving after another account loaded, never repaints the first one, and Send, Add funds and Restore refuse to start when the account in use is no longer the one on screen.

## 2. User mode (the simple wallet)

The card walks you through a short wizard, then shows the wallet. Its second tab, "Legacy · Nov 2026", opens the November 2026 EIP-8141 devnet page (offline, kept for reference: see `legacy/erc8421-devnet-2026-11/README.md`).

**Today · Sepolia** (needs Brave Wallet or MetaMask on Sepolia with a bit of test ETH):

1. "Your quantum-safe key": click "Create my key" (a secret `qrac-seed-….json` file downloads), or "I already have a key file".
2. "Connect a wallet to pay gas": click "Connect wallet". If the wallet is on another network you see "Switch to Sepolia"; switch in the wallet and click "I switched, reconnect".
3. "Create your account": click "Create my account". It builds the 1,024 keys and mints the account (your wallet confirms about 740k gas). The "Add funds" panel opens: put 0.05 and confirm.
4. The wallet: balance, your address (click to copy) and Send / Receive / Add funds. Send 0.01 to any address with "Sign and send": the progress shows the review, the post-quantum signature, the delivery by your wallet and the confirmation with its Etherscan link. The "one-time keys left" badge goes down by one.

"Advanced options (Dev mode)" at the bottom of the card, or the switch, takes you to the full interface with the same account.

## 3. Daisugi, the post-quantum devnet (User mode), offline since 14 Dec 2026

The devnet was shut down on 14 Dec 2026: the page says so and links to hegota-devnet-0 (section 3b). These steps are kept for reference.

Open https://qrac.me/daisugi/ (or run `.venv\Scripts\python tools/daisugi_sponsor.py dev` and open http://127.0.0.1:8093/daisugi/ for a local copy). Daisugi is the Ethereum Foundation's post-quantum devnet. No wallet extension is needed: the account checks its own post-quantum signature and pays its own gas.

1. Create or load a key as in section 2. Click "Create my account". The page builds the 1,024 keys in the browser, asks the QRAC.me sponsor for 0.1 devnet ETH after a small proof of work in your browser, then sends the account's first transaction. That transaction creates the account (a deploy frame plus the post-quantum signature) and the account pays for it. You should see each step turn green and "created in block N · it paid its own gas", with an explorer link.
2. Send: click "Send", then "Sign and send". It is signed with a one-time key and accepted by the public mempool ("accepted: the pool ran your account's post-quantum check"), then confirmed on chain. Success is judged per frame, so a transfer that fails still shows as failed even if the transaction was included. The "one-time keys left" badge goes down by one.
3. Receive / Add funds: "Receive" shows the address to copy. "Add funds" links to the ethPandaOps PoW faucet (https://faucet.daisugi-devnet-0.ethpandaops.io). Paste the address there and the balance grows.
4. Second browser, same key file: open the page in another browser (or a private window) and load the same `qrac-seed-….json`. The page finds the accounts of the key and shows "Welcome back" with "Restore it from the chain". Click it only if no other device is still sending. It reads which one-time keys the chain shows as used, retires them plus 64 more, and sends a small restoring transaction from the account to itself (about 0.001 devnet ETH of gas). Afterwards the wallet opens and can send.
5. "Use another key file": under the wallet (and on the create and welcome screens) the page shows which key is loaded, by the id in the file name (`qrac-seed-<id>.json`). Pick another file and confirm: a copy of the replaced key downloads first, so you can switch back.
6. Dev mode (the switch at the top right): "Review" shows a table of the frames, "Sign with a one-time key and send" sends them, Activity lists the transactions of this browser, and the Journal panel has "Download journal" and "Import journal…" (the journal records which one-time keys were used and holds no secrets).

## 3b. hegota-devnet-0, the devnet of the Hegota upgrade

Open https://qrac.me/hegota/ (or run `.venv\Scripts\python tools/daisugi_sponsor.py dev --network hegota` and open http://127.0.0.1:8093/hegota/ for a local copy). No wallet extension and no faucet are needed.

1. Click "Create my post-quantum account"; each step shows under the button. The page creates 24 words if this browser has none (a `qrac-seed-….json` file downloads: keep it), gets 0.1 devnet ETH from the QRAC.me sponsor, builds your leanSPHINCS key, deploys the account and puts devnet ETH in it (up to 0.05; the step shows the amount). It takes about a minute and ends with "Done. Account 0 is yours at 0x…". If it stops, press it again: it continues where it stopped.
2. Section 3: "Review" shows the frames (PROOF, VERIFY, VERIFY, SENDER) and 71,300 gas of validation; "Sign with leanSPHINCS and send" ends in "included", every frame ok, with a link to the explorer.
3. Optional, in Dev mode, section 2: "Rotate to a new key" moves the account to key 1 of the same 24 words in one transaction signed by both keys (about 20 seconds). The account then shows "key 1 of your 24 words", and sends keep working with the new key; the old one no longer controls the account.
4. Section 4 moves an ordinary address to a post-quantum key (after one send). It shows only the buttons of the step you are in: create the throwaway address, fund it, migrate it. Its state becomes "delegates to … ECDSA off". "Try its old ECDSA key" then says that the old key no longer works, at once or after watching five blocks (about a minute).

## 4. Current Ethereum, Sepolia (today)

In Dev mode (switch at the top right).

Click "Current Ethereum · Sepolia" at the top. You need Brave Wallet or MetaMask on Sepolia with a bit of test ETH.

1. Setup. If there is no seed yet, click "Create new seed" (a secret `qrac-seed-….json` file downloads). Choose "Browser wallet" and click "Connect". The verifier and the factory are filled in automatically on Sepolia.
2. Account. Type an account number you have not used on Sepolia (0 and 1 are taken with the current seed, so use 2). Click "Generate key tree" (1 to 3 seconds). "Your account address" shows the address before it exists. Click "Mint account" (about 738k gas), type 0.02 and click "Fund".
3. Compose & sign. Choose "Send ETH", put a recipient and 0.001, click "Add to batch", then "Review". The review must say the signed bytes are identical to the contract's `authorizationMessage()`. Click "Sign" (a journal file downloads), then "Submit". It confirms with about 500k gas.
4. Activity. The action shows as confirmed, with its Etherscan link.
5. Optional:
   - export the signed action and submit it from another wallet (anyone can deliver it, only the PQ key decides);
   - a batch of two calls;
   - Manage, "Sign cancel" for an action you signed but did not send;
   - Manage, "Prepare and sign rotation" to move to a new key tree.

This shows that an ECDSA wallet only delivers and pays, and that the account only obeys the post-quantum signature.

## 5. On qrac.me (or any public domain)

The site is static (the `apps/web` folder). Browser data is kept per site, so on qrac.me the seed and the journal start empty even if you used the local version before.

- New seed: Sepolia page, Setup, "Create new seed".
- To keep using your existing accounts: Setup, "Import seed file…" (your `qrac-seed-….json`). An account with activity this browser has not seen is locked; "Restore from the chain" (Account tab, Status) unlocks it. It skips the 64 one-time keys after the last one the chain shows as used, and your wallet delivers a small restoring action (a CANCEL of the current nonce). Importing a journal (Manage) shows its history but never unlocks an account.
- On the Sepolia page choose "Browser wallet". "Local dev node" only works with `tools/devnode.py`.

## 6. Automated tests

```bash
.venv\Scripts\python tools/run_tests.py
```

Expected: 267 tests, OK (one is skipped on Windows, which has no Unix sockets). The BIP-39 word list is checked byte for byte, so `.gitattributes` keeps it LF on every checkout; for a throwaway copy on Windows you can also clone with `git clone --config core.autocrlf=input --config core.eol=lf`. They include the RFC 8554 vectors on-chain, an attacker holding the deployer's ECDSA key, every account test on standalone, minted and legacy frame accounts, the factory rules, the frame transaction codec checked against live Daisugi transactions, the Daisugi sponsor, and the hegota-devnet-0 contracts (account and delegate wallet for EIP-7851), proof-frame codec and command-line tool, and the frame codec for EIP-8141 as of 18 Dec 2026, the text planned for hegota-devnet-1 (length-prefixed claims, SHAKE256 signature hash), against the EIP's 11 test vectors and the open PR 12932's mixed-signature vector, and leanSPHINCS:160-v1 (the set PR 12932 proposes) against ethereum/lean-sphincs's known answers at 27c690a, and the draft contracts for hegota-devnet-1 (`contracts/hegota/v2/`: claims with lengths, LMS claims of 32 or 40 bytes, 40-byte leanSPHINCS keys) with the transactions that use them (`tools/qrac/hegota1.py`), each signed proof run the way the protocol will run it.

### Offline SDK checks under Node.js (no browser, no network, no install)

With Node.js 22.7 or later (tested with 26.15.1), from the repository root:

```bash
node packages/sdk/test/offline.mjs
```

Expected: "All 8 checks passed". It loads the site's copy of the SDK (`apps/web/sdk/`, which imports the vendored ethers build, so nothing has to be installed) and runs against stand-in nodes in memory: the frame codec for EIP-8141 as of 18 Dec 2026 against the EIP's vectors and cross-vectors from the Python reference (gas and `HASCLAIM` too); leanSPHINCS:160-v1 against ethereum/lean-sphincs's known answers and QRAC's own seed label; the transactions of the V2 contracts for hegota-devnet-1 (LMS sends in both claim forms, a leanSPHINCS send and rotation, both migrations) against the Python reference byte for byte; a revert seen while waiting after a re-send; funding transfers whose outcome is not known (a used nonce is evidence only next to the transfer that has a receipt, only transfers to the same address need consent, and a node behind a transfer's nonce drops nothing: the transfer counts once the node catches up); leanSPHINCS sends whose answer was lost (held at any age, consent that names every send shown and is recorded only once the new send is included with every frame successful, not after a refusal, a failed frame or a receipt without frame statuses, a late receipt reported, a reminder kept through a failed journal write, the history cap); and the hegota-devnet-1 profile through the same flows (a leanSPHINCS:160-v1 account whose node names each transaction by another hash than the profile's: the receipt is found under it, a lost answer is reported, not signed again, and a record of another address is never settled; an LMS EIP-7851 migration that reserves key 1023 once, signs the claim size asked and, after a lost answer, checks the size it was signed with). These are the SDK's side. The page's side (the funding loop that keeps the records and asks, the rotation re-confirmation, the User mode views) and the checks against a real client need a browser (see above); the sponsor's checks are in the Python tests.

The SDK (`packages/sdk`) also has browser tests, against the same vectors:

```bash
.venv\Scripts\python tools/sdk_test_server.py
```

Open `http://127.0.0.1:8094/packages/sdk/test/`. Expected: all 22 checks pass (LMS, BIP-39, derivation, keys, RFC 8554,
authorization, both frame transaction codecs, Keccak-256 and SHAKE256, leanSPHINCS against its specification's known
answers, the hegota-devnet-0 migrations and sends byte for byte, a leanSPHINCS key rotation, the journal, seed files,
networks, and how a plain transfer's outcome is read). With `tools/devnode.py` running too, 27: the Sepolia account flows (mint, send, cancel, restore from the chain from a second device, rotation) and the
EIP-1193 provider, against the real contracts on the local chain.

Historical: three more checks ran the Daisugi account flows on the real devnet until it was shut down on 14 Dec 2026.
They can no longer run, and the test page marks them historical. They were started with `--daisugi` (port 8096), which
relayed to the Daisugi RPC and funded each new test account with 0.02 devnet ETH from the local throwaway key in
`.devnet/daisugi/state.json`. They created a fresh account that deployed itself with its first frame transaction, sent
from it, restored it from a second journal (the first one then locked itself), and locked an address that received
funds nobody asked for.

To run the hegota-devnet-0 flows against a real client (six more checks), start a local dev node and the server with
`--hegota` (chain id 1337 only; the server deploys what is missing with the throwaway key of
`.devnet/hegota/local-geth.json`, funded from the node's dev account). The node listens on 127.0.0.1 only and keeps
geth's default host check (no `--http.vhosts '*'`): its dev account is unlocked, and a web page must not reach it.

```bash
docker run -d --name qrac-hegota-geth -p 127.0.0.1:8547:8545 ethpandaops/geth:hegota-devnet-0 --dev --dev.period 1 --dev.gaslimit 60000000 --http --http.addr 0.0.0.0 --http.api eth,net,web3
.venv\Scripts\python tools/sdk_test_server.py 8097 --hegota http://127.0.0.1:8547
```

Open `http://127.0.0.1:8097/packages/sdk/test/`. The checks deploy an LMS account with the test seed's key: a send is
refused before any key is used (it is over EIP-8141's public mempool limit), or by the node when forced; an LMS EIP-7851
migration passes the wallet and opcode-helper checks, then stops before signing; and with leanSPHINCS everything lands:
a funding key deploys an account with a leanSPHINCS key (`deployLeanAccount`), which sends through the public mempool, a
fresh EOA migrates (ECDSA off for good) and sends with leanSPHINCS, and the node refuses its old ECDSA key. Then both
accounts rotate to key 1 of the same words (one transaction, both keys sign, through the public mempool): the node
refuses a send signed by the old key, the new key sends, and a journal that never saw the rotation finds the new key.
Then lost answers: a leanSPHINCS send and a plain transfer whose answer is lost are reported or settled, never paid
twice, and `open()` marks a migration again when its record lost the mark. A send whose receipt does not show, however
long, holds the same transfer until its receipt shows or the person agrees to send again (the consent names those sends
and is recorded only once the new send is included); a plain transfer whose nonce was used is called dead only next to
the transfer of that nonce that has a receipt, and a new funding transfer asks only about unknown transfers to the same
address. Last, a send past its deadline is filed
expired only when the account's nonce read at the head's own block shows it unused (a node behind cannot make an
included send look expired). A refusal counts only with the expected reason: the node's own verdict, or the SDK's
message; an error with no verdict from the node (no answer, a gateway) fails the check as inconclusive, and bytes a
node takes into its pool count as never included only after the chain moves three blocks without them.

The site's hegota-devnet-0 page runs against the same node with its own local server, which serves the site, relays to
the node, lists the node's contracts as a `frame-proof` network and adds a dev faucet:

```bash
.venv\Scripts\python tools/hegota_site.py 8098 --node http://127.0.0.1:8547
```

Open `http://127.0.0.1:8098/hegota/`. Expected: the network shows as live with its opcode helper, claim verifier and
delegate wallet. With a seed in this browser: create the funding key and get 1 dev ETH; deploy account 0 (the key builds
in a few seconds, the account reads scheme leanSPHINCS and is funded); review and send (frames PROOF, VERIFY, VERIFY,
SENDER; validation 71,300 gas; all frames ok); in section 4, create the throwaway address, fund it, migrate it (its state
becomes "delegates to ... ECDSA off") and try its old key (the node refuses it); then send from the migrated address.
In section 2, "Rotate to a new key" moves account 0 to key 1 of the words: the account shows "key 1 of your 24 words",
and a send from it is included.
When the site's relay does not answer, the page says so and its buttons stay off. After the dev node
restarts (its chain starts empty), the page marks the contracts and the account "no code" and offers to forget the
account's record; a migration is refused until a send is included on the new chain, since the old receipts are gone.

The command line does the same against that node. `init` prints a throwaway EOA: fund it from the node's dev account
(for example with `eth_sendTransaction` from `eth_accounts[0]`), then:

```bash
.venv\Scripts\python tools/hegota.py --rpc http://127.0.0.1:8547 init
.venv\Scripts\python tools/hegota.py --rpc http://127.0.0.1:8547 deploy-lean --amount 1
.venv\Scripts\python tools/hegota.py --rpc http://127.0.0.1:8547 --state lean send --to 0x000000000000000000000000000000000000dEaD --value 0.001
.venv\Scripts\python tools/hegota.py --rpc http://127.0.0.1:8547 deploy-wallet
.venv\Scripts\python tools/hegota.py --rpc http://127.0.0.1:8547 migrate --lean --amount 1 --check-ecdsa
.venv\Scripts\python tools/hegota.py --rpc http://127.0.0.1:8547 --state migrated-lean send --to 0x000000000000000000000000000000000000dEaD --value 0.001
```

Each send prints its frames, gas and validation prefix (71,300 gas, within the mempool's 100,000) and, once included,
every frame's status. The migration needs the first send included (it proves the opcode helper on that chain), and
`--check-ecdsa` confirms the node refuses the old key. The dev node keeps its chain in memory: after a restart, fund the
EOA again and repeat with `--force` on `deploy-lean` and `deploy-wallet` (the tool never replaces contracts that have
no code without it, since an RPC behind the chain looks the same; the old states are kept as copies), and a new
`--name` for `migrate` (it refuses a state whose wallet is gone).

### hegota-devnet-1 on a local node (before the network is live)

`tools/hegota1_node.py` starts the reth image for hegota-devnet-1 (`ethpandaops/reth:hegota-devnet-1`, the build of
18 Dec 2026 by digest) in `--dev` mode: chain id 1338, a block a second, Bogota from genesis, from
`tools/data/hegota1-local-genesis.json` (the devnet-0 system contracts and the three EIP-8483 predeploys, without which
that image builds no blocks). The chain's only funds belong to a throwaway key it makes in
`.devnet/hegota1/local-reth.json`; the chain lives inside the container and is gone when it stops.

```bash
.venv\Scripts\python tools/hegota1_node.py start
.venv\Scripts\python tools/sdk_test_server.py 8099 --hegota1 http://127.0.0.1:8548
```

Open `http://127.0.0.1:8099/packages/sdk/test/`: 22 checks plus four that run the SDK flows with the devnet-1 profile
(the server deploys the V2 helper, claim verifier and delegate wallet when the node lacks them). LMS accounts with 40-
and 32-byte claims are found and read their claim size; a send is refused before a key is used, and with `overLimit`
the node refuses it ("EIP-8141 public mempool policy: verification gas budget exceeded"), recorded with the key spent.
leanSPHINCS:160-v1 lands end to end: a deployment of the account (10,470,981 gas; the wallet's takes 15.1 million, 90%
of the 16,777,216 one transaction may use), a send to a new address (its frame carries 183,600 of state gas), an EIP-7851 migration with
32-byte claims, a send from the migrated address, its old ECDSA key refused ("sender is not an EOA"); then a rotation
(the old key refused by the mempool's validation, the new key sends, another journal finds it) and a lost answer found
under the node's hash (reth names a frame transaction by keccak256 of its raw bytes) and reported, not signed again.
`--hegota` and `--hegota1` together run both (32 checks).

The site's page runs against both nodes at once, with a network picker:

```bash
.venv\Scripts\python tools/hegota_site.py 8100 --node http://127.0.0.1:8547 --node1 http://127.0.0.1:8548
```

Open `http://127.0.0.1:8100/hegota/`: the network picker lists both and starts on devnet-1 (the page uses the network the person picked, else an entry marked `"default": true`, else the newest profile, `frame-claim`).
Section 2 shows two buttons for the LMS claim size of new accounts (40 bytes, recommended, or 32), on devnet-1 only;
the account's view shows the size it keeps. The steps of devnet-0 above work the same on devnet-1, with leanSPHINCS:160-v1
keys (130,687 signatures per key; the key builds in about four seconds).

## Evidence

- Sepolia: [deployments/11155111.md](../deployments/11155111.md)
- Daisugi devnet (chain 701563864): [deployments/701563864.md](../deployments/701563864.md)
- November 2026 frame-transaction devnet (legacy): [legacy/erc8421-devnet-2026-11/deployments/1337.md](../legacy/erc8421-devnet-2026-11/deployments/1337.md)
- Feedback sent to the alt-mempool team during the November 2026 devnet run: [FEEDBACK-ALT-MEMPOOL.md (archived)](https://github.com/ariutokintumi/QRAC/blob/6655848f13a987bfd0fedd745dfb160db37b5469/docs/FEEDBACK-ALT-MEMPOOL.md)
