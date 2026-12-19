# @qrac/sdk

Post-quantum accounts for Ethereum, as a library: the same code that runs the [QRAC.me](https://qrac.me) wallet, for
any wallet, dApp or agent that wants accounts whose only key is hash-based. An [EVVM](https://evvm.org) project.

- **LMS** ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html)), H10/W4: 1,024 one-time keys per tree, 2,508-byte
  signatures, security from SHA-256 only. Checked against the RFC test vectors and an independent Python reference.
- **24 words** ([BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)) derive one key tree per chain,
  account number and key epoch.
- **A signer journal** that reserves each one-time key before it signs and never releases it, the rule that keeps a
  stateful hash-based key safe.
- **Seed files**, plain or encrypted with a password (AES-256-GCM, PBKDF2).
- **Account flows on Sepolia** (and any EVM chain): mint, send, cancel, rotate and restore from the chain, with
  every key-safety check of the wallet, and an **EIP-1193 provider** so any dApp can use the account.
- **Account flows on Daisugi** (shut down on 14 Dec 2026), the EF devnet with [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame
  transactions: the account creates itself with its first transaction, pays its own gas and never touches ECDSA; send
  and restore from the chain, with the same checks as the wallet's Daisugi page.
- **leanSPHINCS**, the stateless hash-based scheme EIP-8141 verifies natively (`LEANSPHINCS_VERIFIER`): keys from the
  same 24 words, signing and verification, with its own Keccak-256 and SHAKE256. Matches the known answers of the
  specification ([ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) at `e03316d`) byte for byte.
- **Account flows on hegota-devnet-0** (EIP-8141 proof frames): send from an account, and move an existing EOA to QRAC
  with [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851): one ECDSA-signed transaction turns ECDSA off for good and
  keeps the address. With a leanSPHINCS key (`leanAccount`, `migrateEoaLean`) both go through the public mempool, and
  run on the live network (addresses in `networks.js`). With an LMS key (`proofAccount`, `migrateEoa`) every transaction is
  over the mempool's validation limit for now, so the SDK refuses before it uses a key unless you pass `overLimit`.
- **The same flows on hegota-devnet-1** (planned for 21 to 23 Dec 2026): pass `profile: hegota1.FRAME_CLAIM_PROFILE`
  (EIP-8141 as of 18 Dec 2026, the V2 contracts, leanSPHINCS:160-v1). Tested end to end on a local node of the
  devnet-1 reth image; not on a public network yet.
- **Transaction formats** of the networks QRAC runs on: Sepolia (an ordinary wallet delivers the signed action),
  Daisugi ([EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transactions with
  [EIP-8250](https://eips.ethereum.org/EIPS/eip-8250) keyed nonces) and hegota-devnet-0 (EIP-8141 proof frames).

Status: **0.1.0, test networks only.** Not published to npm yet: use it from this repository. Plain ES modules, no
build step; runs in browsers, Web Workers and Node 18+ (WebCrypto). One dependency, [ethers](https://docs.ethers.org/v6/)
v6, for Keccak, RLP and ABI encoding.

## Use it

```js
import { bip39, keys, journal, seed } from '@qrac/sdk';
import { hexlify } from 'ethers';

// 24 words, kept encrypted
const words = bip39.generateMnemonic();
const file = await seed.encryptSeed(words, password);            // JSON-safe; seed.openSeedFile(file, password)

// the key tree of account 0 on Sepolia, key epoch 0 (about a second of hashing: prefer a Web Worker in a page)
const key = await keys.lmsKey(words, { chainId: 11155111, account: 0, epoch: 0 });

// the journal: reserve a one-time key, persisted, BEFORE signing
const j = journal.createJournal({ store: journal.webStorageStore() });   // or journal.memoryStore(), or your own
const id = journal.accountId(11155111, 0);
await j.addTree(id, { chainId: 11155111, accountIndex: 0, epoch: 0, publicKey: hexlify(key.publicKey), I: hexlify(key.I) });
const entry = await j.reserveLeaf(id, 0, journal.KIND.EXECUTE, keys.CAPACITY);
const signature = key.sign(entry.leaf, message);                  // message: the bytes the account checks
```

On Sepolia, the account flows do the journal and the checks for you; any ethers `Signer` delivers and pays gas:

```js
import { journal, networks, relay } from '@qrac/sdk';
import { BrowserProvider } from 'ethers';

const provider = new BrowserProvider(window.ethereum);   // or a JsonRpcProvider
const signer = await provider.getSigner();               // the wallet that pays gas; it gets no power over the account
const acct = relay.relayAccount({
  provider, chainId: 11155111, factory: networks.network(11155111).factory,
  mnemonic: words, accountIndex: 0, journal: journal.createJournal({ store: journal.webStorageStore() }),
});
const address = await acct.mint(signer);                 // or acct.attach(address) for an existing one
await acct.send(signer, [{ target: to, value: 10n ** 15n, data: '0x' }]);
await acct.refresh();                                    // { epoch, nonce, keysLeft, locked, ... }
await acct.rotate().then((e) => acct.submit(e, signer)); // before the keys run out
await acct.restore(signer);                              // when locked: another device signed, or the journal is lost
```

On Daisugi there is no other wallet at all: the account's own LMS signature, inside its frame transaction, approves
the action and the gas.

```js
import { daisugi, journal } from '@qrac/sdk';

const acct = daisugi.frameSigAccount({
  rpc: 'https://rpc.daisugi-devnet-0.ethpandaops.io',    // or a function (method, params) => result
  mnemonic: words, accountIndex: 0, journal: journal.createJournal({ store: journal.webStorageStore() }),
});
const { address } = await acct.open();                   // the address, before the account exists
await acct.expectFunding('faucet');                      // then send devnet ETH to `address`; a funder that says it
                                                         // already paid it for another request: noteFunding(tx, { repeat: true }) locks it
await acct.create();                                     // its first frame transaction creates it
await acct.send({ to, value: 10n ** 15n });              // one action per transaction; resolves when included
await acct.state();                                      // { onChain, balance, nextLeaf, locked, inFlight, ... }
await acct.restore();                                    // when locked: another device signed, or the journal is lost
```

Until a transaction has a receipt, or its deadline (5 minutes) has passed with its nonce key unused, nothing new is
signed: `settle()` re-sends the same bytes, never a new signature for the same one-time key.

On hegota-devnet-0 the signature travels in an EIP-8141 proof frame. With leanSPHINCS the protocol checks it (21,200
gas), so the transactions fit the public mempool. Moving an existing address to QRAC needs its ECDSA key once, to sign
a raw hash (an ethers `SigningKey`; browser wallets do not sign raw hashes):

```js
import { hegota, journal } from '@qrac/sdk';

const j = journal.createJournal({ store: journal.webStorageStore() });
const key = await hegota.leanKeyFromMnemonic(words, chainId, 0);   // about 1.6 s; the same key on every device
const moved = await hegota.migrateEoaLean({ rpc, chainId, eoa, signDigest: signingKey, wallet, leanKey: key, accountIndex: 0, journal: j });
// moved.ecdsaOff, moved.keyMatches: the address now runs QRACDelegateWallet with this seed's leanSPHINCS key
const lean = hegota.leanAccount({ rpc, chainId, address: eoa, leanKey: key, accountIndex: 0, journal: j });
await lean.open();
await lean.send({ to, value: 10n ** 15n });   // stateless: no key to reserve; signed bytes are re-sent, not re-signed
```

A new account with a leanSPHINCS key is a `QRACProofAccount` deployed by any funded ECDSA key (on a devnet, a
throwaway funding key: it gets no rights over the account). `deployLeanAccount` checks the network's opcode helper and
claim verifier (code hashes) before it deploys, and the new account's scheme and key after; `sendPlain` funds it:

```js
import { Wallet } from 'ethers';
const funder = new Wallet(throwawayKey);
const { address } = await hegota.deployLeanAccount({ rpc, chainId, wallet: funder, verifier, frameOps, mnemonic: words, accountIndex: 0 });
await hegota.sendPlain({ rpc, chainId, wallet: funder, to: address, value: 10n ** 17n });
const acct = hegota.leanAccount({ rpc, chainId, address, mnemonic: words, accountIndex: 0, journal: j });
```

A signed send still pending for the account's nonce is re-sent as it is only when the caller asks for the same transfer
(recipient, value, data), with LMS (`proofAccount`) and leanSPHINCS alike; `replace: true` (leanSPHINCS) or `newKey:
true` (LMS, the next one-time key) signs a new one with fees 10% higher. With leanSPHINCS, a send whose outcome the
caller never got (a lost answer, a refusal, a wait that ran out, a page closed) and that the chain then shows included
is reported, not repeated, when the account has a `journal`: `prepare()` for the same transfer returns `{ reported }`,
and `signAndSend` of that plan returns its receipt with `already: true` and signs nothing; only the next call for that
transfer signs a new one, however long after the send was signed. If its nonce was used and its outcome is not known
(no receipt of it can be read, however long ago that was: a used nonce does not say which transaction used it),
`prepare()` throws with code `outcome-unknown`, `txHash` and every such send in `txHashes` instead of signing it again.
It holds until its receipt shows, or another send of that nonce is known included or failed, or the person agrees to a
new send that may arrive as well: show them exactly `txHashes` and pass them back as `sendAgain`. That consent covers
only those sends and only that plan, and is recorded with them once the new send is included with every frame
successful (a send cancelled, refused, lost, with a failed frame, or whose receipt lists no frame statuses leaves them
held). Without a journal nothing is recorded, and a
retry signs again. `sendPlain` calls `onSigned(sent)` with the signed bytes before it sends them: keep them until it
returns, and after a lost answer call `settlePlain({ sent })` instead of `sendPlain` again. It returns the receipt if
those bytes were included, sends them again while their nonce is free. It throws `reverted` when they did nothing (a
new transfer is safe), and `nonce-gap` when the node stays behind their nonce over several reads: a node far behind or
a chain that restarted, so their outcome is not known and they are kept. It throws `nonce-used`
when the nonce moved past them with no receipt in sight, which alone does not say which transaction took it:
`settlePlainAll({ sents })` settles every kept transfer and keeps `nonce-used` only when another of them with the same
sender and nonce has a receipt, and says `unknown` otherwise; `plainFundingPlan({ results, to })` says what that means
for a new transfer to `to`: only unknown transfers to the same recipient (`nonce-used` with no evidence, or `nonce-gap`;
`why` says which) need the person's consent, and consent drops no record. A `refused`
re-send may still be in a pool: a new transfer is safe only at that same nonce (`sendPlain({ nonce })`), where at most
one of the two can be included. If a
deployment's answer is lost, the error names its transaction and the account's address.

### Network profiles (hegota-devnet-1)

Every flow of `hegota` takes `profile`: what differs between networks (the frame codec, the account contracts, the
leanSPHINCS set). The default, `hegota.FRAME_PROOF_PROFILE`, is hegota-devnet-0. `hegota1.FRAME_CLAIM_PROFILE` runs the
same flows, with the same key-safety rules, on the text planned for hegota-devnet-1: length-prefixed claims over a
40-byte signature hash, the V2 contracts and leanSPHINCS:160-v1 keys (40 bytes, 130,687 signing requests per standard
key, their own seed label).

```js
import { hegota, hegota1 } from '@qrac/sdk';
const profile = hegota1.FRAME_CLAIM_PROFILE;
const key = await hegota.leanKeyFromMnemonic(words, chainId, 0, 0, profile);   // leanSPHINCS:160-v1, about 4 s
const { address } = await hegota.deployLeanAccount({ profile, rpc, chainId, wallet: funder, verifier, frameOps, leanKey: key,
  mnemonic: words, accountIndex: 0, claimBytes: 40 });
const acct = hegota.leanAccount({ profile, rpc, chainId, address, mnemonic: words, accountIndex: 0, journal: j });
await acct.send({ to, value: 10n ** 15n });
```

A V2 account keeps the size of its LMS claims for good, chosen when it is made (`claimBytes`, 32 or 40; 40, the
default, signs the whole 40-byte signature hash under `QRAC.FrameClaim.v2`; 32 signs its first 32 under
`QRAC.FrameClaim.v1`). `proofAccount` reads it from the account; `deployLeanAccount`, `migrateEoa` and `migrateEoaLean`
take it. The identifying hash of a frame transaction is still moving (EIPs master hashes the witness, the open PR 12974
uses the signature hash, and the reth image for devnet-1 of 18 Dec 2026 uses keccak256 of the raw bytes): the profile
records its own (`frameClaimProfile({ txHash: 'witness' | 'sighash' | 'raw' })`, default `witness`) and reads every
receipt under all three and under the hash the node returns, so a send whose answer was lost is still found and
reported, not signed again.

A leanSPHINCS key of the standard profile may sign 340,000 distinct messages; the journal counts them on each device (its `lean` section, signed bytes and counts, does not travel with an imported journal file). A key passed as `leanKey` together with the words must be one they give for that chain and account number (key 0 for `deployLeanAccount` and `migrateEoaLean`).

A leanSPHINCS account can move to a new key: `rotate()` installs the next key of the same words (key epoch 1, 2, ...) in one transaction that both keys sign, so the new key proves it signs before the account stores it (`switchToLeanSphincs`). It fits the public mempool (92,600 gas of validation with the expiry frame), and afterwards the old key no longer approves. The chain does not store the key's epoch (on hegota-devnet-0 it stores only the hash of the key), so the journal records it; a device without that record tries the first `LEAN_EPOCH_SEARCH` (8) epochs, one key build each, and follows a rotation made elsewhere (leanSPHINCS keeps no one-time state to protect). For the same reason `rotate()` stops at key 7 by default; to go further, pass a larger `maxEpochs` on every device. Sends stop 16 signatures before the key's limit (`LEAN_ROTATION_RESERVE`): those are kept for rotations. Rotating helps when a copy of the key may have leaked or the key nears its limit; it does not help if the 24 words leaked.

```js
const acct = hegota.leanAccount({ rpc, chainId, address, mnemonic: words, accountIndex: 0, journal: j });
const r = await acct.rotate();   // r.ok, r.epoch (the key the account holds now), r.publicKey
await acct.state();              // { epoch, keyKnown, earlierKeys, signed, signaturesLeft, ... }
```

`open()` checks the account on chain and records it; for an EIP-7851 address it also returns and records
`migrated: true` when the code delegates to the `wallet` option (the network's `QRACDelegateWallet`; any `0xef0101`
delegation when it is not given), after the scheme and this seed's key were checked. A migration whose own check met a
node that was behind is found again this way.

Migration and sends
also exist for LMS keys, which keep the account stateful and hash-only with SHA-256, but their claim does not fit the
mempool today:

```js
const j = journal.createJournal({ store: journal.webStorageStore() });
const result = await hegota.migrateEoa({ rpc, chainId, eoa, signDigest: signingKey, wallet, mnemonic: words, accountIndex: 0, journal: j });
// result.ecdsaOff, result.keyMatches: the address now runs QRACDelegateWallet with this seed's LMS key
const acct = hegota.proofAccount({ rpc, chainId, address: eoa, mnemonic: words, accountIndex: 0, journal: j });
await acct.open();
await acct.send({ to, value: 10n ** 15n });   // four one-time keys per nonce; the same bytes are re-sent, never re-signed
```

`migrateEoa` and `migrateEoaLean` refuse a wallet whose opcode helper is not the compiled one (code hash; `migrateEoa`
also checks the LMS claim verifier), and they need proof that the helper's opcode numbers work on that chain as it is
now: a send in the same journal whose receipt the node returns with every frame ok, from an account that uses the same
helper (a journal entry alone may come from a chain that was reset since), or `helperProven: true` if you proved it
elsewhere (a wrong opcode would leave an account that can never approve again,
with ECDSA already off). The `wallet` address itself is trusted as given: use one you deployed or one a network record
lists. The account stays locked until this journal's own migration is verified on chain.

An LMS claim costs about 182,000 to 212,000 gas, and EIP-8141 gives the public mempool's validation prefix 100,000:
nodes refuse these transactions (measured on a geth hegota-devnet-0 node, 12 Dec 2026). Until that changes, `send` and
`migrateEoa` stop before reserving a key; `overLimit: true` is only for an RPC that includes them directly.

For dApps, wrap the account in an EIP-1193 provider and announce it (EIP-6963), as any browser wallet does:

```js
import { eip1193 } from '@qrac/sdk';
const qrac = eip1193.qracProvider({ account: acct, signer, provider, chainId: 11155111,
  confirm: async (request) => window.confirm(`Sign ${request.method} with your QRAC account?`) });
eip1193.announceProvider(qrac);   // dApps find it next to MetaMask; eth_sendTransaction and wallet_sendCalls work
```

`send` reserves a one-time key, checks the chain for it, signs, verifies its own signature, simulates and delivers.
It refuses to sign for an address that is not this seed's account, and locks the account, instead of signing, when the
chain shows another device ahead of this journal; `restore` unlocks it.

In a browser without a bundler, map the bare name `ethers` once, with an import map:

```html
<script type="importmap">{ "imports": { "ethers": "/path/to/ethers.min.js" } }</script>
```

Every module reaches ethers through `src/eth.js`, so a page with a strict Content Security Policy can also replace that
one file with a path to its own copy.

## Modules

| Import | What it does |
|---|---|
| `lms`, `sha256` | LMS key trees, signing, verification; a synchronous SHA-256 for the hash loops |
| `bip39` | 24-word phrases with the bundled English wordlist, checksum, seed |
| `deriveTree`, `keys` | The key tree for (chain, account, epoch); `lmsKey` builds it and signs |
| `journal` | `createJournal({ store })`: `reserveLeaf`, `updateEntry`, `import` (another device's file locks the account), `export` (no secrets) |
| `seed` | `encryptSeed`, `openSeedFile` (`seed-v1` plain, `seed-enc-v1` encrypted), `plainSeedFile` |
| `authorization` | The message a Sepolia `QRACAccount` checks (`QRAC.Authorization.v1`): execute, rotate, cancel |
| `frameSig` | Daisugi: EIP-8141 + EIP-8250 transactions, account address, restoring transaction |
| `frameProof` | hegota-devnet-0: EIP-8141 proof frames and the LMS claim |
| `leanSphincs160` | leanSPHINCS:160-v1, the set the open EIPs PR 12932 proposes for `LEANSPHINCS_VERIFIER`: `keygen`, `sign`, `verify`, `signClaimMessage`, `verifier`, `deriveSeed`; 40-byte keys and messages, 6,772-byte signatures, 130,687 signing requests per standard key (repeats included); the claim key is the public key itself, so there is no `claimKey`; its own seed label `QRAC/v1/leansphincs160-seed` |
| `hegota1` | Transactions of the V2 contracts (`contracts/hegota/v2`), for EIP-8141 as of 18 Dec 2026 with the open PR 12932, planned for hegota-devnet-1, and `FRAME_CLAIM_PROFILE` (`frameClaimProfile({ txHash })`), the profile that runs the `hegota` flows on it. Builders and signers: `lmsSendTx` and `signLmsClaim` (an account signs the 32-byte hash under `QRAC.FrameClaim.v1` or the 40-byte one under `QRAC.FrameClaim.v2`, its choice at creation, `claimBytes` 32 or 40, 40 recommended), `fitClaimGas`, `leanSendTx`, `leanRotationTx` and `signLeanClaim` (leanSPHINCS:160-v1, 40-byte key), `lmsMigrationTx`, `leanMigrationTx` and `signSecp256k1` (EIP-7851), `accountCreationData` and `initializeData`. Byte for byte against the Python reference (`tools/qrac/hegota1.py`). The signers record nothing: reserve an LMS one-time key in the journal before `signLmsClaim`, and count leanSPHINCS signatures. The migration builders do not check the wallet, helper and verifier on chain as `migrateEoa` does: the flows of `hegota` with this profile do. |
| `frameClaim` | EIP-8141 as of 18 Dec 2026, the text planned for hegota-devnet-1: length-prefixed claims, the SHAKE256 signature hash, `HASCLAIM` on a claim in memory (encoding, hashes and gas); the codec of `FRAME_CLAIM_PROFILE` |
| `hegota` | `leanAccount` (send and `rotate`), `deployLeanAccount` and `migrateEoaLean` (leanSPHINCS: they fit the public mempool), `sendPlain`, `settlePlain`, `settlePlainAll` and `plainFundingPlan`, `proofAccount` and `migrateEoa` (LMS), each with a `profile` (default `FRAME_PROOF_PROFILE`, hegota-devnet-0); the codecs (`leanSendTx`, `leanMigrationTx`, `leanRotationTx`, `signLeanClaim`, `migrationTx`, `signSecp256k1`, `signClaim`) |
| `leanSphincs` | leanSPHINCS, the 144-bit set of hegota-devnet-0: `keygen`, `sign`, `verify`, `claimKey`, `signClaimMessage`, `verifier` (EIP-8141's input), `deriveSeed` (from the BIP-39 seed) |
| `keccak` | Keccak-f[1600]: `keccak256` and `shake256` on bytes |
| `relay` | `relayAccount`: the Sepolia flows (mint, attach, refresh, prepare, sign, submit, execute, send, cancel, rotate, restore) |
| `daisugi` | `frameSigAccount`: the Daisugi flows (open, expectFunding, noteFunding, create, prepare, signAndSend, send, settle, state, restore); `findAccounts` (read only) |
| `rpc` | `httpRpc`: a small JSON-RPC client that keeps the node's error object, with batches |
| `eip1193` | `qracProvider`: the account as an EIP-1193 provider (eth_sendTransaction, wallet_sendCalls for atomic batches, reads forwarded; no ECDSA signing); `announceProvider` (EIP-6963) |
| `networks` | Chain ids, contract addresses and the profile each network uses |
| `lms-worker` | A Web Worker that builds a key tree off the main thread |

## Rules that keep the keys safe

- Reserve the one-time key in the journal, and let the reservation reach storage, before signing. Never release it,
  even if the transaction fails.
- One journal per seed and device. A journal from another device is a snapshot: importing it locks the accounts it
  shows activity for, until they are restored from the chain.
- A journal store shared by several processes must save with compare-and-swap (`save(journal, expectedRevision)`
  throwing `JournalConflict`), as the bundled stores do; otherwise use it from one process only.
- A store that cannot be read is an error, never an empty journal: an empty journal would hand out used keys.
- The signed domains (`QRAC.Authorization.v1`, `QRAC.FrameTx.v1`, `QRAC.FrameClaim.v1`, `QRAC.FrameClaim.v2`), the derivation tags
  (`QRAC/v1/...`) and the seed file labels are frozen: changing them changes every account.

## Tests

The shared modules are byte-identical copies of the wallet's (`apps/web/js`), checked by `tools/tests/test_sdk.py`.
Offline checks under Node.js 22.7 or later (no browser, no network, no install), from the repository root: `node packages/sdk/test/offline.mjs` (the `frameClaim` codec against EIP-8141's vectors, `leanSphincs160` against ethereum/lean-sphincs's known answers, the `hegota1` transactions against the Python reference, lost answers, funding transfers and a revert after a re-send, a `FRAME_CLAIM_PROFILE` account that follows a node naming its transaction by another hash, and an LMS migration with that profile, all against stand-in nodes).

The SDK's own tests run in a browser against the same vectors as the Python references:

```
.venv\Scripts\python tools/sdk_test_server.py
```

then open `http://127.0.0.1:8094/packages/sdk/test/`. The server only serves the SDK, the test vectors and the
vendored ethers build. With the local dev node running (`.venv\Scripts\python tools/devnode.py`, an in-memory chain
with the verifier and the factory), five more checks run the account flows against the real contracts: mint, send,
cancel, a second device that restores from the chain while the first one locks itself, a rotation, and the EIP-1193
provider as a dApp sees it.

With `--daisugi` (port 8096 in the example below), the server also relays to the Daisugi devnet and funds new test
accounts from a local sponsor (the repository's throwaway devnet key in `.devnet/`, outside git), and three more
checks run on that network: an account that creates itself and sends, a second device that restores from the chain
while the first one locks itself, and the lock for funds nobody asked for. Daisugi was shut down on 14 Dec 2026, so
these checks can no longer run; they are kept for reference.

```
.venv\Scripts\python tools/sdk_test_server.py 8096 --daisugi
```

leanSPHINCS is checked against the specification's known answers, and the hegota-devnet-0 migrations and sends (LMS
and leanSPHINCS) byte for byte against the Python reference, in every run. With `--hegota URL` and a local
hegota-devnet-0 dev node (geth image `ethpandaops/geth:hegota-devnet-0` with `--dev`, chain id 1337 only), six more
checks run against that real client: an LMS account (refused before a key is used, or by the node with `overLimit`);
an LMS migration that passes the wallet and opcode-helper checks and stops before signing; leanSPHINCS end to end (an
account deployed by a funding key, a send through the public mempool, a migration of a fresh EOA with ECDSA off, a
send from it, and its old ECDSA key refused by the node); a leanSPHINCS key rotation (the old key refused, the new one
sends, another journal finds it, a migrated address rotates too); lost answers (a send and a plain transfer whose
answer is lost are reported or settled, never paid twice, and `open()` marks a migration again); and expiry (a send is
filed expired only when the nonce read at the head's own block shows it unused). A refusal counts only with the
expected reason; an error with no verdict from the node fails the check as inconclusive.

```
.venv\Scripts\python tools/sdk_test_server.py 8097 --hegota http://127.0.0.1:8547
```

With `--hegota1 URL` and the local hegota-devnet-1 node of `tools/hegota1_node.py` (reth image
`ethpandaops/reth:hegota-devnet-1` with `--dev`, chain id 1338 only), four more checks run the flows with
`FRAME_CLAIM_PROFILE` against that client: LMS accounts with 40- and 32-byte claims (refused before a key is used, and
by the node's mempool policy with `overLimit`); leanSPHINCS:160-v1 end to end (a deployment, a send to a new address, a
migration with ECDSA off, a send from it, the node's own hash followed); a key rotation; and a lost answer found under
the node's hash and reported, not signed again.

```
.venv\Scripts\python tools/hegota1_node.py start
.venv\Scripts\python tools/sdk_test_server.py 8099 --hegota1 http://127.0.0.1:8548
```

## Next

LMS rotations on hegota (leanSPHINCS rotation is done), a file store for Node agents, and the rest of the QRAC.me wallet running on the SDK (the
hegota-devnet-0 page already does: the site serves a copy of `src/` in `apps/web/sdk/`, made by
`tools/sync_site_sdk.py`, and builds leanSPHINCS keys in a Web Worker).

MIT license. Part of [QRAC.me](https://github.com/ariutokintumi/QRAC).

SDK & Project by:

<a href="https://evvm.org"><picture><source media="(prefers-color-scheme: dark)" srcset="../../apps/web/assets/brand/evvm-logo-white.svg"><img src="../../apps/web/assets/brand/evvm-logo-black.png" width="140" alt="EVVM"></picture></a>
