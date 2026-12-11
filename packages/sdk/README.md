# @qrac/sdk

Post-quantum accounts for Ethereum, as a library: the same code that runs the [QRAC.me](https://qrac.me) wallet, for
any wallet, dApp or agent that wants accounts whose only key is hash-based.

- **LMS** ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html)), H10/W4: 1,024 one-time keys per tree, 2,508-byte
  signatures, security from SHA-256 only. Checked against the RFC test vectors and an independent Python reference.
- **24 words** ([BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)) derive one key tree per chain,
  account number and key epoch.
- **A signer journal** that reserves each one-time key before it signs and never releases it, the rule that keeps a
  stateful hash-based key safe.
- **Seed files**, plain or encrypted with a password (AES-256-GCM, PBKDF2).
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
| `frameProof` | hegota-devnet-0: EIP-8141 proof frames and the LMS claim (moving an existing EOA to QRAC is in Python only for now, `tools/qrac/frametx_proof.py`) |
| `networks` | Chain ids, contract addresses and the profile each network uses |
| `lms-worker` | A Web Worker that builds a key tree off the main thread |

## Rules that keep the keys safe

- Reserve the one-time key in the journal, and let the reservation reach storage, before signing. Never release it,
  even if the transaction fails.
- One journal per seed and device. A journal from another device is a snapshot: importing it locks the accounts it
  shows activity for, until they are restored from the chain.
- A store that cannot be read is an error, never an empty journal: an empty journal would hand out used keys.
- The signed domains (`QRAC.Authorization.v1`, `QRAC.FrameTx.v1`, `QRAC.FrameClaim.v1`), the derivation tags
  (`QRAC/v1/...`) and the seed file labels are frozen: changing them changes every account.

## Tests

The shared modules are byte-identical copies of the wallet's (`apps/web/js`), checked by `tools/tests/test_sdk.py`.
The SDK's own tests run in a browser against the same vectors as the Python references:

```
.venv\Scripts\python tools/sdk_test_server.py
```

then open `http://127.0.0.1:8094/packages/sdk/test/`. The server only serves the SDK, the test vectors and the
vendored ethers build.

## Next

Account flows per network (deploy, send, rotate, restore from the chain), an EIP-1193 provider for dApps, a file store
for Node agents, and the QRAC.me wallet itself running on the SDK.

MIT license. Part of [QRAC.me](https://github.com/ariutokintumi/QRAC).
