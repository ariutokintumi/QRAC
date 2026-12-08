# Vendored libraries

The site loads no code from other domains. Third-party code is copied here, pinned, and checked by hash.

| File | Library | Source | Size | SHA-256 |
|---|---|---|---|---|
| `ethers-6.13.4.min.js` | ethers 6.13.4, ES module build (`dist/ethers.min.js`), MIT (`LICENSE-ethers.md`) | npm package `ethers@6.13.4`, fetched from cdn.jsdelivr.net and checked byte for byte against unpkg.com | 501,431 bytes | `562de2cfc9021c75453b04c75587d20311fb585a6fb4acce5d872d21036170c2` |

SRI form of the same file: `sha384-I7G7tMrD2jEFvPqQnyjMfB/XJXJngKpkfiBTp7oJ8glEgphB2oKVCQbAsOYUlD0X`.

To check a copy:

```
sha256sum apps/web/vendor/ethers-6.13.4.min.js
```

To upgrade: download the new `dist/ethers.min.js` from two independent mirrors, confirm they are identical, save it under
a versioned name, update `js/eth.js` and this table.
