"""
leanSPHINCS: the stateless hash-based signature scheme of EIP-8141's LEANSPHINCS_VERIFIER (0x81a3), a line-by-line port
of formal/Scheme/Spec.lean in ethereum/lean-sphincs at e03316dff00781c6e11a9ddaba15d3f6b63a87d5 (the commit EIP-8141
2a8d5a46 pins). Checked against that repository's known answers (packages/sdk/test/leansphincs-kat.json).

Every hash is Keccak-256 or SHAKE256. Parameters: N = 18 bytes, three layers of trees of heights 5, 5 and 18 (bottom
first), FORS with K = 16 trees of height A = 10, WOTS+C with V = 36 chains of W = 16 positions and digit sum T = 340.
Public key 36 bytes (PK.seed || PK.root), messages 36 bytes, signatures 5,646 bytes.

The signer keeps the first 2^b leaves of the top tree (a pruning profile): b = 10, "standard", for at most 340,000
signatures, or b = 18, "automated", for 32,610,000. The profile changes the public key. Signing is deterministic.
The scheme is stateless: no index to keep, but every distinct message counts toward the profile's limit.

QRAC derives the 32-byte seed from the 24 words: tools/qrac/derive.py derive_leansphincs_seed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from eth_hash.auto import keccak as _keccak

N = 18
LAYERS = (5, 5, 18)
K = 16
A = 10
V = 36
W = 16
T = 340
MSG_LEN = 36
SIG = N + K * (A + 1) * N + sum(4 + V * N + h * N for h in LAYERS)  # 5,646
PK_LEN = 2 * N
ATTEMPTS = 2**32

PROFILES = {"standard": (10, 340_000), "automated": (18, 32_610_000)}

TAG = b"leanSPHINCS"
CONTEXT = b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T340"
FRAME = bytes([0x00, len(CONTEXT)]) + CONTEXT

# address types: 0 to 6 are FIPS 205's
CHAIN, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF, ENCODING, SURROGATE, KEYS = range(10)

assert SIG == 5646 and len(FRAME) == 42


def keccak256(data: bytes) -> bytes:
    return _keccak(data)


def shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


def be(width: int, x: int) -> bytes:
    return x.to_bytes(width, "big")


def adrs(layer: int, tree: int, typ: int, keypair: int = 0, word2: int = 0, word3: int = 0) -> bytes:
    """FIPS 205's compressed address (22 bytes): layer (1), tree (8), type (1), key pair, two words (4 each)."""
    return be(1, layer) + be(8, tree) + be(1, typ) + be(4, keypair) + be(4, word2) + be(4, word3)


def th(P: bytes, address: bytes, x: bytes) -> bytes:
    return keccak256(P + address + x)[:N]


def secrets(P: bytes, S: bytes, count: int, address: bytes) -> list[bytes]:
    out = shake256(P + address + S, count * N)
    return [out[i:i + N] for i in range(0, count * N, N)]


def merkle(node, height: int, leaves: list[bytes]) -> list[list[bytes]]:
    """The levels of a tree, leaves first; node(z, i, x) hashes the two children x of node i at height z."""
    levels = [leaves]
    for z in range(1, height + 1):
        low = levels[-1]
        levels.append([node(z, i, low[2 * i] + low[2 * i + 1]) for i in range(len(low) // 2)])
    return levels


def climb(node, value: bytes, index: int, path: list[bytes]) -> bytes:
    """The root from a leaf and its siblings."""
    for z, sibling in enumerate(path):
        value = node(z + 1, index >> (z + 1), value + sibling if (index >> z) % 2 == 0 else sibling + value)
    return value


def _chunks(x: bytes, size: int) -> list[bytes]:
    return [x[i:i + size] for i in range(0, len(x), size)]


# ---- WOTS+C: a one-time key of V chains, at (layer, tree, leaf) ---------------------------------------------------------

def chain(P: bytes, layer: int, tree: int, leaf: int, i: int, value: bytes, start: int, stop: int) -> bytes:
    for j in range(start, stop):
        value = th(P, adrs(layer, tree, CHAIN, leaf, i, j), value)
    return value


def digits(P: bytes, layer: int, tree: int, leaf: int, M: bytes, counter: bytes) -> list[int]:
    """The V digits of what a one-time key signs, 4 bits each, most significant first."""
    h = int.from_bytes(keccak256(P + adrs(layer, tree, ENCODING, leaf) + M + counter), "big")
    return [(h >> (256 - 4 * (i + 1))) % 16 for i in range(V)]


def wots_secrets(P: bytes, S: bytes, layer: int, tree: int, leaf: int) -> list[bytes]:
    return secrets(P, S, V, adrs(layer, tree, WOTS_PRF, leaf))


def wots_pk(P: bytes, S: bytes, layer: int, tree: int, leaf: int) -> bytes:
    ends = [chain(P, layer, tree, leaf, i, x, 0, W - 1) for i, x in enumerate(wots_secrets(P, S, layer, tree, leaf))]
    return th(P, adrs(layer, tree, WOTS_PK, leaf), b"".join(ends))


def wots_counter(P: bytes, layer: int, tree: int, leaf: int, M: bytes, attempts: int = ATTEMPTS) -> tuple[int, list[int]] | None:
    """The least counter from 0 on whose digits sum to T, with the digits."""
    for c in range(attempts):
        x = digits(P, layer, tree, leaf, M, be(4, c))
        if sum(x) == T:
            return c, x
    return None


def wots_sign(P: bytes, S: bytes, layer: int, tree: int, leaf: int, M: bytes) -> bytes | None:
    found = wots_counter(P, layer, tree, leaf, M)
    if found is None:
        return None
    c, x = found
    values = [chain(P, layer, tree, leaf, i, start, 0, x[i]) for i, start in enumerate(wots_secrets(P, S, layer, tree, leaf))]
    return be(4, c) + b"".join(values)


def wots_pk_from_sig(P: bytes, layer: int, tree: int, leaf: int, M: bytes, sig: bytes) -> bytes | None:
    x = digits(P, layer, tree, leaf, M, sig[:4])
    if sum(x) != T:
        return None
    ends = [chain(P, layer, tree, leaf, i, value, x[i], W - 1) for i, value in enumerate(_chunks(sig[4:], N))]
    return th(P, adrs(layer, tree, WOTS_PK, leaf), b"".join(ends))


def tree_node(P: bytes, layer: int, tree: int):
    return lambda z, i, x: th(P, adrs(layer, tree, TREE, 0, z, i), x)


# ---- FORS: K trees of 2^A secrets under the leaf (tree, leaf) of the bottom layer ------------------------------------------

def fors_node(P: bytes, tree: int, leaf: int, c: int):
    return lambda z, i, x: th(P, adrs(0, tree, FORS_TREE, leaf, z, c * 2 ** (A - z) + i), x)


def fors_sign(P: bytes, S: bytes, tree: int, leaf: int, indices: list[int]) -> tuple[bytes, bytes]:
    """The FORS key and its signature: tree c opens its secret indices[c]."""
    roots, sig = b"", b""
    for c, s in enumerate(indices):
        node = fors_node(P, tree, leaf, c)
        sk = secrets(P, S, 2**A, adrs(0, tree, FORS_PRF, leaf, 0, c * 2**A))
        levels = merkle(node, A, [node(0, j, x) for j, x in enumerate(sk)])
        path = [levels[z][(s >> z) ^ 1] for z in range(A)]
        roots += levels[A][0]
        sig += sk[s] + b"".join(path)
    return th(P, adrs(0, tree, FORS_ROOTS, leaf), roots), sig


def fors_pk_from_sig(P: bytes, tree: int, leaf: int, indices: list[int], sig: bytes) -> bytes:
    roots = []
    for c, (s, opening) in enumerate(zip(indices, _chunks(sig, (A + 1) * N))):
        node = fors_node(P, tree, leaf, c)
        roots.append(climb(node, node(0, s, opening[:N]), s, _chunks(opening[N:], N)))
    return th(P, adrs(0, tree, FORS_ROOTS, leaf), b"".join(roots))


# ---- the digest of a message (FIPS 205's H_msg) -------------------------------------------------------------------------

def digest(R: bytes, P: bytes, root: bytes, m: bytes) -> tuple[int, list[int]]:
    """The leaf of the hypertree (28 bits, the bottom layer lowest) and the K FORS indices."""
    d = keccak256(R + P + root + FRAME + m)
    bits = int.from_bytes(d[:20], "big")
    index = (int.from_bytes(d[20:23], "big") % 2**23) * 2**5 + d[23] % 2**5
    return index, [(bits >> (160 - A * (c + 1))) % 2**A for c in range(K)]


def position(index: int, layer: int) -> tuple[int, int]:
    """(tree, leaf) of the index at a layer."""
    e = index >> sum(LAYERS[:layer])
    return e >> LAYERS[layer], e % 2 ** LAYERS[layer]


# ---- keys, signing, verification ----------------------------------------------------------------------------------------

@dataclass
class SecretKey:
    S: bytes
    P: bytes
    prf: bytes
    root: bytes
    b: int
    kept: list[list[bytes]] = field(repr=False)
    surrogates: list[bytes] = field(repr=False)

    @property
    def public_key(self) -> bytes:
        return self.P + self.root


def keygen(S: bytes, b: int = 10) -> SecretKey:
    """The key of the 32-byte seed S whose signer keeps the first 2^b leaves of the top tree."""
    if len(S) != 32 or not 0 <= b <= 18:
        raise ValueError("a 32-byte seed and 0 <= b <= 18")
    o = shake256(TAG + bytes(6) + be(1, b) + adrs(0, 0, KEYS) + S, N + 32)
    P, prf = o[:N], o[N:]
    node = tree_node(P, 2, 0)
    kept = merkle(node, b, [wots_pk(P, S, 2, 0, j) for j in range(2**b)])
    surrogates = secrets(P, S, 18 - b, adrs(2, 0, SURROGATE)) if b < 18 else []
    root = kept[b][0]
    for j, surrogate in enumerate(surrogates):
        root = node(b + j + 1, 0, root + surrogate)
    return SecretKey(S, P, prf, root, b, kept, surrogates)


def randomizer(sk: SecretKey, m: bytes, R: int, attempts: int = ATTEMPTS) -> tuple[bytes, int, list[int]] | None:
    """The first randomizer from R on whose index lands in the kept leaves, with its index and FORS indices."""
    for _ in range(attempts):
        index, indices = digest(be(N, R), sk.P, sk.root, m)
        if position(index, 2)[1] < 2**sk.b:
            return be(N, R), index, indices
        R = (R + 1) % 2 ** (8 * N)
    return None


def sign_layer(sk: SecretKey, index: int, layer: int, M: bytes) -> tuple[bytes, bytes] | None:
    """The signature of one layer (M is what its one-time key signs) and the root of its tree."""
    tree, leaf = position(index, layer)
    wots = wots_sign(sk.P, sk.S, layer, tree, leaf, M)
    if wots is None:
        return None
    if layer < 2:  # a lower tree is rebuilt
        height = LAYERS[layer]
        levels = merkle(tree_node(sk.P, layer, tree), height, [wots_pk(sk.P, sk.S, layer, tree, j) for j in range(2**height)])
        path = [levels[z][(leaf >> z) ^ 1] for z in range(height)]
        return wots + b"".join(path), levels[height][0]
    path = [sk.kept[z][(leaf >> z) ^ 1] for z in range(sk.b)]
    return wots + b"".join(path) + b"".join(sk.surrogates), sk.root


def sign(sk: SecretKey, m: bytes) -> bytes | None:
    if len(m) != MSG_LEN:
        return None
    o = keccak256(sk.prf + sk.P + FRAME + m)
    found = randomizer(sk, m, int.from_bytes(o[:N], "big"))
    if found is None:
        return None
    R, index, indices = found
    tree, leaf = position(index, 0)
    M, fors = fors_sign(sk.P, sk.S, tree, leaf, indices)
    parts = [R, fors]
    for layer in range(3):
        out = sign_layer(sk, index, layer, M)
        if out is None:
            return None
        sig, M = out
        parts.append(sig)
    return b"".join(parts)


def verify_layer(P: bytes, index: int, layer: int, M: bytes, sig: bytes) -> bytes | None:
    """The root that the layer's signature reaches from M."""
    tree, leaf = position(index, layer)
    pk = wots_pk_from_sig(P, layer, tree, leaf, M, sig[:4 + V * N])
    if pk is None:
        return None
    return climb(tree_node(P, layer, tree), pk, leaf, _chunks(sig[4 + V * N:], N))


def verify(pk: bytes, m: bytes, sig: bytes) -> bool:
    if len(pk) != PK_LEN or len(m) != MSG_LEN or len(sig) != SIG:
        return False
    P, root = pk[:N], pk[N:]
    index, indices = digest(sig[:N], P, root, m)
    tree, leaf = position(index, 0)
    fors_len = K * (A + 1) * N
    M = fors_pk_from_sig(P, tree, leaf, indices, sig[N:N + fors_len])
    rest = sig[N + fors_len:]
    low = 4 + V * N + 5 * N
    for layer, part in ((0, rest[:low]), (1, rest[low:2 * low]), (2, rest[2 * low:])):
        M = verify_layer(P, index, layer, M, part)
        if M is None:
            return False
    return M == root


# ---- EIP-8141 -----------------------------------------------------------------------------------------------------------

def claim_key(public_key: bytes) -> bytes:
    """The key of a LEANSPHINCS_VERIFIER claim: keccak256 of the 36-byte public key."""
    return keccak256(public_key)


def sign_claim_message(sk: SecretKey, msg32: bytes) -> bytes:
    """Sign a 32-byte claim msg the way LEANSPHINCS_VERIFIER checks it: over msg || four zero bytes."""
    if len(msg32) != 32:
        raise ValueError("a 32-byte msg")
    sig = sign(sk, msg32 + bytes(4))
    if sig is None:
        raise RuntimeError("no signature found")
    return sig


def verifier(data: bytes) -> bool:
    """EIP-8141's leansphincs_verifier on PROOF data key (32) || msg (32) || pk (36) || signature (5,646)."""
    if len(data) != 32 + 32 + PK_LEN + SIG:
        return False
    key, msg, pk, sig = data[:32], data[32:64], data[64:100], data[100:]
    return key == keccak256(pk) and verify(pk, msg + bytes(4), sig)
