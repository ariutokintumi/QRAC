"""
EIP-8141 frame transactions with length-prefixed claims, as of EIPs master d2bd6d42 (18 Dec 2026: PRs 12931, 12954,
12958, 12966 and 12617 merged), the text planned for hegota-devnet-1 (not launched yet; PRs 12932 and 12974 are open).
The hegota-devnet-0 profile is tools/qrac/frametx_proof.py and does not change.

    raw         = 0x06 || rlp([chain_id, nonce_keys=[], nonce, sender, frames, fees, blob_versioned_hashes])
    frame       = [mode, flags, target, [execution, state], value, data]             (empty target = tx.sender)
    PROOF data  = claim || proof, claim = k (1) || m (1) || key (k) || msg (m), 32 <= k, m <= 64, key not all zero;
                  a msg of exactly 32 or 40 zero bytes stands for the signature hash of that length
    sig_hash_40 = shake256(0x06 || rlp(payload where each PROOF frame's data is [claim, len(proof)]), 40)
    sig_hash    = sig_hash_40[:32]                                                   (not keccak of the preimage)
    tx hash     = keccak(0x06 || rlp([sig_hash, keccak(keccak(proof_1) || keccak(proof_2) || ...)]))  (master)
                  sig_hash itself if EIPs PR 12974 is merged (tx_hash(..., mode="sighash")), or keccak(raw),
                  which a local run of ethpandaops/reth:hegota-devnet-1 (reth 2.12.1-8e77317) returned (mode="raw")

TXPARAM no longer gives the signature hash: code tests a claim over the transaction with HASCLAIM(verifier, offset,
length) on a claim in memory whose msg is zero. FRAME_TX_INTRINSIC_COST is 9,000.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import rlp
from eth_utils import keccak, to_checksum_address

from . import frametx_proof as fp
from .frametx_proof import (  # noqa: F401  (re-exported: the frame layout and policy constants are unchanged)
    MODE_DEFAULT, MODE_VERIFY, MODE_SENDER, MODE_PROOF, SCOPE_NONE, SCOPE_PAYMENT, SCOPE_EXECUTION,
    SCOPE_EXECUTION_AND_PAYMENT, SCOPE_MASK, FLAG_ATOMIC_BATCH, MAX_FRAMES, FRAME_TX_PER_FRAME_COST, STANDARD_TOKEN_COST,
    FLOOR_GAS_PER_BYTE, TX_VALUE_COST, TX_MAX_GAS_LIMIT, MAX_VERIFY_GAS, MAX_VERIFY_STATE_GAS, SECP256K1_VERIFIER,
    LEANSPHINCS_VERIFIER, EXPIRY_VERIFIER, EXPIRY_DATA_LENGTH, EXPIRY_FRAME_GAS, SET_DELEGATE_SELECTOR, TX_TYPE,
    _int, _uint, _bytes, _same_address, tokens_in, floor_tokens_in, set_delegate_data,
)

FRAME_TX_INTRINSIC_COST = 9_000  # EIPs PR 12966
SIG_HASH_WIDE = 40
CLAIM_MIN, CLAIM_MAX = 32, 64  # bytes of key and of msg
HASCLAIM_MIN, HASCLAIM_MAX = 2 + 2 * CLAIM_MIN, 2 + 2 * CLAIM_MAX  # 66 to 130: HASCLAIM's slice lengths


def shake256(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(bytes(data)).digest(n)


def claim_length(data: bytes) -> int:
    """2 + k + m of a proof frame's data (or a HASCLAIM slice); raises ValueError if it is not a valid claim."""
    data = bytes(data)
    if len(data) < 2:
        raise ValueError("a claim starts with its two length bytes")
    k, m = data[0], data[1]
    if not (CLAIM_MIN <= k <= CLAIM_MAX and CLAIM_MIN <= m <= CLAIM_MAX):
        raise ValueError("key and msg are 32 to 64 bytes")
    if len(data) < 2 + k + m or not any(data[2:2 + k]):
        raise ValueError("claim shorter than its lengths, or a zero key")
    return 2 + k + m


def encode_claim(key: bytes, msg: bytes = bytes(32)) -> bytes:
    """k || m || key || msg. The default zero msg (32 bytes) stands for the 32-byte signature hash; 40 zero bytes for
    the 40-byte one."""
    key, msg = bytes(key), bytes(msg)
    if len(key) > CLAIM_MAX or len(msg) > CLAIM_MAX:
        raise ValueError("key and msg are 32 to 64 bytes")
    out = bytes([len(key), len(msg)]) + key + msg
    if claim_length(out) != len(out):
        raise ValueError("not a claim")
    return out


def resolve_claim(data: bytes, sig_hash_40: bytes) -> bytes:
    """The claim as a verifier and HASCLAIM see it: a zero msg of 32 or 40 bytes becomes the signature hash."""
    data = bytes(data)
    end = claim_length(data)
    start = 2 + data[0]
    m = data[1]
    if m in (32, 40) and data[start:end] == bytes(m):
        return data[:start] + bytes(sig_hash_40)[:m]
    return data[:end]


def split_claim(data: bytes) -> tuple[bytes, bytes, bytes]:
    """(key, msg, proof) of a proof frame's data, msg as encoded (not resolved)."""
    data = bytes(data)
    end = claim_length(data)
    start = 2 + data[0]
    return data[2:start], data[start:end], data[end:]


@dataclass
class Frame(fp.Frame):
    def rlp(self, elide: bool = False):
        data = bytes(self.data)
        if elide and self.mode == MODE_PROOF:
            end = claim_length(data)
            body = [data[:end], _int(len(data) - end)]
        else:
            body = data
        return [_int(self.mode), _int(self.flags), _bytes(self.target),
                [_int(self.execution_gas), _int(self.state_gas)], _int(self.value), body]

    def data_tokens(self) -> int:
        d = bytes(self.data)
        if self.mode == MODE_PROOF:  # only the proof's length is signed: priced as if all non-zero
            end = claim_length(d)
            return tokens_in(d[:end]) + floor_tokens_in(d[end:])
        return tokens_in(d)


class FrameTx(fp.FrameTx):
    # ---------------------------------------------------------------- hashes

    def sig_hash_40(self) -> bytes:
        """compute_sig_hash_40: SHAKE256, 320 bits, over the elided payload."""
        return shake256(bytes([TX_TYPE]) + rlp.encode(self.rlp_payload(elide=True)), SIG_HASH_WIDE)

    def sig_hash(self) -> bytes:
        """compute_sig_hash: the first 32 bytes of the 40-byte hash."""
        return self.sig_hash_40()[:32]

    def proof_digests(self) -> list[bytes]:
        out = []
        for f in self.frames:
            if f.mode == MODE_PROOF:
                d = bytes(f.data)
                out.append(keccak(d[claim_length(d):]))
        return out

    def witness_hash(self) -> bytes:
        return keccak(b"".join(self.proof_digests()))

    def tx_hash(self, mode: str = "witness") -> bytes:
        """The identifying hash used by JSON-RPC: the witness form of EIPs master, the 32-byte signature hash
        (mode="sighash") if PR 12974 is merged, or keccak256 of the raw bytes (mode="raw"), which the reth image for
        hegota-devnet-1 of 18 Dec 2026 returns. A caller should trust the hash eth_sendRawTransaction returns."""
        if mode == "sighash":
            return self.sig_hash()
        if mode == "raw":
            return keccak(self.raw())
        if mode != "witness":
            raise ValueError("mode is 'witness', 'sighash' or 'raw'")
        return keccak(bytes([TX_TYPE]) + rlp.encode([self.sig_hash(), self.witness_hash()]))

    def resolved_claims(self) -> list[bytes]:
        h = self.sig_hash_40()
        return [resolve_claim(f.data, h) for f in self.frames if f.mode == MODE_PROOF]

    def has_claim(self, verifier: str, slice_: bytes) -> bool:
        """HASCLAIM(verifier, offset, length) on `slice_` (length must be 66 to 130)."""
        slice_ = bytes(slice_)
        if not HASCLAIM_MIN <= len(slice_) <= HASCLAIM_MAX:
            return False
        try:
            if claim_length(slice_) != len(slice_):
                return False
        except ValueError:
            return False
        h = self.sig_hash_40()
        want = resolve_claim(slice_, h)
        target = _bytes(verifier).rjust(32, b"\x00")
        for f in self.frames:
            if f.mode != MODE_PROOF:
                continue
            frame_target = _bytes(f.target if f.target else self.sender).rjust(32, b"\x00")
            if frame_target == target and resolve_claim(f.data, h) == want:
                return True
        return False

    @classmethod
    def from_raw(cls, raw: bytes) -> "FrameTx":
        raw = _bytes(raw)
        if not raw or raw[0] != TX_TYPE:
            raise ValueError("not a type 0x06 transaction")
        items = rlp.decode(raw[1:])
        if len(items) != 7:
            raise ValueError("a frame transaction has 7 fields")
        chain_id, nonce_keys, nonce, sender, frames, fees, blobs = items
        if nonce_keys != []:
            raise ValueError("nonce_keys must be empty")
        out = []
        for f in frames:
            mode, flags, target, limits, value, data = f
            if not isinstance(data, bytes) or len(limits) != 2:
                raise ValueError("malformed frame")
            out.append(Frame(_uint(mode), _uint(flags), to_checksum_address(target) if target else None,
                             _uint(limits[0]), _uint(limits[1]), _uint(value), data))
        tx = cls(_uint(chain_id), to_checksum_address(sender), out, _uint(nonce), _uint(fees[0]), _uint(fees[1]),
                 list(blobs))
        if tx.raw() != raw:
            raise ValueError("not a canonical encoding")
        return tx

    # ---------------------------------------------------------------- gas

    def intrinsic_gas(self) -> int:
        data_cost = sum(STANDARD_TOKEN_COST * f.data_tokens() for f in self.frames)
        value_cost = sum(TX_VALUE_COST for f in self.frames
                         if f.value > 0 and f.target and not _same_address(f.target, self.sender))
        return FRAME_TX_INTRINSIC_COST + len(self.frames) * FRAME_TX_PER_FRAME_COST + data_cost + value_cost

    def floor_gas(self) -> int:
        content_bytes = sum(len(rlp.encode(f.rlp())) for f in self.frames)
        return FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * content_bytes

    # ---------------------------------------------------------------- static validity

    def check(self) -> "FrameTx":
        """The static constraints of the spec (raises ValueError). Mempool policy is separate: fits_public_mempool."""
        def need(ok, why):
            if not ok:
                raise ValueError(why)

        need(0 <= self.chain_id < 2**256, "chain id")
        need(0 <= self.nonce < 2**64 - 1, "nonce")
        need(0 <= self.max_fee < 2**256 and 0 <= self.max_priority_fee_per_gas < 2**256, "fees")
        need(0 < len(self.frames) <= MAX_FRAMES, "1 to 64 frames")
        need(len(_bytes(self.sender)) == 20, "sender must be 20 bytes")
        for h in self.blob_versioned_hashes:
            need(len(h) == 32 and h[0] == 0x01, "blob versioned hash")
        total = 0
        expiry = 0
        for i, f in enumerate(self.frames):
            prev = self.frames[i - 1] if i > 0 else None
            need(f.mode in (MODE_DEFAULT, MODE_VERIFY, MODE_SENDER, MODE_PROOF), f"frame {i}: mode")
            need(not f.target or len(_bytes(f.target)) == 20, f"frame {i}: target")
            need(0 <= f.value < 2**256 and (f.mode == MODE_SENDER or f.value == 0), f"frame {i}: value only in SENDER")
            need(f.execution_gas >= 0 and f.state_gas >= 0, f"frame {i}: limits")
            total += f.execution_gas + f.state_gas
            need(total < 2**64, "total frame gas")
            data = bytes(f.data)
            if f.mode == MODE_PROOF:
                # a proof frame of the devnet-0 class would hash and price the old way
                need(isinstance(f, Frame), f"frame {i}: a proof frame of this profile (frametx_claim.Frame)")
                need(prev is None or prev.mode == MODE_PROOF, f"frame {i}: proof frames lead the list")
                need(f.flags == 0 and f.state_gas == 0, f"frame {i}: proof frame flags and state gas are zero")
                try:
                    claim_length(data)
                except ValueError as e:
                    raise ValueError(f"frame {i}: {e}") from None
            else:
                need(f.flags & ~(SCOPE_MASK | FLAG_ATOMIC_BATCH) == 0, f"frame {i}: reserved flags")
            if f.flags & SCOPE_EXECUTION:
                need(not f.target or _same_address(f.target, self.sender), f"frame {i}: execution approval targets the sender")
            if f.flags & FLAG_ATOMIC_BATCH:
                need(f.mode != MODE_VERIFY, f"frame {i}: no VERIFY in a batch")
                need(i + 1 < len(self.frames) and self.frames[i + 1].mode != MODE_VERIFY, f"frame {i}: batch needs a next frame")
            if f.flags & FLAG_ATOMIC_BATCH or (prev is not None and prev.flags & FLAG_ATOMIC_BATCH):
                need(f.flags & SCOPE_MASK == 0, f"frame {i}: no approval inside a batch")
            if f.mode == MODE_VERIFY and _same_address(f.target, EXPIRY_VERIFIER):
                expiry += 1
                need(f.flags == 0 and f.value == 0 and f.state_gas == 0 and len(data) == EXPIRY_DATA_LENGTH,
                     f"frame {i}: expiry frame")
        need(expiry <= 1, "at most one expiry frame")
        execution = sum(f.execution_gas for f in self.frames)
        need(max(self.intrinsic_gas() + execution, self.floor_gas()) <= TX_MAX_GAS_LIMIT, "over the EIP-7825 gas cap")
        return self


def expiry_frame(deadline: int) -> Frame:
    """VERIFY frame that makes the transaction invalid once block.timestamp passes `deadline` (unix seconds)."""
    return Frame(MODE_VERIFY, 0, EXPIRY_VERIFIER, EXPIRY_FRAME_GAS, 0, 0, deadline.to_bytes(8, "big"))


def proof_frame(verifier: str, key: bytes, proof: bytes, execution_gas: int, msg: bytes = bytes(32)) -> Frame:
    """A PROOF frame claiming (verifier, key, msg); a zero msg of 32 or 40 bytes is the signature hash of that length."""
    return Frame(MODE_PROOF, 0, verifier, execution_gas, 0, 0, encode_claim(key, msg) + bytes(proof))


def with_proof(tx: FrameTx, index: int, proof: bytes) -> FrameTx:
    """A copy of tx whose PROOF frame `index` carries `proof` (the signature hash only depends on its length)."""
    f = tx.frames[index]
    if f.mode != MODE_PROOF:
        raise ValueError("not a proof frame")
    end = claim_length(f.data)
    if len(bytes(f.data)) - end != len(proof):
        raise ValueError("another proof length")
    frames = list(tx.frames)
    frames[index] = Frame(f.mode, f.flags, f.target, f.execution_gas, f.state_gas, f.value, bytes(f.data)[:end] + bytes(proof))
    return FrameTx(tx.chain_id, tx.sender, frames, tx.nonce, tx.max_fee, tx.max_priority_fee_per_gas, list(tx.blob_versioned_hashes))
