"""
EIP-8141 frame transactions for the `frame-sig-8250` profile: the signature travels inside the transaction and the
account checks it in its VERIFY frame, with EIP-8250 keyed nonces. This is the format of the Daisugi devnet, whose
reference client is Nethermind `feature/eip8288-lean` at commit af50ed19 (FrameTxDecoder, TxFrameDecoder,
TxFrameSignatureDecoder, FrameTxSigHash).

    raw tx   = 0x06 || rlp([chain_id, nonce_keys?, nonce, sender, frames, signatures, fees, blob_versioned_hashes])
    frame    = [mode, flags, target, [execution, state], value, data]          (empty target = tx.sender)
    sig      = [scheme, signer, msg, signature]                                (empty signer = tx.sender)
    fees     = [max_fee, max_priority_fee_per_gas]                             (max_fee is a total in wei)
    sig_hash = keccak256(raw tx where the `signature` of every empty-`msg` entry is replaced by its length)
    tx hash  = keccak256(raw tx)

`nonce_keys` is optional. Left out, `nonce` is the account nonce. Present, `nonce` is the EIP-8250 `nonce_seq` shared by
every key; `nonce_seq = 2**64 - 1` is the single-use form (each key must be unused, and is burned for good).

The November devnet (chain 1337) used another layout; its codec stays in `legacy/erc8421-devnet-2026-11/tools/`.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

import rlp
from eth_utils import keccak, to_checksum_address

TX_TYPE = 0x06

MODE_DEFAULT, MODE_VERIFY, MODE_SENDER, MODE_ASSERT, MODE_DEP_VERIFY = 0, 1, 2, 3, 4
SCOPE_NONE, SCOPE_PAYMENT, SCOPE_EXECUTION, SCOPE_EXECUTION_AND_PAYMENT = 0, 1, 2, 3
FLAG_ATOMIC_BATCH = 0x4
SCHEME_ARBITRARY, SCHEME_SECP256K1, SCHEME_P256 = 0, 1, 2

MAX_NONCE_SEQ = 2**64 - 1
MAX_NONCE_KEYS = 16

# Genesis predeploy: reverts when block.timestamp > the 8-byte big-endian deadline in its data. Must be the first
# frame (after any dependency frames), mode VERIFY, flags 0, value 0.
EXPIRY_VERIFIER = "0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf"
EXPIRY_FRAME_GAS = 5_000  # the code needs a cold account access plus 51 gas


def _int(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative integer")
    return b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")


def _bytes(h: str | bytes | None) -> bytes:
    if h is None:
        return b""
    if isinstance(h, (bytes, bytearray)):
        return bytes(h)
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


@dataclass
class Frame:
    mode: int
    flags: int = 0
    target: str | None = None  # None = tx.sender
    execution_gas: int = 0
    state_gas: int = 0
    value: int = 0
    data: bytes = b""

    def rlp(self):
        return [_int(self.mode), _int(self.flags), _bytes(self.target),
                [_int(self.execution_gas), _int(self.state_gas)], _int(self.value), bytes(self.data)]


@dataclass
class Signature:
    scheme: int
    signer: bytes = b""  # empty = tx.sender; must stay empty for SCHEME_ARBITRARY
    msg: bytes = b""  # empty = the transaction's signature hash
    signature: bytes = b""

    def rlp(self, elide: bool = False):
        body = _int(len(self.signature)) if elide and self.msg == b"" else bytes(self.signature)
        return [_int(self.scheme), bytes(self.signer), bytes(self.msg), body]


@dataclass
class FrameTx:
    chain_id: int
    sender: str
    frames: list[Frame]
    signatures: list[Signature] = field(default_factory=list)
    nonce_keys: list[int] | None = None  # None = account nonce
    nonce: int = 0  # account nonce, or the EIP-8250 nonce_seq when nonce_keys is set
    max_fee: int = 0  # total budget in wei
    max_priority_fee_per_gas: int = 0
    blob_versioned_hashes: list[bytes] = field(default_factory=list)

    def rlp_payload(self, elide: bool = False):
        items = [_int(self.chain_id)]
        if self.nonce_keys is not None:
            items.append([_int(k) for k in self.nonce_keys])
        items += [
            _int(self.nonce),
            _bytes(self.sender),
            [f.rlp() for f in self.frames],
            [s.rlp(elide) for s in self.signatures],
            [_int(self.max_fee), _int(self.max_priority_fee_per_gas)],
            list(self.blob_versioned_hashes),
        ]
        return items

    def raw(self) -> bytes:
        return bytes([TX_TYPE]) + rlp.encode(self.rlp_payload())

    def sig_hash(self) -> bytes:
        return keccak(bytes([TX_TYPE]) + rlp.encode(self.rlp_payload(elide=True)))

    def tx_hash(self) -> bytes:
        return keccak(self.raw())

    def total_gas(self) -> int:
        return sum(f.execution_gas + f.state_gas for f in self.frames)

    def rpc_json(self) -> dict:
        """The JSON a Nethermind node takes in eth_call / eth_estimateGas (FrameTransactionForRpc)."""
        q = hex
        out = {
            "type": "0x6", "chainId": q(self.chain_id), "from": to_checksum_address(self.sender), "nonce": q(self.nonce),
            "frames": [{"mode": q(f.mode), "flags": q(f.flags), **({"target": to_checksum_address(f.target)} if f.target else {}),
                        "executionGas": q(f.execution_gas), "stateGas": q(f.state_gas), "value": q(f.value),
                        "data": "0x" + bytes(f.data).hex()} for f in self.frames],
            "signatures": [{"scheme": q(s.scheme), **({"signer": to_checksum_address("0x" + s.signer.hex())} if s.signer else {}),
                            "msg": "0x" + s.msg.hex(), "signature": "0x" + s.signature.hex()} for s in self.signatures],
            "maxFee": q(self.max_fee), "maxPriorityFeePerGas": q(self.max_priority_fee_per_gas),
            "blobVersionedHashes": ["0x" + h.hex() for h in self.blob_versioned_hashes],
        }
        if self.nonce_keys is not None:
            out["nonceKeys"] = [q(k) for k in self.nonce_keys]
        return out

    @classmethod
    def from_rpc(cls, j: dict) -> "FrameTx":
        """Rebuild a transaction from the JSON a Nethermind node returns for it (eth_getTransactionByHash)."""
        q = lambda v: int(v, 16) if isinstance(v, str) else int(v or 0)  # noqa: E731
        keys = j.get("nonceKeys")
        return cls(
            chain_id=q(j["chainId"]),
            sender=j["from"],
            nonce_keys=None if keys is None else [q(k) for k in keys],
            nonce=q(j["nonce"]),
            frames=[Frame(q(f["mode"]), q(f["flags"]), f.get("target"), q(f["executionGas"]), q(f.get("stateGas")),
                          q(f.get("value")), _bytes(f.get("data"))) for f in j["frames"]],
            signatures=[Signature(q(s["scheme"]), _bytes(s.get("signer")), _bytes(s.get("msg")), _bytes(s.get("signature")))
                        for s in j.get("signatures") or []],
            max_fee=q(j["maxFee"]),
            max_priority_fee_per_gas=q(j["maxPriorityFeePerGas"]),
            blob_versioned_hashes=[_bytes(h) for h in j.get("blobVersionedHashes") or []],
        )


def expiry_frame(deadline: int) -> Frame:
    """The leading frame that makes a transaction invalid once block.timestamp passes `deadline` (unix seconds)."""
    return Frame(MODE_VERIFY, SCOPE_NONE, EXPIRY_VERIFIER, EXPIRY_FRAME_GAS, 0, 0, deadline.to_bytes(8, "big"))


def frame_nonce_key(epoch: int, leaf: int) -> int:
    """The EIP-8250 nonce key bound to one-time key `leaf` of `epoch` (QRACFrameAccount.frameNonceKey)."""
    return ((epoch << 32) | leaf) + 1


def nonce_keys_hash(keys: list[int]) -> bytes:
    """TXPARAM(0x0F): keccak256(bytes32(len(keys)) || bytes32(k) for each key)."""
    return keccak(b"".join(n.to_bytes(32, "big") for n in [len(keys), *keys]))


# --- QRAC accounts (QRACFrameAccount: same contract and domain as on the November devnet) ----------------------

FRAME_DOMAIN = keccak(text="QRAC.FrameTx.v1")
VALIDATE_SELECTOR = keccak(text="validateFrameTx()")[:4]
VERIFY_GAS = 320_000  # validateFrameTx() measured ~247k on the November devnet (LMS H10/W4 check ~200k + helpers)
# EIP-8250 charges the approving frame 97,920 state gas for each nonce key used for the first time (a new
# NONCE_MANAGER slot). Without it APPROVE runs out of gas in the mempool simulation (eth_estimateGas skips it).
VERIFY_STATE_GAS = 100_000


def frame_message(sig_hash: bytes) -> bytes:
    """The exact bytes the LMS key signs: abi.encode(keccak256("QRAC.FrameTx.v1"), sigHash)."""
    if len(sig_hash) != 32:
        raise ValueError("sig hash must be 32 bytes")
    return FRAME_DOMAIN + sig_hash


def qrac_tx(chain_id: int, account: str, epoch: int, leaf: int, actions: list[Frame], signature_length: int,
            max_fee: int, max_priority_fee_per_gas: int, deadline: int | None = None,
            verify_gas: int = VERIFY_GAS, verify_state_gas: int = VERIFY_STATE_GAS) -> FrameTx:
    """An unsigned QRAC frame transaction: [expiry], VERIFY (validateFrameTx), then the SENDER `actions`.

    One ARBITRARY signature entry holds a zero placeholder of the final LMS signature length: the sig hash commits to
    that length, so sign `frame_message(tx.sig_hash())` and put the signature in with `with_signature`.
    The EIP-8250 key binds the one-time key: exactly one key, frame_nonce_key(epoch, leaf), at sequence 0.
    """
    frames = [expiry_frame(deadline)] if deadline is not None else []
    frames.append(Frame(MODE_VERIFY, SCOPE_EXECUTION_AND_PAYMENT, account, verify_gas, verify_state_gas, 0,
                        VALIDATE_SELECTOR))
    frames += actions
    return FrameTx(chain_id=chain_id, sender=account, frames=frames,
                   signatures=[Signature(SCHEME_ARBITRARY, signature=bytes(signature_length))],
                   nonce_keys=[frame_nonce_key(epoch, leaf)], nonce=0,
                   max_fee=max_fee, max_priority_fee_per_gas=max_priority_fee_per_gas)


def decode_raw(raw: bytes) -> list:
    """Decoded RLP items of a raw frame transaction (for round-trip checks)."""
    if raw[0] != TX_TYPE:
        raise ValueError("not a type 0x06 transaction")
    return rlp.decode(raw[1:])


def checksum(addr: str) -> str:
    return to_checksum_address(addr)


def with_signature(tx: FrameTx, index: int, signature: bytes) -> FrameTx:
    """A copy of `tx` whose signature entry `index` carries `signature` (the sig hash only depends on its length)."""
    sigs = list(tx.signatures)
    sigs[index] = replace(sigs[index], signature=bytes(signature))
    return replace(tx, signatures=sigs)
