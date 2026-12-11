"""
EIP-8141 frame transactions with PROOF frames, as specified at EIPs commit 4ac9c0fd: the profile of hegota-devnet-0
(no EIP-8250, so `nonce_keys` must be empty and `nonce` is the account nonce; signature hash over RLP with keccak).

    raw      = 0x06 || rlp([chain_id, nonce_keys=[], nonce, sender, frames, fees, blob_versioned_hashes])
    frame    = [mode, flags, target, [execution, state], value, data]               (empty target = tx.sender)
    fees     = [max_fee, max_priority_fee_per_gas]                                  (max_fee is a total in wei)
    PROOF    = data key (32) || msg (32) || proof; a zero msg stands for the signature hash
    sig_hash = keccak(0x06 || rlp(payload where each PROOF frame's data is [data[0:64], len(proof)]))
    tx hash  = keccak(0x06 || rlp([sig_hash, keccak(keccak(proof_1) || keccak(proof_2) || ...)]))

QRAC accounts on this profile (contracts/hegota/): the LMS signature travels in a PROOF frame checked by
QRACLMSClaimVerifier in pure context (claim key = keccak(publicKey || u32 q), signed message =
keccak("QRAC.FrameClaim.v1") || sig_hash), and the account's VERIFY frame calls validate(uint32 q), which asks HASCLAIM
for that claim over TXPARAM(0x08) and approves execution and payment.

The Daisugi profile (signatures inside the transaction, EIP-8250) is tools/qrac/frametx_sig.py and does not change.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

import rlp
from eth_utils import keccak, to_checksum_address

from . import lms

TX_TYPE = 0x06

MODE_DEFAULT, MODE_VERIFY, MODE_SENDER, MODE_PROOF = 0, 1, 2, 3
SCOPE_NONE, SCOPE_PAYMENT, SCOPE_EXECUTION, SCOPE_EXECUTION_AND_PAYMENT = 0, 1, 2, 3
SCOPE_MASK = 0x3
FLAG_ATOMIC_BATCH = 0x4
MAX_FRAMES = 64

# Gas constants (EIP-8141 at 4ac9c0fd and the EIPs it cites)
FRAME_TX_INTRINSIC_COST = 12_000
FRAME_TX_PER_FRAME_COST = 475
STANDARD_TOKEN_COST = 4
FLOOR_GAS_PER_BYTE = 64  # TOTAL_COST_FLOOR_PER_TOKEN (16) * 4: every encoded byte of every frame
TX_VALUE_COST = 6_000
TX_MAX_GAS_LIMIT = 2**24
MAX_VERIFY_GAS = 100_000  # public mempool: execution limits of the validation prefix, proof frames included
MAX_VERIFY_STATE_GAS = 500_000
# Charged at frame entry; a proof frame always charges a contract verifier as cold. 3,000 with EIP-8038 (the spec
# prices a contract-verifier proof frame at 3,475 = 475 + 3,000); 2,600 before it. The larger one is used.
COLD_ACCOUNT_ACCESS = 3_000
NEW_ACCOUNT_STATE_GAS = 120 * 1_530  # STATE_BYTES_PER_NEW_ACCOUNT * CPSB: value sent to an address that does not exist

# Protocol verifiers (claim-only addresses, provisional devnet assignments)
SECP256K1_VERIFIER = "0x00000000000000000000000000000000000081a1"
P256_VERIFIER = "0x00000000000000000000000000000000000081a2"
LEANSPHINCS_VERIFIER = "0x00000000000000000000000000000000000081a3"
LEANSPHINCS_SIGNATURE_LENGTH = 7_740
LEANSPHINCS_GAS = 13_200

# Deployed like any contract; invalidates the transaction once block.timestamp passes the 8-byte deadline.
EXPIRY_VERIFIER = "0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf"
EXPIRY_DATA_LENGTH = 8
EXPIRY_FRAME_GAS = 10_000  # a cold account access plus 51 gas of code, with room for repricing (unused gas is refunded)

# Default code of an account without code: a SENDER frame to itself with this selector and a 20-byte address gives
# the account an ECDSA-disabled delegation (EIP-7851) to that address. keccak256("setDelegate(address)")[:4].
SET_DELEGATE_SELECTOR = bytes.fromhex("ca5eb5e1")
SET_DELEGATE_DATA_LENGTH = 24

# Opcode numbers at 4ac9c0fd (confirmed only with the client): used by the opcode helper contracts/hegota/QRACFrameOps.yul
OP_APPROVE, OP_TXPARAM, OP_HASCLAIM = 0xAA, 0xB0, 0xB4
TXPARAM_NONCE, TXPARAM_SIG_HASH = 0x01, 0x08


def _int(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative integer")
    return b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")


def _uint(b: bytes) -> int:
    if len(b) > 1 and b[0] == 0:
        raise ValueError("integer with a leading zero byte")
    return int.from_bytes(b, "big")


def _bytes(h: str | bytes | None) -> bytes:
    if h is None:
        return b""
    if isinstance(h, (bytes, bytearray)):
        return bytes(h)
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def _same_address(a: str | bytes | None, b: str | bytes | None) -> bool:
    return a is not None and b is not None and _bytes(a) == _bytes(b)


def tokens_in(data: bytes) -> int:
    zeros = data.count(0)
    return zeros + (len(data) - zeros) * 4


def floor_tokens_in(data: bytes) -> int:
    return len(data) * 4


@dataclass
class Frame:
    mode: int
    flags: int = 0
    target: str | None = None  # None = tx.sender
    execution_gas: int = 0
    state_gas: int = 0
    value: int = 0
    data: bytes = b""

    def rlp(self, elide: bool = False):
        data = bytes(self.data)
        body = [data[:64], _int(len(data) - 64)] if elide and self.mode == MODE_PROOF else data
        return [_int(self.mode), _int(self.flags), _bytes(self.target),
                [_int(self.execution_gas), _int(self.state_gas)], _int(self.value), body]

    def data_tokens(self) -> int:
        d = bytes(self.data)
        if self.mode == MODE_PROOF:  # only the proof's length is signed, so the proof is priced as if all non-zero
            return tokens_in(d[:64]) + floor_tokens_in(d[64:])
        return tokens_in(d)


@dataclass
class FrameTx:
    chain_id: int
    sender: str
    frames: list[Frame]
    nonce: int = 0  # the account nonce (TXPARAM 0x01)
    max_fee: int = 0  # total budget in wei for execution, state and blob gas
    max_priority_fee_per_gas: int = 0
    blob_versioned_hashes: list[bytes] = field(default_factory=list)

    # ---------------------------------------------------------------- encoding and hashes

    def rlp_payload(self, elide: bool = False):
        return [_int(self.chain_id), [], _int(self.nonce), _bytes(self.sender), [f.rlp(elide) for f in self.frames],
                [_int(self.max_fee), _int(self.max_priority_fee_per_gas)], [bytes(h) for h in self.blob_versioned_hashes]]

    def raw(self) -> bytes:
        return bytes([TX_TYPE]) + rlp.encode(self.rlp_payload())

    def sig_hash(self) -> bytes:
        """compute_sig_hash: what every signer signs (TXPARAM 0x08). Proofs are elided, their lengths are not."""
        return keccak(bytes([TX_TYPE]) + rlp.encode(self.rlp_payload(elide=True)))

    def witness_hash(self) -> bytes:
        return keccak(b"".join(keccak(bytes(f.data)[64:]) for f in self.frames if f.mode == MODE_PROOF))

    def tx_hash(self) -> bytes:
        """compute_tx_hash: the identifying hash used by JSON-RPC (submission, lookup, receipts)."""
        return keccak(bytes([TX_TYPE]) + rlp.encode([self.sig_hash(), self.witness_hash()]))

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
            raise ValueError("nonce_keys must be empty on this profile")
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
        """frame_tx_intrinsic_gas: execution-dimension cost fixed by the transaction fields."""
        data_cost = sum(STANDARD_TOKEN_COST * f.data_tokens() for f in self.frames)
        value_cost = sum(TX_VALUE_COST for f in self.frames
                         if f.value > 0 and f.target and not _same_address(f.target, self.sender))
        return FRAME_TX_INTRINSIC_COST + len(self.frames) * FRAME_TX_PER_FRAME_COST + data_cost + value_cost

    def floor_gas(self) -> int:
        """calldata_floor_gas: every encoded byte of every frame at FLOOR_GAS_PER_BYTE."""
        content_bytes = sum(len(rlp.encode(f.rlp())) for f in self.frames)
        return FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * content_bytes

    def max_gas(self) -> int:
        execution = sum(f.execution_gas for f in self.frames)
        state = sum(f.state_gas for f in self.frames)
        return max(self.intrinsic_gas() + execution + state, self.floor_gas() + state)

    def required_max_fee(self, base_fee: int, blob_base_fee: int = 0) -> int:
        """The smallest max_fee the transaction is valid with at these base fees (no tip)."""
        return self.max_gas() * base_fee + len(self.blob_versioned_hashes) * 131_072 * blob_base_fee

    def validation_prefix(self) -> list[Frame]:
        """The frames up to and including the first VERIFY frame that can set the payer (assuming it approves)."""
        for i, f in enumerate(self.frames):
            if f.mode == MODE_VERIFY and f.flags & SCOPE_PAYMENT:
                return self.frames[:i + 1]
        return list(self.frames)

    def fits_public_mempool(self) -> bool:
        prefix = self.validation_prefix()
        return (sum(f.execution_gas for f in prefix) <= MAX_VERIFY_GAS
                and sum(f.state_gas for f in prefix) <= MAX_VERIFY_STATE_GAS)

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
                need(prev is None or prev.mode == MODE_PROOF, f"frame {i}: proof frames lead the list")
                need(f.flags == 0 and f.state_gas == 0, f"frame {i}: proof frame flags and state gas are zero")
                need(len(data) >= 64 and data[:32] != bytes(32), f"frame {i}: proof data is key || msg || proof")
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
    """A PROOF frame claiming (verifier, key, msg); the default msg (zero) is the transaction's signature hash."""
    if len(key) != 32 or len(msg) != 32 or key == bytes(32):
        raise ValueError("key and msg are 32 bytes, key not zero")
    return Frame(MODE_PROOF, 0, verifier, execution_gas, 0, 0, key + msg + bytes(proof))


def with_proof(tx: FrameTx, index: int, proof: bytes) -> FrameTx:
    """A copy of `tx` whose PROOF frame `index` carries `proof`. The signature hash only depends on its length."""
    f = tx.frames[index]
    if f.mode != MODE_PROOF or len(f.data) - 64 != len(proof):
        raise ValueError("not a proof frame, or another proof length")
    frames = list(tx.frames)
    frames[index] = replace(f, data=bytes(f.data)[:64] + bytes(proof))
    return replace(tx, frames=frames)


def set_delegate_data(delegate: str) -> bytes:
    """Data of the SENDER frame (target = the sender) that moves an account without code to `delegate`, ECDSA off."""
    addr = _bytes(delegate)
    if len(addr) != 20 or addr == bytes(20):
        raise ValueError("delegate must be a non-zero address")
    return SET_DELEGATE_SELECTOR + addr


# --- QRAC accounts (contracts/hegota/) -------------------------------------------------------------------------------

CLAIM_DOMAIN = keccak(text="QRAC.FrameClaim.v1")
VALIDATE_SELECTOR = keccak(text="validate(uint32)")[:4]
LMS_H10_W4 = bytes.fromhex("0000000600000003")
PUBLIC_KEY_LENGTH = 56
SIGNATURE_LENGTH = lms.lms_signature_length(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4)  # 2,508
PROOF_LENGTH = PUBLIC_KEY_LENGTH + SIGNATURE_LENGTH  # publicKey || signature
LEAVES_PER_NONCE = 4

# Execution gas of one claim by QRACLMSClaimVerifier, measured on the local EVM (tools/tests/test_hegota_proof.py
# checks the model): a base plus each hash-chain step of the LM-OTS candidate key. The PROOF frame is charged its
# full limit, so the wallet computes the steps before signing (C is deterministic) and sets the limit from them.
CLAIM_BASE_GAS = 46_300
CLAIM_GAS_PER_STEP = 291
CLAIM_GAS_MARGIN = 5_000  # a client's gas schedule may differ slightly from the local EVM
# The model comes from a Cancun EVM; until the first receipts show the devnet's real cost, send with a fixed limit
# above the worst case (claim_gas(MAX_CLAIM_STEPS) is about 347,000). An over-limit only costs test ETH.
FIRST_SEND_CLAIM_GAS = 450_000
MAX_CLAIM_STEPS = 67 * 15  # every digit 0: p = 67 chains of 2^w - 1 = 15 steps
VERIFY_GAS = 60_000  # validate(q) measured about 19,000 to 26,000; room for repricing, and a leanSPHINCS claim (13,200)
# plus this VERIFY frame still fits MAX_VERIFY_GAS (unused gas is refunded)
SEND_GAS = 50_000  # a SENDER frame with a plain value transfer
ROTATE_STATE_GAS = 100_000  # rotateLms writes a new lmsKeyUsed slot


def claim_message(sig_hash: bytes) -> bytes:
    """The exact bytes the LMS key signs: abi.encode(keccak256("QRAC.FrameClaim.v1"), sigHash)."""
    if len(sig_hash) != 32:
        raise ValueError("sig hash must be 32 bytes")
    return CLAIM_DOMAIN + sig_hash


def claim_key(public_key: bytes, q: int) -> bytes:
    """The PROOF frame key for one-time key q: keccak256(publicKey || u32 q) (QRACProofAccountCore.claimKey)."""
    return keccak(bytes(public_key) + q.to_bytes(4, "big"))


def validate_data(q: int) -> bytes:
    """VERIFY frame data: validate(uint32 q). Signed: q cannot be changed after signing."""
    if not 0 <= q < 2**32:
        raise ValueError("q out of range")
    return VALIDATE_SELECTOR + q.to_bytes(32, "big")


def key_window(relative_nonce: int) -> range:
    """The one-time keys the account accepts for a relative nonce (nonce - epochNonceBase) of the current key tree."""
    return range(relative_nonce * LEAVES_PER_NONCE, (relative_nonce + 1) * LEAVES_PER_NONCE)


def claim_steps(key: lms.LmsPrivateKey, q: int, message: bytes) -> int:
    """Hash-chain steps the verifier runs for the signature of `message` by one-time key q (sum of 15 - digit)."""
    Q = lms.H(key.I, lms.u32(q), lms.u16(lms.D_MESG), key.message_randomizer(q), message)
    top = (1 << key.ots.w) - 1
    return sum(top - a for a in lms.digits(Q, key.ots))


def signature_steps(signature: bytes, I: bytes, message: bytes) -> int:
    """The same count from a signature (q and C are in it)."""
    q = int.from_bytes(signature[0:4], "big")
    ots = lms.LMOTS_TYPES[int.from_bytes(signature[4:8], "big")]
    Q = lms.H(I, lms.u32(q), lms.u16(lms.D_MESG), signature[8:40], message)
    return sum((1 << ots.w) - 1 - a for a in lms.digits(Q, ots))


def claim_gas(steps: int, margin: int = CLAIM_GAS_MARGIN) -> int:
    """PROOF frame execution limit for a claim with `steps` chain steps (the verifier's cold access included)."""
    return COLD_ACCOUNT_ACCESS + CLAIM_BASE_GAS + CLAIM_GAS_PER_STEP * steps + margin


def qrac_proof_tx(chain_id: int, account: str, nonce: int, q: int, public_key: bytes, verifier: str,
                  actions: list[Frame], claim_gas_limit: int, max_fee: int, max_priority_fee_per_gas: int,
                  deadline: int | None = None, verify_gas: int = VERIFY_GAS) -> FrameTx:
    """An unsigned QRAC transaction: PROOF (LMS claim, zero placeholder signature), [expiry], VERIFY validate(q), actions.

    Sign claim_message(tx.sig_hash()) with one-time key q and put publicKey || signature in with `with_proof(tx, 0, ...)`.
    """
    if len(public_key) != PUBLIC_KEY_LENGTH or public_key[:8] != LMS_H10_W4:
        raise ValueError("an LMS H10/W4 public key (56 bytes)")
    frames = [proof_frame(verifier, claim_key(public_key, q), bytes(public_key) + bytes(SIGNATURE_LENGTH), claim_gas_limit)]
    if deadline is not None:
        frames.append(expiry_frame(deadline))
    frames.append(Frame(MODE_VERIFY, SCOPE_EXECUTION_AND_PAYMENT, None, verify_gas, 0, 0, validate_data(q)))
    frames += actions
    return FrameTx(chain_id=chain_id, sender=account, frames=frames, nonce=nonce, max_fee=max_fee,
                   max_priority_fee_per_gas=max_priority_fee_per_gas)


def fit_claim_gas(build, key: lms.LmsPrivateKey, q: int, start: int | None = None, max_rounds: int = 128):
    """Choose the PROOF frame's limit. `build(limit)` returns the unsigned transaction with that limit (the limit and
    the fee derived from it are signed, so each try has another hash and another step count). Starts near the average
    and only goes up, so it ends: at claim_gas(MAX_CLAIM_STEPS) every message fits. Returns (tx, steps)."""
    limit = start if start is not None else claim_gas(505)
    for _ in range(max_rounds):
        tx = build(limit)
        steps = claim_steps(key, q, claim_message(tx.sig_hash()))
        need = claim_gas(steps)
        if need <= limit:
            return tx, steps
        limit = min(max(need, limit + 2_000), claim_gas(MAX_CLAIM_STEPS))
    raise RuntimeError("no claim gas limit found")


def sign_claim(tx: FrameTx, key: lms.LmsPrivateKey, q: int, proof_index: int = 0) -> FrameTx:
    """Sign with one-time key q and put the signature in. The CALLER must have reserved q in its journal first."""
    f = tx.frames[proof_index]
    public_key = key.public_key()
    if f.mode != MODE_PROOF or bytes(f.data)[:32] != claim_key(public_key, q):
        raise ValueError("this proof frame does not claim one-time key q of this key")
    signature = key.sign(q, claim_message(tx.sig_hash()))
    return with_proof(tx, proof_index, public_key + signature)
