"""
QRAC.me transactions for the V2 contracts (contracts/hegota/v2) on EIP-8141 as of EIPs master d2bd6d42 with the open
PR 12932, the text planned for hegota-devnet-1. Python reference for packages/sdk/src/hegota1.js: builders and signers
only (no network). The hegota-devnet-0 ones (frametx_proof.py) do not change.

Claims (frametx_claim.py): a PROOF frame's data is claim || proof, claim = k || m || key || msg, and a zero msg of 32 or
40 bytes stands for the signature hash of that length (sig_hash_40, SHAKE256; the 32-byte hash is its first part).

- LMS account (QRACProofAccountV2): claim 0x20 || m || keccak256(publicKey || u32 q) || m zero bytes, proof =
  publicKey (56) || LMS signature; m is the account's claim size, fixed at creation: 32 (the key signs
  keccak256("QRAC.FrameClaim.v1") || sig_hash_40[:32]) or 40 (keccak256("QRAC.FrameClaim.v2") || sig_hash_40).
- leanSPHINCS account: claim 0x28 || 0x28 || publicKey (40) || 40 zero bytes, proof = signature (6,772), the
  leanSPHINCS:160-v1 signature of sig_hash_40 (leansphincs160.py).
- Migration of an EOA (QRACDelegateWalletV2, EIP-7851): the EOA's ECDSA signature of the 32-byte signature hash at
  SECP256K1_VERIFIER (claim 0x20 || 0x20 || address || 32 zero bytes, proof v || r || s), the new key's possession
  claim, the default code's approval, set-delegate (atomic) and initialize(newPublicKey, lmsClaimBytes).
"""

from __future__ import annotations

from eth_abi import encode
from eth_utils import keccak, to_checksum_address

from . import frametx_claim as fc
from . import frametx_proof as fp
from . import leansphincs160 as ls160
from . import lms

CLAIM_DOMAINS = {32: keccak(text="QRAC.FrameClaim.v1"), 40: keccak(text="QRAC.FrameClaim.v2")}
DEFAULT_LMS_CLAIM_BYTES = 40  # recommended: the full 40-byte signature hash

LEAN_KEY_LENGTH = ls160.PK_LEN  # 40
LEAN_SIGNATURE_LENGTH = ls160.SIG  # 6,772
LEANSPHINCS_GAS = 23_500  # EIPs PR 12932 (open)
LEANSPHINCS_PROOF_GAS = LEANSPHINCS_GAS + 100  # the verifier plus a warm access, as the spec's secp256k1 example
LEAN_VERIFY_GAS = 40_000  # validate(): two slots, the helper's HASCLAIM and APPROVE (about 15,000 measured with a mock)
LEAN_INITIALIZE_GAS = 120_000
LEAN_INITIALIZE_STATE_GAS = 3 * fp.NEW_SLOT_STATE_GAS  # the packed slot, the key's head, one slot of margin
LEAN_ROTATE_GAS = 60_000
LEAN_ROTATE_STATE_GAS = 0  # leanSPHINCS to leanSPHINCS: both key slots are already set

INITIALIZE_SELECTOR = keccak(text="initialize(bytes,uint8)")[:4]
SWITCH_TO_LEAN_SELECTOR = keccak(text="switchToLeanSphincs(bytes)")[:4]


def check_claim_bytes(m: int) -> int:
    if m not in CLAIM_DOMAINS:
        raise ValueError("an LMS claim size of 32 or 40 bytes")
    return m


def lms_claim_message(sig_hash_40: bytes, m: int) -> bytes:
    """The bytes an LMS one-time key signs for a claim of size m over this signature hash."""
    if len(sig_hash_40) != fc.SIG_HASH_WIDE:
        raise ValueError("the 40-byte signature hash")
    return CLAIM_DOMAINS[check_claim_bytes(m)] + sig_hash_40[:m]


def _check_lms_key(public_key: bytes) -> bytes:
    pk = bytes(public_key)
    if len(pk) != fp.PUBLIC_KEY_LENGTH or pk[:8] != bytes.fromhex("0000000600000003"):
        raise ValueError("an LMS H10/W4 public key (56 bytes)")
    return pk


def _check_lean_key(public_key: bytes) -> bytes:
    pk = bytes(public_key)
    if len(pk) != LEAN_KEY_LENGTH or pk == bytes(LEAN_KEY_LENGTH):
        raise ValueError("a 40-byte leanSPHINCS:160-v1 public key")
    return pk


def lms_proof_frame(verifier: str, public_key: bytes, q: int, m: int, execution_gas: int) -> fc.Frame:
    pk = _check_lms_key(public_key)
    if not verifier or int(execution_gas) <= 0:
        raise ValueError("an LMS proof frame needs the claim verifier's address and a gas limit")
    if not 0 <= q <= fp.POSSESSION_KEY:
        raise ValueError("a one-time key from 0 to 1023")
    return fc.proof_frame(verifier, fp.claim_key(pk, q), pk + bytes(fp.SIGNATURE_LENGTH), execution_gas,
                          bytes(check_claim_bytes(m)))


def lean_proof_frame(public_key: bytes, proof_gas: int = LEANSPHINCS_PROOF_GAS) -> fc.Frame:
    """The protocol claim of a 40-byte key. proof_gas: the verifier's price is PR 12932's (open), not yet a client's."""
    return fc.proof_frame(fc.LEANSPHINCS_VERIFIER, _check_lean_key(public_key), bytes(LEAN_SIGNATURE_LENGTH),
                          proof_gas, bytes(40))


def _tx(chain_id: int, sender: str, nonce: int, frames: list, max_fee: int, max_priority_fee_per_gas: int) -> fc.FrameTx:
    return fc.FrameTx(chain_id=chain_id, sender=to_checksum_address(sender), frames=frames, nonce=nonce,
                      max_fee=max_fee, max_priority_fee_per_gas=max_priority_fee_per_gas)


def _verify_frame(gas: int, data: bytes) -> fc.Frame:
    return fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, gas, 0, 0, data)


def lms_send_tx(chain_id: int, account: str, nonce: int, q: int, public_key: bytes, verifier: str, actions: list,
                claim_gas_limit: int, max_fee: int, max_priority_fee_per_gas: int, claim_bytes: int = DEFAULT_LMS_CLAIM_BYTES,
                deadline: int | None = None, verify_gas: int = fp.VERIFY_GAS) -> fc.FrameTx:
    """Unsigned: PROOF (LMS claim of one-time key q, zero placeholder), [expiry], VERIFY validate(q), the actions."""
    if q >= fp.POSSESSION_KEY:
        raise ValueError("key 1023 is reserved for a new tree's proof of possession: a send uses 0 to 1022")
    frames = [lms_proof_frame(verifier, public_key, q, claim_bytes, claim_gas_limit)]
    if deadline is not None:
        frames.append(fc.expiry_frame(deadline))
    frames.append(_verify_frame(verify_gas, fp.validate_data(q)))
    frames += list(actions)
    return _tx(chain_id, account, nonce, frames, max_fee, max_priority_fee_per_gas)


def _lms_claim_frame(tx: fc.FrameTx, public_key: bytes, q: int):
    """The proof frame of `tx` that claims one-time key q of this key over the signature hash: (frame, m)."""
    want = fp.claim_key(public_key, q)
    for f in tx.frames:
        if f.mode == fc.MODE_PROOF:
            key_, msg, _ = fc.split_claim(bytes(f.data))
            if key_ == want and len(msg) in CLAIM_DOMAINS and msg == bytes(len(msg)):
                return f, len(msg)
    raise ValueError("no proof frame claims this one-time key over the signature hash")


def fit_claim_gas(build, key: lms.LmsPrivateKey, q: int, claim_bytes: int, start: int | None = None, max_rounds: int = 128):
    """As frametx_proof.fit_claim_gas, over this claim size's message. Returns (tx, steps). The built transaction must
    claim key q in this claim size with exactly the limit asked for (so a wrong size or a build that ignores the limit
    cannot leave the proof frame short)."""
    limit = start if start is not None else fp.claim_gas(505)
    pk = key.public_key()
    for _ in range(max_rounds):
        tx = build(limit)
        f, m = _lms_claim_frame(tx, pk, q)
        if m != claim_bytes or f.execution_gas != limit:
            raise ValueError("the built transaction does not claim this key in this size with this limit")
        steps = fp.claim_steps(key, q, lms_claim_message(tx.sig_hash_40(), m))
        if fp.claim_gas(steps) <= limit:
            return tx, steps
        limit = min(max(fp.claim_gas(steps), limit + 2_000), fp.claim_gas(fp.MAX_CLAIM_STEPS))
    raise RuntimeError("no claim gas limit found")


def sign_lms_claim(tx: fc.FrameTx, key: lms.LmsPrivateKey, q: int, proof_index: int = 0) -> fc.FrameTx:
    """Sign with one-time key q in the claim size the frame states. The CALLER must have reserved q in its journal."""
    f = tx.frames[proof_index]
    public_key = key.public_key()
    key_, msg, _ = fc.split_claim(bytes(f.data)) if f.mode == fc.MODE_PROOF else (b"", b"", b"")
    if f.mode != fc.MODE_PROOF or key_ != fp.claim_key(public_key, q) or msg != bytes(len(msg)) or len(msg) not in CLAIM_DOMAINS:
        raise ValueError("this proof frame does not claim one-time key q of this key over the signature hash")
    if len(bytes(f.data)) != fc.claim_length(bytes(f.data)) + fp.PROOF_LENGTH:
        raise ValueError("the proof placeholder is not one public key and one signature")
    message = lms_claim_message(tx.sig_hash_40(), len(msg))
    signature = key.sign(q, message)
    if not lms.lms_verify(public_key, message, signature):
        raise ValueError("self-verification failed")
    return fc.with_proof(tx, proof_index, public_key + signature)


def lean_send_tx(chain_id: int, account: str, nonce: int, public_key: bytes, actions: list, max_fee: int,
                 max_priority_fee_per_gas: int, deadline: int | None = None, verify_gas: int = LEAN_VERIFY_GAS,
                 proof_gas: int = LEANSPHINCS_PROOF_GAS) -> fc.FrameTx:
    """Unsigned send of a leanSPHINCS account: PROOF (protocol claim, zero placeholder), [expiry], VERIFY, actions."""
    frames = [lean_proof_frame(public_key, proof_gas)]
    if deadline is not None:
        frames.append(fc.expiry_frame(deadline))
    frames.append(_verify_frame(verify_gas, fp.validate_data(0)))
    frames += list(actions)
    return _tx(chain_id, account, nonce, frames, max_fee, max_priority_fee_per_gas)


def switch_to_lean_data(new_public_key: bytes) -> bytes:
    return SWITCH_TO_LEAN_SELECTOR + encode(["bytes"], [_check_lean_key(new_public_key)])


def lean_rotation_tx(chain_id: int, account: str, nonce: int, public_key: bytes, new_public_key: bytes, max_fee: int,
                     max_priority_fee_per_gas: int, deadline: int | None = None, verify_gas: int = LEAN_VERIFY_GAS,
                     proof_gas: int = LEANSPHINCS_PROOF_GAS) -> fc.FrameTx:
    """Unsigned rotation of a leanSPHINCS account to a new key: the current key's claim (validate approves on it) and the
    new key's (switchToLeanSphincs checks it), both over the same signature hash, then switchToLeanSphincs(new)."""
    if bytes(public_key) == bytes(new_public_key):
        raise ValueError("the new leanSPHINCS key is the current one")
    frames = [lean_proof_frame(public_key, proof_gas), lean_proof_frame(new_public_key, proof_gas)]
    if deadline is not None:
        frames.append(fc.expiry_frame(deadline))
    frames.append(_verify_frame(verify_gas, fp.validate_data(0)))
    frames.append(fc.Frame(fc.MODE_SENDER, 0, to_checksum_address(account), LEAN_ROTATE_GAS, LEAN_ROTATE_STATE_GAS, 0,
                           switch_to_lean_data(new_public_key)))
    return _tx(chain_id, account, nonce, frames, max_fee, max_priority_fee_per_gas)


def sign_lean_claim(tx: fc.FrameTx, key: ls160.SecretKey, proof_index: int = 0) -> fc.FrameTx:
    """Sign the 40-byte signature hash with a leanSPHINCS:160-v1 key into its proof frame. The caller counts the key's
    signing requests (130,687 per standard key, repeats included)."""
    f = tx.frames[proof_index]
    pk = key.public_key
    if (f.mode != fc.MODE_PROOF or not fp._same_address(f.target, fc.LEANSPHINCS_VERIFIER)
            or bytes(f.data)[:fc.claim_length(bytes(f.data))] != bytes([40, 40]) + pk + bytes(40)):
        raise ValueError("this proof frame does not claim this leanSPHINCS key over the signature hash")
    h40 = tx.sig_hash_40()
    sig = ls160.sign_claim_message(key, h40)
    if not ls160.verify(pk, h40, sig):
        raise ValueError("self-verification failed: an inconsistent key")
    return fc.with_proof(tx, proof_index, sig)


def account_creation_args(verifier: str, frame_ops: str, public_key: bytes, claim_bytes: int = DEFAULT_LMS_CLAIM_BYTES) -> bytes:
    """Constructor arguments of QRACProofAccountV2, appended to its creation code."""
    pk = bytes(public_key)
    (_check_lean_key if len(pk) == LEAN_KEY_LENGTH else _check_lms_key)(pk)
    return encode(["address", "address", "bytes", "uint8"],
                  [to_checksum_address(verifier), to_checksum_address(frame_ops), pk, check_claim_bytes(claim_bytes)])


def initialize_data(public_key: bytes, claim_bytes: int = DEFAULT_LMS_CLAIM_BYTES) -> bytes:
    """Data of a migration's last frame: initialize(bytes newPublicKey, uint8 lmsClaimBytes) of QRACDelegateWalletV2."""
    pk = bytes(public_key)
    (_check_lean_key if len(pk) == LEAN_KEY_LENGTH else _check_lms_key)(pk)
    return INITIALIZE_SELECTOR + encode(["bytes", "uint8"], [pk, check_claim_bytes(claim_bytes)])


def _secp256k1_frame(eoa: str) -> fc.Frame:
    return fc.proof_frame(fc.SECP256K1_VERIFIER, bytes(12) + fp._bytes(eoa), bytes(fp.SECP256K1_PROOF_LENGTH),
                          fp.SECP256K1_PROOF_GAS)


def _migration_tail(wallet: str, init_gas: int, init_state_gas: int, data: bytes) -> list:
    return [
        fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, fp.DEFAULT_VERIFY_GAS, 0, 0, b""),
        fc.Frame(fc.MODE_SENDER, fc.FLAG_ATOMIC_BATCH, None, fp.SET_DELEGATE_GAS, fp.SET_DELEGATE_STATE_GAS, 0,
                 fp.set_delegate_data(wallet)),
        fc.Frame(fc.MODE_SENDER, 0, None, init_gas, init_state_gas, 0, data),
    ]


def lms_migration_tx(chain_id: int, eoa: str, nonce: int, wallet: str, public_key: bytes, verifier: str,
                     claim_gas_limit: int, max_fee: int, max_priority_fee_per_gas: int,
                     claim_bytes: int = DEFAULT_LMS_CLAIM_BYTES) -> fc.FrameTx:
    """Unsigned migration of `eoa` to `wallet` with a new LMS tree; sign proof 0 with sign_secp256k1 and proof 1 with
    sign_lms_claim(tx, key, POSSESSION_KEY, 1)."""
    frames = [_secp256k1_frame(eoa), lms_proof_frame(verifier, public_key, fp.POSSESSION_KEY, claim_bytes, claim_gas_limit)]
    frames += _migration_tail(wallet, fp.INITIALIZE_GAS, fp.INITIALIZE_STATE_GAS, initialize_data(public_key, claim_bytes))
    return _tx(chain_id, eoa, nonce, frames, max_fee, max_priority_fee_per_gas)


def lean_migration_tx(chain_id: int, eoa: str, nonce: int, wallet: str, public_key: bytes, max_fee: int,
                      max_priority_fee_per_gas: int, claim_bytes: int = DEFAULT_LMS_CLAIM_BYTES,
                      proof_gas: int = LEANSPHINCS_PROOF_GAS) -> fc.FrameTx:
    """Unsigned migration of `eoa` to `wallet` with a 40-byte leanSPHINCS key (claim_bytes is kept for a later LMS
    rotation); sign proof 0 with sign_secp256k1 and proof 1 with sign_lean_claim(tx, key, 1)."""
    frames = [_secp256k1_frame(eoa), lean_proof_frame(public_key, proof_gas)]
    frames += _migration_tail(wallet, LEAN_INITIALIZE_GAS, LEAN_INITIALIZE_STATE_GAS, initialize_data(public_key, claim_bytes))
    return _tx(chain_id, eoa, nonce, frames, max_fee, max_priority_fee_per_gas)


def sign_secp256k1(tx: fc.FrameTx, private_key: bytes, proof_index: int = 0) -> fc.FrameTx:
    """The EOA's ECDSA signature of the 32-byte signature hash, put in its SECP256K1_VERIFIER proof frame."""
    from eth_keys import keys

    f = tx.frames[proof_index]
    signer = keys.PrivateKey(private_key).public_key.to_canonical_address()
    if (f.mode != fc.MODE_PROOF or not fp._same_address(f.target, fc.SECP256K1_VERIFIER)
            or bytes(f.data)[:66] != bytes([32, 32]) + bytes(12) + signer + bytes(32)):
        raise ValueError("this proof frame does not claim this key's address at SECP256K1_VERIFIER over the signature hash")
    return fc.with_proof(tx, proof_index, fp.secp256k1_proof(tx.sig_hash(), private_key))
