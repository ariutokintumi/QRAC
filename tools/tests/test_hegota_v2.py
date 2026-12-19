"""
Drafts for hegota-devnet-1 (EIP-8141 as of EIPs master d2bd6d42 with the open PR 12932), on a local EVM:

- QRACLMSClaimVerifierV2: the pure-context LMS verifier for claims with lengths, k || m || key || msg || proof, with
  the two claim forms an account can choose (m = 32 under QRAC.FrameClaim.v1, m = 40 under QRAC.FrameClaim.v2); also
  end to end with the frame codec (tools/qrac/frametx_claim.py): the resolved claim of a real PROOF frame verifies.
- QRACFrameOpsV2: HASCLAIM(verifier, offset, length) over the claim copied to memory, checked with stand-ins of the
  same stack shape.
- QRACProofAccountV2 and QRACDelegateWalletV2, through a mock of the helper: the claim each scheme asks for (LMS in the
  account's own form; leanSPHINCS with a 40-byte key), the one-time key window, rotations, the migration set-up.

The new opcodes and the network are not available locally; nothing here is deployed.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_utils import keccak, to_checksum_address  # noqa: E402

import tests.test_hegota_proof as v1  # noqa: E402  (opcode allow list and walker; its tests are not re-run here)
from qrac import frametx_claim as fc  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import CONTRACTS, Chain, calldata, compile_contracts, compile_yul, decode_output  # noqa: E402

V2_FILES = ("hegota/v2/QRACProofAccountCoreV2.sol", "hegota/v2/QRACFrameOpsClientV2.sol",
            "hegota/v2/QRACProofAccountV2.sol", "hegota/v2/QRACDelegateWalletCoreV2.sol",
            "hegota/v2/QRACDelegateWalletV2.sol", "hegota/v2/test/QRACV2TestDoubles.sol")
DOMAIN = {32: keccak(text="QRAC.FrameClaim.v1"), 40: keccak(text="QRAC.FrameClaim.v2")}
LEANSPHINCS = to_checksum_address("0x" + "00" * 18 + "81a3")
H10W4 = bytes.fromhex("0000000600000003")


def claim_key(public_key: bytes, q: int) -> bytes:
    return keccak(public_key + q.to_bytes(4, "big"))


def lms_claim(key: bytes, m: int) -> bytes:
    return bytes([32, m]) + key + bytes(m)


def lean_claim(key40: bytes) -> bytes:
    return bytes([40, 40]) + key40 + bytes(40)


def fake_pk(n: int) -> bytes:
    return H10W4 + bytes([n]) * 16 + bytes([n + 1]) * 32


def topic(sig: str) -> str:
    return "0x" + keccak(text=sig).hex()


class ClaimVerifierV2Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts("hegota/v2/QRACLMSClaimVerifierV2.sol")["QRACLMSClaimVerifierV2"]
        cls.runtime = bytes.fromhex(c["runtime"])
        cls.chain = Chain()
        cls.verifier = cls.chain.deploy(c["bin"])
        cls.small = lms.lms_keygen(5, lms.LMOTS_SHA256_N32_W4, bytes(range(16)), bytes([7]) * 32)
        cls.pk = cls.small.public_key()

    def claim(self, m: int, q=3, msg=None, key=None, sig=None, domain=None):
        msg = msg if msg is not None else bytes([0x11]) * m
        sig = sig if sig is not None else self.small.sign(q, (domain or DOMAIN[m]) + msg)
        return bytes([32, len(msg)]) + (key if key is not None else claim_key(self.pk, q)) + msg + self.pk + sig

    def status(self, data: bytes, value: int = 0) -> int:
        return self.chain.transact(self.verifier, data, value=value).status

    def test_valid_claims_of_both_lengths(self):
        self.assertEqual(self.status(self.claim(32)), 1)
        self.assertEqual(self.status(self.claim(40)), 1)

    def test_every_invalid_claim_reverts(self):
        for m in (32, 40):
            good = self.claim(m, q=5)
            msg = good[34:34 + m]
            cases = {
                "other message": good[:34] + bytes([0x22]) * m + good[34 + m:],
                "signature changed": good[:-1] + bytes([good[-1] ^ 1]),
                "key of another one-time key": good[:2] + claim_key(self.pk, 6) + good[34:],
                "key of another public key": good[:2] + keccak(b"x") + good[34:],
                "a byte too many": good + b"\x00",
                "a byte too few": good[:-1],
                "proof missing": good[:34 + m],
                "nothing": b"",
                "k is not 32": bytes([33, m]) + good[2:],
                "m is neither 32 nor 40": bytes([32, 36]) + good[2:],
                "the other domain": self.claim(m, q=5, domain=DOMAIN[72 - m]),
                "no domain": self.claim(m, q=5, sig=self.small.sign(5, msg)),
            }
            for name, data in cases.items():
                with self.subTest(m=m, case=name):
                    self.assertEqual(self.status(data), 0)
            self.assertEqual(self.status(good, value=1), 0, "value must not be accepted")
        # a 40-byte claim's signature never passes as a 32-byte claim over its first 32 bytes, and the header must
        # match the body
        msg40 = bytes([0x44]) * 40
        sig40 = self.small.sign(8, DOMAIN[40] + msg40)
        self.assertEqual(self.status(self.claim(40, q=8, msg=msg40, sig=sig40)), 1)
        self.assertEqual(self.status(self.claim(32, q=8, msg=msg40[:32], sig=sig40)), 0)
        swapped = bytearray(self.claim(40, q=8, msg=msg40, sig=sig40))
        swapped[1] = 32
        self.assertEqual(self.status(bytes(swapped)), 0)
        self.assertEqual(self.status(b"\x20"), 0)
        # a 32-byte claim's signature never passes as a 40-byte claim, whatever the last 8 bytes
        msg32 = bytes([0x33]) * 32
        sig32 = self.small.sign(7, DOMAIN[32] + msg32)
        for tail in (bytes(8), bytes([0xFF]) * 8):
            self.assertEqual(self.status(self.claim(40, q=7, msg=msg32 + tail, sig=sig32)), 0)
            self.assertEqual(self.status(self.claim(40, q=7, msg=msg32 + tail, domain=DOMAIN[32])), 0)

    def test_no_function_dispatch(self):
        good = self.claim(40, q=9)
        for prefix in (v1.calldata("validate(uint32)", ["uint32"], [9])[:4], b"\x00\x00\x00\x00", b"\xff\xff\xff\xff"):
            self.assertEqual(self.status(prefix + good[4:]), 0)
        self.assertEqual(self.status(good), 1)

    def test_runtime_uses_no_forbidden_opcode(self):
        used = set(v1.opcodes(self.runtime))
        self.assertFalse(used - v1.ALLOWED, sorted(hex(o) for o in used - v1.ALLOWED))
        self.assertIn(0xFA, used)  # STATICCALL, to the SHA-256 precompile

    def test_resolved_claim_of_a_real_frame_verifies(self):
        """A PROOF frame built by the codec with a zero msg: the verifier gets resolve_claim(data, sig_hash_40) || proof,
        and the LMS key signs the claim message of the signature hash of the account's chosen length."""
        sender = to_checksum_address("0x" + "12" * 20)
        ver = to_checksum_address("0x" + "34" * 20)
        sig_len = lms.lms_signature_length(5, lms.LMOTS_SHA256_N32_W4)
        for m in (32, 40):
            with self.subTest(m=m):
                frames = [fc.proof_frame(ver, claim_key(self.pk, 11), bytes(56 + sig_len), 250_000, bytes(m)),
                          fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 50_000,
                                   data=v1.calldata("validate(uint32)", ["uint32"], [11]))]
                tx = fc.FrameTx(705632405, sender, frames, nonce=2, max_fee=10**15, max_priority_fee_per_gas=10**9)
                h40 = tx.sig_hash_40()
                proof = self.pk + self.small.sign(11, DOMAIN[m] + h40[:m])
                tx = fc.with_proof(tx, 0, proof).check()
                self.assertEqual(tx.sig_hash_40(), h40)  # the proof itself is not signed, only its length
                data = bytes(tx.frames[0].data)
                resolved = fc.resolve_claim(data, h40)
                self.assertEqual(resolved, lms_claim(claim_key(self.pk, 11), m)[:34] + h40[:m])
                self.assertEqual(self.status(resolved + data[fc.claim_length(data):]), 1)
                self.assertEqual(self.status(data), 0)  # unresolved: the zero msg is not what was signed

    def test_production_parameters_and_gas(self):
        """H10/W4 claims of both forms; the verification gas follows the number of Winternitz chain steps, as the
        contracts' headers state (about 47,000 + 291 per step, at most 990 steps: about 335,000)."""
        big = lms.lms_keygen(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4, bytes(range(16, 32)), bytes([9]) * 32)
        pk = big.public_key()
        ots = lms.LMOTS_TYPES[lms.LMOTS_SHA256_N32_W4]
        for i, m in enumerate((32, 40, 32, 40, 32, 40)):
            q = 700 + i
            msg = (keccak(b"a signature hash %d" % i) + keccak(b"more"))[:m]
            sig = big.sign(q, DOMAIN[m] + msg)
            data = bytes([32, m]) + claim_key(pk, q) + msg + pk + sig
            r = self.chain.transact(self.verifier, data)
            self.assertEqual(r.status, 1)
            execution = r.gas_used - 21_000 - sum(16 if b else 4 for b in data)
            Q = lms.H(pk[8:24], lms.u32(q), lms.u16(lms.D_MESG), sig[8:40], DOMAIN[m] + msg)
            steps = sum(15 - a for a in lms.digits(Q, ots))
            self.assertLess(abs(execution - (46_805 + 291.1 * steps)), 300, (m, steps, execution))
            if i < 2:
                print(f"\n  [hegota v2] LMS H10/W4 claim, {m}-byte hash: {len(data)} bytes of frame data, "
                      f"{execution:,} gas of execution ({steps} chain steps)")
        self.assertLess(46_805 + 291.1 * 990, 340_000)


class FrameOpsV2Test(unittest.TestCase):
    """The helper's HASCLAIM gets the claim in memory: the stand-in for 0xb4 returns keccak256(memory[offset, offset +
    length)) XOR verifier (SWAP2 SWAP1 SHA3 XOR), which fails unless the operands are verifier, offset, length (top
    first) and memory holds the claim."""

    STAND_INS = {'hex"b0"': 'hex"19"', 'hex"b4"': 'hex"91902018"', 'hex"aa"': 'hex"50505f5260205ff3"',
                 'hex"a7"': 'hex"5f5260205ff3"'}

    @classmethod
    def setUpClass(cls):
        cls.real = compile_yul("hegota/v2/QRACFrameOpsV2.yul")
        cls.stand_in = compile_yul("hegota/v2/QRACFrameOpsV2.yul", cls.STAND_INS)

    def test_helper_has_the_four_opcodes_and_nothing_else_risky(self):
        code = bytes.fromhex(self.real["runtime"])
        used = list(v1.opcodes(code + b"\x00\x00"))
        for op in (0xB0, 0xB4, 0xAA, 0xA7):
            self.assertEqual(used.count(op), 1, hex(op))
        risky = {0x54, 0x55, 0x5C, 0x5D, 0xF0, 0xF1, 0xF2, 0xF4, 0xF5, 0xFA, 0xFF, *range(0xA0, 0xA5)}
        self.assertFalse(set(used) & risky, sorted(hex(o) for o in set(used) & risky))
        self.assertLess(len(code), 160)

    def test_helper_operand_order(self):
        chain = Chain()
        ops = chain.deploy(self.stand_in["bin"])
        word = lambda *xs: b"".join(x.to_bytes(32, "big") for x in xs)  # noqa: E731
        call = lambda data: int.from_bytes(chain.call(ops, data), "big")  # noqa: E731
        self.assertEqual(call(word(0, 1)), 2**256 - 1 - 1)  # TXPARAM(1)
        verifier = 0x81A3
        for claim in (lms_claim(keccak(b"k"), 32), lms_claim(keccak(b"k"), 40), lean_claim(bytes(range(1, 41))),
                      bytes([64, 64]) + bytes(range(128))):
            self.assertEqual(call(word(1, verifier) + claim), int.from_bytes(keccak(claim), "big") ^ verifier)
        self.assertEqual(call(word(2, 3)), 3)
        self.assertEqual(call(word(3, 0xABCD)), 0xABCD)
        for bad in (word(1, verifier) + bytes(65), word(1, verifier) + bytes(131), word(1, verifier), word(0),
                    word(0, 1, 2), word(2), word(3), word(4, 0), b""):
            self.assertEqual(chain.transact(ops, bad).status, 0, bad.hex())


class AccountV2Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts(*V2_FILES)
        cls.harness_bin = c["QRACProofAccountV2Harness"]["bin"]
        cls.account_bin = c["QRACProofAccountV2"]["bin"]
        cls.account_size = c["QRACProofAccountV2"]["runtime_size"]
        cls.mock_bin = c["QRACFrameOpsMockV2"]["bin"]
        cls.verifier_bin = compile_contracts("hegota/v2/QRACLMSClaimVerifierV2.sol")["QRACLMSClaimVerifierV2"]["bin"]
        cls.lean = bytes(range(1, 41))

    def setUp(self):
        self.chain = Chain()
        self.verifier = self.chain.deploy(self.verifier_bin)
        self.mock = self.chain.deploy(self.mock_bin)

    def deploy(self, key: bytes, m: int, bin_=None):
        return self.chain.deploy(bin_ or self.harness_bin, ["address", "address", "bytes", "uint8"],
                                 [self.verifier, self.mock, key, m])

    def nonce(self, n: int):
        self.chain.transact(self.mock, calldata("setNonce(uint256)", ["uint256"], [n]))

    def claim(self, verifier: str, data: bytes, present: bool = True):
        self.chain.transact(self.mock, calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],
                                                [verifier, data, present]))

    def validate(self, acct: str, q: int):
        return self.chain.transact(acct, calldata("validate(uint32)", ["uint32"], [q]))

    def self_call(self, acct: str, data: bytes):
        return self.chain.transact(acct, calldata("selfCall(bytes)", ["bytes"], [data]))

    def get(self, acct: str, sig: str, out: list, types=(), args=()):
        return decode_output(out, self.chain.call(acct, calldata(sig, list(types), list(args))))[0]

    def test_each_account_accepts_only_its_own_lms_claim_form(self):
        pk = fake_pk(1)
        for m in (32, 40):
            with self.subTest(m=m):
                self.setUp()  # a fresh mock: the claims registered for the other form must not carry over
                acct = self.deploy(pk, m)
                self.assertEqual(self.get(acct, "lmsClaimBytes()", ["uint8"]), m)
                key = self.get(acct, "claimKey(uint32)", ["bytes32"], ["uint32"], [21])
                self.assertEqual(key, claim_key(pk, 21))
                own = lms_claim(key, m)
                self.assertEqual(self.get(acct, "lmsClaim(bytes32,uint8)", ["bytes"], ["bytes32", "uint8"], [key, m]), own)
                self.assertEqual(own, fc.encode_claim(key, bytes(m)))
                self.nonce(5)
                self.assertEqual(self.validate(acct, 21).status, 0)  # no claim yet
                self.claim(self.verifier, lms_claim(key, 72 - m))  # the other form does not count
                self.claim(self.verifier, bytes([32, m]) + key + bytes([1]) + bytes(m - 1))  # nor a literal message
                self.claim(LEANSPHINCS, own)  # nor the same claim at another verifier
                self.assertEqual(self.validate(acct, 21).status, 0)
                self.claim(self.verifier, own)
                r = self.validate(acct, 21)
                self.assertEqual(r.status, 1)
                approved = [lg for lg in r.logs if lg["topics"][0] == topic("Approved(uint256)")]
                self.assertEqual(len(approved), 1)
                self.assertEqual(approved[0]["address"].lower(), acct.lower())  # APPROVE ran as the account
                self.assertEqual(int(approved[0]["data"], 16), 3)
                self.assertEqual(self.validate(acct, 25).status, 0)  # outside the window of nonce 5

    def test_window_and_reserved_key(self):
        pk = fake_pk(2)
        acct = self.deploy(pk, 40)
        for n, q, ok in ((0, 0, True), (0, 3, True), (0, 4, False), (254, 1019, True), (255, 1020, True),
                         (255, 1023, False), (256, 1024, False)):
            self.nonce(n)
            self.claim(self.verifier, lms_claim(claim_key(pk, q), 40))
            self.assertEqual(self.validate(acct, q).status, 1 if ok else 0, (n, q))

    def test_leansphincs_with_a_40_byte_key(self):
        acct = self.deploy(self.lean, 40)
        self.assertEqual((self.get(acct, "scheme()", ["uint8"]), self.get(acct, "leanPublicKey()", ["bytes"]),
                          self.get(acct, "lmsPublicKey()", ["bytes"])), (2, self.lean, b""))
        own = lean_claim(self.lean)
        self.assertEqual(self.get(acct, "leanClaim(bytes)", ["bytes"], ["bytes"], [self.lean]), own)
        self.assertEqual(own, fc.encode_claim(self.lean, bytes(40)))
        self.nonce(900)
        self.assertEqual(self.validate(acct, 0).status, 0)
        self.claim(self.verifier, own)  # the LMS verifier does not count
        self.claim(LEANSPHINCS, bytes([40, 32]) + self.lean + bytes(32))  # nor a claim over the 32-byte hash
        self.claim(LEANSPHINCS, bytes([36, 32]) + self.lean[:36] + bytes(32))  # nor the 36-byte key of devnet-0
        self.claim(LEANSPHINCS, lean_claim(bytes(range(2, 42))))  # nor another key
        self.assertEqual(self.validate(acct, 0).status, 0)
        self.claim(LEANSPHINCS, own)
        r = self.validate(acct, 0)
        self.assertEqual(r.status, 1)
        self.assertEqual(self.validate(acct, 1023).status, 1)  # stateless: q is not a one-time key here
        print(f"\n  [hegota v2] QRACProofAccountV2 {self.account_size:,} bytes; leanSPHINCS validate(): "
              f"{r.gas_used - 21_000:,} gas over the base transaction cost, helper calls to a mock included")
        self.assertLess(r.gas_used - 21_000, 60_000)

    def test_lean_keys_with_a_zero_half_and_the_storage_layout(self):
        for key in (bytes(32) + bytes(range(1, 9)), bytes(range(1, 33)) + bytes(8)):
            with self.subTest(key=key.hex()):
                acct = self.deploy(key, 32)
                self.assertEqual(self.get(acct, "leanPublicKey()", ["bytes"]), key)
                self.nonce(1)
                self.claim(LEANSPHINCS, lean_claim(key))
                self.assertEqual(self.validate(acct, 0).status, 1)
        # ERC-7201 location of qrac.proofaccount.v2: slot 0 packs scheme, lmsClaimBytes, epoch, epochNonceBase and the
        # key's last 8 bytes; slot 1 holds its first 32 bytes; nothing is written at the V1 location
        loc = lambda ns: int.from_bytes(keccak((int.from_bytes(keccak(text=ns), "big") - 1).to_bytes(32, "big")),  # noqa: E731
                                        "big") & ~0xFF
        location = loc("qrac.proofaccount.v2")
        with open(os.path.join(CONTRACTS, "hegota", "v2", "QRACProofAccountCoreV2.sol"), encoding="utf-8") as f:
            self.assertIn(f"0x{location:064x}", f.read())
        acct = self.deploy(self.lean, 32)
        word = lambda slot: (lambda s: int(s, 16) if isinstance(s, str) else int.from_bytes(s, "big"))(  # noqa: E731
            self.chain.t.get_storage_at(acct, hex(slot)))
        tail = int.from_bytes(self.lean[32:], "big")
        self.assertEqual(word(location), 2 | (32 << 8) | (tail << (8 + 8 + 64 + 64)))
        self.assertEqual(word(location + 1), int.from_bytes(self.lean[:32], "big"))
        self.assertEqual(word(loc("qrac.proofaccount.v1")), 0)

    def test_a_scheme_change_retires_the_other_claim(self):
        pk1, pk2 = fake_pk(20), fake_pk(22)
        acct = self.deploy(pk1, 32)
        self.nonce(3)
        lms_own = lms_claim(claim_key(pk1, 12), 32)
        self.claim(self.verifier, lms_own)
        self.assertEqual(self.validate(acct, 12).status, 1)
        self.claim(LEANSPHINCS, lean_claim(self.lean))
        self.assertEqual(self.self_call(acct, calldata("switchToLeanSphincs(bytes)", ["bytes"], [self.lean])).status, 1)
        self.claim(LEANSPHINCS, lean_claim(self.lean), False)
        self.assertEqual(self.validate(acct, 12).status, 0)  # the LMS claim alone no longer approves
        self.claim(self.verifier, lms_claim(claim_key(pk2, 1023), 40))  # possession in the other form
        rotate = calldata("rotateLms(bytes)", ["bytes"], [pk2])
        self.assertEqual(self.self_call(acct, rotate).status, 0)
        self.claim(self.verifier, lms_claim(claim_key(pk2, 1023), 32))
        self.assertEqual(self.self_call(acct, rotate).status, 1)
        self.nonce(4)
        self.claim(LEANSPHINCS, lean_claim(self.lean))
        self.assertEqual(self.validate(acct, 0).status, 0)  # the leanSPHINCS claim alone no longer approves
        self.claim(self.verifier, lms_claim(claim_key(pk2, 1), 32))
        self.assertEqual(self.validate(acct, 1).status, 1)

    def test_constructor_checks(self):
        good = fake_pk(3)
        with self.assertRaises(Exception):  # the public helper refuses a claim size other than 32 or 40
            self.chain.call(self.deploy(good, 40), calldata("lmsClaim(bytes32,uint8)", ["bytes32", "uint8"], [bytes(32), 33]))
        for key, m in ((good, 0), (good, 33), (good, 64), (self.lean, 41)):
            with self.subTest(m=m), self.assertRaises(Exception):
                self.deploy(key, m)
        for key in (bytes(40), b"\x01" * 32, b"\x01" * 36, b"\x01" * 39, b"\x01" * 41, good[:-1], good + b"\x00",
                    bytes.fromhex("0000000500000003") + good[8:]):
            with self.subTest(len=len(key)), self.assertRaises(Exception):
                self.deploy(key, 40)
        nocode = to_checksum_address("0x" + "ab" * 20)
        for args in ([nocode, self.mock, good, 40], [self.verifier, nocode, good, 40]):
            with self.assertRaises(Exception):
                self.chain.deploy(self.account_bin, ["address", "address", "bytes", "uint8"], args)
        self.deploy(good, 32)
        self.deploy(good, 40, self.account_bin)

    def test_rotations_only_by_the_account_with_possession_in_its_form(self):
        pk1, pk2, pk3 = fake_pk(4), fake_pk(6), fake_pk(8)
        acct = self.deploy(pk1, 40)
        rotate = lambda pk: calldata("rotateLms(bytes)", ["bytes"], [pk])  # noqa: E731
        switch = lambda key: calldata("switchToLeanSphincs(bytes)", ["bytes"], [key])  # noqa: E731
        self.nonce(7)
        self.assertEqual(self.chain.transact(acct, rotate(pk2)).status, 0)  # not from the account itself
        self.assertEqual(self.self_call(acct, rotate(pk2)).status, 0)  # no possession claim
        self.claim(self.verifier, lms_claim(claim_key(pk2, 1023), 32))  # possession in the other form
        self.assertEqual(self.self_call(acct, rotate(pk2)).status, 0)
        self.claim(self.verifier, lms_claim(claim_key(pk2, 1023), 40))
        self.assertEqual(self.self_call(acct, rotate(pk2)).status, 1)
        self.assertEqual((self.get(acct, "epoch()", ["uint64"]), self.get(acct, "epochNonceBase()", ["uint64"]),
                          self.get(acct, "lmsPublicKey()", ["bytes"])), (1, 8, pk2))
        self.claim(self.verifier, lms_claim(claim_key(pk1, 1023), 40))
        self.assertEqual(self.self_call(acct, rotate(pk1)).status, 0)  # a tree is never installed twice
        # to leanSPHINCS and back; the LMS form stays the account's
        self.assertEqual(self.self_call(acct, switch(self.lean)).status, 0)  # no possession claim
        self.claim(LEANSPHINCS, lean_claim(self.lean))
        self.assertEqual(self.chain.transact(acct, switch(self.lean)).status, 0)
        self.assertEqual(self.self_call(acct, switch(self.lean[:36])).status, 0)  # a 36-byte key
        self.assertEqual(self.self_call(acct, switch(self.lean)).status, 1)
        self.assertEqual(self.get(acct, "scheme()", ["uint8"]), 2)
        self.nonce(12)
        self.claim(self.verifier, lms_claim(claim_key(pk3, 1023), 40))
        self.assertEqual(self.self_call(acct, rotate(pk3)).status, 1)
        self.assertEqual((self.get(acct, "scheme()", ["uint8"]), self.get(acct, "epochNonceBase()", ["uint64"]),
                          self.get(acct, "lmsClaimBytes()", ["uint8"])), (1, 13, 40))
        self.nonce(13)
        self.claim(self.verifier, lms_claim(claim_key(pk3, 2), 40))
        self.assertEqual(self.validate(acct, 2).status, 1)
        self.nonce(12)
        self.assertEqual(self.validate(acct, 2).status, 0)  # nonce before the epoch


class DelegateWalletV2Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts(*V2_FILES)
        cls.harness_bin = c["QRACDelegateWalletV2Harness"]["bin"]
        cls.wallet_bin = c["QRACDelegateWalletV2"]["bin"]
        cls.wallet_size = c["QRACDelegateWalletV2"]["runtime_size"]
        cls.mock_bin = c["QRACFrameOpsMockV2"]["bin"]
        cls.verifier_bin = compile_contracts("hegota/v2/QRACLMSClaimVerifierV2.sol")["QRACLMSClaimVerifierV2"]["bin"]

    def setUp(self):
        self.chain = Chain()
        self.verifier = self.chain.deploy(self.verifier_bin)
        self.mock = self.chain.deploy(self.mock_bin)
        self.acct = self.chain.deploy(self.harness_bin, ["address", "address"], [self.verifier, self.mock])

    def tx(self, sig: str, types: list, args: list, to=None):
        return self.chain.transact(to or self.acct, calldata(sig, types, args))

    def self_call(self, sig: str, types: list, args: list):
        return self.tx("selfCall(bytes)", ["bytes"], [calldata(sig, types, args)])

    def set_code(self, prefix: str, address: str):
        self.tx("setCode(bytes)", ["bytes"], [bytes.fromhex(prefix) + bytes.fromhex(address[2:])])

    def get(self, sig: str, out: list):
        return decode_output(out, self.chain.call(self.acct, calldata(sig, [], [])))[0]

    def test_implementation_is_locked(self):
        impl = self.chain.deploy(self.wallet_bin, ["address", "address"], [self.verifier, self.mock])
        self.assertEqual(decode_output(["uint8"], self.chain.call(impl, calldata("scheme()", [], [])))[0], 255)
        self.assertEqual(self.chain.transact(impl, calldata("validate(uint32)", ["uint32"], [0])).status, 0)
        self.assertEqual(self.chain.transact(impl, b"", value=1).status, 0)
        print(f"\n  [hegota v2] QRACDelegateWalletV2 {self.wallet_size:,} bytes")

    def test_migration_set_up_with_lms_in_either_form(self):
        pk = fake_pk(10)
        init = ("initialize(bytes,uint8)", ["bytes", "uint8"])
        self.chain.transact(self.mock, calldata("setNonce(uint256)", ["uint256"], [4]))
        self.set_code("ef0101", self.acct)
        self.assertEqual(self.tx(*init[:2], [pk, 40]).status, 0)  # not from the account itself
        self.assertEqual(self.self_call(*init, [pk, 40]).status, 0)  # no possession claim
        self.chain.transact(self.mock, calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],
                                                [self.verifier, lms_claim(claim_key(pk, 1023), 40), True]))
        self.assertEqual(self.self_call(*init, [pk, 33]).status, 0)  # not a claim size
        self.assertEqual(self.self_call(*init, [pk, 32]).status, 0)  # possession is in the 40-byte form only
        self.set_code("ef0100", self.acct)
        self.assertEqual(self.self_call(*init, [pk, 40]).status, 0)  # EIP-7702 delegation: ECDSA still on
        self.set_code("ef0101", self.verifier)
        self.assertEqual(self.self_call(*init, [pk, 40]).status, 0)  # delegation to other code
        self.set_code("ef0101", self.acct)
        r = self.self_call(*init, [pk, 40])
        self.assertEqual(r.status, 1)
        self.assertEqual((self.get("scheme()", ["uint8"]), self.get("epochNonceBase()", ["uint64"]),
                          self.get("lmsClaimBytes()", ["uint8"])), (1, 5, 40))
        self.assertEqual(self.self_call(*init, [pk, 40]).status, 0)  # only once
        self.chain.transact(self.mock, calldata("setNonce(uint256)", ["uint256"], [5]))
        self.chain.transact(self.mock, calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],
                                                [self.verifier, lms_claim(claim_key(pk, 2), 40), True]))
        self.assertEqual(self.tx("validate(uint32)", ["uint32"], [2]).status, 1)

    def test_migration_set_up_in_the_32_byte_form(self):
        pk = fake_pk(30)
        self.set_code("ef0101", self.acct)
        self.chain.transact(self.mock, calldata("setNonce(uint256)", ["uint256"], [9]))
        claim = lambda m: calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],  # noqa: E731
                                   [self.verifier, lms_claim(claim_key(pk, 1023), m), True])
        self.chain.transact(self.mock, claim(40))
        self.assertEqual(self.self_call("initialize(bytes,uint8)", ["bytes", "uint8"], [pk, 32]).status, 0)
        self.assertEqual((self.get("scheme()", ["uint8"]), self.get("lmsClaimBytes()", ["uint8"])), (0, 0))  # untouched
        self.chain.transact(self.mock, claim(32))
        self.assertEqual(self.self_call("initialize(bytes,uint8)", ["bytes", "uint8"], [pk, 32]).status, 1)
        self.assertEqual((self.get("scheme()", ["uint8"]), self.get("lmsClaimBytes()", ["uint8"]),
                          self.get("epochNonceBase()", ["uint64"])), (1, 32, 10))

    def test_a_missed_set_up_call_reverts_instead_of_locking_the_account(self):
        """Frame 4 of a migration with calldata that reaches receive() or the fallback (empty, or initialize() with
        the V1 signature) must revert, so the atomic batch is undone and ECDSA stays on."""
        pk = fake_pk(40)
        self.set_code("ef0101", self.acct)
        for data in (b"", calldata("initialize(bytes)", ["bytes"], [pk])):
            self.assertEqual(self.tx("selfCall(bytes)", ["bytes"], [data]).status, 0, data[:4].hex())
        self.assertEqual(self.get("scheme()", ["uint8"]), 0)
        # others can still send ETH, with or without calldata, like to an EOA
        self.assertEqual(self.chain.transact(self.acct, b"", value=5).status, 1)
        self.assertEqual(self.chain.transact(self.acct, b"\x12\x34", value=5).status, 1)
        # after set-up, a self call with no calldata is harmless; one that matches no function still reverts
        lean = bytes(range(60, 100))
        self.chain.transact(self.mock, calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],
                                                [LEANSPHINCS, lean_claim(lean), True]))
        self.assertEqual(self.self_call("initialize(bytes,uint8)", ["bytes", "uint8"], [lean, 40]).status, 1)
        self.assertEqual(self.tx("selfCall(bytes)", ["bytes"], [b""]).status, 1)
        self.assertEqual(self.tx("selfCall(bytes)", ["bytes"], [b"\xde\xad\xbe\xef"]).status, 0)

    def test_migration_set_up_with_leansphincs_and_delegate_change(self):
        lean = bytes(range(50, 90))
        self.set_code("ef0101", self.acct)
        change = ("changeDelegate(address)", ["address"])
        self.assertEqual(self.self_call(*change, [self.verifier]).status, 0)  # before set-up
        self.chain.transact(self.mock, calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],
                                                [LEANSPHINCS, lean_claim(lean), True]))
        self.assertEqual(self.self_call("initialize(bytes,uint8)", ["bytes", "uint8"], [lean[:36], 40]).status, 0)
        self.assertEqual(self.self_call("initialize(bytes,uint8)", ["bytes", "uint8"], [lean, 32]).status, 1)
        self.assertEqual((self.get("scheme()", ["uint8"]), self.get("leanPublicKey()", ["bytes"]),
                          self.get("lmsClaimBytes()", ["uint8"])), (2, lean, 32))
        self.assertEqual(self.tx(*change, [self.verifier]).status, 0)  # not from the account itself
        self.assertEqual(self.self_call(*change, [to_checksum_address("0x" + "ab" * 20)]).status, 0)  # no code
        r = self.self_call(*change, [self.verifier])
        self.assertEqual(r.status, 1)
        moved = [lg for lg in r.logs if lg["topics"][0] == topic("SelfDelegated(address)")]
        self.assertEqual(len(moved), 1)
        self.assertEqual(moved[0]["address"].lower(), self.acct.lower())
        self.assertEqual(int(moved[0]["data"], 16), int(self.verifier, 16))


if __name__ == "__main__":
    unittest.main()
