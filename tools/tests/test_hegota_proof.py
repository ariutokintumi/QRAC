"""
Drafts for hegota-devnet-0 (EIP-8141 with PROOF frames, no EIP-8250), on a local EVM:

- QRACLMSClaimVerifier: the pure-context LMS claim verifier a PROOF frame calls with raw data key || msg || proof. A
  claim holds only if the call does not revert. Checked: valid claims, every way to make it revert, that no calldata
  reaches another code path (there are no functions), that the runtime code uses no opcode EIP-8141 forbids in pure
  context, and its gas.
- QRACProofAccountCore, through a test harness that stands in for TXPARAM / HASCLAIM / APPROVE: the one-time key window
  (K = 4 keys per nonce), the claim key, and the scheme changes (LMS rotation, leanSPHINCS) only by the account itself.

The opcodes themselves (and the network) are not available locally; nothing here is deployed.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_abi import encode  # noqa: E402
from eth_utils import keccak, to_checksum_address  # noqa: E402

from qrac import lms  # noqa: E402
from qrac.evm import Chain, calldata, compile_contracts, compile_yul, decode_output  # noqa: E402

CLAIM_DOMAIN = keccak(text="QRAC.FrameClaim.v1")
LEANSPHINCS = to_checksum_address("0x" + "00" * 18 + "81a3")

# Opcodes a pure-context verifier may use (EIP-8141 forbids state, environment, calls other than STATICCALL to a
# precompile, logs and the new opcodes): an allow list, so any opcode not listed fails the test.
ALLOWED = {*range(0x00, 0x0C), *range(0x10, 0x1E), 0x20, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3D, 0x3E,
           0x50, 0x51, 0x52, 0x53, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5E, 0x5F, *range(0x60, 0x80),
           *range(0x80, 0xA0), 0xF3, 0xFA, 0xFD, 0xFE}


def claim_message(m: bytes) -> bytes:
    return CLAIM_DOMAIN + m


def claim_key(public_key: bytes, q: int) -> bytes:
    return keccak(public_key + q.to_bytes(4, "big"))


def opcodes(code: bytes):
    """Opcodes of runtime code, skipping PUSH data and the trailing CBOR metadata."""
    meta = int.from_bytes(code[-2:], "big") + 2
    code = code[:-meta] if meta < len(code) else code
    i = 0
    while i < len(code):
        op = code[i]
        yield op
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)


class ClaimVerifierTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]
        cls.chain = Chain()
        cls.verifier = cls.chain.deploy(c["bin"])
        cls.small = lms.lms_keygen(5, lms.LMOTS_SHA256_N32_W4, bytes(range(16)), bytes([7]) * 32)
        cls.pk = cls.small.public_key()

    def claim(self, q=3, m=b"\x11" * 32, key=None, sig=None, pk=None):
        pk = pk or self.pk
        sig = sig if sig is not None else self.small.sign(q, claim_message(m))
        return (key if key is not None else claim_key(pk, q)) + m + pk + sig

    def run_claim(self, data: bytes, value: int = 0) -> int:
        return self.chain.transact(self.verifier, data, value=value).status

    def test_valid_claim_holds(self):
        self.assertEqual(self.run_claim(self.claim()), 1)

    def test_every_invalid_claim_reverts(self):
        m = b"\x11" * 32
        good = self.claim(q=5, m=m)
        cases = {
            "other message": self.claim(q=5, m=m)[:32] + b"\x22" * 32 + good[64:],
            "signature changed": good[:-1] + bytes([good[-1] ^ 1]),
            "key of another one-time key": claim_key(self.pk, 6) + good[32:],
            "key of another public key": keccak(b"x") + good[32:],
            "a byte too many": good + b"\x00",
            "a byte too few": good[:-1],
            "proof missing": good[:64],
            "nothing": b"",
            "signature of another message under the old domain": self.claim(q=5, m=m, sig=self.small.sign(5, m)),
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assertEqual(self.run_claim(data), 0)
        self.assertEqual(self.run_claim(good, value=1), 0, "value must not be accepted")

    def test_no_function_dispatch(self):
        """Whatever the first 4 bytes are (here the selector of LMSVerifier.verify), only a valid proof holds."""
        sel = keccak(text="verify(bytes,bytes,bytes)")[:4]
        bogus = sel + bytes(60) + self.pk + bytes(len(self.claim()) - 120)
        self.assertEqual(self.run_claim(bogus), 0)
        self.assertEqual(self.run_claim(keccak(text="treeHeight(uint256)")[:4] + encode(["uint256"], [10])), 0)

    def test_runtime_uses_no_forbidden_opcode(self):
        raw = self.chain.t.get_code(self.verifier)
        code = bytes.fromhex(raw[2:]) if isinstance(raw, str) else bytes(raw)
        used = set(opcodes(code))
        self.assertFalse(used - ALLOWED, sorted(hex(o) for o in used - ALLOWED))
        self.assertIn(0xFA, used)  # STATICCALL, to the SHA-256 precompile

    def test_production_parameters_and_gas(self):
        big = lms.lms_keygen(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4, bytes(range(16, 32)), bytes([9]) * 32)
        pk = big.public_key()
        m = keccak(b"a signature hash")
        data = claim_key(pk, 777) + m + pk + big.sign(777, claim_message(m))
        r = self.chain.transact(self.verifier, data)
        self.assertEqual(r.status, 1)
        calldata_gas = sum(16 if b else 4 for b in data)
        execution = r.gas_used - 21_000 - calldata_gas
        print(f"\n  [hegota] LMS H10/W4 claim: {len(data)} bytes of frame data, about {execution:,} gas of execution "
              f"(EIP-8141 MAX_VERIFY_GAS for the public mempool: 100,000)")
        self.assertLess(execution, 300_000)


class ProofAccountTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts("hegota/QRACProofAccountCore.sol", "hegota/test/QRACProofAccountHarness.sol")
        cls.abi_names = c["QRACProofAccountHarness"]
        cls.bin = c["QRACProofAccountHarness"]["bin"]
        v = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]
        cls.verifier_bin = v["bin"]
        cls.pk = bytes.fromhex("0000000600000003") + bytes(range(16)) + bytes([5]) * 32

    def setUp(self):
        self.chain = Chain()
        self.verifier = self.chain.deploy(self.verifier_bin)
        self.acct = self.chain.deploy(self.bin, ["address", "bytes"], [self.verifier, self.pk])

    def tx(self, nonce, h):
        self.chain.transact(self.acct, calldata("setTx(uint256,bytes32)", ["uint256", "bytes32"], [nonce, h]))

    def claim(self, verifier, key, h, present=True):
        self.chain.transact(self.acct, calldata("setClaim(address,bytes32,bytes32,bool)",
                                                ["address", "bytes32", "bytes32", "bool"], [verifier, key, h, present]))

    def validates(self, q) -> bool:
        return self.chain.transact(self.acct, calldata("validate(uint32)", ["uint32"], [q])).status == 1

    def rotate(self, new_pk, nonce, label, possession=True) -> int:
        """A rotation transaction at `nonce`; with `possession`, the new tree's key 1023 signed it (its claim exists)."""
        h = keccak(label)
        self.tx(nonce, h)
        if possession:
            self.claim(self.verifier, claim_key(new_pk, 1023), h)
        call = calldata("selfCall(bytes)", ["bytes"], [calldata("rotateLms(bytes)", ["bytes"], [new_pk])])
        return self.chain.transact(self.acct, call).status

    def test_claim_key_matches_the_verifier(self):
        out = self.chain.call(self.acct, calldata("claimKey(uint32)", ["uint32"], [513]))
        self.assertEqual(decode_output(["bytes32"], out)[0], claim_key(self.pk, 513))

    def test_window_of_four_keys_per_nonce(self):
        h = keccak(b"tx")
        self.tx(5, h)
        for q in range(16, 28):
            self.claim(self.verifier, claim_key(self.pk, q), h)
        accepted = [q for q in range(16, 28) if self.validates(q)]
        self.assertEqual(accepted, [20, 21, 22, 23])

    def test_claim_must_match_signature_hash_verifier_and_key(self):
        h = keccak(b"tx")
        self.tx(0, h)
        self.claim(self.verifier, claim_key(self.pk, 0), keccak(b"another tx"))
        self.assertFalse(self.validates(0))
        self.claim(to_checksum_address("0x" + "cd" * 20), claim_key(self.pk, 0), h)
        self.assertFalse(self.validates(0))
        self.claim(self.verifier, claim_key(self.pk, 1), h)
        self.assertFalse(self.validates(0))
        self.claim(self.verifier, claim_key(self.pk, 0), h)
        self.assertTrue(self.validates(0))

    def test_key_tree_exhausted(self):
        h = keccak(b"tx")
        self.tx(256, h)  # window would be 1024..1027
        self.claim(self.verifier, claim_key(self.pk, 1024), h)
        self.assertFalse(self.validates(1024))

    def test_scheme_changes_only_by_the_account(self):
        new_pk = bytes.fromhex("0000000600000003") + bytes(range(16, 32)) + bytes([6]) * 32
        rotate = calldata("rotateLms(bytes)", ["bytes"], [new_pk])
        self.assertEqual(self.chain.transact(self.acct, rotate).status, 0)  # an outsider
        self.assertEqual(self.rotate(new_pk, 9, b"rotation tx", possession=False), 0)  # no proof of possession
        self.assertEqual(self.rotate(new_pk, 9, b"rotation tx"), 1)
        base = decode_output(["uint64"], self.chain.call(self.acct, calldata("epochNonceBase()", [], [])))[0]
        self.assertEqual(base, 10)
        # nonce 10 is relative nonce 0 of the new key tree: keys 0..3 of the new public key
        h = keccak(b"next tx")
        self.tx(10, h)
        self.claim(self.verifier, claim_key(self.pk, 0), h)  # old key: refused
        self.assertFalse(self.validates(0))
        self.claim(self.verifier, claim_key(new_pk, 0), h)
        self.assertTrue(self.validates(0))

    def test_leansphincs_scheme_and_back(self):
        lean = keccak(b"a leanSPHINCS public key")
        switch = calldata("switchToLeanSphincs(bytes32)", ["bytes32"], [lean])
        self.assertEqual(self.chain.transact(self.acct, switch).status, 0)  # an outsider
        h0 = keccak(b"switch tx")
        self.tx(2, h0)
        self_switch = calldata("selfCall(bytes)", ["bytes"], [switch])
        self.assertEqual(self.chain.transact(self.acct, self_switch).status, 0)  # no claim by the new key
        self.claim(LEANSPHINCS, lean, h0)
        self.assertEqual(self.chain.transact(self.acct, self_switch).status, 1)
        h = keccak(b"tx")
        self.tx(3, h)
        self.claim(self.verifier, claim_key(self.pk, 12), h)  # an LMS claim no longer approves
        self.assertFalse(self.validates(12))
        self.claim(LEANSPHINCS, lean, h)
        self.assertTrue(self.validates(0))
        # back to LMS with a new key tree (even the previous public key would differ in practice)
        new_pk = bytes.fromhex("0000000600000003") + bytes(range(32, 48)) + bytes([8]) * 32
        self.assertEqual(self.rotate(new_pk, 3, b"back to LMS"), 1)
        h2 = keccak(b"after")
        self.tx(4, h2)
        self.claim(LEANSPHINCS, lean, h2)
        self.assertFalse(self.validates(0))  # leanSPHINCS no longer approves
        self.claim(self.verifier, claim_key(new_pk, 0), h2)
        self.assertTrue(self.validates(0))

    def test_leansphincs_key_rotation(self):
        """leanSPHINCS to another leanSPHINCS key (the SDK's leanRotationTx): the current key approves the transaction,
        the new key must claim that same transaction (proof of possession), and afterwards only the new key approves."""
        a, b = keccak(b"lean key A"), keccak(b"lean key B")
        to = lambda k: calldata("selfCall(bytes)", ["bytes"], [calldata("switchToLeanSphincs(bytes32)", ["bytes32"], [k])])  # noqa: E731
        h0 = keccak(b"to A")
        self.tx(2, h0)
        self.claim(LEANSPHINCS, a, h0)
        self.assertEqual(self.chain.transact(self.acct, to(a)).status, 1)
        h1 = keccak(b"A to B")
        self.tx(3, h1)
        self.claim(LEANSPHINCS, a, h1)
        self.assertTrue(self.validates(0))
        self.assertEqual(self.chain.transact(self.acct, to(b)).status, 0)  # only the current key signed it
        self.claim(LEANSPHINCS, b, keccak(b"another tx"))  # a claim over another transaction is not possession
        self.assertEqual(self.chain.transact(self.acct, to(b)).status, 0)
        self.assertEqual(self.chain.transact(self.acct, to(b"\x00" * 32)).status, 0)
        self.claim(LEANSPHINCS, b, h1)
        self.assertEqual(self.chain.transact(self.acct, to(b)).status, 1)
        self.assertEqual(decode_output(["bytes32"], self.chain.call(self.acct, calldata("leanPublicKey()", [], [])))[0], b)
        h2 = keccak(b"after")
        self.tx(4, h2)
        self.claim(LEANSPHINCS, a, h2)
        self.assertFalse(self.validates(0))  # the old key no longer approves
        self.claim(LEANSPHINCS, b, h2)
        self.assertTrue(self.validates(0))

    def test_rotation_refuses_same_key_and_other_parameter_sets(self):
        self.assertEqual(self.rotate(self.pk, 1, b"same"), 0)  # refused even with a claim by the key
        h15 = bytes.fromhex("0000000700000003") + bytes(range(16)) + bytes([9]) * 32
        self.assertEqual(self.rotate(h15, 1, b"h15"), 0)

    def test_rotation_never_reinstalls_a_used_tree(self):
        """A, B, A and A, leanSPHINCS, A are refused: a reinstalled tree would make its used one-time keys valid again."""
        b = bytes.fromhex("0000000600000003") + bytes(range(64, 80)) + bytes([1]) * 32
        c = bytes.fromhex("0000000600000003") + bytes(range(80, 96)) + bytes([2]) * 32
        self.assertEqual(self.rotate(b, 3, b"to B"), 1)
        self.assertEqual(self.rotate(self.pk, 4, b"back to A"), 0)  # with its proof of possession, still refused
        # through leanSPHINCS: switch, then try to come back to A or B
        lean = keccak(b"lean key")
        h = keccak(b"switch")
        self.tx(5, h)
        self.claim(LEANSPHINCS, lean, h)
        switch = calldata("selfCall(bytes)", ["bytes"], [calldata("switchToLeanSphincs(bytes32)", ["bytes32"], [lean])])
        self.assertEqual(self.chain.transact(self.acct, switch).status, 1)
        for old in (self.pk, b):
            self.assertEqual(self.rotate(old, 6, b"back to " + old[:4]), 0)
        self.assertEqual(self.rotate(c, 6, b"to C"), 1)  # a new tree is fine
        used = lambda pk: decode_output(["bool"], self.chain.call(self.acct, calldata("lmsKeyUsed(bytes32)", ["bytes32"], [keccak(pk)])))[0]  # noqa: E731
        self.assertTrue(used(self.pk) and used(b) and used(c))

    def test_constructor_checks(self):
        h15 = bytes.fromhex("0000000700000003") + bytes(range(16)) + bytes([9]) * 32
        with self.assertRaises(Exception):
            self.chain.deploy(self.bin, ["address", "bytes"], [self.verifier, h15])
        with self.assertRaises(Exception):
            self.chain.deploy(self.bin, ["address", "bytes"], [to_checksum_address("0x" + "ab" * 20), self.pk])

    def test_nonce_before_epoch_and_last_window(self):
        new_pk = bytes.fromhex("0000000600000003") + bytes(range(48, 64)) + bytes([7]) * 32
        self.assertEqual(self.rotate(new_pk, 9, b"rotation"), 1)
        h = keccak(b"old nonce")
        self.tx(9, h)
        self.claim(self.verifier, claim_key(new_pk, 0), h)
        self.assertFalse(self.validates(0))  # nonce 9 is before the new epoch (base 10)
        h = keccak(b"last window")
        self.tx(10 + 255, h)
        for q in (1019, 1020, 1023):
            self.claim(self.verifier, claim_key(new_pk, q), h)
        # 1023 is in the window but reserved for the rotation's proof of possession
        self.assertEqual([q for q in (1019, 1020, 1023) if self.validates(q)], [1020])


class NetworkBuildTest(unittest.TestCase):
    """The network build: QRACProofAccount reaches TXPARAM / HASCLAIM / APPROVE through the QRACFrameOps Yul helper.

    The local EVM does not know those opcodes, so the helper is also compiled with stand-ins of the same stack shape that
    reveal the operand order (NOT for TXPARAM, SUB SUB for HASCLAIM, a RETURN of the scope for APPROVE, a RETURN of the
    delegate for SETSELFDELEGATE), and the account runs against a Solidity mock with the helper's calldata interface.
    """

    STAND_INS = {'hex"b0"': 'hex"19"', 'hex"b4"': 'hex"0303"', 'hex"aa"': 'hex"50505f5260205ff3"',
                 'hex"a7"': 'hex"5f5260205ff3"'}

    @classmethod
    def setUpClass(cls):
        cls.real = compile_yul("hegota/QRACFrameOps.yul")
        cls.stand_in = compile_yul("hegota/QRACFrameOps.yul", cls.STAND_INS)
        c = compile_contracts("hegota/QRACProofAccountCore.sol", "hegota/QRACFrameOpsClient.sol",
                              "hegota/QRACProofAccount.sol", "hegota/test/QRACFrameOpsMock.sol")
        cls.account_bin = c["QRACProofAccount"]["bin"]
        cls.account_size = c["QRACProofAccount"]["runtime_size"]
        cls.mock_bin = c["QRACFrameOpsMock"]["bin"]
        cls.verifier_bin = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
        cls.pk = bytes.fromhex("0000000600000003") + bytes(range(16)) + bytes([5]) * 32

    def test_helper_has_the_four_opcodes_and_nothing_else_risky(self):
        code = bytes.fromhex(self.real["runtime"])
        used = list(opcodes(code + b"\x00\x00"))  # Yul output has no CBOR metadata: a zero length suffix
        for op in (0xB0, 0xB4, 0xAA, 0xA7):
            self.assertEqual(used.count(op), 1, hex(op))
        risky = {0x54, 0x55, 0x5C, 0x5D, 0xF0, 0xF1, 0xF2, 0xF4, 0xF5, 0xFA, 0xFF, *range(0xA0, 0xA5)}
        self.assertFalse(set(used) & risky, sorted(hex(o) for o in set(used) & risky))
        self.assertLess(len(code), 140)

    def test_helper_operand_order(self):
        chain = Chain()
        ops = chain.deploy(self.stand_in["bin"])
        word = lambda *xs: b"".join(x.to_bytes(32, "big") for x in xs)  # noqa: E731
        self.assertEqual(int.from_bytes(chain.call(ops, word(0, 8)), "big"), 2**256 - 1 - 8)  # TXPARAM(8)
        # HASCLAIM pops verifier, key, msg: verifier - key - msg = 1000 - 100 - 10
        self.assertEqual(int.from_bytes(chain.call(ops, word(1, 1000, 100, 10)), "big"), 890)
        self.assertEqual(int.from_bytes(chain.call(ops, word(2, 3)), "big"), 3)  # APPROVE gets the scope third
        self.assertEqual(int.from_bytes(chain.call(ops, word(3, 0xABCD)), "big"), 0xABCD)  # SETSELFDELEGATE: the delegate
        for bad in (word(0), word(0, 8, 1), word(1, 1, 2), word(2), word(3), word(3, 1, 2), word(4, 0), b""):
            self.assertEqual(chain.transact(ops, bad).status, 0, bad.hex())

    def test_network_account_validates_through_the_helper(self):
        chain = Chain()
        verifier = chain.deploy(self.verifier_bin)
        mock = chain.deploy(self.mock_bin)
        acct = chain.deploy(self.account_bin, ["address", "address", "bytes"], [verifier, mock, self.pk])
        h = keccak(b"a frame transaction")
        chain.transact(mock, calldata("setTx(uint256,bytes32)", ["uint256", "bytes32"], [5, h]))
        validate = lambda q: chain.transact(acct, calldata("validate(uint32)", ["uint32"], [q]))  # noqa: E731
        self.assertEqual(validate(21).status, 0)  # no claim yet
        chain.transact(mock, calldata("setClaim(address,bytes32,bytes32,bool)", ["address", "bytes32", "bytes32", "bool"],
                                      [verifier, claim_key(self.pk, 21), h, True]))
        r = validate(21)
        self.assertEqual(r.status, 1)
        approved = [lg for lg in r.logs if lg["topics"][0] == "0x" + keccak(text="Approved(uint256)").hex()]
        self.assertEqual(len(approved), 1)
        self.assertEqual(approved[0]["address"].lower(), acct.lower())  # APPROVE ran as the account
        self.assertEqual(int(approved[0]["data"], 16), 3)
        self.assertEqual(validate(25).status, 0)  # outside the window of nonce 5
        with self.assertRaises(Exception):
            chain.deploy(self.account_bin, ["address", "address", "bytes"],
                         [verifier, to_checksum_address("0x" + "ab" * 20), self.pk])
        print(f"\n  [hegota] network build: QRACProofAccount {self.account_size:,} bytes, "
              f"QRACFrameOps {len(self.real['runtime']) // 2} bytes")

    def test_network_account_with_a_leansphincs_key_from_the_constructor(self):
        """A 32-byte key installs leanSPHINCS (its claim key) from nonce 0: the protocol claim approves, any q, no window."""
        chain = Chain()
        verifier = chain.deploy(self.verifier_bin)
        mock = chain.deploy(self.mock_bin)
        lean = keccak(b"a 36-byte leanSPHINCS public key")
        acct = chain.deploy(self.account_bin, ["address", "address", "bytes"], [verifier, mock, lean])
        get = lambda sig, out: decode_output(out, chain.call(acct, calldata(sig, [], [])))[0]  # noqa: E731
        self.assertEqual((get("scheme()", ["uint8"]), get("leanPublicKey()", ["bytes32"]), get("lmsPublicKey()", ["bytes"])),
                         (2, lean, b""))
        h = keccak(b"a leanSPHINCS frame transaction")
        chain.transact(mock, calldata("setTx(uint256,bytes32)", ["uint256", "bytes32"], [900, h]))
        validate = lambda q: chain.transact(acct, calldata("validate(uint32)", ["uint32"], [q]))  # noqa: E731
        self.assertEqual(validate(0).status, 0)  # no claim yet
        set_claim = lambda v, k, m: chain.transact(mock, calldata("setClaim(address,bytes32,bytes32,bool)",  # noqa: E731
                                                                  ["address", "bytes32", "bytes32", "bool"], [v, k, m, True]))
        set_claim(verifier, lean, h)  # an LMS-verifier claim of the same key does not count
        self.assertEqual(validate(0).status, 0)
        set_claim(LEANSPHINCS, keccak(b"another key"), h)
        self.assertEqual(validate(0).status, 0)
        set_claim(LEANSPHINCS, lean, keccak(b"another transaction"))
        self.assertEqual(validate(0).status, 0)
        set_claim(LEANSPHINCS, lean, h)
        self.assertEqual(validate(0).status, 1)
        self.assertEqual(validate(1023).status, 1)  # stateless: q is not a one-time key here
        for bad in (bytes(32), b"\x01" * 31, b"\x01" * 33):  # a zero key, and lengths that are neither LMS nor leanSPHINCS
            with self.assertRaises(Exception):
                chain.deploy(self.account_bin, ["address", "address", "bytes"], [verifier, mock, bad])


if __name__ == "__main__":
    unittest.main()
