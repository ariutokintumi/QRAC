"""
leanSPHINCS (tools/qrac/leansphincs.py) against the known answers of ethereum/lean-sphincs formal/Tests/Spec.lean at
e03316d, the commit EIP-8141 2a8d5a46 pins: key generation, signing and verification byte for byte, the rejections the
specification tests, and EIP-8141's LEANSPHINCS_VERIFIER input.
"""

import json
import os
import unittest

from qrac import derive
from qrac import frametx_proof as fp
from qrac import leansphincs as L

HERE = os.path.dirname(os.path.abspath(__file__))
KAT = json.load(open(os.path.join(HERE, "..", "..", "packages", "sdk", "test", "leansphincs-kat.json"), encoding="utf-8"))
h = bytes.fromhex


class LeanSphincsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk = L.keygen(h(KAT["seed"]), KAT["profile_b"])

    def test_sizes(self):
        self.assertEqual((L.SIG, L.PK_LEN, L.MSG_LEN), (5646, 36, 36))
        self.assertEqual((L.SIG, L.PK_LEN), (fp.LEANSPHINCS_SIGNATURE_LENGTH, fp.LEANSPHINCS_PUBLIC_KEY_LENGTH))

    def test_keygen_matches_the_specification(self):
        sk = self.sk
        self.assertEqual(sk.P.hex(), KAT["P"])
        self.assertEqual(sk.prf.hex(), KAT["prf"])
        self.assertEqual(sk.kept[10][0].hex(), KAT["keptRoot"])
        self.assertEqual([s.hex() for s in sk.surrogates], KAT["surrogates"])
        self.assertEqual(sk.root.hex(), KAT["root"])
        self.assertEqual(sk.public_key.hex(), KAT["publicKey"])

    def test_sign_matches_the_specification(self):
        sig = L.sign(self.sk, h(KAT["message"]))
        self.assertEqual(sig.hex(), KAT["signature"])
        self.assertEqual(sig[:L.N].hex(), KAT["R"])
        self.assertEqual(int.from_bytes(h(KAT["R"]), "big") - int.from_bytes(h(KAT["R0"]), "big"), 52)
        self.assertEqual(L.sign(self.sk, h(KAT["message"])), sig)  # deterministic

    def test_verify_and_its_rejections(self):
        pk, m, sig = h(KAT["publicKey"]), h(KAT["message"]), h(KAT["signature"])
        self.assertTrue(L.verify(pk, m, sig))
        self.assertFalse(L.verify(pk, m[::-1], sig))
        self.assertFalse(L.verify(pk, m, sig[:-1] + bytes([sig[-1] ^ 1])))
        self.assertFalse(L.verify(pk, m, sig[:-1]))
        self.assertFalse(L.verify(pk, m + b"\x00", sig))
        self.assertTrue(L.verify(h(KAT["highPublicKey"]), m, h(KAT["highSignature"])))  # top leaf 2^18 - 1
        self.assertFalse(L.verify(h(KAT["highPublicKey"]), m, h(KAT["highSignature"]) + b"\x00"))
        # a signature that reaches the root of another key (one root bit flipped) is refused
        self.assertFalse(L.verify(h(KAT["rootBitPublicKey"]), m, h(KAT["rootBitSignature"])))

    def test_eip8141_verifier_input(self):
        msg = bytes(range(32))
        sig = L.sign_claim_message(self.sk, msg)
        pk = self.sk.public_key
        data = L.claim_key(pk) + msg + pk + sig
        self.assertEqual(L.claim_key(pk), fp.leansphincs_claim_key(pk))
        self.assertTrue(L.verifier(data))
        self.assertFalse(L.verifier(bytes(32) + data[32:]))           # wrong key
        self.assertFalse(L.verifier(data[:32] + bytes(32) + data[64:]))  # another msg
        self.assertEqual(len(pk + sig), fp.LEANSPHINCS_PROOF_LENGTH)

    def test_seed_derivation_is_its_own(self):
        seed = derive.mnemonic_to_seed(" ".join(["abandon"] * 23 + ["art"]))
        lean = derive.derive_leansphincs_seed(seed, 1337, 0, 0)
        lms_seed, _ = derive.derive_tree(seed, 1337, 0, 0)
        self.assertEqual(len(lean), 32)
        self.assertNotEqual(lean, lms_seed)
        self.assertNotEqual(lean, derive.derive_leansphincs_seed(seed, 1337, 1, 0))
        self.assertNotEqual(lean, derive.derive_leansphincs_seed(seed, 1337, 0, 1))


if __name__ == "__main__":
    unittest.main()
