"""
leanSPHINCS:160-v1 (tools/qrac/leansphincs160.py) against the known answers of ethereum/lean-sphincs formal/Tests/Spec.lean
at 27c690a, the set the open EIPs PR 12932 proposes for LEANSPHINCS_VERIFIER: key generation, signing and verification
byte for byte, the rejections the specification tests, the verifier input of PR 12932 (with the PR's own signature too),
and QRAC's own seed label.
"""

import json
import os
import unittest

from qrac import derive
from qrac import frametx_claim as fc
from qrac import leansphincs160 as L

HERE = os.path.dirname(os.path.abspath(__file__))
KAT = json.load(open(os.path.join(HERE, "..", "..", "packages", "sdk", "test", "leansphincs160-kat.json"), encoding="utf-8"))
h = bytes.fromhex
PARTS = KAT["parts"]


class LeanSphincs160Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk = L.keygen(h(KAT["seed"]), KAT["profile_b"])

    def test_sizes(self):
        self.assertEqual((L.SIG, L.PK_LEN, L.MSG_LEN, len(L.FRAME)), (6772, 40, 40, 20))
        self.assertEqual(L.PROFILES, {"standard": (10, 130_687), "automated": (20, 33_981_680)})

    def test_keygen_matches_the_specification(self):
        sk = self.sk
        self.assertEqual(sk.P.hex(), PARTS["P"])
        self.assertEqual(sk.prf.hex(), PARTS["prf"])
        self.assertEqual(L.wots_secrets(sk.P, sk.S, 2, 0, 0)[0].hex(), PARTS["wotsSecret0"])
        self.assertEqual(L.wots_pk(sk.P, sk.S, 2, 0, 0).hex(), PARTS["wotsPk0"])
        self.assertEqual(L.wots_pk(sk.P, sk.S, 2, 0, 1023).hex(), PARTS["wotsPk1023"])
        self.assertEqual(sk.kept[10][0].hex(), PARTS["keptRoot"])
        self.assertEqual([s.hex() for s in sk.surrogates], PARTS["surrogates"])
        self.assertEqual(sk.root.hex(), PARTS["root"])
        self.assertEqual(sk.public_key.hex(), KAT["publicKey"])

    def test_sign_matches_the_specification(self):
        sig = L.sign(self.sk, h(KAT["message"]))
        self.assertEqual(sig.hex(), KAT["signature"])
        self.assertEqual(sig[:L.N].hex(), PARTS["R"])
        self.assertEqual(int.from_bytes(h(PARTS["R"]), "big") - int.from_bytes(h(PARTS["R0"]), "big"), 876)
        self.assertEqual(L.sign(self.sk, h(KAT["message"])), sig)  # deterministic
        self.assertIsNone(L.sign(self.sk, h(KAT["message"])[:36]))  # a 36-byte message is not one of this set

    def test_verify_and_its_rejections(self):
        pk, m, sig = h(KAT["publicKey"]), h(KAT["message"]), h(KAT["signature"])
        self.assertTrue(L.verify(pk, m, sig))
        self.assertFalse(L.verify(pk, m[::-1], sig))
        self.assertFalse(L.verify(pk, m, sig[:-1] + bytes([sig[-1] ^ 1])))
        hpk, hsig = h(KAT["highPublicKey"]), h(KAT["highSignature"])
        self.assertTrue(L.verify(hpk, m, hsig))  # top leaf 2^20 - 1
        self.assertFalse(L.verify(hpk, m, hsig[:-1]))
        self.assertFalse(L.verify(hpk, m, hsig + b"\x00"))
        # the one-time signature of layer 1 replaced by one at digit sum 376: only the sum check refuses it
        at = L.N + L.K * (L.A + 1) * L.N + (4 + L.V * L.N + 5 * L.N)
        wots = h(KAT["sum376Wots"])
        self.assertEqual(len(wots), 4 + L.V * L.N)
        sum376 = hsig[:at] + wots + hsig[at + len(wots):]
        self.assertNotEqual(sum376, hsig)
        self.assertFalse(L.verify(hpk, m, sum376))
        # a signature that reaches the root of another key (one root bit flipped) is refused
        self.assertFalse(L.verify(h(KAT["rootBitPublicKey"]), m, h(KAT["rootBitSignature"])))
        # a 144-bit signature or key is not one of this set
        self.assertFalse(L.verify(pk[:36], m[:36], sig[:5646]))

    def test_verifier_input_of_pr12932(self):
        """40 || 40 || pk || msg || signature: the claim of a proof frame with a zero 40-byte msg, resolved."""
        sk = self.sk
        pk = sk.public_key
        frame = fc.proof_frame(fc.LEANSPHINCS_VERIFIER, pk, bytes(6772), 23_600, bytes(40))
        tx = fc.FrameTx(705632405, "0x1111111111111111111111111111111111111111", [frame,
                        fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 40_000)], nonce=1, max_fee=10**16)
        h40 = tx.sig_hash_40()
        sig = L.sign_claim_message(sk, h40)
        signed = fc.with_proof(tx, 0, sig)
        self.assertEqual(signed.sig_hash_40(), h40)  # the proof is elided from what it signs
        data = signed.resolved_claims()[0] + sig
        self.assertEqual(len(data), 6854)
        self.assertTrue(L.verifier(data))
        self.assertFalse(L.verifier(bytes([40, 32]) + data[2:]))  # another msg length
        self.assertFalse(L.verifier(data[:2 + 40] + bytes(40) + data[82:]))  # the zero msg itself is not what was signed
        self.assertTrue(signed.has_claim(fc.LEANSPHINCS_VERIFIER, fc.encode_claim(pk, bytes(40))))
        # the PR's own mixed-signature vector: its leanSPHINCS proof, made by the PR's reference, verifies here
        v = json.load(open(os.path.join(HERE, "data", "eip8141-pr12932-mixed-signatures-4cebdca7.json"), encoding="utf-8"))
        ptx = fc.FrameTx.from_raw(h(v["rawTransaction"][2:]))
        i = [j for j, f in enumerate(ptx.frames) if f.mode == fc.MODE_PROOF and bytes(f.data)[:2] == b"\x28\x28"][0]
        proof = fc.split_claim(ptx.frames[i].data)[2]
        resolved = ptx.resolved_claims()[i]
        self.assertTrue(L.verifier(resolved + proof))
        self.assertFalse(L.verifier(resolved + proof[:-1] + bytes([proof[-1] ^ 1])))

    def test_seed_derivation_is_its_own(self):
        seed = derive.mnemonic_to_seed(" ".join(["abandon"] * 23 + ["art"]))
        s160 = derive.derive_leansphincs160_seed(seed, 1337, 0, 0)
        self.assertEqual(len(s160), 32)
        self.assertNotEqual(s160, derive.derive_leansphincs_seed(seed, 1337, 0, 0))  # never the 144-bit key's secret
        self.assertNotEqual(s160, derive.derive_leansphincs160_seed(seed, 1337, 1, 0))
        self.assertNotEqual(s160, derive.derive_leansphincs160_seed(seed, 1337, 0, 1))
        # pinned: the same value packages/sdk/test/offline.mjs checks the JavaScript deriveSeed against
        self.assertEqual(derive.derive_leansphincs160_seed(seed, 705632405, 2, 1).hex(),
                         "16d437a083de285d8d43b57498143abcf5d27f2ea5fadf13d748438b46995731")


if __name__ == "__main__":
    unittest.main()
