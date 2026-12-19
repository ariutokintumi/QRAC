"""The hegota-devnet-1 frame codec (tools/qrac/frametx_claim.py) against the EIP-8141 test vectors.

tools/tests/data/eip8141-tx-hash-vectors-d2bd6d42.json is assets/eip-8141/transaction-hash-vectors.json of ethereum/EIPs
(identical at master d2bd6d42 and a9f19931, 18 Dec 2026, CC0). eip8141-pr12932-mixed-signatures-4cebdca7.json is
assets/eip-8141/mixed-signatures.json of EIPs PR 12932 at its head 4cebdca7 (40-byte leanSPHINCS claims; open).
"""

import json
import os
import unittest

import rlp
from eth_utils import keccak

from qrac import frametx_claim as fc

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    with open(os.path.join(HERE, "data", name), encoding="utf-8") as f:
        return json.load(f)


def b(h):
    return bytes.fromhex(h[2:])


class TestVectors(unittest.TestCase):
    def test_eip_vectors(self):
        vectors = load("eip8141-tx-hash-vectors-d2bd6d42.json")
        self.assertEqual(len(vectors), 11)
        for v in vectors:
            with self.subTest(v["name"]):
                tx = fc.FrameTx.from_raw(b(v["rawTransaction"]))
                self.assertEqual(tx.raw(), b(v["rawTransaction"]))
                self.assertEqual(tx.sig_hash_40(), b(v["wideSigHash"]))
                self.assertEqual(tx.sig_hash(), b(v["sigHash"]))
                self.assertEqual(tx.proof_digests(), [b(x) for x in v["proofDigests"]])
                self.assertEqual(tx.witness_hash(), b(v["witnessHash"]))
                self.assertEqual(tx.tx_hash(), b(v["txHash"]))
                self.assertEqual(tx.tx_hash("raw"), keccak(b(v["rawTransaction"])))
                if "resolvedClaims" in v:
                    self.assertEqual(tx.resolved_claims(), [b(x) for x in v["resolvedClaims"]])
                if "partial" in v and "signingPreimage" in v["partial"]:
                    pre = bytes([fc.TX_TYPE]) + rlp.encode(tx.rlp_payload(elide=True))
                    self.assertEqual(pre, b(v["partial"]["signingPreimage"]))
                tx.check()

    def test_pr12932_mixed_signatures(self):
        v = load("eip8141-pr12932-mixed-signatures-4cebdca7.json")
        tx = fc.FrameTx.from_raw(b(v["rawTransaction"]))
        self.assertEqual(bytes([fc.TX_TYPE]) + rlp.encode(tx.rlp_payload(elide=True)), b(v["signingPreimage"]))
        self.assertEqual(tx.sig_hash_40(), b(v["wideSigHash"]))
        self.assertEqual(tx.sig_hash(), b(v["sigHash"]))
        self.assertEqual(tx.proof_digests(), [b(x) for x in v["proofDigests"]])
        self.assertEqual(tx.witness_hash(), b(v["witnessHash"]))
        self.assertEqual(tx.tx_hash(), b(v["txHash"]))  # the witness form of EIPs master
        self.assertEqual(tx.resolved_claims(), [b(x) for x in v["resolvedClaims"]])
        # the 40-byte leanSPHINCS claim: 0x2828 || pk (40) || 40 zero bytes, resolved to the 40-byte signature hash
        lean = [f for f in tx.frames if f.mode == fc.MODE_PROOF and bytes(f.data)[:2] == b"\x28\x28"]
        self.assertEqual(len(lean), 1)
        key, msg, proof = fc.split_claim(lean[0].data)
        self.assertEqual((len(key), msg, len(proof)), (40, bytes(40), 6772))


class TestClaims(unittest.TestCase):
    def test_claim_length(self):
        key = bytes(range(1, 33))
        self.assertEqual(fc.claim_length(fc.encode_claim(key)), 66)
        self.assertEqual(fc.claim_length(fc.encode_claim(bytes(range(1, 41)), bytes(40))), 82)
        self.assertEqual(fc.claim_length(fc.encode_claim(bytes(range(1, 65)), b"\x07" * 64)), 130)
        for bad in (b"", b"\x20", bytes([31, 32]) + key + bytes(32), bytes([32, 65]) + key + bytes(65),
                    bytes([32, 32]) + bytes(32) + bytes(32), bytes([32, 32]) + key + bytes(31)):
            with self.assertRaises(ValueError):
                fc.claim_length(bad)

    def test_resolve_and_has_claim(self):
        sender = "0x1111111111111111111111111111111111111111"
        verifier = "0x2222222222222222222222222222222222222222"
        key = bytes(range(1, 33))
        frames = [fc.proof_frame(verifier, key, b"\x01\x02", 30_000, bytes(40)),
                  fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 50_000)]
        tx = fc.FrameTx(1, sender, frames, nonce=3, max_fee=10**15, max_priority_fee_per_gas=10**9).check()
        h40 = tx.sig_hash_40()
        self.assertEqual(tx.resolved_claims(), [bytes([32, 40]) + key + h40])
        self.assertTrue(tx.has_claim(verifier, fc.encode_claim(key, bytes(40))))  # zero msg = the signature hash
        self.assertTrue(tx.has_claim(verifier, fc.encode_claim(key, h40)))  # or the hash itself
        self.assertFalse(tx.has_claim(verifier, fc.encode_claim(key, bytes(32))))  # another length: another claim
        self.assertFalse(tx.has_claim(sender, fc.encode_claim(key, bytes(40))))  # another verifier
        self.assertFalse(tx.has_claim(verifier, fc.encode_claim(key, bytes(40)) + b"\x00"))  # slice longer than the claim
        # a literal zero message of another length is literal
        self.assertEqual(fc.resolve_claim(fc.encode_claim(key, bytes(33)), h40), fc.encode_claim(key, bytes(33)))
        # the proof is not signed, its length is
        same = fc.with_proof(tx, 0, b"\x09\x09")
        self.assertEqual(same.sig_hash_40(), h40)
        self.assertNotEqual(same.tx_hash(), tx.tx_hash())
        self.assertEqual(same.tx_hash(mode="sighash"), tx.tx_hash(mode="sighash"))
        with self.assertRaises(ValueError):
            fc.with_proof(tx, 0, b"\x01")

    def test_gas(self):
        sender = "0x1111111111111111111111111111111111111111"
        tx = fc.FrameTx(1, sender, [fc.Frame(fc.MODE_SENDER, 0, None, 50_000)])
        self.assertEqual(tx.intrinsic_gas(), 9_000 + 475)
        proof = fc.FrameTx(1, sender, [fc.proof_frame(fc.LEANSPHINCS_VERIFIER, bytes(range(1, 41)), bytes(6772), 23_600, bytes(40)),
                                       fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 40_000)])
        claim = bytes([40, 40]) + bytes(range(1, 41)) + bytes(40)
        self.assertEqual(proof.intrinsic_gas(), 9_000 + 2 * 475 + 4 * (fc.tokens_in(claim) + 4 * 6772))
        self.assertTrue(proof.fits_public_mempool())


class TestCrossVectors(unittest.TestCase):
    def test_stored_cross_vectors_are_current(self):
        """The file the JavaScript port is checked against (packages/sdk/test/offline.mjs) matches this reference."""
        import gen_claim_vectors
        self.assertEqual(load("frametx-claim-cross.json"), gen_claim_vectors.cases())

    def test_check_refuses(self):
        sender = "0x1111111111111111111111111111111111111111"
        key = bytes(range(1, 33))
        good = fc.proof_frame(fc.SECP256K1_VERIFIER, key, b"", 3_000)
        verify = fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 30_000)
        fc.FrameTx(1, sender, [good, verify]).check()
        bad = [
            [verify, good],  # proof frames lead the list
            [fc.Frame(fc.MODE_PROOF, 0, fc.SECP256K1_VERIFIER, 3_000, 0, 0, bytes([32, 32]) + bytes(64)), verify],  # zero key
            [fc.Frame(fc.MODE_PROOF, 0, fc.SECP256K1_VERIFIER, 3_000, 0, 0, bytes([32, 32]) + key), verify],  # short claim
            [fc.fp.Frame(fc.MODE_PROOF, 0, fc.SECP256K1_VERIFIER, 3_000, 0, 0, fc.encode_claim(key)), verify],  # devnet-0 frame
            [fc.Frame(fc.MODE_PROOF, 4, fc.SECP256K1_VERIFIER, 3_000, 0, 0, fc.encode_claim(key)), verify],  # flags
        ]
        for frames in bad:
            with self.assertRaises(ValueError):
                fc.FrameTx(1, sender, frames).check()
        with self.assertRaises(ValueError):
            fc.encode_claim(bytes(range(1, 33)) * 9)  # 288 bytes: no wrap of the length byte

    def test_floor(self):
        sender = "0x1111111111111111111111111111111111111111"
        tx = fc.FrameTx(1, sender, [fc.proof_frame(fc.LEANSPHINCS_VERIFIER, bytes(range(1, 41)), bytes(6772), 23_600, bytes(40))])
        content = len(rlp.encode(tx.frames[0].rlp()))
        self.assertEqual(tx.floor_gas(), 9_000 + 64 * content)
        self.assertEqual(tx.max_gas(), max(tx.intrinsic_gas() + 23_600, tx.floor_gas()))


if __name__ == "__main__":
    unittest.main()
