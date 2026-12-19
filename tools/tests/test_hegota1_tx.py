"""
tools/qrac/hegota1.py, the transactions of the V2 contracts (hegota-devnet-1), against those contracts on a local EVM:

- every transaction passes the codec's static check (frametx_claim.FrameTx.check);
- each signed proof verifies the way the protocol will run it: the resolved claim followed by the proof, through
  QRACLMSClaimVerifierV2 (local EVM), leansphincs160.verifier or the secp256k1 verifier;
- the claim each frame states is byte for byte the one the V2 account or wallet tests with HASCLAIM: the helper mock
  answers only for the claims of the transaction's own proof frames, and validate(), switchToLeanSphincs() and
  initialize() approve or install with them;
- leanSPHINCS sends and migrations fit the public mempool's validation limit; LMS ones do not.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_account import Account  # noqa: E402
from eth_utils import keccak, to_checksum_address  # noqa: E402

from qrac import frametx_claim as fc  # noqa: E402
from qrac import frametx_proof as fp  # noqa: E402
from qrac import hegota1 as h1  # noqa: E402
from qrac import leansphincs160 as ls160  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import Chain, calldata, compile_contracts, decode_output  # noqa: E402

V2_FILES = ("hegota/v2/QRACProofAccountCoreV2.sol", "hegota/v2/QRACFrameOpsClientV2.sol",
            "hegota/v2/QRACProofAccountV2.sol", "hegota/v2/QRACDelegateWalletCoreV2.sol",
            "hegota/v2/QRACDelegateWalletV2.sol", "hegota/v2/test/QRACV2TestDoubles.sol")
CHAIN_ID = 7_000_001
EOA_KEY = bytes([7]) * 32  # public test value
TO = to_checksum_address("0x" + "5a" * 20)


def send(value: int) -> fc.Frame:
    return fc.Frame(fc.MODE_SENDER, 0, TO, fp.SEND_GAS, 0, value, b"")


class Hegota1TxTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts(*V2_FILES)
        cls.account_bin = c["QRACProofAccountV2Harness"]["bin"]
        cls.wallet_bin = c["QRACDelegateWalletV2Harness"]["bin"]
        cls.mock_bin = c["QRACFrameOpsMockV2"]["bin"]
        cls.verifier_bin = compile_contracts("hegota/v2/QRACLMSClaimVerifierV2.sol")["QRACLMSClaimVerifierV2"]["bin"]
        cls.tree = lms.lms_keygen(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4, bytes(range(40, 56)), bytes([3]) * 32)
        cls.pk = cls.tree.public_key()
        cls.lean = ls160.keygen(bytes([0x42]) * 32, 2)
        cls.lean2 = ls160.keygen(bytes([0x43]) * 32, 2)

    def setUp(self):
        self.chain = Chain()
        self.verifier = self.chain.deploy(self.verifier_bin)
        self.mock = self.chain.deploy(self.mock_bin)

    # ---------------------------------------------------------------- helpers

    def proves(self, tx: fc.FrameTx, index: int) -> bool:
        """Run proof frame `index` as the protocol would: its verifier on the resolved claim followed by the proof."""
        f = tx.frames[index]
        data = bytes(f.data)
        end = fc.claim_length(data)
        resolved = fc.resolve_claim(data, tx.sig_hash_40()) + data[end:]
        if fp._same_address(f.target, fc.LEANSPHINCS_VERIFIER):
            return ls160.verifier(resolved)
        if fp._same_address(f.target, fc.SECP256K1_VERIFIER):
            return fp.secp256k1_verifier(resolved[2:])  # key || msg || v || r || s, the devnet-0 verifier's input
        return self.chain.transact(f.target, resolved).status == 1

    def register_claims(self, tx: fc.FrameTx):
        """The mock answers HASCLAIM only for the claims (zero msg, as the account passes them) of this transaction."""
        for f in tx.frames:
            if f.mode == fc.MODE_PROOF:
                data = bytes(f.data)
                self.chain.transact(self.mock, calldata("setClaim(address,bytes,bool)", ["address", "bytes", "bool"],
                                                        [to_checksum_address(f.target), data[:fc.claim_length(data)], True]))

    def nonce(self, n: int):
        self.chain.transact(self.mock, calldata("setNonce(uint256)", ["uint256"], [n]))

    # ---------------------------------------------------------------- tests

    def test_lms_sends_in_both_claim_forms(self):
        for m in (32, 40):
            with self.subTest(m=m):
                self.setUp()
                acct = self.chain.deploy(self.account_bin, ["address", "address", "bytes", "uint8"],
                                         [self.verifier, self.mock, self.pk, m])
                build = lambda limit: h1.lms_send_tx(CHAIN_ID, acct, 6, 25, self.pk, self.verifier, [send(10**15)],  # noqa: E731
                                                     limit, 10**15, 10**9, claim_bytes=m, deadline=1_900_000_000)
                tx, steps = h1.fit_claim_gas(build, self.tree, 25, m)
                signed = h1.sign_lms_claim(tx, self.tree, 25).check()
                self.assertEqual(signed.sig_hash_40(), tx.sig_hash_40())
                self.assertTrue(self.proves(signed, 0))
                # the fitted limit covers the verifier's execution and the network's cold access to it
                data = bytes(signed.frames[0].data)
                resolved = fc.resolve_claim(data, signed.sig_hash_40()) + data[fc.claim_length(data):]
                used = self.chain.transact(self.verifier, resolved).gas_used - 21_000 - sum(16 if b else 4 for b in resolved)
                self.assertLessEqual(used + fp.COLD_ACCOUNT_ACCESS, signed.frames[0].execution_gas, (m, steps, used))
                self.assertFalse(signed.fits_public_mempool())  # an LMS claim is over the 100,000 limit
                self.register_claims(signed)
                self.nonce(6)
                self.assertEqual(self.chain.transact(acct, bytes(signed.frames[2].data)).status, 1)  # VERIFY validate(25)
                with self.assertRaises(ValueError):  # another one-time key than the frame claims
                    h1.sign_lms_claim(tx, self.tree, 26)
        for bad in (lambda: h1.lms_send_tx(CHAIN_ID, TO, 0, 0, self.pk, self.verifier, [], 300_000, 0, 0, claim_bytes=36),
                    lambda: h1.lms_send_tx(CHAIN_ID, TO, 0, 1023, self.pk, self.verifier, [], 300_000, 0, 0),
                    lambda: h1.lms_send_tx(CHAIN_ID, TO, 0, 5, self.pk, None, [], 300_000, 0, 0),
                    lambda: h1.lms_send_tx(CHAIN_ID, TO, 0, 5, self.pk, self.verifier, [], 0, 0, 0)):
            with self.assertRaises(ValueError):
                bad()
        # fit_claim_gas refuses a build in another claim size or one that ignores the limit
        for m, build in ((32, lambda limit: h1.lms_send_tx(CHAIN_ID, TO, 0, 5, self.pk, self.verifier, [], limit, 0, 0, claim_bytes=40)),
                         (40, lambda limit: h1.lms_send_tx(CHAIN_ID, TO, 0, 5, self.pk, self.verifier, [], 1, 0, 0))):
            with self.assertRaises(ValueError):
                h1.fit_claim_gas(build, self.tree, 5, m)
        # signers refuse a frame whose msg is not the signature hash
        literal = fc.FrameTx(chain_id=CHAIN_ID, sender=TO, nonce=0, max_fee=0, max_priority_fee_per_gas=0, frames=[
            fc.proof_frame(self.verifier, fp.claim_key(self.pk, 5), self.pk + bytes(fp.SIGNATURE_LENGTH), 300_000, b"\x01" * 40),
            fc.proof_frame(fc.LEANSPHINCS_VERIFIER, self.lean.public_key, bytes(h1.LEAN_SIGNATURE_LENGTH), 23_600, b"\x01" * 40),
            fc.proof_frame(fc.SECP256K1_VERIFIER, bytes(12) + bytes.fromhex(Account.from_key(EOA_KEY).address[2:]),
                           bytes(65), 6_100, b"\x01" * 32)])
        for bad in (lambda: h1.sign_lms_claim(literal, self.tree, 5, 0), lambda: h1.sign_lean_claim(literal, self.lean, 1),
                    lambda: h1.sign_secp256k1(literal, EOA_KEY, 2)):
            with self.assertRaises(ValueError):
                bad()

    def test_lean_send_fits_and_matches_the_account(self):
        acct = self.chain.deploy(self.account_bin, ["address", "address", "bytes", "uint8"],
                                 [self.verifier, self.mock, self.lean.public_key, 40])
        tx = h1.lean_send_tx(CHAIN_ID, acct, 3, self.lean.public_key, [send(10**15)], 10**15, 10**9, deadline=1_900_000_000)
        signed = h1.sign_lean_claim(tx, self.lean).check()
        self.assertEqual(len(bytes(signed.frames[0].data)), 2 + 40 + 40 + 6_772)
        self.assertTrue(self.proves(signed, 0))
        self.assertTrue(signed.fits_public_mempool())
        self.register_claims(signed)
        self.assertEqual(self.chain.transact(acct, bytes(signed.frames[2].data)).status, 1)
        with self.assertRaises(ValueError):
            h1.sign_lean_claim(tx, self.lean2)  # not the key this frame claims
        # the signature is over the 40-byte hash: a proof frame resolved with another transaction's hash fails
        other = h1.lean_send_tx(CHAIN_ID, acct, 4, self.lean.public_key, [send(1)], 10**15, 10**9)
        data = bytes(signed.frames[0].data)
        self.assertFalse(ls160.verifier(fc.resolve_claim(data, other.sig_hash_40()) + data[82:]))

    def test_lean_rotation(self):
        acct = self.chain.deploy(self.account_bin, ["address", "address", "bytes", "uint8"],
                                 [self.verifier, self.mock, self.lean.public_key, 40])
        tx = h1.lean_rotation_tx(CHAIN_ID, acct, 9, self.lean.public_key, self.lean2.public_key, 10**15, 10**9)
        signed = h1.sign_lean_claim(h1.sign_lean_claim(tx, self.lean, 0), self.lean2, 1).check()
        self.assertTrue(self.proves(signed, 0) and self.proves(signed, 1))
        self.assertTrue(signed.fits_public_mempool())
        self.assertTrue(h1.lean_rotation_tx(CHAIN_ID, acct, 9, self.lean.public_key, self.lean2.public_key, 10**15, 10**9,
                                            deadline=1_900_000_000).fits_public_mempool())  # with an expiry frame too
        self.register_claims(signed)
        self.assertEqual(self.chain.transact(acct, bytes(signed.frames[2].data)).status, 1)
        r = self.chain.transact(acct, calldata("selfCall(bytes)", ["bytes"], [bytes(signed.frames[3].data)]))
        self.assertEqual(r.status, 1)
        self.assertEqual(decode_output(["bytes"], self.chain.call(acct, calldata("leanPublicKey()", [], [])))[0],
                         self.lean2.public_key)
        with self.assertRaises(ValueError):
            h1.lean_rotation_tx(CHAIN_ID, acct, 9, self.lean.public_key, self.lean.public_key, 0, 0)

    def migrate(self, tx: fc.FrameTx, expect: tuple):
        wallet = self.chain.deploy(self.wallet_bin, ["address", "address"], [self.verifier, self.mock])
        self.chain.transact(wallet, calldata("setCode(bytes)", ["bytes"], [bytes.fromhex("ef0101") + bytes.fromhex(wallet[2:])]))
        self.register_claims(tx)
        self.nonce(tx.nonce)
        init = bytes(tx.frames[4].data)
        self.assertEqual(self.chain.transact(wallet, calldata("selfCall(bytes)", ["bytes"], [init])).status, 1)
        get = lambda sig, out: decode_output([out], self.chain.call(wallet, calldata(sig, [], [])))[0]  # noqa: E731
        self.assertEqual((get("scheme()", "uint8"), get("lmsClaimBytes()", "uint8"), get("epochNonceBase()", "uint64")), expect)

    def test_lms_migration(self):
        eoa = Account.from_key(EOA_KEY).address
        wallet = to_checksum_address("0x" + "77" * 20)
        for m in (32, 40):
            with self.subTest(m=m):
                self.setUp()
                build = lambda limit, m=m: h1.lms_migration_tx(CHAIN_ID, eoa, 4, wallet, self.pk, self.verifier,  # noqa: E731
                                                               limit, 10**15, 10**9, claim_bytes=m)
                tx, _ = h1.fit_claim_gas(build, self.tree, fp.POSSESSION_KEY, m)
                signed = h1.sign_lms_claim(h1.sign_secp256k1(tx, EOA_KEY, 0), self.tree, fp.POSSESSION_KEY, 1).check()
                self.assertTrue(self.proves(signed, 0) and self.proves(signed, 1))
                self.assertEqual(bytes(signed.frames[3].data), fp.set_delegate_data(wallet))
                self.migrate(signed, (1, m, 5))
                with self.assertRaises(ValueError):
                    h1.sign_secp256k1(tx, bytes([8]) * 32, 0)  # another ECDSA key

    def test_lean_migration_fits_the_public_mempool(self):
        eoa = Account.from_key(EOA_KEY).address
        tx = h1.lean_migration_tx(CHAIN_ID, eoa, 0, to_checksum_address("0x" + "77" * 20), self.lean.public_key,
                                  10**15, 10**9, claim_bytes=32)
        signed = h1.sign_lean_claim(h1.sign_secp256k1(tx, EOA_KEY, 0), self.lean, 1).check()
        self.assertTrue(self.proves(signed, 0) and self.proves(signed, 1))
        self.assertTrue(signed.fits_public_mempool())
        self.migrate(signed, (2, 32, 1))

    def test_argument_checks(self):
        self.assertEqual(h1.lms_claim_message(bytes(range(40)), 40), keccak(text="QRAC.FrameClaim.v2") + bytes(range(40)))
        self.assertEqual(h1.lms_claim_message(bytes(range(40)), 32), keccak(text="QRAC.FrameClaim.v1") + bytes(range(32)))
        for bad in (lambda: h1.lms_claim_message(bytes(32), 32), lambda: h1.initialize_data(self.pk, 0),
                    lambda: h1.initialize_data(bytes(40), 40), lambda: h1.initialize_data(self.pk[:-1], 40),
                    lambda: h1.lean_proof_frame(self.lean.public_key[:36]),
                    lambda: h1.account_creation_args(TO, TO, self.pk, 64)):
            with self.assertRaises(ValueError):
                bad()

    def test_sdk_vectors_and_bytecode_are_current(self):
        """The SDK's port is checked against these files (packages/sdk/test/offline.mjs): they must be what the Python
        reference and the compiler give now."""
        import json

        sys.path.insert(0, os.path.dirname(HERE))
        import gen_hegota1_vectors as gen

        with open(gen.OUT, encoding="utf-8") as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(gen.build())))
        with open(gen.BYTECODE_OUT, encoding="utf-8") as f:
            self.assertEqual(f.read().replace("\r\n", "\n"), gen.bytecode_module())


if __name__ == "__main__":
    unittest.main()
