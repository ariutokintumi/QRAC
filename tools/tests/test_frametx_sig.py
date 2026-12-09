"""
Frame transactions for the `frame-sig-8250` profile (Daisugi): codec checks against live transactions and the rules
of the reference client, then the QRAC path end to end on a local EVM: the sig hash, the message the LMS key signs, a
real LMS signature checked by the real LMSVerifier, and the nonce key the account requires.

The VERIFY frame itself (validateFrameTx with the EIP-8141 opcodes) cannot run on the local EVM; its contract logic is
the one tested on the November devnet, and on Daisugi it is checked with eth_estimateGas before anything is sent.
"""

import json
import os
import random
import sys
import unittest
from dataclasses import replace

import rlp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_abi import encode  # noqa: E402
from eth_utils import keccak  # noqa: E402

from qrac import frametx_sig as ft  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import Chain, calldata, compile_contracts, decode_output  # noqa: E402

VECTORS = os.path.join(HERE, "..", "vectors", "daisugi-frametx.json")
QRAC_VECTORS = os.path.join(HERE, "..", "vectors", "daisugi-qrac-txs.json")
FACTORY = "0x96F12dA4773144d23cb5ECea18C97921f11DaE1D"
IMPLEMENTATION = "0xb5683737d311F71b7a78d0eC59ab09bCCB044fab"
DAISUGI = 701563864
ACCOUNT = "0x1111111111111111111111111111111111111111"
RECIPIENT = "0x2222222222222222222222222222222222222222"


def anchor_v1(account, leaf, sig_len=2508):
    """ANCHOR_V1: the account calls itself, no value, no data, no expiry; VERIFY 320,000 + 100,000, SENDER 30,000,
    priority fee 2 gwei, max_fee = (frame limits + 150,000) x 10 gwei."""
    tx = ft.qrac_tx(DAISUGI, account, 0, leaf, [ft.Frame(ft.MODE_SENDER, 0, account, 30_000, 0, 0)], sig_len, 0, 2 * 10**9,
                    deadline=None, verify_gas=320_000, verify_state_gas=100_000)
    return replace(tx, max_fee=(tx.total_gas() + 150_000) * 10 * 10**9)


def transfer(account=ACCOUNT, leaf=7, epoch=0, value=10**15, sig_len=2508, deadline=None):
    return ft.qrac_tx(DAISUGI, account, epoch, leaf, [ft.Frame(ft.MODE_SENDER, 0, RECIPIENT, 60_000, 0, value)],
                      sig_len, max_fee=10**16, max_priority_fee_per_gas=2 * 10**9, deadline=deadline)


class CodecTest(unittest.TestCase):

    def test_live_transactions_rebuild_their_hash(self):
        with open(VECTORS, encoding="utf-8") as f:
            data = json.load(f)
        self.assertGreater(len(data["transactions"]), 0)
        for j in data["transactions"]:
            tx = ft.FrameTx.from_rpc(j)
            self.assertEqual("0x" + tx.tx_hash().hex(), j["hash"].lower())
            self.assertEqual(tx.raw()[0], 0x06)

    def test_live_qrac_transactions_rebuild_their_hash(self):
        """The first QRAC transaction and the one that created its own account, both included on Daisugi."""
        with open(QRAC_VECTORS, encoding="utf-8") as f:
            data = json.load(f)
        layouts = []
        for j in data["transactions"]:
            tx = ft.FrameTx.from_rpc(j)
            self.assertEqual("0x" + tx.tx_hash().hex(), j["hash"].lower())
            self.assertEqual(tx.nonce, 0)
            self.assertEqual(len(tx.nonce_keys), 1)
            self.assertEqual([s.scheme for s in tx.signatures], [ft.SCHEME_ARBITRARY])
            self.assertEqual(len(tx.signatures[0].signature), 2508)
            layouts.append([f.mode for f in tx.frames])
        self.assertIn([ft.MODE_VERIFY, ft.MODE_VERIFY, ft.MODE_SENDER], layouts)
        self.assertIn([ft.MODE_VERIFY, ft.MODE_DEFAULT, ft.MODE_VERIFY, ft.MODE_SENDER], layouts)

    def test_self_deploy_frame_and_predicted_address(self):
        """The deploy frame of the live self-creating transaction mints exactly the transaction's sender."""
        from eth_abi import decode
        with open(QRAC_VECTORS, encoding="utf-8") as f:
            j = next(t for t in json.load(f)["transactions"] if len(t["frames"]) == 4)
        tx = ft.FrameTx.from_rpc(j)
        deploy = tx.frames[1]
        self.assertEqual((deploy.mode, deploy.flags, deploy.value), (ft.MODE_DEFAULT, 0, 0))
        self.assertEqual(deploy.target.lower(), FACTORY.lower())
        self.assertEqual(bytes(deploy.data[:4]), keccak(text="mint(bytes)")[:4])
        public_key = decode(["bytes"], bytes(deploy.data[4:]))[0]
        self.assertEqual(len(public_key), 56)
        init = (bytes.fromhex("3d602d80600a3d3981f3363d3d373d3d3d363d73") + bytes.fromhex(IMPLEMENTATION[2:])
                + bytes.fromhex("5af43d82803e903d91602b57fd5bf3"))
        predicted = keccak(b"\xff" + bytes.fromhex(FACTORY[2:]) + keccak(public_key) + keccak(init))[12:]
        self.assertEqual("0x" + predicted.hex(), tx.sender.lower())
        self.assertEqual(tx.nonce_keys, [ft.frame_nonce_key(0, 1)])  # a new account: key epoch 0
        # prefix execution limits within the devnet's 500,000 validation limit
        self.assertLessEqual(sum(f.execution_gas for f in tx.frames[:3]) + 100, 500_000)

    def test_anchor_v1_matches_the_live_restoring_transaction(self):
        """The Daisugi page's restoring transaction has a frozen format (ANCHOR_V1 in apps/web/js/frametx-sig.js)."""
        with open(QRAC_VECTORS, encoding="utf-8") as f:
            live = next(t for t in json.load(f)["transactions"] if len(t["frames"]) == 2)
        tx = ft.FrameTx.from_rpc(live)
        leaf = (tx.nonce_keys[0] - 1) & 0xFFFFFFFF
        built = anchor_v1(tx.sender, leaf)
        self.assertEqual(built.sig_hash(), tx.sig_hash())
        self.assertEqual(ft.with_signature(built, 0, tx.signatures[0].signature).tx_hash().hex(), live["hash"][2:].lower())

    def test_rpc_json_round_trip(self):
        for tx in (transfer(), transfer(deadline=1_900_000_000), replace(transfer(), nonce_keys=None, nonce=5),
                   ft.with_signature(transfer(), 0, b"\x09" * 2508)):
            back = ft.FrameTx.from_rpc(tx.rpc_json())
            self.assertEqual(back.raw(), tx.raw())
        self.assertNotIn("nonceKeys", replace(transfer(), nonce_keys=None).rpc_json())

    def test_payload_layout(self):
        tx = transfer()
        items = ft.decode_raw(tx.raw())
        self.assertEqual(len(items), 8)  # chain_id, nonce_keys, nonce, sender, frames, signatures, fees, blob hashes
        self.assertEqual(int.from_bytes(items[0], "big"), DAISUGI)
        self.assertEqual([int.from_bytes(k, "big") for k in items[1]], [ft.frame_nonce_key(0, 7)])
        self.assertEqual(items[2], b"")  # nonce_seq 0
        self.assertEqual(len(items[6]), 2)  # fees = [max_fee, max_priority_fee_per_gas]
        self.assertEqual(int.from_bytes(items[6][0], "big"), 10**16)
        self.assertEqual(items[7], [])
        self.assertEqual(len(ft.decode_raw(replace(tx, nonce_keys=None).raw())), 7)

    def test_absent_and_empty_nonce_keys_are_different_transactions(self):
        tx = transfer()
        self.assertNotEqual(replace(tx, nonce_keys=None).sig_hash(), replace(tx, nonce_keys=[]).sig_hash())

    def test_sig_hash_keeps_the_signature_length_not_its_bytes(self):
        tx = transfer()
        a = ft.with_signature(tx, 0, b"\x01" * 2508)
        b = ft.with_signature(tx, 0, b"\x02" * 2508)
        self.assertEqual(a.sig_hash(), tx.sig_hash())
        self.assertEqual(b.sig_hash(), tx.sig_hash())
        self.assertNotEqual(a.tx_hash(), b.tx_hash())
        self.assertNotEqual(ft.with_signature(tx, 0, b"\x01" * 2507).sig_hash(), tx.sig_hash())
        # the elided entry carries rlp(len) where the bytes were
        elided = ft.decode_raw(bytes([0x06]) + rlp.encode(tx.rlp_payload(elide=True)))
        self.assertEqual(int.from_bytes(elided[5][0][3], "big"), 2508)

    def test_explicit_msg_entry_is_not_elided(self):
        tx = replace(transfer(), signatures=[ft.Signature(ft.SCHEME_ARBITRARY, b"", b"\x07" * 32, b"\x01" * 10)])
        other = ft.with_signature(tx, 0, b"\x02" * 10)
        self.assertNotEqual(tx.sig_hash(), other.sig_hash())

    def test_sig_hash_covers_every_field(self):
        base = transfer()
        changed = [
            replace(base, chain_id=1),
            replace(base, nonce_keys=[ft.frame_nonce_key(0, 8)]),
            replace(base, nonce=1),
            replace(base, max_fee=base.max_fee + 1),
            replace(base, max_priority_fee_per_gas=1),
            replace(base, frames=base.frames[:-1] + [replace(base.frames[-1], target="0x" + "33" * 20)]),
            replace(base, frames=base.frames[:-1] + [replace(base.frames[-1], value=1)]),
        ]
        for tx in changed:
            self.assertNotEqual(tx.sig_hash(), base.sig_hash())

    def test_arbitrary_entry_has_no_signer_and_no_msg(self):
        s = transfer().signatures[0]
        self.assertEqual((s.scheme, s.signer, s.msg), (ft.SCHEME_ARBITRARY, b"", b""))

    def test_expiry_frame_shape(self):
        tx = transfer(deadline=1_800_000_000)
        f = tx.frames[0]
        self.assertEqual((f.mode, f.flags, f.value), (ft.MODE_VERIFY, 0, 0))
        self.assertEqual(f.target.lower(), ft.EXPIRY_VERIFIER.lower())
        self.assertEqual(f.data, (1_800_000_000).to_bytes(8, "big"))
        self.assertEqual(tx.frames[1].data, ft.VALIDATE_SELECTOR)

    def test_nonce_keys_hash(self):
        keys = [5, 1 << 200]
        self.assertEqual(ft.nonce_keys_hash(keys), keccak(encode(["uint256", "uint256", "uint256"], [2, *keys])))
        self.assertEqual(ft.nonce_keys_hash([]), keccak((0).to_bytes(32, "big")))


class QracPathTest(unittest.TestCase):
    """The pieces validateFrameTx checks, on the real contracts."""

    @classmethod
    def setUpClass(cls):
        V = "vendor/hegota-support/"
        c = compile_contracts("LMSVerifier.sol", "QRACAccount.sol", "QRACFrameAccount.sol", "QRACFrameFactory.sol",
                              V + "HegotaSupport.sol", V + "Devnet.sol", V + "Opcode.sol", V + "Params.sol",
                              V + "internal/HelperCalls.sol", V + "generated/HelperCode.sol")
        cls.chain = Chain()
        deployer = cls.chain.accounts[0]
        cls.verifier = cls.chain.deploy(c["LMSVerifier"]["bin"], sender=deployer)
        impl = cls.chain.deploy(c["QRACFrameAccount"]["bin"], ["address", "bytes"], [cls.verifier, b""], sender=deployer)
        cls.factory = cls.chain.deploy(c["QRACFrameFactory"]["bin"], ["address"], [impl], sender=deployer)
        rnd = random.Random(8141)
        cls.key = lms.lms_keygen(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4, rnd.randbytes(16), rnd.randbytes(32))
        pk = cls.key.public_key()
        cls.account = decode_output(["address"], cls.chain.call(cls.factory, calldata("predictAddress(bytes)", ["bytes"], [pk])))[0]
        cls.chain.transact(cls.factory, calldata("mint(bytes)", ["bytes"], [pk]), sender=deployer)
        cls.sig_len = lms.lms_signature_length(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4)

    def call(self, sig, types, args, out):
        return decode_output(out, self.chain.call(self.account, calldata(sig, types, args)))[0]

    def verify(self, message, signature):
        return decode_output(["bool"], self.chain.call(self.verifier, calldata(
            "verify(bytes,bytes,bytes)", ["bytes", "bytes", "bytes"], [self.key.public_key(), message, signature])))[0]

    def signed(self, leaf, **kw):
        tx = transfer(account=self.account, leaf=leaf, sig_len=self.sig_len, **kw)
        sig = self.key.sign(leaf, ft.frame_message(tx.sig_hash()))
        self.assertEqual(len(sig), self.sig_len)
        return ft.with_signature(tx, 0, sig)

    def test_frame_message_and_nonce_key_match_the_contract(self):
        h = keccak(b"any")
        self.assertEqual(self.call("frameMessage(bytes32)", ["bytes32"], [h], ["bytes"]), ft.frame_message(h))
        for epoch, leaf in ((0, 0), (0, 1023), (3, 17)):
            self.assertEqual(self.call("frameNonceKey(uint64,uint32)", ["uint64", "uint32"], [epoch, leaf], ["uint256"]),
                             ft.frame_nonce_key(epoch, leaf))

    def test_signed_transaction_verifies_on_chain(self):
        tx = self.signed(3, deadline=1_900_000_000)
        sig = tx.signatures[0].signature
        self.assertEqual(lms.lms_signature_leaf(sig), 3)  # validateFrameTx reads the leaf from the first 4 bytes
        self.assertEqual(int.from_bytes(sig[:4], "big"), 3)
        self.assertEqual(tx.nonce_keys, [ft.frame_nonce_key(0, 3)])
        self.assertEqual(tx.nonce, 0)
        self.assertEqual(tx.sig_hash(), replace(tx, signatures=[replace(tx.signatures[0], signature=bytes(self.sig_len))]).sig_hash())
        self.assertTrue(self.verify(ft.frame_message(tx.sig_hash()), sig))

    def test_tampered_transaction_fails_on_chain(self):
        tx = self.signed(4)
        sig = tx.signatures[0].signature
        for bad in (
            replace(tx, frames=tx.frames[:-1] + [replace(tx.frames[-1], target="0x" + "44" * 20)]),
            replace(tx, frames=tx.frames[:-1] + [replace(tx.frames[-1], value=tx.frames[-1].value * 10)]),
            replace(tx, max_fee=tx.max_fee * 10),
            replace(tx, chain_id=11155111),
            replace(tx, nonce_keys=[ft.frame_nonce_key(0, 5)]),
        ):
            self.assertFalse(self.verify(ft.frame_message(bad.sig_hash()), sig))

    def test_signature_is_bound_to_its_leaf_nonce_key(self):
        # validateFrameTx requires nonce_keys == [frameNonceKey(epoch, leaf of the signature)] and nonce_seq == 0
        tx = self.signed(6)
        leaf = int.from_bytes(tx.signatures[0].signature[:4], "big")
        self.assertEqual(tx.nonce_keys, [self.call("frameNonceKey(uint64,uint32)", ["uint64", "uint32"], [0, leaf], ["uint256"])])


if __name__ == "__main__":
    unittest.main()
