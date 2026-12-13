"""
EIP-8141 frame transactions with PROOF frames (tools/qrac/frametx_proof.py, spec at EIPs commit 4ac9c0fd), the
hegota-devnet-0 profile: encoding, signature hash with elided proofs, identifying hash, gas (intrinsic, frame-byte
floor), static validity, and QRAC transactions signed with a production LMS H10/W4 key, whose PROOF frame data is
checked by the real QRACLMSClaimVerifier on a local EVM.
"""

import os
import sys
import unittest
from dataclasses import replace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import rlp  # noqa: E402
from eth_utils import keccak  # noqa: E402

from qrac import frametx_proof as fp  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import Chain, calldata, compile_contracts  # noqa: E402
from eth_account import Account  # noqa: E402

ACCOUNT = "0x57be351EC269C8fbA85AE0c1F60BB5777844ac2e"
VERIFIER = "0x96F12dA4773144d23cb5ECea18C97921f11DaE1D"
TO = "0x8943545177806ED17B9F23F0a21ee5948eCaa776"
WALLET = "0x4C2F7092C2aE51D986bEFEe378e50BD4dB99C901"


def small_tx(proof=b"\x07" * 100, key=b"\x01" * 32, msg=bytes(32)):
    return fp.FrameTx(
        chain_id=7_000_001, sender=ACCOUNT, nonce=3, max_fee=10**15, max_priority_fee_per_gas=10**9,
        frames=[fp.proof_frame(VERIFIER, key, proof, 60_000, msg),
                fp.Frame(fp.MODE_VERIFY, fp.SCOPE_EXECUTION_AND_PAYMENT, None, 40_000, 0, 0, fp.validate_data(5)),
                fp.Frame(fp.MODE_SENDER, 0, TO, 30_000, 0, 10**12, b"")])


class CodecTest(unittest.TestCase):

    def test_hashes_match_the_spec_written_out(self):
        tx = small_tx()
        f0, f1, f2 = tx.frames
        n = lambda v: b"" if v == 0 else v.to_bytes((v.bit_length() + 7) // 8, "big")  # noqa: E731
        addr = lambda a: bytes.fromhex(a[2:])  # noqa: E731
        frames = [
            [n(3), b"", addr(VERIFIER), [n(60_000), b""], b"", [f0.data[:64], n(100)]],
            [n(1), n(3), b"", [n(40_000), b""], b"", f1.data],
            [n(2), b"", addr(TO), [n(30_000), b""], n(10**12), b""],
        ]
        payload = [n(7_000_001), [], n(3), addr(ACCOUNT), frames, [n(10**15), n(10**9)], []]
        sig_hash = keccak(b"\x06" + rlp.encode(payload))
        self.assertEqual(tx.sig_hash(), sig_hash)
        witness = keccak(keccak(b"\x07" * 100))
        self.assertEqual(tx.tx_hash(), keccak(b"\x06" + rlp.encode([sig_hash, witness])))
        frames[0][5] = f0.data
        self.assertEqual(tx.raw(), b"\x06" + rlp.encode(payload))

    def test_signature_hash_commits_to_proof_length_not_content(self):
        a, b = small_tx(b"\x07" * 100), small_tx(b"\x08" * 100)
        self.assertEqual(a.sig_hash(), b.sig_hash())
        self.assertNotEqual(a.tx_hash(), b.tx_hash())
        self.assertNotEqual(a.sig_hash(), small_tx(b"\x07" * 101).sig_hash())
        self.assertNotEqual(a.sig_hash(), small_tx(key=b"\x02" * 32).sig_hash())
        self.assertNotEqual(a.sig_hash(), small_tx(msg=b"\x03" * 32).sig_hash())
        # the identifying hash with no proof frame uses keccak(b"") as the witness hash
        plain = replace(a, frames=a.frames[1:])
        self.assertEqual(plain.tx_hash(), keccak(b"\x06" + rlp.encode([plain.sig_hash(), keccak(b"")])))

    def test_raw_round_trip_and_refusals(self):
        tx = small_tx()
        back = fp.FrameTx.from_raw(tx.raw())
        self.assertEqual(back.raw(), tx.raw())
        self.assertEqual(back.tx_hash(), tx.tx_hash())
        items = rlp.decode(tx.raw()[1:])
        items[1] = [b"\x01"]
        with self.assertRaises(ValueError):
            fp.FrameTx.from_raw(b"\x06" + rlp.encode(items))  # nonce keys are reserved on this profile
        with self.assertRaises(ValueError):
            fp.FrameTx.from_raw(b"\x02" + tx.raw()[1:])
        items = rlp.decode(tx.raw()[1:])
        items[2] = b"\x00\x03"
        with self.assertRaises(ValueError):
            fp.FrameTx.from_raw(b"\x06" + rlp.encode(items))  # non-canonical integer

    def test_gas_written_out(self):
        tx = small_tx()
        data0 = tx.frames[0].data
        tokens = (sum(1 if x == 0 else 4 for x in data0[:64]) + 4 * 100
                  + sum(1 if x == 0 else 4 for x in tx.frames[1].data))
        intrinsic = 12_000 + 3 * 475 + 4 * tokens + 6_000  # one frame sends value to another address
        self.assertEqual(tx.intrinsic_gas(), intrinsic)
        content = sum(len(rlp.encode(f.rlp())) for f in tx.frames)
        self.assertEqual(tx.floor_gas(), 12_000 + 64 * content)
        self.assertEqual(tx.max_gas(), max(intrinsic + 130_000, 12_000 + 64 * content))
        # value sent by the account to itself owes no TX_VALUE_COST
        self_send = replace(tx, frames=tx.frames[:2] + [replace(tx.frames[2], target=ACCOUNT)])
        self.assertEqual(self_send.intrinsic_gas(), intrinsic - 6_000)

    def test_frame_byte_floor_dominates_big_proofs(self):
        """A 2.6 KB LMS proof: the floor (64 gas per encoded byte) is above the standard intrinsic."""
        tx = small_tx(bytes(fp.PROOF_LENGTH))
        self.assertGreater(tx.floor_gas(), tx.intrinsic_gas())
        self.assertGreater(tx.floor_gas(), 64 * fp.PROOF_LENGTH)

    def test_static_validity(self):
        good = small_tx()
        good.check()
        bad = {
            "proof frame after another frame": [good.frames[1], good.frames[0], good.frames[2]],
            "proof frame with flags": [replace(good.frames[0], flags=1)] + good.frames[1:],
            "proof frame with state gas": [replace(good.frames[0], state_gas=1)] + good.frames[1:],
            "proof frame with zero key": [replace(good.frames[0], data=bytes(64))] + good.frames[1:],
            "proof data shorter than key || msg": [replace(good.frames[0], data=b"\x01" * 63)] + good.frames[1:],
            "value outside SENDER": [good.frames[0], replace(good.frames[1], value=1), good.frames[2]],
            "reserved flag": good.frames[:2] + [replace(good.frames[2], flags=8)],
            "execution approval for another target": good.frames[:2] + [replace(good.frames[2], flags=2)],
            "batch flag on the last frame": good.frames[:2] + [replace(good.frames[2], flags=4)],
            "batch before a VERIFY frame": [good.frames[0], fp.Frame(fp.MODE_SENDER, 4, TO), good.frames[1]],
            "two expiry frames": [good.frames[0], fp.expiry_frame(1), fp.expiry_frame(2)] + good.frames[1:],
            "malformed expiry frame": [good.frames[0], replace(fp.expiry_frame(1), data=b"\x01")] + good.frames[1:],
            "no frames": [],
        }
        for name, frames in bad.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    replace(good, frames=frames).check()
        with self.assertRaises(ValueError):
            replace(good, nonce=2**64 - 1).check()
        with self.assertRaises(ValueError):
            replace(good, frames=[replace(good.frames[0], execution_gas=2**24)] + good.frames[1:]).check()

    def test_set_delegate_and_constants(self):
        self.assertEqual(fp.SET_DELEGATE_SELECTOR, keccak(text="setDelegate(address)")[:4])
        d = fp.set_delegate_data(TO)
        self.assertEqual(len(d), fp.SET_DELEGATE_DATA_LENGTH)
        with self.assertRaises(ValueError):
            fp.set_delegate_data("0x" + "00" * 20)
        self.assertEqual(fp.VALIDATE_SELECTOR, keccak(text="validate(uint32)")[:4])
        self.assertEqual(fp.SIGNATURE_LENGTH, 2508)
        self.assertEqual(list(fp.key_window(5)), [20, 21, 22, 23])


class QracTransactionTest(unittest.TestCase):
    """A real H10/W4 key signs QRAC transactions; the real claim verifier checks the PROOF frame data."""

    @classmethod
    def setUpClass(cls):
        cls.key = lms.lms_keygen(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4, bytes(range(40, 56)), bytes([3]) * 32)
        cls.pk = cls.key.public_key()
        cls.chain = Chain()
        cls.verifier = cls.chain.deploy(compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"])

    def build(self, q, nonce=0, deadline=None):
        def at(limit):
            tx = fp.qrac_proof_tx(7_000_001, ACCOUNT, nonce, q, self.pk, self.verifier,
                                  [fp.Frame(fp.MODE_SENDER, 0, TO, fp.SEND_GAS, 0, 10**15)], limit, 0, 10**9, deadline)
            return replace(tx, max_fee=tx.max_gas() * 3 * 10**9)  # the fee follows the limit, and is signed too
        return fp.fit_claim_gas(at, self.key, q)

    def verifier_execution(self, tx, index=0):
        """Run the PROOF frame on the verifier as the protocol does: key || sig_hash || proof (zero msg resolved)."""
        data = bytes(tx.frames[index].data)
        call = data[:32] + tx.sig_hash() + data[64:]
        r = self.chain.transact(self.verifier, call)
        return r.status, r.gas_used - 21_000 - sum(16 if b else 4 for b in call)

    def test_sign_check_and_verify(self):
        q = 21
        tx, steps = self.build(q, nonce=5, deadline=1_900_000_000)
        tx.check()
        signed = fp.sign_claim(tx, self.key, q)
        self.assertEqual(signed.sig_hash(), tx.sig_hash())
        self.assertNotEqual(signed.tx_hash(), tx.tx_hash())
        proof = bytes(signed.frames[0].data)[64:]
        self.assertEqual(proof[:56], self.pk)
        self.assertTrue(lms.lms_verify(self.pk, fp.claim_message(tx.sig_hash()), proof[56:]))
        self.assertEqual(fp.signature_steps(proof[56:], self.key.I, fp.claim_message(tx.sig_hash())), steps)
        self.assertEqual([f.mode for f in signed.frames], [fp.MODE_PROOF, fp.MODE_VERIFY, fp.MODE_VERIFY, fp.MODE_SENDER])
        self.assertEqual(fp.FrameTx.from_raw(signed.raw()).tx_hash(), signed.tx_hash())
        status, _ = self.verifier_execution(signed)
        self.assertEqual(status, 1)
        # the same proof does not hold for a transaction with another hash
        other = replace(signed, max_priority_fee_per_gas=2 * 10**9)
        self.assertEqual(self.verifier_execution(other)[0], 0)
        with self.assertRaises(ValueError):
            fp.sign_claim(tx, self.key, 22)  # the frame claims key 21

    def test_claim_gas_model_and_limit(self):
        """The measured verifier gas follows the model, and the chosen limit always covers it."""
        worst = 0
        for q in (0, 7, 300, 1023):
            tx, steps = self.build(q)
            status, execution = self.verifier_execution(fp.sign_claim(tx, self.key, q))
            self.assertEqual(status, 1)
            model = fp.CLAIM_BASE_GAS + fp.CLAIM_GAS_PER_STEP * steps
            worst = max(worst, abs(execution - model))
            self.assertLessEqual(fp.COLD_ACCOUNT_ACCESS + execution, tx.frames[0].execution_gas)
            self.assertLessEqual(tx.frames[0].execution_gas, fp.claim_gas(fp.MAX_CLAIM_STEPS))
        self.assertLess(worst, 1_500, "the claim gas model drifted from the verifier")
        print(f"\n  [hegota] claim gas model within {worst} gas of the measured verifier")

    def test_lms_claim_is_over_the_public_mempool_limit(self):
        tx, _ = self.build(3)
        self.assertGreater(tx.frames[0].execution_gas, fp.MAX_VERIFY_GAS)
        self.assertFalse(tx.fits_public_mempool())
        lean_pk = bytes(range(36))
        lean = replace(tx, frames=[fp.proof_frame(fp.LEANSPHINCS_VERIFIER, fp.leansphincs_claim_key(lean_pk),
                                                  lean_pk + bytes(fp.LEANSPHINCS_SIGNATURE_LENGTH),
                                                  fp.LEANSPHINCS_GAS + fp.COLD_ACCOUNT_ACCESS)] + tx.frames[1:])
        self.assertTrue(lean.fits_public_mempool())  # 21,200 + 3,000 + VERIFY 60,000 (EIPs commit 2a8d5a46)
        import argparse
        import hegota
        # send and migrate stop before reserving a key when the prefix is over the limit, unless --over-limit
        self.assertTrue(hegota.over_limit_refused(tx, argparse.Namespace()))
        self.assertFalse(hegota.over_limit_refused(tx, argparse.Namespace(over_limit=True)))
        self.assertFalse(hegota.over_limit_refused(lean, argparse.Namespace()))
        self.assertEqual(len(bytes(lean.frames[0].data)) - 64, 5_682)
        with self.assertRaises(ValueError):
            fp.leansphincs_claim_key(bytes(32))
        print(f"\n  [hegota] QRAC LMS transaction: {len(fp.sign_claim(tx, self.key, 3).raw()):,} bytes, "
              f"max gas {tx.max_gas():,} (floor {tx.floor_gas():,}, claim limit {tx.frames[0].execution_gas:,})")

    def test_cli_builds_a_transaction_the_verifier_accepts(self):
        import hegota
        saved = hegota.base_fee
        hegota.base_fee = lambda: 10**9
        try:
            s = {"chain_id": 7_000_001, "account": ACCOUNT, "public_key": self.pk.hex(), "verifier": self.verifier,
                 "_lms": self.key}
            tx, steps = hegota.build(s, TO, 10**15, 22, 5, 1_900_000_000)
            first = {"max_fee": tx.max_fee, "max_priority_fee_per_gas": tx.max_priority_fee_per_gas}
            bumped, _ = hegota.build(s, TO, 10**15, 23, 5, 1_900_000_000, outbid=first)
        finally:
            hegota.base_fee = saved
        self.assertEqual(tx.max_fee, tx.max_gas() * (2 * 10**9 + hegota.PRIORITY_FEE))
        self.assertEqual(tx.frames[0].execution_gas, fp.FIRST_SEND_CLAIM_GAS)  # fixed until the devnet cost is known
        self.assertEqual(tx.frames[-1].state_gas, fp.NEW_ACCOUNT_STATE_GAS)  # value to an address that may not exist
        self.assertEqual(self.verifier_execution(fp.sign_claim(tx, self.key, 22))[0], 1)
        # a replacement beats both fees by more than 10% (the mempool replacement rule)
        self.assertGreater(bumped.max_fee * 10, first["max_fee"] * 11)
        self.assertGreater(bumped.max_priority_fee_per_gas * 10, first["max_priority_fee_per_gas"] * 11)


    def build_migration(self, nonce=4):
        eoa_key = bytes([7]) * 32
        def at(limit):
            tx = fp.migration_tx(7_000_001, Account.from_key(eoa_key).address, nonce, WALLET, self.pk, self.verifier,
                                 limit, 0, 10**9)
            return replace(tx, max_fee=tx.max_gas() * 3 * 10**9)
        tx, _ = fp.fit_claim_gas(at, self.key, fp.POSSESSION_KEY)
        return eoa_key, tx

    def test_migration_transaction(self):
        """An EOA moves to the delegate wallet: its ECDSA proof, the new tree's possession proof, the default code's
        approval, the set-delegate operation and initialize() in one atomic batch."""
        eoa_key, tx = self.build_migration()
        eoa = Account.from_key(eoa_key).address
        tx.check()
        self.assertEqual([f.mode for f in tx.frames],
                         [fp.MODE_PROOF, fp.MODE_PROOF, fp.MODE_VERIFY, fp.MODE_SENDER, fp.MODE_SENDER])
        self.assertEqual([f.flags for f in tx.frames], [0, 0, fp.SCOPE_EXECUTION_AND_PAYMENT, fp.FLAG_ATOMIC_BATCH, 0])
        self.assertEqual([f.target for f in tx.frames[2:]], [None, None, None])  # the EOA itself
        self.assertEqual(bytes(tx.frames[2].data), b"")  # the default code refuses VERIFY data
        self.assertEqual(bytes(tx.frames[3].data), fp.SET_DELEGATE_SELECTOR + bytes.fromhex(WALLET[2:]))
        self.assertEqual(bytes(tx.frames[4].data), calldata("initialize(bytes)", ["bytes"], [self.pk]))
        self.assertEqual(bytes(tx.frames[1].data)[:32], fp.claim_key(self.pk, 1023))
        signed = fp.sign_claim(fp.sign_secp256k1(tx, eoa_key), self.key, fp.POSSESSION_KEY, proof_index=1)
        self.assertEqual(signed.sig_hash(), tx.sig_hash())
        self.assertEqual(fp.FrameTx.from_raw(signed.raw()).tx_hash(), signed.tx_hash())
        # frame 0 holds for the spec's secp256k1 verifier, with the zero msg resolved to the signature hash
        d0 = bytes(signed.frames[0].data)
        self.assertEqual(d0[:32], bytes(12) + bytes.fromhex(eoa[2:]))
        self.assertTrue(fp.secp256k1_verifier(d0[:32] + tx.sig_hash() + d0[64:]))
        self.assertLessEqual(int.from_bytes(d0[97:129], "big"), fp.SECP256K1N // 2)
        self.assertFalse(fp.secp256k1_verifier(d0[:32] + keccak(b"other") + d0[64:]))
        # frame 1 holds for the real claim verifier
        self.assertEqual(self.verifier_execution(signed, 1)[0], 1)
        self.assertEqual(self.verifier_execution(replace(signed, nonce=5), 1)[0], 0)
        with self.assertRaises(ValueError):
            fp.sign_secp256k1(tx, bytes([8]) * 32)  # another key: the frame claims this EOA's address
        print(f"\n  [hegota] migration transaction: {len(signed.raw()):,} bytes, max gas {tx.max_gas():,} "
              f"(state {sum(f.state_gas for f in tx.frames):,}, possession claim limit {tx.frames[1].execution_gas:,})")

    def test_cli_migration_reserves_before_signing_and_never_signs_twice(self):
        """`migrate` against a fake node: the possession key is on disk before the signature exists, a second run
        re-sends the same bytes, and --new-tree keeps the old tree's state and beats its fees by 10%."""
        import argparse
        import json
        import tempfile

        import hegota
        names = ("STATE_DIR", "STATE", "rpc", "base_fee", "balance", "code_size", "call", "broadcast", "verify_migrated")
        saved = {n: getattr(hegota, n) for n in names}
        sent = []
        main_key = bytes([9]) * 32
        with tempfile.TemporaryDirectory() as d:
            helper = "0x" + hegota.opcode_helper(argparse.Namespace())["runtime"].lower()

            receipts = {}

            def fake_rpc(method, params=None):
                if method == "eth_getCode":
                    return helper if params[0] == TO else "0x"  # the opcode helper, and an EOA without code
                if method == "eth_getTransactionReceipt":
                    return receipts.get(params[0])
                return {"eth_chainId": hex(7_000_001), "eth_getTransactionCount": "0x0"}[method]

            def fake_call(to, sig, types=(), args=(), out=None):
                return {"scheme()": [255], "lmsClaimVerifier()": [self.verifier], "frameOps()": [TO]}[sig]

            def fake_broadcast(st, entry):
                with open(st["_path"], encoding="utf-8") as f:
                    on_disk = json.load(f)["journal"]
                sent.append((entry, on_disk))

            try:
                hegota.STATE_DIR, hegota.STATE = d, os.path.join(d, "state.json")
                hegota.rpc, hegota.base_fee, hegota.call = fake_rpc, (lambda: 10**9), fake_call
                hegota.balance, hegota.code_size = (lambda addr: 10**18), (lambda addr: 100)
                hegota.broadcast, hegota.verify_migrated = fake_broadcast, (lambda m, args: None)
                main = {"_path": hegota.STATE, "eoa_key": main_key.hex(), "eoa": Account.from_key(main_key).address,
                        "chain_id": 7_000_001, "frame_ops": TO, "verifier": self.verifier, "wallet": WALLET,
                        "journal": []}
                hegota.save(main)
                args = argparse.Namespace(name="migrated", amount="0.1", dry_run=False, new_tree=False,
                                          check_ecdsa=False, claim_gas=fp.FIRST_SEND_CLAIM_GAS,
                                          over_limit=True)
                with self.assertRaises(SystemExit):  # no LMS transaction included yet: the helper is not proven
                    hegota.cmd_migrate(args)
                proof = "0x" + "ab" * 32
                main["journal"] = [{"q": 0, "nonce": 1, "status": "included", "frames": [1, 1, 1], "tx_hash": proof}]
                hegota.save(main)
                with self.assertRaises(SystemExit):  # the journal alone is not proof: this node has no such receipt
                    hegota.cmd_migrate(args)
                receipts[proof] = {"frameReceipts": [{"status": "0x1"}] * 3}
                hegota.cmd_migrate(argparse.Namespace(**{**vars(args), "dry_run": True}))  # nothing reserved or signed
                m = hegota.load(hegota.state_path("migrated"))
                self.assertEqual((m["journal"], m["migrated"], sent), ([], False, []))
                with self.assertRaises(SystemExit):  # over MAX_VERIFY_GAS and no --over-limit: nothing reserved
                    hegota.cmd_migrate(argparse.Namespace(**{**vars(args), "over_limit": False}))
                self.assertEqual((hegota.load(hegota.state_path("migrated"))["journal"], sent), ([], []))
                hegota.cmd_migrate(argparse.Namespace(**{**vars(args), "dry_run": False}))
                entry, on_disk = sent[-1]
                self.assertEqual(on_disk[0]["q"], 1023)
                self.assertEqual(on_disk[0]["raw"], entry["raw"])  # persisted before broadcast
                tx = fp.FrameTx.from_raw(bytes.fromhex(entry["raw"][2:]))
                self.assertEqual(tx.sender, m["eoa"])
                d0 = bytes(tx.frames[0].data)
                self.assertTrue(fp.secp256k1_verifier(d0[:32] + tx.sig_hash() + d0[64:]))
                self.assertEqual(self.verifier_execution(tx, 1)[0], 1)
                self.assertEqual(bytes(tx.frames[1].data)[64:120].hex(), m["public_key"])
                # again: the same bytes, no new signature
                hegota.cmd_migrate(argparse.Namespace(**{**vars(args), "dry_run": False}))
                self.assertEqual(sent[-1][0]["raw"], entry["raw"])
                self.assertEqual(len(hegota.load(hegota.state_path("migrated"))["journal"]), 1)
                # an interrupted run (reserved, never signed) neither signs again nor re-sends: it asks for --new-tree
                path = hegota.state_path("migrated")
                with open(path, encoding="utf-8") as f:
                    whole = json.load(f)
                bare = [{k: v for k, v in e.items() if k not in ("raw", "tx_hash", "kind")} for e in whole["journal"]]
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({**whole, "journal": bare}, f)
                with self.assertRaises(SystemExit):
                    hegota.cmd_migrate(argparse.Namespace(**{**vars(args), "dry_run": False}))
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(whole, f)
                # --new-tree: the old state is kept, the new migration uses another tree and beats both fees by 10%
                hegota.cmd_migrate(argparse.Namespace(**{**vars(args), "dry_run": False, "new_tree": True}))
                again = fp.FrameTx.from_raw(bytes.fromhex(sent[-1][0]["raw"][2:]))
                self.assertNotEqual(bytes(again.frames[1].data)[64:120], bytes(tx.frames[1].data)[64:120])
                self.assertGreater(again.max_fee * 10, tx.max_fee * 11)
                self.assertGreater(again.max_priority_fee_per_gas * 10, tx.max_priority_fee_per_gas * 11)
                kept = [f for f in os.listdir(d) if f.startswith("migrated.") and f.endswith(".before-new-tree.json")]
                self.assertEqual(len(kept), 1)
                with open(os.path.join(d, kept[0]), encoding="utf-8") as f:
                    self.assertEqual(json.load(f)["public_key"], m["public_key"])
            finally:
                for n, v in saved.items():
                    setattr(hegota, n, v)


class CliJournalTest(unittest.TestCase):
    """tools/hegota.py: the journal decides alone which key signs, and four burnt keys never happen by accident."""

    def entry(self, q, nonce=5, deadline=None, raw=True, epoch=0):
        e = {"q": q, "nonce": nonce, "epoch": epoch, "status": "signed", "deadline": deadline,
             "max_fee": 10**15, "max_priority_fee_per_gas": 10**9}
        if raw:
            e["raw"], e["tx_hash"] = "0x06", "0x" + "11" * 32
        return e

    def test_plan_send(self):
        import hegota
        w, now = fp.key_window(5), 1_000
        self.assertEqual(hegota.plan_send([], 5, w, now), ("sign", 20, True, None))
        live = self.entry(20, deadline=now + 300)
        self.assertEqual(hegota.plan_send([live], 5, w, now), ("resend", live))  # same bytes, no new signature
        self.assertEqual(hegota.plan_send([live], 5, w, now, new_key=True), ("sign", 21, True, live))  # outbid it
        expired = self.entry(20, deadline=now - 1)
        self.assertEqual(hegota.plan_send([expired], 5, w, now), ("sign", 21, True, None))
        reserved_only = self.entry(20, raw=False)  # crashed between reserve and sign: still used
        self.assertEqual(hegota.plan_send([reserved_only], 5, w, now), ("sign", 21, True, None))
        three = [self.entry(q, deadline=now - 1) for q in (20, 21, 22)]
        with self.assertRaises(hegota.SendRefused):
            hegota.plan_send(three, 5, w, now)  # the last key needs --last-key
        self.assertEqual(hegota.plan_send(three, 5, w, now, last_key=True), ("sign", 23, False, None))  # no expiry
        last = self.entry(23, deadline=None)
        self.assertEqual(hegota.plan_send(three + [last], 5, w, now + 10**9)[0], "resend")  # never expires
        with self.assertRaises(hegota.SendRefused):
            hegota.plan_send([self.entry(q, raw=False) for q in w], 5, w, now)

    def test_used_keys_ignore_remote_data(self):
        import hegota
        # an entry recorded under another epoch (as an RPC might report) still blocks its key
        self.assertEqual(hegota.plan_send([self.entry(20, raw=False, epoch=7)], 5, fp.key_window(5), 0),
                         ("sign", 21, True, None))
        self.assertEqual(hegota.used_keys({"journal": [self.entry(20, epoch=7)]}), {20})

    def test_reserve_key_is_persisted_and_never_repeated(self):
        import json
        import tempfile

        import hegota
        saved = hegota.STATE_DIR, hegota.STATE
        with tempfile.TemporaryDirectory() as d:
            hegota.STATE_DIR, hegota.STATE = d, os.path.join(d, "state.json")
            try:
                s = {"journal": []}
                hegota.reserve_key(s, 5, 20)
                with self.assertRaises(hegota.SendRefused):
                    hegota.reserve_key(s, 5, 20)
                with open(hegota.STATE, encoding="utf-8") as f:
                    self.assertEqual([e["q"] for e in json.load(f)["journal"]], [20])  # on disk before signing
            finally:
                hegota.STATE_DIR, hegota.STATE = saved

    def test_save_never_drops_a_reservation_another_command_wrote(self):
        """A command that loaded the state before another one reserved a key cannot write its old copy back."""
        import tempfile

        import hegota
        saved = hegota.STATE_DIR, hegota.STATE
        with tempfile.TemporaryDirectory() as d:
            hegota.STATE_DIR, hegota.STATE = d, os.path.join(d, "state.json")
            try:
                hegota.save({"public_key": "aa", "journal": []})
                stale = hegota.load()  # e.g. deploy-wallet, waiting for a receipt
                fresh = hegota.load()  # meanwhile `send` reserves key 20
                hegota.reserve_key(fresh, 5, 20)
                stale["wallet"] = "0x" + "11" * 20
                with self.assertRaises(SystemExit):
                    hegota.save(stale)
                self.assertEqual([e["q"] for e in hegota.load()["journal"]], [20])
                hegota.save({**hegota.load(), "wallet": "0x" + "11" * 20})  # reloaded: fine
                renewed = {"public_key": "bb", "journal": []}  # a new tree (archived first by the command) may reset it
                renewed["_path"] = hegota.STATE
                hegota.save(renewed)
            finally:
                hegota.STATE_DIR, hegota.STATE = saved

    def test_public_chains_and_amounts(self):
        import hegota
        with self.assertRaises(SystemExit):
            hegota.guard_chain(1)
        hegota.guard_chain(7_000_001)
        self.assertEqual(hegota.wei("0.001"), 10**15)
        self.assertEqual(hegota.wei("0.1"), 10**17)
        with self.assertRaises(SystemExit):
            hegota.wei("0.0000000000000000001")


if __name__ == "__main__":
    unittest.main()
