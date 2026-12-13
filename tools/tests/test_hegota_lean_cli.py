"""
tools/hegota.py with leanSPHINCS keys, against a fake node: `send` and `migrate --lean` put the signature count on disk
before each signature, re-send the same bytes for the same nonce, replace them only with --replace (same key, fees 10%
higher), stop before signing when a check fails, and build transactions that EIP-8141's LEANSPHINCS_VERIFIER (and the
secp256k1 verifier, for a migration) accept, inside MAX_VERIFY_GAS. Also: the migration's checks of what the account
installed, and the opcode helper proven only by a receipt the node returns.
"""

import argparse
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_account import Account  # noqa: E402

import hegota  # noqa: E402
from qrac import frametx_proof as fp  # noqa: E402
from qrac import leansphincs as lean  # noqa: E402
from qrac.evm import calldata  # noqa: E402

CHAIN = 7_000_001
ACCOUNT = "0x57be351EC269C8fbA85AE0c1F60BB5777844ac2e"
VERIFIER = "0x96F12dA4773144d23cb5ECea18C97921f11DaE1D"
FRAME_OPS = "0x8943545177806ED17B9F23F0a21ee5948eCaa776"
WALLET = "0x4C2F7092C2aE51D986bEFEe378e50BD4dB99C901"
TO = "0x000000000000000000000000000000000000dEaD"
PROOF_TX = "0x" + "ab" * 32


@contextmanager
def patched(**names):
    saved = {n: getattr(hegota, n) for n in names}
    try:
        for n, v in names.items():
            setattr(hegota, n, v)
        yield
    finally:
        for n, v in saved.items():
            setattr(hegota, n, v)


def lean_proof_holds(tx, index):
    """The protocol verifier on frame `index`, with its zero msg resolved to the signature hash."""
    d = bytes(tx.frames[index].data)
    return lean.verifier(d[:32] + tx.sig_hash() + d[64:])


class LeanCliTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.seed = bytes(range(32))
        cls.key = lean.keygen(cls.seed, hegota.LEAN_PROFILE_BITS)
        hegota._LEAN_KEYS[cls.seed.hex()] = cls.key
        cls.claim = fp.leansphincs_claim_key(cls.key.public_key)
        cls.helper = "0x" + hegota.opcode_helper(argparse.Namespace())["runtime"].lower()

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.sent = []
        self.receipts = {PROOF_TX: {"frameReceipts": [{"status": "0x1"}] * 3}}
        self.views = {"scheme()": [2], "leanPublicKey()": [self.claim], "frameOps()": [FRAME_OPS],
                      "lmsClaimVerifier()": [VERIFIER], "epochNonceBase()": [1]}
        self.wallet_views = {"scheme()": [255], "lmsClaimVerifier()": [VERIFIER], "frameOps()": [FRAME_OPS]}
        self.codes = {}
        self.sizes = {}
        self.nonce = "0x0"
        self.send_raw = self.accept

    def tearDown(self):
        self.dir.cleanup()

    def lean_state(self, name, **extra):
        return {"_path": os.path.join(self.dir.name, f"{name}.json"), "scheme": "leansphincs",
                "lean_seed": self.seed.hex(), "lean_public_key": self.key.public_key.hex(), "lean_signed": 0,
                "journal": [], "chain_id": CHAIN, "verifier": VERIFIER, "frame_ops": FRAME_OPS, "epoch": 0, **extra}

    def accept(self, raw):
        """A node that takes the transaction and includes it at once, every frame successful."""
        tx = fp.FrameTx.from_raw(bytes.fromhex(raw[2:]))
        h = "0x" + tx.tx_hash().hex()
        self.receipts[h] = {"blockNumber": "0x5", "frameReceipts": [{"status": "0x1"}] * len(tx.frames)}
        self.sent.append(raw)
        return h

    def node(self, real_broadcast=False):
        def rpc(method, params=None):
            if method == "eth_getCode":
                return self.codes.get(params[0], self.helper if params[0] == FRAME_OPS else "0x")
            if method == "eth_getTransactionReceipt":
                return self.receipts.get(params[0])
            if method == "eth_sendRawTransaction":
                return self.send_raw(params[0])
            return {"eth_chainId": hex(CHAIN), "eth_getTransactionCount": self.nonce}[method]

        def call(to, sig, types=(), args=(), out=None):
            return (self.wallet_views if to == WALLET else self.views)[sig]

        def broadcast(s, entry):
            with open(s["_path"], encoding="utf-8") as f:
                self.sent.append((entry, json.load(f)))

        return patched(STATE_DIR=self.dir.name, STATE=os.path.join(self.dir.name, "state.json"), rpc=rpc, call=call,
                       broadcast=hegota.broadcast if real_broadcast else broadcast, base_fee=lambda: 10**9,
                       chain_time=lambda: 1_000,
                       balance=lambda addr: 10**18,
                       code_size=lambda addr: self.sizes.get(addr, 0 if addr == fp.EXPIRY_VERIFIER else 100))

    # ------------------------------------------------------------------------------------------------ send

    def send_args(self, **kw):
        base = dict(to=TO, value="0.001", no_expiry=False, dry_run=False, new_key=False, last_key=False, replace=False,
                    over_limit=False, claim_gas=fp.FIRST_SEND_CLAIM_GAS)
        return argparse.Namespace(**{**base, **kw})

    def test_plan_lean(self):
        e = {"kind": "send", "nonce": 3, "raw": "0x06", "deadline": None, "max_fee": 5}
        self.assertEqual(hegota.plan_lean([], 3, 0, "send"), ("sign", None))
        self.assertEqual(hegota.plan_lean([e], 3, 0, "send"), ("resend", e))
        self.assertEqual(hegota.plan_lean([e], 3, 0, "send", replace_live=True), ("sign", e))  # outbid it
        self.assertEqual(hegota.plan_lean([e], 4, 0, "send"), ("sign", None))  # another nonce
        self.assertEqual(hegota.plan_lean([e], 3, 0, "migration"), ("sign", None))  # sends never stand for a migration
        self.assertEqual(hegota.plan_lean([{**e, "deadline": 10}], 3, 11, "send"), ("sign", None))  # expired
        self.assertEqual(hegota.plan_lean([{**e, "raw": None}], 3, 0, "send"), ("sign", None))
        self.assertEqual(hegota.plan_lean([{**e, "status": "included"}], 3, 0, "send"), ("sign", None))

    def test_send(self):
        s = self.lean_state("lean", account=ACCOUNT)
        self.nonce = "0x1"
        with self.node():
            hegota.STATE = s["_path"]
            hegota.save(s)
            hegota.cmd_send(self.send_args(dry_run=True))
            self.assertEqual((hegota.load(s["_path"])["lean_signed"], self.sent), (0, []))  # nothing signed
            with self.assertRaises(SystemExit):
                hegota.cmd_send(self.send_args(new_key=True))  # no one-time keys here
            hegota.cmd_send(self.send_args())
            entry, on_disk = self.sent[-1]
            self.assertEqual(on_disk["lean_signed"], 1)  # counted before broadcast
            self.assertEqual([e["raw"] for e in on_disk["journal"]], [entry["raw"]])  # and the bytes kept
            tx = fp.FrameTx.from_raw(bytes.fromhex(entry["raw"][2:]))
            self.assertEqual((tx.chain_id, tx.sender, tx.nonce), (CHAIN, ACCOUNT, 1))
            self.assertEqual([f.mode for f in tx.frames], [fp.MODE_PROOF, fp.MODE_VERIFY, fp.MODE_SENDER])
            self.assertTrue(fp._same_address(tx.frames[0].target, fp.LEANSPHINCS_VERIFIER))
            self.assertEqual(bytes(tx.frames[0].data)[:32], self.claim)
            self.assertTrue(lean_proof_holds(tx, 0))
            self.assertTrue(tx.fits_public_mempool())
            self.assertEqual(tx.frames[2].value, 10**15)
            self.assertTrue(fp._same_address(tx.frames[2].target, TO))
            # again: the same bytes, no new signature
            hegota.cmd_send(self.send_args())
            self.assertEqual(self.sent[-1][0]["raw"], entry["raw"])
            self.assertEqual(hegota.load(s["_path"])["lean_signed"], 1)
            # --replace: a new signature by the same key, both fees 10% higher
            hegota.cmd_send(self.send_args(replace=True))
            again = fp.FrameTx.from_raw(bytes.fromhex(self.sent[-1][0]["raw"][2:]))
            self.assertNotEqual(again.raw(), tx.raw())
            self.assertGreater(again.max_fee * 10, tx.max_fee * 11)
            self.assertGreater(again.max_priority_fee_per_gas * 10, tx.max_priority_fee_per_gas * 11)
            self.assertTrue(lean_proof_holds(again, 0))
            self.assertEqual(hegota.load(s["_path"])["lean_signed"], 2)

    def test_send_stops_before_signing(self):
        s = self.lean_state("lean", account=ACCOUNT)
        self.nonce = "0x1"
        with self.node():
            hegota.STATE = s["_path"]
            hegota.save(s)
            for view, value in (("scheme()", [1]), ("leanPublicKey()", [bytes(32)]), ("frameOps()", [WALLET])):
                good = self.views[view]
                self.views[view] = value
                with self.assertRaises(SystemExit):
                    hegota.cmd_send(self.send_args())
                self.views[view] = good
            self.sizes[ACCOUNT] = 0
            with self.assertRaises(SystemExit):  # no account on this chain (a dev chain that restarted)
                hegota.cmd_send(self.send_args())
            del self.sizes[ACCOUNT]
            hegota.save({**hegota.load(s["_path"]), "lean_signed": hegota.LEAN_SIGNATURE_LIMIT})
            with self.assertRaises(SystemExit):  # the profile's limit
                hegota.cmd_send(self.send_args())
            self.assertEqual((self.sent, hegota.load(s["_path"])["journal"]), ([], []))
            with self.assertRaises(SystemExit):  # a key that is not the seed's is never used
                hegota.lean_key({**s, "lean_seed": "11" * 32})
            hegota._LEAN_KEYS.pop("11" * 32, None)

    def test_save_never_lowers_the_count(self):
        s = self.lean_state("lean", account=ACCOUNT, lean_signed=5)
        with self.node():
            hegota.save(s)
            with self.assertRaises(SystemExit):
                hegota.save({**s, "lean_signed": 4})
            hegota.save({**s, "lean_signed": 6})

    # ------------------------------------------------------------------------------------------------ migrate

    def migrate_args(self, **kw):
        base = dict(name=None, lean=True, replace=False, new_tree=False, amount="0.1", dry_run=False,
                    check_ecdsa=False, over_limit=False, claim_gas=fp.FIRST_SEND_CLAIM_GAS)
        return argparse.Namespace(**{**base, **kw})

    def test_migrate(self):
        eoa_key = bytes([7]) * 32
        eoa = Account.from_key(eoa_key).address
        main_key = bytes([9]) * 32
        main = {"_path": os.path.join(self.dir.name, "state.json"), "eoa_key": main_key.hex(),
                "eoa": Account.from_key(main_key).address, "chain_id": CHAIN, "frame_ops": FRAME_OPS,
                "verifier": VERIFIER, "wallet": WALLET, "journal": []}
        m = self.lean_state("migrated-lean", eoa_key=eoa_key.hex(), eoa=eoa, account=eoa, wallet=WALLET,
                            migrated=False)
        self.nonce = "0x0"
        with self.node(), patched(verify_migrated=lambda m, args: None):
            hegota.save(main)
            hegota.save(m)
            with self.assertRaises(SystemExit):  # nothing proves the opcode helper yet
                hegota.cmd_migrate(self.migrate_args())
            main["journal"] = [{"q": 0, "nonce": 1, "status": "included", "frames": [1, 1, 1], "tx_hash": PROOF_TX}]
            hegota.save(main)
            with self.assertRaises(SystemExit):
                hegota.cmd_migrate(self.migrate_args(new_tree=True))  # an LMS flag
            hegota.cmd_migrate(self.migrate_args(dry_run=True))
            self.assertEqual((hegota.load(m["_path"])["lean_signed"], self.sent), (0, []))
            hegota.cmd_migrate(self.migrate_args())
            entry, on_disk = self.sent[-1]
            self.assertEqual(on_disk["lean_signed"], 1)
            self.assertEqual([e["raw"] for e in on_disk["journal"]], [entry["raw"]])
            self.assertEqual((entry["kind"], entry["wallet"]), ("migration", WALLET))
            tx = fp.FrameTx.from_raw(bytes.fromhex(entry["raw"][2:]))
            self.assertEqual((tx.sender, tx.nonce), (eoa, 0))
            self.assertEqual([f.mode for f in tx.frames],
                             [fp.MODE_PROOF, fp.MODE_PROOF, fp.MODE_VERIFY, fp.MODE_SENDER, fp.MODE_SENDER])
            d0 = bytes(tx.frames[0].data)
            self.assertTrue(fp.secp256k1_verifier(d0[:32] + tx.sig_hash() + d0[64:]))
            self.assertTrue(lean_proof_holds(tx, 1))
            self.assertEqual(bytes(tx.frames[3].data), fp.SET_DELEGATE_SELECTOR + bytes.fromhex(WALLET[2:]))
            self.assertEqual(bytes(tx.frames[4].data), calldata("initialize(bytes)", ["bytes"], [self.claim]))
            self.assertTrue(tx.fits_public_mempool())
            # again: the same bytes
            hegota.cmd_migrate(self.migrate_args())
            self.assertEqual(self.sent[-1][0]["raw"], entry["raw"])
            # --replace: the same key (whichever copy is included installs it), fees 10% higher
            hegota.cmd_migrate(self.migrate_args(replace=True))
            again = fp.FrameTx.from_raw(bytes.fromhex(self.sent[-1][0]["raw"][2:]))
            self.assertEqual(bytes(again.frames[1].data)[64:100], self.key.public_key)
            self.assertGreater(again.max_fee * 10, tx.max_fee * 11)
            self.assertTrue(lean_proof_holds(again, 1))
            self.assertEqual(hegota.load(m["_path"])["lean_signed"], 2)
            # signed bytes are never re-sent once their wallet is gone (a dev chain that restarted)
            self.sizes[WALLET] = 0
            count = len(self.sent)
            with self.assertRaises(SystemExit):
                hegota.cmd_migrate(self.migrate_args())
            self.assertEqual(len(self.sent), count)
            del self.sizes[WALLET]
            # an LMS state under that name is never used for --lean, and the other way round
            with self.assertRaises(SystemExit):
                hegota.cmd_migrate(self.migrate_args(lean=False, name="migrated-lean"))

    def test_helper_proof_needs_the_receipt(self):
        main = {"_path": os.path.join(self.dir.name, "state.json"), "chain_id": CHAIN, "frame_ops": FRAME_OPS,
                "journal": []}
        lean_send = {"n": 0, "nonce": 1, "kind": "send", "status": "included", "frames": [1, 1, 1], "tx_hash": PROOF_TX}
        with self.node():
            hegota.save(main)
            self.assertIsNone(hegota.proven_by(main))
            hegota.save(self.lean_state("lean", account=ACCOUNT, journal=[lean_send]))  # another state, same helper
            self.assertEqual(hegota.proven_by(main), PROOF_TX)
            self.receipts[PROOF_TX] = {"frameReceipts": [{"status": "0x1"}, {"status": "0x0"}, {"status": "0x1"}]}
            self.assertIsNone(hegota.proven_by(main))  # a failed frame proves nothing
            self.receipts.pop(PROOF_TX)
            self.assertIsNone(hegota.proven_by(main))  # the journal alone is not proof (a dev chain that restarted)

    def test_verify_migrated(self):
        eoa = Account.from_key(bytes([7]) * 32).address
        m = self.lean_state("migrated-lean", eoa_key="07" * 32, eoa=eoa, account=eoa, wallet=WALLET, migrated=False,
                            journal=[{"n": 0, "nonce": 0, "kind": "migration", "status": "included"}])
        self.codes[eoa] = "0xef0101" + WALLET[2:].lower()
        with self.node():
            hegota.save(m)
            self.views["leanPublicKey()"] = [bytes(32)]
            with self.assertRaises(SystemExit):  # another key
                hegota.verify_migrated(hegota.load(m["_path"]), argparse.Namespace())
            self.views["leanPublicKey()"] = [self.claim]
            self.views["epochNonceBase()"] = [5]
            with self.assertRaises(SystemExit):  # a first nonce the migration did not set
                hegota.verify_migrated(hegota.load(m["_path"]), argparse.Namespace())
            self.views["epochNonceBase()"] = [1]
            hegota.verify_migrated(hegota.load(m["_path"]), argparse.Namespace())
            self.assertTrue(hegota.load(m["_path"])["migrated"])


    # ------------------------------------------------------------------------------------------------ review fixes

    def test_resend_only_the_same_transfer(self):
        s = self.lean_state("lean", account=ACCOUNT)
        self.nonce = "0x1"
        with self.node():
            hegota.STATE = s["_path"]
            hegota.save(s)
            hegota.cmd_send(self.send_args())
            for other in ({"to": WALLET}, {"value": "5"}):
                with self.assertRaises(SystemExit):  # the signed bytes go to TO with 0.001: never silently
                    hegota.cmd_send(self.send_args(**other))
                with self.assertRaises(SystemExit):
                    hegota.cmd_send(self.send_args(dry_run=True, **other))
            self.assertEqual(len(self.sent), 1)
            hegota.cmd_send(self.send_args(to=WALLET, replace=True))  # a replacement may change them
            last = fp.FrameTx.from_raw(bytes.fromhex(self.sent[-1][0]["raw"][2:]))
            self.assertTrue(fp._same_address(last.frames[-1].target, WALLET))

    def test_broadcast_outcomes(self):
        """The real broadcast with lean entries: included, refused, already known, timed out, a failed frame."""
        s = self.lean_state("lean", account=ACCOUNT)
        self.nonce = "0x1"
        with self.node(real_broadcast=True):
            hegota.STATE = s["_path"]
            hegota.save(s)
            hegota.cmd_send(self.send_args())
            e = hegota.load(s["_path"])["journal"][0]
            self.assertEqual((e["status"], e["block"], e["frames"]), ("included", 5, [1, 1, 1]))
            self.nonce = "0x2"

            def refuse(raw):
                raise hegota.RpcError({"message": "insufficient funds"})
            self.send_raw = refuse
            with self.assertRaises(SystemExit):
                hegota.cmd_send(self.send_args())
            j = hegota.load(s["_path"])["journal"]
            self.assertEqual([x["status"] for x in j], ["included", "refused by the node"])  # that entry only

            def known(raw):
                self.accept(raw)
                raise hegota.RpcError({"message": "already known"})
            self.send_raw = known
            hegota.cmd_send(self.send_args())  # the same bytes; the node has them: wait for them, not "refused"
            self.assertEqual(hegota.load(s["_path"])["journal"][1]["status"], "included")
            self.nonce = "0x3"
            self.send_raw = lambda raw: "0x" + fp.FrameTx.from_raw(bytes.fromhex(raw[2:])).tx_hash().hex()

            def timeout(h, timeout=240):
                raise TimeoutError(h)
            with patched(wait_receipt=timeout):
                with self.assertRaises(SystemExit):
                    hegota.cmd_send(self.send_args())
            pending = hegota.load(s["_path"])["journal"][2]
            self.assertEqual(pending["status"], "submitted")
            # it lands later: the next run reports it and sends nothing new (no second payment)
            self.receipts[pending["tx_hash"]] = {"blockNumber": "0x9", "frameReceipts": [{"status": "0x1"}] * 3}
            count = hegota.load(s["_path"])["lean_signed"]
            with self.assertRaises(SystemExit):
                hegota.cmd_send(self.send_args())
            after = hegota.load(s["_path"])
            self.assertEqual((after["journal"][2]["status"], after["lean_signed"]), ("included", count))
            # a failed frame: said as it is
            self.nonce = "0x4"

            def fails(raw):
                h = self.accept(raw)
                self.receipts[h]["frameReceipts"][-1] = {"status": "0x0"}
                return h
            self.send_raw = fails
            with self.assertRaises(SystemExit) as stop:
                hegota.cmd_send(self.send_args())
            self.assertIn("did not happen", str(stop.exception))

    def test_save_never_drops_a_signature_entry(self):
        s = self.lean_state("lean", account=ACCOUNT, lean_signed=1,
                            journal=[{"n": 0, "nonce": 1, "kind": "send", "status": "signed"}])
        with self.node():
            hegota.save(s)
            with self.assertRaises(SystemExit):
                hegota.save({**s, "journal": []})

    def test_migrate_needs_a_migrated_eoa_state(self):
        main_key = bytes([9]) * 32
        main = {"_path": os.path.join(self.dir.name, "state.json"), "eoa_key": main_key.hex(),
                "eoa": Account.from_key(main_key).address, "chain_id": CHAIN, "frame_ops": FRAME_OPS,
                "verifier": VERIFIER, "wallet": WALLET, "journal": []}
        with self.node():
            hegota.save(main)
            hegota.save(self.lean_state("lean", account=ACCOUNT))  # a deploy-lean account, not an EOA to migrate
            with self.assertRaises(SystemExit) as stop:
                hegota.cmd_migrate(self.migrate_args(name="lean"))
            self.assertIn("not a migrated EOA", str(stop.exception))
            self.assertEqual(self.sent, [])

    def test_deploy_lean(self):
        main_key = bytes([9]) * 32
        main = {"_path": os.path.join(self.dir.name, "state.json"), "eoa_key": main_key.hex(),
                "eoa": Account.from_key(main_key).address, "chain_id": CHAIN, "frame_ops": FRAME_OPS,
                "verifier": VERIFIER, "journal": []}
        path = os.path.join(self.dir.name, "lean.json")
        deployed = []
        installed = {}

        def send_plain(s, to, data=b"", value=0):
            if to is None:  # a contract: the leanSPHINCS key must already be on disk
                on_disk = hegota.load(path) if os.path.exists(path) else {}
                deployed.append((data, on_disk))
                return "0x" + "cd" * 32, {"contractAddress": "0x" + f"{len(deployed):040x}"}
            return "0x" + "ce" * 32, {}

        def call(to, sig, types=(), args=(), out=None):
            if sig == "leanPublicKey()":
                return [installed.get("claim") or hegota.lean_claim(hegota.load(path))]
            return self.views[sig]

        def args(**kw):
            return argparse.Namespace(**{"name": "lean", "amount": "0.1", "force": False, **kw})

        with self.node(), patched(send_plain=send_plain, call=call):
            hegota.save(main)
            hegota.cmd_deploy_lean(args())
            data, on_disk = deployed[-1]
            first = hegota.load(path)
            self.assertEqual(on_disk["lean_public_key"], first["lean_public_key"])  # on disk before the deployment
            self.assertTrue(data.endswith(hegota.lean_claim(first)))  # the constructor gets keccak256(pk)
            self.assertEqual(len(deployed), 1)  # helper and verifier have code: not deployed again
            with self.assertRaises(SystemExit):
                hegota.cmd_deploy_lean(args())  # already deployed
            self.sizes[first["account"]] = 0
            with self.assertRaises(SystemExit) as stop:
                hegota.cmd_deploy_lean(args())  # no code now (a dev chain that restarted?): still only with --force
            self.assertIn("no code", str(stop.exception))
            hegota.cmd_deploy_lean(args(force=True))
            second = hegota.load(path)
            self.assertNotEqual(second["lean_public_key"], first["lean_public_key"])  # a new key for a new account
            kept = [f for f in os.listdir(self.dir.name) if f.startswith("lean.") and f.endswith(".before-redeploy.json")]
            self.assertEqual(len(kept), 1)
            installed["claim"] = bytes(32)
            with self.assertRaises(SystemExit) as stop:
                hegota.cmd_deploy_lean(args(force=True))  # the account holds another key
            self.assertIn("does not hold", str(stop.exception))

    def test_deploy_infra_replaces_missing_code_only_with_force(self):
        main = {"_path": os.path.join(self.dir.name, "state.json"), "eoa_key": "09" * 32, "chain_id": CHAIN,
                "frame_ops": FRAME_OPS, "verifier": VERIFIER, "journal": []}
        deployed = []

        def send_plain(s, to, data=b"", value=0):
            deployed.append(data)
            return "0x" + "cd" * 32, {"contractAddress": "0x" + f"{len(deployed):040x}"}

        with self.node(), patched(send_plain=send_plain):
            hegota.save(main)
            hegota.deploy_infra(main, argparse.Namespace(force=False))
            self.assertEqual(deployed, [])
            self.sizes[FRAME_OPS] = 0  # a lagging RPC, or a dev chain that restarted
            with self.assertRaises(SystemExit):
                hegota.deploy_infra(main, argparse.Namespace(force=False))
            self.assertEqual((deployed, main["frame_ops"]), ([], FRAME_OPS))
            hegota.deploy_infra(main, argparse.Namespace(force=True))
            self.assertEqual(len(deployed), 1)  # only the helper
            self.assertNotEqual(main["frame_ops"], FRAME_OPS)
            self.assertEqual(main["verifier"], VERIFIER)
            kept = [f for f in os.listdir(self.dir.name) if f.endswith(".before-new-helper.json")]
            self.assertEqual(len(kept), 1)


if __name__ == "__main__":
    unittest.main()
