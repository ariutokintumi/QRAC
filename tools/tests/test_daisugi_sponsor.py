"""
The Daisugi sponsor (tools/daisugi_sponsor.py) against a fake chain: one funding per account, retries that re-send the
same bytes, a transfer whose nonce was taken by another one, the limits per network and per day, and the request
checks; and the same service on hegota-devnet-0 (--network hegota). No network is used.
"""

import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402
from hexbytes import HexBytes  # noqa: E402

import daisugi_sponsor as sp  # noqa: E402

FACTORY = "0x96F12dA4773144d23cb5ECea18C97921f11DaE1D"
IMPLEMENTATION = "0xb5683737d311F71b7a78d0eC59ab09bCCB044fab"


class FakeChain:
    def __init__(self, chain_id=sp.CHAIN_ID):
        self.chain_id = chain_id
        self.balance, self.code, self.sent, self.receipts = {}, {}, [], set()
        self.nonce, self.reverted = 0, set()
        self.fail_next_send = None  # exception to raise on the next eth_sendRawTransaction

    def __call__(self, url, method, params=None):
        p = params or []
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "eth_call":
            return "0x" + "00" * 12 + IMPLEMENTATION[2:].lower()
        if method == "eth_getBalance":
            return hex(self.balance.get(p[0].lower(), 0))
        if method == "eth_getCode":
            return self.code.get(p[0].lower(), "0x")
        if method == "eth_getTransactionCount":
            return hex(self.nonce)
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": "0x7"}
        if method == "eth_getTransactionReceipt":
            return {"status": "0x0" if p[0] in self.reverted else "0x1"} if p[0] in self.receipts else None
        if method == "eth_sendRawTransaction":
            if self.fail_next_send:
                e, self.fail_next_send = self.fail_next_send, None
                raise e
            raw = p[0]
            h = "0x" + keccak(bytes.fromhex(raw[2:])).hex()
            if raw in self.sent:
                raise sp.SponsorError("already known")
            self.sent.append(raw)
            self.nonce += 1
            return h
        raise AssertionError(method)

    def mine(self, address, amount):
        """Include every pending transfer: receipts and the recipient's balance."""
        for raw in self.sent:
            self.receipts.add("0x" + keccak(bytes.fromhex(raw[2:])).hex())
        self.balance[address.lower()] = amount


def lms_public_key(n: int) -> bytes:
    return sp.LMS_HEADER + n.to_bytes(16, "big") + bytes(32)


def request(pk: bytes, bits: int) -> dict:
    address = sp.predict_address(FACTORY, IMPLEMENTATION, pk)
    day = int(time.time() // 86400)
    nonce = 0
    while not sp.pow_ok(address, day, nonce, bits):
        nonce += 1
    return {"chainId": str(sp.CHAIN_ID), "publicKey": "0x" + pk.hex(), "day": day, "nonce": nonce}


class SponsorTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        key = os.path.join(self.tmp, "k")
        with open(key, "w") as f:
            f.write(Account.create().key.hex())
        dep = os.path.join(self.tmp, "deployments.json")
        with open(dep, "w") as f:
            json.dump({str(sp.CHAIN_ID): {"frameFactory": FACTORY, "frameImplementation": IMPLEMENTATION}}, f)
        self.chain = FakeChain()
        self._rpc, sp.rpc = sp.rpc, self.chain
        args = SimpleNamespace(rpc="fake", amount="0.1", per_ip=2, per_day=3, pow_bits=8, state=os.path.join(self.tmp, "s.json"),
                               key_file=key, deployments=dep)
        self.s = sp.Sponsor(args)

    def tearDown(self):
        sp.rpc = self._rpc

    def test_funds_once_and_refuses_repeats(self):
        out = self.s.fund(request(lms_public_key(1), 8), "1.2.3.4")
        self.assertEqual(len(self.chain.sent), 1)
        again = self.s.fund(request(lms_public_key(1), 8), "1.2.3.4")  # still pending: same transfer, nothing new
        self.assertEqual(again["txHash"], out["txHash"])
        self.assertEqual(len(self.chain.sent), 1)
        self.chain.mine(out["address"], 10**17)
        with self.assertRaisesRegex(sp.SponsorError, "already funded"):
            self.s.fund(request(lms_public_key(1), 8), "5.6.7.8")
        self.assertEqual(len(self.chain.sent), 1)

    def test_network_failure_resends_the_same_bytes(self):
        self.chain.fail_next_send = sp.SponsorError("devnet RPC unreachable (URLError)")
        with self.assertRaisesRegex(sp.SponsorError, "not confirmed yet"):
            self.s.fund(request(lms_public_key(2), 8), "1.2.3.4")
        rec = next(iter(self.s.registry["funded"].values()))
        self.assertEqual(rec["status"], "sending")
        out = self.s.fund(request(lms_public_key(2), 8), "1.2.3.4")
        self.assertEqual(self.chain.sent, [rec["raw"]])  # exactly the stored bytes, one transfer
        self.assertEqual(out["txHash"], rec["tx"])

    def test_replaced_transfer_is_sent_again(self):
        self.chain.fail_next_send = sp.SponsorError("devnet RPC unreachable (URLError)")
        with self.assertRaises(sp.SponsorError):
            self.s.fund(request(lms_public_key(3), 8), "1.2.3.4")
        first = next(iter(self.s.registry["funded"].values()))
        self.chain.nonce += 1  # another transfer took that nonce; the stored one can never land
        self.chain.fail_next_send = sp.SponsorError("nonce too low")
        with self.assertRaisesRegex(sp.SponsorError, "15 minutes"):  # too soon: a lagging read must not pay twice
            self.s.fund(request(lms_public_key(3), 8), "1.2.3.4")
        first["at"] -= sp.RESEND_WAIT + 1
        self.chain.fail_next_send = sp.SponsorError("nonce too low")
        out = self.s.fund(request(lms_public_key(3), 8), "1.2.3.4")
        self.assertNotEqual(out["txHash"], first["tx"])
        self.assertEqual(len(self.chain.sent), 1)
        # the second transfer is never replaced again
        second = self.s.registry["funded"][out["address"]]
        self.assertTrue(second["resent"])
        second["at"] -= sp.RESEND_WAIT + 1
        self.chain.receipts.clear()
        self.chain.nonce += 1
        self.chain.sent.clear()
        self.chain.fail_next_send = sp.SponsorError("nonce too low")
        with self.assertRaisesRegex(sp.SponsorError, "not confirmed yet"):
            self.s.fund(request(lms_public_key(3), 8), "1.2.3.4")
        self.assertEqual(self.chain.sent, [])

    def test_lost_nonce_with_outside_funds_is_not_called_paid(self):
        """No receipt for the transfer, its nonce taken, and funds from elsewhere: recorded unconfirmed, never as paid."""
        self.chain.fail_next_send = sp.SponsorError("devnet RPC unreachable (URLError)")
        with self.assertRaises(sp.SponsorError):
            self.s.fund(request(lms_public_key(4), 8), "1.2.3.4")
        address, rec = next(iter(self.s.registry["funded"].items()))
        rec["at"] -= sp.RESEND_WAIT + 1
        self.chain.nonce += 1  # another transfer took that nonce
        self.chain.balance[address.lower()] = 10**17  # someone else funded the address
        self.chain.fail_next_send = sp.SponsorError("nonce too low")
        with self.assertRaisesRegex(sp.SponsorError, "already holds devnet ETH.*no receipt"):
            self.s.fund(request(lms_public_key(4), 8), "1.2.3.4")
        self.assertEqual(rec["status"], "unconfirmed")
        with self.assertRaisesRegex(sp.SponsorError, "no receipt"):  # final: asking again sends nothing
            self.s.fund(request(lms_public_key(4), 8), "1.2.3.4")
        self.assertEqual(self.chain.sent, [])

    def test_limits_per_network_and_per_day(self):
        self.s.fund(request(lms_public_key(10), 8), "2001:db8:1:1::1")
        self.s.fund(request(lms_public_key(11), 8), "2001:db8:1:22::2")  # same /56
        with self.assertRaisesRegex(sp.SponsorError, "your network"):
            self.s.fund(request(lms_public_key(12), 8), "2001:db8:1:ff::3")
        self.s.fund(request(lms_public_key(13), 8), "9.9.9.9")
        with self.assertRaisesRegex(sp.SponsorError, "daily limit of the sponsor"):
            self.s.fund(request(lms_public_key(14), 8), "8.8.8.8")

    def test_idle_midnight_prunes_networks(self):
        """With no request after the UTC day changes, the pruner check still removes yesterday's networks from the file."""
        self.s.fund(request(lms_public_key(30), 8), "8.8.8.8")
        with open(self.s.state_path, encoding="utf-8") as f:
            self.assertIn("8.8.8.8", f.read())
        real = self.s.now
        try:
            self.s.now = lambda: real() + 60  # the same day (unless the test runs in the minute before midnight)
            if int(self.s.now() // 86400) == int(real() // 86400):
                self.assertFalse(self.s.prune_on_new_day())
            self.s.now = lambda: (int(real() // 86400) + 1) * 86400 + 5  # just after the next UTC midnight, no traffic
            self.assertTrue(self.s.prune_on_new_day())
            self.assertFalse(self.s.prune_on_new_day())  # once per day
        finally:
            self.s.now = real
        with open(self.s.state_path, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("8.8.8.8", text)
        rec = next(iter(json.loads(text)["funded"].values()))
        self.assertNotIn("net", rec)

    def test_hard_daily_cap_counts_every_signature(self):
        self.s.registry["signed"][str(int(time.time() // 86400))] = 3
        with self.assertRaisesRegex(sp.SponsorError, "daily limit of the sponsor"):
            self.s.fund(request(lms_public_key(30), 8), "1.2.3.4")
        self.assertEqual(self.chain.sent, [])

    def test_request_checks(self):
        for body in ([], 123, "x", None):
            with self.assertRaisesRegex(sp.SponsorError, "malformed"):
                self.s.fund(body, "1.1.1.1")
        good = request(lms_public_key(20), 8)
        with self.assertRaisesRegex(sp.SponsorError, "malformed"):
            self.s.fund({**good, "day": 1e999}, "1.1.1.1")
        with self.assertRaisesRegex(sp.SponsorError, "not a QRAC"):
            self.s.fund({**good, "publicKey": "0x" + "11" * 56}, "1.1.1.1")
        with self.assertRaisesRegex(sp.SponsorError, "wrong chain"):
            self.s.fund({**good, "chainId": "1"}, "1.1.1.1")
        with self.assertRaisesRegex(sp.SponsorError, "stale"):
            self.s.fund({**good, "day": good["day"] - 3}, "1.1.1.1")
        bad = dict(good)
        while sp.pow_ok(sp.predict_address(FACTORY, IMPLEMENTATION, lms_public_key(20)), bad["day"], bad["nonce"], 8):
            bad["nonce"] += 1
        with self.assertRaisesRegex(sp.SponsorError, "proof of work"):
            self.s.fund(bad, "1.1.1.1")
        self.chain.code[sp.predict_address(FACTORY, IMPLEMENTATION, lms_public_key(20)).lower()] = "0x60"
        with self.assertRaisesRegex(sp.SponsorError, "already exists"):
            self.s.fund(good, "1.1.1.1")
        self.assertEqual(self.chain.sent, [])

    def test_network_grouping(self):
        self.assertEqual(sp.network_of("10.0.0.7"), "10.0.0.7")
        self.assertEqual(sp.network_of("::ffff:10.0.0.7"), "10.0.0.7")
        self.assertEqual(sp.network_of("2001:db8:1:2::9"), sp.network_of("2001:db8:1:ffff:1::1"))  # one /48
        self.assertNotEqual(sp.network_of("2001:db8:1:2::9"), sp.network_of("2001:db8:2:2::9"))

    def test_http_front(self):
        handler = sp.make_handler(self.s, None, trust_proxy=True, upstream="unused", origins={"https://qrac.me"})
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        def call(method, path, body=b"", headers=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            data = r.read()
            server = r.getheader("Server") or ""
            c.close()
            return r.status, data, server

        ok_headers = {"Content-Type": "application/json", "Origin": "https://qrac.me", "X-Forwarded-For": "6.6.6.6, 7.7.7.7"}
        good = json.dumps(request(lms_public_key(40), 8)).encode()
        try:
            for path in ("/", "/tools/daisugi_sponsor.py", "/../.devnet/daisugi/state.json", "/rpc/daisugi"):
                self.assertEqual(call("GET", path)[0], 404)
            self.assertEqual(call("POST", "/rpc/daisugi", b"{}", ok_headers)[0], 404)  # no relay in serve mode
            self.assertEqual(call("POST", "/api/daisugi/fund", good, {**ok_headers, "Origin": "https://evil.example"})[0], 403)
            self.assertEqual(call("POST", "/api/daisugi/fund", good, {**ok_headers, "Content-Type": "text/plain"})[0], 415)
            self.assertEqual(call("POST", "/api/daisugi/fund", b"[" * 3000, ok_headers)[0], 400)
            status, data, server = call("POST", "/api/daisugi/fund", good, ok_headers)
            self.assertEqual(status, 200, data)
            self.assertNotIn("Python", server)
            rec = self.s.registry["funded"][json.loads(data)["address"]]
            self.assertEqual(rec["net"], "7.7.7.7")  # the last hop, the one Caddy adds
        finally:
            srv.shutdown()
            srv.server_close()

    def test_peer_without_address(self):
        """On a Unix socket the handler gets no peer address: it must use Caddy's X-Forwarded-For, or one shared
        bucket when it is missing, and never fail."""
        handler = sp.make_handler(self.s, None, trust_proxy=True, upstream="unused", origins={"https://qrac.me"})

        class NoPeer(ThreadingHTTPServer):
            def finish_request(self, request, client_address):
                self.RequestHandlerClass(request, "", self)

        srv = NoPeer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            for n, fwd in ((50, "4.4.4.4"), (51, None)):
                c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
                headers = {"Content-Type": "application/json", "Origin": "https://qrac.me"}
                if fwd:
                    headers["X-Forwarded-For"] = fwd
                c.request("POST", "/api/daisugi/fund", body=json.dumps(request(lms_public_key(n), 8)).encode(), headers=headers)
                r = c.getresponse()
                data = r.read()
                c.close()
                self.assertEqual(r.status, 200, data)
                self.assertEqual(self.s.registry["funded"][json.loads(data)["address"]]["net"], fwd or "local")
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipUnless(sp.UnixHTTPServer is not None, "Unix sockets are not available here")
    def test_unix_socket(self):
        import socket
        path = os.path.join(self.tmp, "sponsor.sock")
        handler = sp.make_handler(self.s, None, trust_proxy=True, upstream="unused", origins={"https://qrac.me"})
        srv = sp.UnixHTTPServer(path, handler)
        os.chmod(path, 0o660)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(path)
            body = json.dumps(request(lms_public_key(60), 8)).encode()
            sock.sendall(b"POST /api/daisugi/fund HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                         b"Origin: https://qrac.me\r\nX-Forwarded-For: 5.5.5.5\r\nConnection: close\r\n"
                         + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            answer = b""
            while chunk := sock.recv(65536):
                answer += chunk
            sock.close()
            self.assertIn(b" 200 ", answer.split(b"\r\n", 1)[0])
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o660)
        finally:
            srv.shutdown()
            srv.server_close()


class HegotaSponsorTest(unittest.TestCase):
    """--network hegota: the funding key of the /hegota/ page, on its own chain id and paths."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        key = os.path.join(self.tmp, "k")
        with open(key, "w") as f:
            f.write(Account.create().key.hex())
        self.chain = FakeChain(sp.HEGOTA_CHAIN_ID)
        self._rpc, sp.rpc = sp.rpc, self.chain
        self.args = SimpleNamespace(rpc="fake", amount="0.1", per_ip=2, per_day=3, pow_bits=8,
                                    state=os.path.join(self.tmp, "s.json"), key_file=key, deployments="not read")
        self.s = sp.HegotaSponsor(self.args)

    def tearDown(self):
        sp.rpc = self._rpc

    def ask(self, address: str, chain=sp.HEGOTA_CHAIN_ID) -> dict:
        day, nonce = int(time.time() // 86400), 0
        while not sp.pow_ok(address, day, nonce, 8, chain):
            nonce += 1
        return {"chainId": str(chain), "address": address, "day": day, "nonce": nonce}

    def test_funds_an_address_once_on_its_chain(self):
        a = Account.create().address
        out = self.s.fund(self.ask(a), "1.1.1.1")
        self.assertEqual(out["address"], a)
        tx = Account.recover_transaction(self.chain.sent[0])
        self.assertEqual(tx, self.s.acct.address)
        self.assertTrue(self.s.fund(self.ask(a.lower()), "1.1.1.1")["repeat"])  # same address, other letter case: same bytes
        self.assertEqual(len(self.chain.sent), 1)
        self.chain.mine(a, 10**17)
        with self.assertRaisesRegex(sp.SponsorError, "already funded once"):
            self.s.fund(self.ask(a), "2.2.2.2")

    def test_request_checks(self):
        a = Account.create().address
        for bad in ("", "0x", a[2:], a + "00", "0x" + "0" * 40, "0x" + "0" * 36 + "81a3", None, 7):
            with self.assertRaises(sp.SponsorError):
                self.s.fund({**self.ask(a), "address": bad}, "1.1.1.1")
        with self.assertRaisesRegex(sp.SponsorError, "wrong chain"):
            self.s.fund(self.ask(a, sp.CHAIN_ID), "1.1.1.1")
        with self.assertRaisesRegex(sp.SponsorError, "proof of work"):  # bound to the chain: Daisugi's work is not valid here
            good = self.ask(a)
            n = 0
            while sp.pow_ok(a, good["day"], n, 8, sp.HEGOTA_CHAIN_ID):
                n += 1
            self.s.fund({**good, "nonce": n}, "1.1.1.1")
        self.chain.code[a.lower()] = "0xef"
        with self.assertRaisesRegex(sp.SponsorError, "already exists"):
            self.s.fund(self.ask(a), "1.1.1.1")
        self.assertEqual(self.chain.sent, [])

    def test_nimbus_nonce_message(self):
        """The devnet's RPC (Nimbus) words a used nonce its own way: the transfer is signed again, once, after the wait."""
        a = Account.create().address
        self.s.fund(self.ask(a), "1.1.1.1")
        rec = self.s.registry["funded"][a]
        rec["at"] -= sp.RESEND_WAIT + 1
        self.chain.fail_next_send = sp.SponsorError("Nonce for account too low")
        self.assertNotIn("repeat", self.s.fund(self.ask(a), "1.1.1.1"))
        self.assertTrue(self.s.registry["funded"][a]["resent"])

    def test_gas_creates_the_recipient(self):
        """A plain 21,000 gas transfer to an address that does not exist runs out of gas on hegota-devnet-0."""
        from eth_account.typed_transactions import TypedTransaction
        self.s.fund(self.ask(Account.create().address), "1.1.1.1")
        tx = TypedTransaction.from_bytes(HexBytes(self.chain.sent[0])).as_dict()
        self.assertGreaterEqual(tx["gas"], 204_600)
        self.assertEqual(tx["chainId"], sp.HEGOTA_CHAIN_ID)

    def test_reverted_transfer_is_signed_again_once(self):
        a = Account.create().address
        first = self.s.fund(self.ask(a), "1.1.1.1")["txHash"]
        self.chain.mine(a, 0)
        self.chain.reverted.add(first)
        second = self.s.fund(self.ask(a), "1.1.1.1")["txHash"]
        self.assertNotEqual(first, second)
        self.chain.mine(a, 0)
        self.chain.reverted.add(second)
        with self.assertRaisesRegex(sp.SponsorError, "failed twice and none paid: use the devnet faucet"):  # never a loop
            self.s.fund(self.ask(a), "1.1.1.1")
        self.assertEqual(len(self.chain.sent), 2)
        with self.assertRaisesRegex(sp.SponsorError, "failed twice"):  # recorded: asking again sends nothing
            self.s.fund(self.ask(a), "1.1.1.1")
        self.assertEqual(len(self.chain.sent), 2)

    def test_reverted_transfer_with_outside_funding(self):
        """A reverted transfer to an address that got devnet ETH from elsewhere is recorded as reverted, not as paid."""
        a = Account.create().address
        first = self.s.fund(self.ask(a), "1.1.1.1")["txHash"]
        self.chain.mine(a, 10**17)  # someone else funded it meanwhile
        self.chain.reverted.add(first)
        with self.assertRaisesRegex(sp.SponsorError, "reverted and paid nothing.*from elsewhere"):
            self.s.fund(self.ask(a), "1.1.1.1")
        rec = self.s.registry["funded"][a]
        self.assertEqual((rec["status"], rec["elsewhere"]), ("reverted", True))
        with self.assertRaisesRegex(sp.SponsorError, "from elsewhere"):  # asked again: still nothing sent
            self.s.fund(self.ask(a), "1.1.1.1")
        self.assertEqual(len(self.chain.sent), 1)

    def test_retry_reverted_with_outside_funding(self):
        """Both transfers reverted, the address funded from elsewhere meanwhile: exhausted, said as such, no third send."""
        a = Account.create().address
        first = self.s.fund(self.ask(a), "1.1.1.1")["txHash"]
        self.chain.mine(a, 0)
        self.chain.reverted.add(first)
        second = self.s.fund(self.ask(a), "1.1.1.1")["txHash"]
        self.chain.mine(a, 10**17)
        self.chain.reverted.add(second)
        with self.assertRaisesRegex(sp.SponsorError, "reverted and paid nothing.*from elsewhere"):
            self.s.fund(self.ask(a), "1.1.1.1")
        rec = self.s.registry["funded"][a]
        self.assertEqual((rec["status"], rec["elsewhere"]), ("exhausted", True))
        self.assertEqual(len(self.chain.sent), 2)

    def test_registry_belongs_to_one_network(self):
        self.s.fund(self.ask(Account.create().address), "1.1.1.1")
        sp.HegotaSponsor(self.args)  # its own file again: fine
        path = self.args.state
        with open(path) as f:
            reg = json.load(f)
        for other in ({**reg, "chain": sp.CHAIN_ID}, {k: v for k, v in reg.items() if k != "chain"}):  # Daisugi's, new and old format
            with open(path, "w") as f:
                json.dump(other, f)
            with self.assertRaises(SystemExit):
                sp.HegotaSponsor(self.args)

    def test_wrong_network(self):
        self.chain.chain_id = sp.CHAIN_ID
        with self.assertRaises(SystemExit):
            sp.HegotaSponsor(self.args)

    def test_paths(self):
        handler = sp.make_handler(self.s, None, trust_proxy=True, upstream="unused", origins={"https://qrac.me"}, network="hegota")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        headers = {"Content-Type": "application/json", "Origin": "https://qrac.me", "X-Forwarded-For": "7.7.7.7"}
        try:
            for path, want in (("/api/daisugi/fund", 404), ("/rpc/hegota", 404), ("/api/hegota/fund", 200)):
                c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
                c.request("POST", path, body=json.dumps(self.ask(Account.create().address)).encode(), headers=headers)
                r = c.getresponse()
                data = r.read()
                c.close()
                self.assertEqual(r.status, want, data)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
