"""
QRAC.me sponsor for the post-quantum devnets: sends a fixed amount of devnet ETH (default 0.1) once per address, so a
visitor of the site needs no faucet. One process serves one network (--network, default daisugi):

    daisugi   chain 701563864: the predicted address of a new QRAC account, whose first frame transaction creates it
              and pays its own gas
    hegota    chain 705632405 (hegota-devnet-0): the throwaway funding key of the site's /hegota/ page, which pays to
              deploy the visitor's account and to fund it

The transfer is an ordinary devnet transaction signed by the sponsor's throwaway key: it gives the sponsor no right
over any account (QRAC accounts only accept post-quantum signatures). Test networks only.

    serve   production: listens on 127.0.0.1 behind Caddy, answers POST /api/<network>/fund
    dev     local copy of the site: serves apps/web, relays POST /rpc/<network> to the devnet RPC and answers
            POST /api/<network>/fund, all on one origin (http://127.0.0.1:8093)

    .venv\\Scripts\\python tools/daisugi_sponsor.py dev [--network hegota]
    python3 -I -B tools/daisugi_sponsor.py serve --key-file /etc/qrac/daisugi-sponsor.key --state /var/lib/qrac/sponsor.json

Request: POST, Content-Type application/json, Origin https://qrac.me (--origin), body
{"chainId": "<chain>", "publicKey": "0x…" (daisugi: 56-byte LMS H10/W4 public key) or "address": "0x…" (hegota),
 "day": <UTC day>, "nonce": <n>}
Rules, checked in this order:
  - daisugi: the public key has the LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4 header; the address is computed here
    (CREATE2 of the factory's ERC-1167 clone of the known implementation, salt keccak256(publicKey));
  - proof of work: sha256("QRAC.Sponsor.v1" || chainId u64 || address || day u32 || nonce u64) has --pow-bits leading
    zero bits, for today's or yesterday's UTC day;
  - one funding per address, ever; the address has no code and less than 0.01 ETH;
  - per network (IPv4 address, IPv6 /48) at most --per-ip a day; at most --per-day accounts a day, and a hard cap of
    --per-day signed transfers a day whatever happens (re-sends included). The network is kept only for that day
    (privacy), and never written to the log.
The transfer is signed and its bytes stored (under a lock) before it is sent; a retry re-sends the same bytes, so an
address is never paid twice. The answer carries the transaction hash without waiting for the receipt.

Behind Caddy the client address is the last entry of X-Forwarded-For (the one Caddy adds). `serve` listens either on
loopback (default 127.0.0.1:8094) or, better, on a Unix socket (--unix-socket) whose permissions let only Caddy open
it, so no other program on the server can talk to it with a made-up client address. Recommended Caddy and systemd
settings: see deployments/701563864.md.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socketserver
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from eth_account import Account
from eth_utils import keccak, to_checksum_address

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHAIN_ID = 701563864  # Daisugi
HEGOTA_CHAIN_ID = 705632405
NETWORKS = {
    "daisugi": {"chain": CHAIN_ID, "rpc": "https://rpc.daisugi-devnet-0.ethpandaops.io"},
    "hegota": {"chain": HEGOTA_CHAIN_ID, "rpc": "https://rpc.hegota-devnet-0.ethpandaops.io"},
}
UPSTREAM = NETWORKS["daisugi"]["rpc"]
PRIORITY_FEE = 2 * 10**9
LMS_HEADER = bytes.fromhex("0000000600000003")  # LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4
POW_DOMAIN = b"QRAC.Sponsor.v1"
MAX_RPC_BODY = 64 * 1024
MAX_FUND_BODY = 4 * 1024
MAX_RPC_ANSWER = 1 << 20
RPC_TIMEOUT = 10
RESEND_WAIT = 900  # seconds before a stored transfer that lost its nonce may be signed again (once)


EXHAUSTED = "QRAC.me's transfers to this address failed twice and none paid: use the devnet faucet"
REVERTED_ELSEWHERE = ("QRAC.me's transfer to this address reverted and paid nothing, and the address already holds devnet ETH "
                      "from elsewhere: nothing more is sent")
UNCONFIRMED_FUNDED = ("this address already holds devnet ETH; QRAC.me's own transfer to it shows no receipt, so nothing more is "
                      "sent")


class SponsorError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kw):
        return None


# No proxies from the environment, no redirects: the sponsor only ever talks to the configured RPC.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def rpc(url, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "qrac-sponsor"})
    try:
        out = json.loads(_OPENER.open(req, timeout=RPC_TIMEOUT).read(MAX_RPC_ANSWER))
    except urllib.error.HTTPError as e:
        try:
            out = json.loads(e.read(MAX_RPC_ANSWER))
        except ValueError:
            raise SponsorError(f"devnet RPC HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:  # timeouts, connection errors, a non-JSON answer
        raise SponsorError(f"devnet RPC unreachable ({type(e).__name__})") from None
    if not isinstance(out, dict):
        raise SponsorError("devnet RPC answered something else than JSON-RPC")
    if "error" in out:
        err = out["error"]
        raise SponsorError(str(err.get("message", err) if isinstance(err, dict) else err)[:200])
    return out.get("result")


def predict_address(factory: str, implementation: str, public_key: bytes) -> str:
    init = (bytes.fromhex("3d602d80600a3d3981f3363d3d373d3d3d363d73") + bytes.fromhex(implementation[2:])
            + bytes.fromhex("5af43d82803e903d91602b57fd5bf3"))
    return to_checksum_address(keccak(b"\xff" + bytes.fromhex(factory[2:]) + keccak(public_key) + keccak(init))[12:])


def pow_ok(address: str, day: int, nonce: int, bits: int, chain_id: int = CHAIN_ID) -> bool:
    d = hashlib.sha256(POW_DOMAIN + chain_id.to_bytes(8, "big") + bytes.fromhex(address[2:]) + day.to_bytes(4, "big")
                       + nonce.to_bytes(8, "big")).digest()
    return int.from_bytes(d, "big") >> (256 - bits) == 0 if bits else True


def network_of(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip[:64]
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network(f"{a}/48", strict=False))  # free tunnels hand out a whole /48
    return str(a)


def load_key(path: str) -> Account:
    with open(path, encoding="utf-8") as f:
        text = f.read().strip()
    if text.startswith("{"):
        text = json.loads(text)["eoa_key"]
    try:
        return Account.from_key(text)
    except Exception:  # noqa: BLE001 - never echo key material in an error
        sys.exit("the key file does not hold a valid private key")


class Sponsor:
    """The Daisugi sponsor: funds the predicted address of a new QRAC account."""
    chain_id = CHAIN_ID
    transfer_gas = 21_000

    def check_network(self, a):
        """The network's own contracts (Daisugi: the factory that decides the addresses)."""
        with open(a.deployments, encoding="utf-8") as f:
            d = json.load(f)[str(self.chain_id)]
        self.factory, self.implementation = d["frameFactory"], d["frameImplementation"]
        impl = rpc(self.rpc_url, "eth_call", [{"to": self.factory, "data": "0x" + keccak(text="implementation()")[:4].hex()}, "latest"])
        if to_checksum_address("0x" + impl[-40:]) != to_checksum_address(self.implementation):
            sys.exit("the factory's implementation differs from deployments.json")

    def target(self, body: dict) -> str:
        """The address this request asks to fund."""
        pk_hex = str(body.get("publicKey", ""))[:200]
        try:
            pk = bytes.fromhex(pk_hex[2:] if pk_hex.startswith("0x") else pk_hex)
        except ValueError:
            raise SponsorError("malformed request") from None
        if len(pk) != 56 or pk[:8] != LMS_HEADER:
            raise SponsorError("not a QRAC (LMS H10/W4) public key")
        return predict_address(self.factory, self.implementation, pk)

    now = staticmethod(time.time)  # the clock of prune() (tests replace it)

    def __init__(self, a):
        self.pruned_day = None
        self.rpc_url = a.rpc
        self.amount = int(float(a.amount) * 10**18)
        self.per_ip, self.per_day, self.bits = a.per_ip, a.per_day, a.pow_bits
        self.state_path = a.state
        self.acct = load_key(a.key_file)
        self.lock = threading.Lock()
        self.next_nonce, self.sent_at = None, 0.0
        self.registry = {"chain": self.chain_id, "funded": {}, "signed": {}}
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                self.registry = json.load(f)
            self.registry.setdefault("funded", {})
            self.registry.setdefault("signed", {})
            # one registry per network: sharing it would forget who was paid (files from before this check are Daisugi's)
            if self.registry.get("chain", CHAIN_ID if self.registry["funded"] else self.chain_id) != self.chain_id:
                sys.exit(f"{self.state_path} belongs to another network: give this sponsor its own --state file")
            self.registry["chain"] = self.chain_id
            self.save()  # prunes networks and bytes of past days
        if self.pruned_day is None:
            self.pruned_day = int(self.now() // 86400)  # no file yet: nothing from a past day to prune
        if int(rpc(self.rpc_url, "eth_chainId"), 16) != self.chain_id:
            sys.exit(f"the RPC is not this sponsor's network (chain {self.chain_id})")
        self.check_network(a)
        bal = int(rpc(self.rpc_url, "eth_getBalance", [self.acct.address, "latest"]), 16)
        print(f"sponsor {self.acct.address}: {bal / 1e18:.4f} ETH, {self.amount / 1e18} ETH per account, "
              f"{self.per_ip}/network/day, {self.per_day}/day, PoW {self.bits} bits", flush=True)

    def prune(self, today: int | None = None):
        """Privacy: a client's network is kept only for the day it was funded (it only serves the daily limit), and the
        signed bytes only while they may still be needed."""
        today = int(self.now() // 86400) if today is None else today
        for r in self.registry.get("funded", {}).values():
            if r.get("day", today) < today:
                r.pop("net", None)
                if r.get("status") != "sending":
                    r.pop("raw", None)
        signed = self.registry.setdefault("signed", {})
        for day in [k for k in signed if int(k) < today - 1]:
            del signed[day]

    def prune_on_new_day(self) -> bool:
        """The UTC day changed since the last prune: prune and save now, under the lock, even if no request comes (an idle
        sponsor must not keep yesterday's networks until its next transfer). Returns whether it pruned."""
        if int(self.now() // 86400) == self.pruned_day:
            return False
        with self.lock:
            self.save()
        return True

    def start_pruner(self, every: float = 60.0):
        """A background check, once a minute, that runs prune_on_new_day: the day-only retention holds without traffic."""
        def loop():
            while True:
                time.sleep(every)
                try:
                    self.prune_on_new_day()
                except Exception as e:  # noqa: BLE001  keep serving; the next save prunes too
                    print(f"prune: {type(e).__name__}", flush=True)
        threading.Thread(target=loop, name="prune", daemon=True).start()

    def save(self):
        today = int(self.now() // 86400)
        self.prune(today)
        os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
        tmp = self.state_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # holds the networks of the day: owner only
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.registry, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.state_path)
        self.pruned_day = today  # the day it pruned for, once the file is written: a failed write is tried again

    def _settle(self, address: str, rec: dict) -> dict | None:
        """An address funded (or being funded) before. Returns the answer to give, or None when the earlier transfer paid
        nothing and never will (its nonce was used by another transfer and it has no receipt, or it was included and
        reverted), so it may be signed again once."""
        if rec.get("mined"):
            raise SponsorError("this account was already funded once")
        answer = {"txHash": rec.get("tx"), "address": address, "amount": f"{self.amount / 1e18:g} ETH", "repeat": True}
        receipt = rpc(self.rpc_url, "eth_getTransactionReceipt", [rec["tx"]]) if rec.get("tx") else None
        if receipt:
            if receipt.get("status") in ("0x0", 0):
                # the receipt decides: this transfer reverted and paid nothing, whatever the address holds
                elsewhere = int(rpc(self.rpc_url, "eth_getBalance", [address, "latest"]), 16) >= 10**16
                if not rec.get("resent") and not elsewhere:
                    rec["status"] = "failed"  # signed again once
                    self.save()
                    return None
                rec.update(status="exhausted" if rec.get("resent") else "reverted", mined=True, elsewhere=elsewhere)
                rec.pop("raw", None)
                self.save()
                raise SponsorError(REVERTED_ELSEWHERE if elsewhere else EXHAUSTED)
            rec.update(status="sent", mined=True)
            rec.pop("raw", None)
            self.save()
            raise SponsorError("this account was already funded once")
        if rec.get("raw"):
            try:
                rpc(self.rpc_url, "eth_sendRawTransaction", [rec["raw"]])
            except SponsorError as e:
                msg = str(e).lower()
                # geth, Nethermind "nonce too low" / "old nonce"; Nimbus "Nonce for account too low"
                if re.search(r"nonce( is| for account)? too low|old ?nonce", msg):
                    # Only once per address, and only well after the first attempt: a lagging or cached balance read
                    # must not turn into repeated payments.
                    if rec.get("resent") or time.time() - rec.get("at", 0) < RESEND_WAIT:
                        raise SponsorError("the earlier transfer is not confirmed yet; try again in 15 minutes") from None
                    if int(rpc(self.rpc_url, "eth_getBalance", [address, "latest"]), 16) >= 10**16:
                        # funds are there, but no receipt shows that QRAC.me's transfer paid them: do not claim it did
                        rec.update(status="unconfirmed", mined=True)  # funds seen that no receipt ties to QRAC.me
                        rec.pop("raw", None)
                        self.save()
                        raise SponsorError(UNCONFIRMED_FUNDED) from None
                    rec["status"] = "replaced"
                    self.save()
                    return None
                if "already known" not in msg:
                    raise SponsorError(f"the earlier transfer is not confirmed yet ({e}); try again in a minute") from None
            rec["status"] = "sent"
            self.save()
            return answer
        raise SponsorError("this account was already funded once")

    def _nonce(self) -> int:
        """Next nonce: the pool's count, but never behind a transfer this process sent in the last two minutes (a
        lagging node can answer an old count)."""
        pending = int(rpc(self.rpc_url, "eth_getTransactionCount", [self.acct.address, "pending"]), 16)
        if self.next_nonce is not None and time.time() - self.sent_at < 120:
            return max(pending, self.next_nonce)
        return pending

    def fund(self, body, ip: str) -> dict:
        if not isinstance(body, dict):
            raise SponsorError("malformed request")
        if str(body.get("chainId")) != str(self.chain_id):
            raise SponsorError("wrong chain")
        try:
            day, nonce = int(body.get("day")), int(body.get("nonce"))
        except (TypeError, ValueError, OverflowError):
            raise SponsorError("malformed request") from None
        address = self.target(body)
        today = int(time.time() // 86400)
        if day not in (today, today - 1) or not 0 <= nonce < 2**64:
            raise SponsorError("stale or malformed proof of work")
        if not pow_ok(address, day, nonce, self.bits, self.chain_id):
            raise SponsorError("proof of work does not match")
        net = network_of(ip)
        if not self.lock.acquire(timeout=5):
            raise SponsorError("the sponsor is busy, try again in a moment")
        try:
            funded = self.registry.setdefault("funded", {})
            rec = funded.get(address)
            if rec and rec.get("status") in ("exhausted", "reverted", "unconfirmed"):  # final: never another transfer
                raise SponsorError(UNCONFIRMED_FUNDED if rec["status"] == "unconfirmed"
                                   else REVERTED_ELSEWHERE if rec.get("elsewhere") else EXHAUSTED)
            if rec and rec.get("status") in ("sending", "sent"):
                done = self._settle(address, rec)
                if done is not None:
                    return done
                # the earlier transfer paid nothing and never will: it may be signed again once
            signed = self.registry.setdefault("signed", {})
            if signed.get(str(today), 0) >= self.per_day:
                raise SponsorError("the daily limit of the sponsor is reached: use the devnet faucet")
            today_live = [r for a2, r in funded.items() if a2 != address and r.get("day") == today
                          and r.get("status") in ("sending", "sent", "unconfirmed")]  # unconfirmed may have paid
            if len(today_live) >= self.per_day:
                raise SponsorError("the daily limit of the sponsor is reached: use the devnet faucet")
            if sum(1 for r in today_live if r.get("net") == net) >= self.per_ip:
                raise SponsorError("the daily limit for your network is reached: use the devnet faucet")
            if rpc(self.rpc_url, "eth_getCode", [address, "latest"]) not in ("0x", ""):
                raise SponsorError("this account already exists")
            if int(rpc(self.rpc_url, "eth_getBalance", [address, "latest"]), 16) >= 10**16:
                raise SponsorError("this account already has funds")
            # Sign first and keep the exact bytes: a retry re-sends them, so one address is never paid twice.
            nonce_n = self._nonce()
            base = int(rpc(self.rpc_url, "eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
            tx = self.acct.sign_transaction({
                "chainId": self.chain_id, "type": 2, "nonce": nonce_n, "to": address, "value": self.amount, "gas": self.transfer_gas,
                "maxFeePerGas": 2 * base + PRIORITY_FEE, "maxPriorityFeePerGas": PRIORITY_FEE, "data": b""})
            raw = "0x" + (tx.raw_transaction if hasattr(tx, "raw_transaction") else tx.rawTransaction).hex()
            h = "0x" + keccak(bytes.fromhex(raw[2:])).hex()
            signed[str(today)] = signed.get(str(today), 0) + 1
            funded[address] = {"status": "sending", "net": net, "day": today, "at": int(time.time()), "tx": h, "raw": raw,
                               "nonce": nonce_n, "resent": bool(rec)}
            self.save()
            try:
                rpc(self.rpc_url, "eth_sendRawTransaction", [raw])
            except SponsorError as e:
                if "already known" not in str(e).lower():
                    raise SponsorError(f"the transfer is not confirmed yet ({e}); try again in a minute") from None
            self.next_nonce, self.sent_at = nonce_n + 1, time.time()
            funded[address]["status"] = "sent"
            self.save()
        finally:
            self.lock.release()
        print(f"{time.strftime('%H:%M:%S')} funded {address} tx {h}", flush=True)  # no client address in the log
        return {"txHash": h, "address": address, "amount": f"{self.amount / 1e18:g} ETH"}


class HegotaSponsor(Sponsor):
    """The hegota-devnet-0 sponsor: funds the throwaway funding key of the /hegota/ page (an address without code)."""
    chain_id = HEGOTA_CHAIN_ID
    transfer_gas = 300_000  # a transfer that creates the recipient uses 204,600 here (EIP-8037 state gas)

    def check_network(self, a):
        pass  # the address comes in the request: no contract decides it

    def target(self, body: dict) -> str:
        address = str(body.get("address", ""))[:64]
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address) or int(address, 16) < 2**32:  # no zero, precompile or verifier
            raise SponsorError("not an address this sponsor funds")
        return to_checksum_address(address)


SPONSORS = {"daisugi": Sponsor, "hegota": HegotaSponsor}
_PRINTABLE = re.compile(r"[^\x20-\x7e]")


if hasattr(socketserver, "UnixStreamServer"):
    class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        """HTTP on a Unix socket: only processes allowed by the socket file's permissions (Caddy) can connect."""
        daemon_threads = True

        def server_bind(self):
            socketserver.UnixStreamServer.server_bind(self)
            self.server_name, self.server_port = "localhost", 0
else:  # Windows: Unix sockets are not available to Python
    UnixHTTPServer = None


def make_handler(sponsor: Sponsor, static_dir: str | None, trust_proxy: bool, upstream: str, origins: set[str],
                 network: str = "daisugi"):
    fund_path, relay_path = f"/api/{network}/fund", f"/rpc/{network}"

    class Handler(SimpleHTTPRequestHandler):
        server_version = "qrac"
        sys_version = ""
        timeout = 10  # a client that does not send its request in time is dropped (slow bodies hold a thread)

        def __init__(self, *args, **kw):
            super().__init__(*args, directory=static_dir or ROOT, **kw)

        def log_message(self, fmt, *args):
            if static_dir is None or self.command == "POST":
                line = _PRINTABLE.sub("?", fmt % args)[:200]
                sys.stderr.write(f"{line}\n")  # no client address: behind Caddy it is always loopback anyway

        def end_headers(self):
            if static_dir is not None and self.command == "GET":
                self.send_header("Cache-Control", "no-cache")
            super().end_headers()

        def client_ip(self) -> str:
            if trust_proxy:
                fwd = self.headers.get("X-Forwarded-For", "")
                if fwd.strip():
                    return fwd.split(",")[-1].strip()[:64]
            # on a Unix socket there is no peer address
            return self.client_address[0] if isinstance(self.client_address, tuple) and self.client_address else "local"

        def reply(self, code: int, payload: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

        def body(self, limit: int) -> bytes | None:
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n <= 0 or n > limit or self.headers.get("Transfer-Encoding"):
                self.reply(413, b'{"error":"request too large, empty or chunked"}')
                return None
            return self.rfile.read(n)

        def do_POST(self):
            if self.path == fund_path:
                if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                    self.reply(415, b'{"error":"JSON only"}')
                    return
                if origins and self.headers.get("Origin") not in origins:
                    self.reply(403, b'{"error":"requests come from the QRAC.me site only"}')
                    return
                raw = self.body(MAX_FUND_BODY)
                if raw is None:
                    return
                try:
                    out = sponsor.fund(json.loads(raw), self.client_ip())
                    self.reply(200, json.dumps(out).encode())
                except SponsorError as e:
                    self.reply(400, json.dumps({"error": str(e)}).encode())
                except (ValueError, RecursionError, OverflowError):
                    self.reply(400, b'{"error":"malformed JSON"}')
                except Exception as e:  # noqa: BLE001 - never drop the connection without an answer
                    sys.stderr.write(f"sponsor error: {type(e).__name__}\n")
                    self.reply(500, b'{"error":"sponsor error, try again later"}')
                return
            if static_dir is not None and self.path == relay_path:
                raw = self.body(MAX_RPC_BODY)
                if raw is None:
                    return
                req = urllib.request.Request(upstream, data=raw, headers={"content-type": "application/json", "user-agent": "qrac-relay"})
                try:
                    resp = _OPENER.open(req, timeout=60)
                    code, data = resp.status, resp.read(MAX_RPC_ANSWER)
                except urllib.error.HTTPError as e:
                    code, data = e.code, e.read(MAX_RPC_ANSWER)
                except (urllib.error.URLError, OSError) as e:
                    code, data = 502, json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": f"relay: {type(e).__name__}"}}).encode()
                self.reply(code, data)
                return
            self.reply(404, b'{"error":"not found"}')

        def do_GET(self):
            if static_dir is None:
                self.reply(404, b'{"error":"not found"}')
                return
            super().do_GET()

        def do_HEAD(self):
            if static_dir is None:
                self.reply(404, b"")
                return
            super().do_HEAD()

    return Handler


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("serve", "dev"):
        s = sub.add_parser(name)
        s.add_argument("--network", choices=sorted(NETWORKS), default="daisugi")
        s.add_argument("--rpc", default=None, help="the devnet RPC (default: the network's public one)")
        s.add_argument("--amount", default="0.1")
        s.add_argument("--per-ip", type=int, default=5)
        s.add_argument("--per-day", type=int, default=5000)
        s.add_argument("--pow-bits", type=int, default=20)
        s.add_argument("--deployments", default=os.path.join(ROOT, "apps", "web", "deployments.json"))
    sv = sub.choices["serve"]
    sv.add_argument("--key-file", required=True, help="file with the sponsor's hex private key (outside the repo)")
    sv.add_argument("--state", required=True, help="JSON registry of funded addresses")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8094)
    sv.add_argument("--origin", action="append", default=None, help="allowed Origin (default https://qrac.me)")
    sv.add_argument("--unix-socket", default=None, help="listen on this Unix socket instead of --host/--port")
    sv.add_argument("--socket-mode", default="660", help="permissions of the socket file, octal (default 660)")
    dv = sub.choices["dev"]
    dv.add_argument("--key-file", default=None, help="default: .devnet/<network>/state.json")
    dv.add_argument("--state", default=None, help="default: .devnet/<network>/sponsor-dev.json")
    dv.add_argument("--static", default=os.path.join(ROOT, "apps", "web"))
    dv.add_argument("--host", default="127.0.0.1")
    dv.add_argument("--port", type=int, default=8093)
    a = p.parse_args()
    if not ipaddress.ip_address(a.host).is_loopback:
        sys.exit("listen on loopback only (127.0.0.1 or ::1): put Caddy in front")
    a.rpc = a.rpc or NETWORKS[a.network]["rpc"]
    if a.cmd == "dev":
        a.key_file = a.key_file or os.path.join(ROOT, ".devnet", a.network, "state.json")
        a.state = a.state or os.path.join(ROOT, ".devnet", a.network, "sponsor-dev.json")
    if a.cmd == "serve":
        origins = set(a.origin or ["https://qrac.me"])
    else:
        origins = {f"http://{h}:{a.port}" for h in ("127.0.0.1", "localhost")}
    sponsor = SPONSORS[a.network](a)
    sponsor.start_pruner()
    handler = make_handler(sponsor, a.static if a.cmd == "dev" else None, trust_proxy=a.cmd == "serve", upstream=a.rpc,
                           origins=origins, network=a.network)
    if a.cmd == "serve" and a.unix_socket:
        if UnixHTTPServer is None:
            sys.exit("Unix sockets are not available on this system")
        if os.path.lexists(a.unix_socket):
            if not stat.S_ISSOCK(os.lstat(a.unix_socket).st_mode):
                sys.exit(f"{a.unix_socket} exists and is not a socket")
            os.unlink(a.unix_socket)  # left over by a previous run
        old = os.umask(0o177)  # no moment in which the socket is open to others
        try:
            srv = UnixHTTPServer(a.unix_socket, handler)
        finally:
            os.umask(old)
        os.chmod(a.unix_socket, int(a.socket_mode, 8))
        where = f"unix:{a.unix_socket} (mode {a.socket_mode})"
    else:
        srv = ThreadingHTTPServer((a.host, a.port), handler)
        srv.daemon_threads = True
        where = f"http://{a.host}:{a.port}"
    print(f"{a.cmd}: {where} (" + (f"site, /rpc/{a.network} relay, " if a.cmd == "dev" else "") + f"/api/{a.network}/fund)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
