"""
Local static server for the SDK's browser tests (packages/sdk/test/index.html). It serves only the SDK, the site's
test vectors and the vendored ethers build, nothing else of the repository (no .devnet, no private folders).

    .venv\\Scripts\\python tools/sdk_test_server.py [port]             then open http://127.0.0.1:8094/packages/sdk/test/
    .venv\\Scripts\\python tools/sdk_test_server.py [port] --daisugi   also runs the Daisugi checks
    .venv\\Scripts\\python tools/sdk_test_server.py [port] --hegota http://127.0.0.1:8547   and the hegota checks

With --daisugi it also relays POST /rpc/daisugi to the Daisugi devnet and answers POST /api/daisugi/fund with the local
sponsor of tools/daisugi_sponsor.py (the throwaway devnet key in .devnet/daisugi/state.json; 0.02 devnet ETH per new
test account, 16-bit proof of work, its own registry). Test network only; listens on 127.0.0.1 only.

With --hegota URL (a local hegota-devnet-0 dev node, chain id 1337 only) it relays POST /rpc/hegota to it and answers
POST /api/hegota/setup {eoa, publicKey | leanPublicKey (optional)}: funds the EOA with 1 dev ETH and, given a key,
deploys a QRACProofAccount with it (LMS, or leanSPHINCS) and funds that too (helper, verifier and wallet from
.devnet/hegota/local-geth.json, deployed here when the node lacks them).
"""

import argparse
import functools
import http.server
import json
import os
import posixpath
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ALLOWED = ("/packages/sdk/", "/apps/web/test/", "/apps/web/vendor/", "/apps/web/assets/bip39-english.txt")
TEST_POW_BITS = 16


def allowed(raw_path: str) -> bool:
    """Is this request path inside ALLOWED, as the file it would serve? The served files have plain names, so any
    percent-encoding, backslash or '..' is refused: SimpleHTTPRequestHandler decodes and normalizes the path after this
    check, and '%2e%2e' would otherwise climb out of ALLOWED to any file under the repository root."""
    path = raw_path.split("?", 1)[0].split("#", 1)[0]
    if "%" in path or "\\" in path or ".." in path:
        return False
    norm = posixpath.normpath(path)
    if path.endswith("/") and norm != "/":
        norm += "/"
    return any(norm == a or (a.endswith("/") and norm.startswith(a)) for a in ALLOWED)


def only_allowed(base):
    class Handler(base):
        extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

        def send_head(self):
            if not allowed(self.path):
                self.send_error(404, "not served")
                return None
            return super().send_head()

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

    return Handler


def daisugi_handler(port: int):
    sys.path.insert(0, HERE)
    import daisugi_sponsor as ds  # noqa: PLC0415 - only with --daisugi (needs eth_account and the devnet key)

    a = argparse.Namespace(
        rpc=ds.UPSTREAM, amount="0.02", per_ip=200, per_day=200, pow_bits=TEST_POW_BITS,
        deployments=os.path.join(ROOT, "apps", "web", "deployments.json"),
        key_file=os.path.join(ROOT, ".devnet", "daisugi", "state.json"),
        state=os.path.join(ROOT, ".devnet", "daisugi", "sponsor-sdk-test.json"),
    )
    origins = {f"http://{h}:{port}" for h in ("127.0.0.1", "localhost")}
    # static_dir=ROOT turns the relay on; only_allowed() keeps every GET inside ALLOWED
    return ds.make_handler(ds.Sponsor(a), ROOT, trust_proxy=False, upstream=a.rpc, origins=origins)


def local_hegota(url: str):
    """tools/hegota.py pointed at a local hegota-devnet-0 dev node (chain id 1337 only), with the opcode helper, the
    claim verifier and the delegate wallet deployed (by the throwaway key of .devnet/hegota/local-geth.json, funded from
    the node's dev account) if the node lacks them. Returns (the hegota module, that state)."""
    sys.path.insert(0, HERE)
    import hegota as hg  # noqa: PLC0415 - only for a local hegota node

    host = urllib.parse.urlsplit(url).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("--hegota takes a node on this machine only (127.0.0.1, localhost or [::1])")
    hg.RPC = url
    if hg.chain_id() != 1337:
        sys.exit("--hegota is for a local dev node (chain id 1337) only")
    path = hg.state_path("local-geth")
    if not os.path.exists(path):  # first run: a throwaway key for this machine's dev chain
        acct = hg.Account.create()
        hg.save({"_path": path, "eoa_key": acct.key.hex(), "eoa": acct.address, "chain_id": 1337, "journal": []})
    state = hg.load(path)

    # a geth --dev chain without a data directory starts empty after every restart: fund the throwaway key from the
    # node's dev account and deploy whatever is missing (the opcode helper, the claim verifier, the delegate wallet)
    def missing(k):
        return not state.get(k) or hg.code_size(state[k]) == 0

    if any(missing(k) for k in ("frame_ops", "verifier", "wallet")):
        if hg.balance(state["eoa"]) < 10**20:
            dev = hg.rpc("eth_accounts")[0]
            hg.wait_receipt(hg.rpc("eth_sendTransaction", [{"from": dev, "to": state["eoa"], "value": hex(10**21)}]))
        if missing("frame_ops"):
            _, r = hg.send_plain(state, None, bytes.fromhex(hg.opcode_helper(argparse.Namespace())["bin"]))
            state["frame_ops"] = hg.to_checksum_address(r["contractAddress"])
            state["verifier"] = None  # the verifier and the wallet go with this helper
        if missing("verifier"):
            verifier = hg.compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
            _, r = hg.send_plain(state, None, bytes.fromhex(verifier))
            state["verifier"] = hg.to_checksum_address(r["contractAddress"])
            state["wallet"] = None
        if missing("wallet"):
            init = bytes.fromhex(hg.wallet_bin()) + hg.encode(["address", "address"], [state["verifier"], state["frame_ops"]])
            _, r = hg.send_plain(state, None, init)
            state["wallet"] = hg.to_checksum_address(r["contractAddress"])
        print(f"hegota local node: deployed helper {state['frame_ops']}, verifier {state['verifier']}, wallet {state['wallet']}",
              flush=True)
    return hg, state


def hegota_handler(base, url: str, port: int):
    from eth_utils import keccak  # noqa: PLC0415

    hg, state = local_hegota(url)
    account_bin = hg.account_bin()
    lock = threading.Lock()
    origins = {f"http://{h}:{port}" for h in ("127.0.0.1", "localhost")}
    hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost")}

    def setup(body: dict) -> dict:
        eoa = str(body.get("eoa", ""))
        pk = None
        if body.get("leanPublicKey"):  # a 36-byte leanSPHINCS public key: the account stores its claim key, computed here
            lean_pk = bytes.fromhex(str(body["leanPublicKey"])[2:])
            if len(lean_pk) != 36:
                raise ValueError("a leanSPHINCS public key is 36 bytes")
            pk = keccak(lean_pk)
        elif body.get("publicKey"):
            pk = bytes.fromhex(str(body["publicKey"])[2:])
            if len(pk) != 56 or pk[:8] != bytes.fromhex("0000000600000003"):
                raise ValueError("publicKey must be an LMS H10/W4 key (or leanPublicKey, 36 bytes)")
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", eoa):
            raise ValueError("eoa is required")
        account = None
        with lock, hg.state_lock(state["_path"]):  # tools/hegota.py signs with the same key: one at a time
            if hg.balance(state["eoa"]) < 10**19:
                dev = hg.rpc("eth_accounts")[0]
                hg.wait_receipt(hg.rpc("eth_sendTransaction", [{"from": dev, "to": state["eoa"], "value": hex(10**21)}]))
            if pk is not None:
                init = bytes.fromhex(account_bin) + hg.encode(["address", "address", "bytes"], [state["verifier"], state["frame_ops"], pk])
                _, r = hg.send_plain(state, None, init)
                account = hg.to_checksum_address(r["contractAddress"])
                hg.send_plain(state, account, value=10**18)
            hg.send_plain(state, eoa, value=10**18)
        return {"account": account, "wallet": state["wallet"], "verifier": state["verifier"], "frameOps": state["frame_ops"],
                "chainId": 1337}

    class Handler(base):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if self.path not in ("/rpc/hegota", "/api/hegota/setup"):
                if hasattr(super(), "do_POST"):
                    return super().do_POST()
                return self.send_error(404)
            raw = self.rfile.read(n) if 0 < n <= 512 * 1024 else b""
            if self.headers.get("Origin") not in origins or self.headers.get("Host") not in hosts:
                # only this server's own test page: another page could otherwise use the node's unlocked dev account
                code, data = 403, b'{"error":"local test pages only"}'
            elif self.path == "/rpc/hegota":
                req = urllib.request.Request(url, data=raw, headers={"content-type": "application/json"})
                try:
                    resp = urllib.request.urlopen(req, timeout=60)
                    code, data = resp.status, resp.read()
                except urllib.error.HTTPError as e:
                    code, data = e.code, e.read()
                except OSError as e:
                    code, data = 502, json.dumps({"error": {"message": f"relay: {type(e).__name__}"}}).encode()
            else:
                try:
                    code, data = 200, json.dumps(setup(json.loads(raw))).encode()
                except (ValueError, SystemExit) as e:
                    code, data = 400, json.dumps({"error": str(e)}).encode()
                except Exception as e:  # noqa: BLE001 - answer instead of dropping the connection
                    code, data = 500, json.dumps({"error": f"{type(e).__name__}: {e}"}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port", nargs="?", type=int, default=8094)
    p.add_argument("--daisugi", action="store_true", help="relay and sponsor for the Daisugi checks")
    p.add_argument("--hegota", metavar="URL", help="a local hegota-devnet-0 dev node (chain id 1337) for the hegota checks")
    args = p.parse_args()
    base = daisugi_handler(args.port) if args.daisugi else http.server.SimpleHTTPRequestHandler
    if args.hegota:
        base = hegota_handler(base, args.hegota, args.port)
    if args.daisugi:
        handler = only_allowed(base)  # serves ROOT itself
    else:
        handler = functools.partial(only_allowed(base), directory=ROOT)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    server.daemon_threads = True
    extra = [x for x, on in (("the Daisugi relay and sponsor", args.daisugi), ("the local hegota node", args.hegota)) if on]
    print(f"SDK tests: http://127.0.0.1:{args.port}/packages/sdk/test/" + (f" (with {' and '.join(extra)})" if extra else ""), flush=True)
    server.serve_forever()
