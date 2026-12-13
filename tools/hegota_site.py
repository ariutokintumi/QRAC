"""
A local copy of the site for the hegota-devnet-0 page (/hegota/) against a hegota-devnet-0 dev node on this machine
(chain id 1337 only), before the network is live. It serves apps/web and, on the same origin:

    POST /rpc/hegota          relays to the node (the site's relay on qrac.me will point at the devnet RPC)
    GET  /deployments.json    the site's file plus a "frame-proof" entry for the local node: the opcode helper, claim
                              verifier and delegate wallet (deployed here if the node lacks them, by the throwaway key of
                              .devnet/hegota/local-geth.json, funded from the node's dev account)
    POST /api/hegota/fund     {"address"}: 1 dev ETH from the node's dev account (the page's "Get 1 dev ETH")

    docker start qrac-hegota-geth        (see docs/TEST-GUIDE.md for the first run)
    .venv\\Scripts\\python tools/hegota_site.py [port, default 8098] [--node http://127.0.0.1:8547]
    then open http://127.0.0.1:8098/hegota/

Listens on 127.0.0.1 only; POSTs only from this server's own pages, and the relay passes only the read and send methods
the page uses (the node's dev account is unlocked). Test network only.
"""

import argparse
import functools
import http.server
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WEB = os.path.join(ROOT, "apps", "web")
sys.path.insert(0, HERE)

import sdk_test_server  # noqa: E402

LOCAL_KEY = "hegota-local"
# what the page and the SDK call; nothing else reaches the node (its dev account is unlocked)
METHODS = {"eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_getCode", "eth_getBalance", "eth_getTransactionCount",
           "eth_call", "eth_estimateGas", "eth_sendRawTransaction", "eth_getTransactionReceipt"}


def relayable(raw: bytes) -> bool:
    """A JSON-RPC request (or batch) that only uses METHODS."""
    try:
        body = json.loads(raw)
    except ValueError:
        return False
    calls = body if isinstance(body, list) else [body]
    return bool(calls) and all(isinstance(c, dict) and c.get("method") in METHODS for c in calls)


def handler(node: str, port: int):
    hg, state = sdk_test_server.local_hegota(node)
    with open(os.path.join(WEB, "deployments.json"), encoding="utf-8") as f:
        deployments = json.load(f)
    deployments[LOCAL_KEY] = {
        "name": "hegota-devnet-0 dev node (this machine)", "profile": "frame-proof", "chainId": 1337,
        "relay": "/rpc/hegota", "devFaucet": "/api/hegota/fund",
        "frameOps": state["frame_ops"], "verifier": state["verifier"], "wallet": state["wallet"],
        "note": "served by tools/hegota_site.py only; not in the site's file",
    }
    listing = json.dumps(deployments, indent=1).encode()
    origins = {f"http://{h}:{port}" for h in ("127.0.0.1", "localhost")}
    hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost")}
    lock = threading.Lock()

    def fund(body: dict) -> dict:
        address = str(body.get("address", ""))
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise ValueError("address is required")
        with lock:
            dev = hg.rpc("eth_accounts")[0]
            h = hg.rpc("eth_sendTransaction", [{"from": dev, "to": address, "value": hex(10**18)}])
            hg.wait_receipt(h)
        return {"txHash": h}

    class Handler(http.server.SimpleHTTPRequestHandler):
        extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def reply(self, code: int, data: bytes):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.split("?", 1)[0] == "/deployments.json":
                return self.reply(200, listing)
            return super().do_GET()

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if 0 < n <= 512 * 1024 else b""
            if self.path not in ("/rpc/hegota", "/api/hegota/fund"):
                return self.reply(404, b'{"error":"not here"}')
            if self.headers.get("Origin") not in origins or self.headers.get("Host") not in hosts:
                # only this server's own pages: another page could otherwise use the node's unlocked dev account
                return self.reply(403, b'{"error":"local pages only"}')
            if self.path == "/rpc/hegota":
                if not relayable(raw):
                    return self.reply(403, b'{"error":{"code":-32601,"message":"method not relayed here"}}')
                req = urllib.request.Request(node, data=raw, headers={"content-type": "application/json"})
                try:
                    resp = urllib.request.urlopen(req, timeout=60)
                    return self.reply(resp.status, resp.read())
                except urllib.error.HTTPError as e:
                    return self.reply(e.code, e.read())
                except OSError as e:
                    return self.reply(502, json.dumps({"error": {"message": f"relay: {type(e).__name__}"}}).encode())
            try:
                return self.reply(200, json.dumps(fund(json.loads(raw))).encode())
            except (ValueError, SystemExit) as e:
                return self.reply(400, json.dumps({"error": str(e)}).encode())
            except Exception as e:  # noqa: BLE001 - answer instead of dropping the connection
                return self.reply(500, json.dumps({"error": f"{type(e).__name__}: {e}"}).encode())

    return functools.partial(Handler, directory=WEB)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port", nargs="?", type=int, default=8098)
    p.add_argument("--node", default="http://127.0.0.1:8547", help="the local hegota-devnet-0 dev node")
    args = p.parse_args()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler(args.node, args.port))
    server.daemon_threads = True
    print(f"hegota page: http://127.0.0.1:{args.port}/hegota/ (node {args.node})", flush=True)
    server.serve_forever()
