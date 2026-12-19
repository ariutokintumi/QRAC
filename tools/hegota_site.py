"""
A local copy of the site for the hegota page (/hegota/) against a hegota-devnet-0 dev node on this machine (chain id
1337 only) and, with --node1, the local hegota-devnet-1 node of tools/hegota1_node.py (chain id 1338 only). It serves
apps/web and, on the same origin:

    POST /rpc/hegota          relays to the node (the site's relay on qrac.me will point at the devnet RPC)
    GET  /deployments.json    the site's file plus a "frame-proof" entry for the local node: the opcode helper, claim
                              verifier and delegate wallet (deployed here if the node lacks them, by the throwaway key of
                              .devnet/hegota/local-geth.json, funded from the node's dev account)
    POST /api/hegota/fund     {"address"}: 1 dev ETH from the node's dev account (the page's "Get 1 dev ETH")
    POST /rpc/hegota1, /api/hegota1/fund, and a "frame-claim" entry: the same for the devnet-1 node (--node1), whose
                              V2 contracts and funds come from the throwaway key of .devnet/hegota1/local-reth.json

    docker start qrac-hegota-geth        (see docs/TEST-GUIDE.md for the first run)
    .venv\\Scripts\\python tools/hegota_site.py [port, default 8098] [--node http://127.0.0.1:8547 | none]
        [--node1 http://127.0.0.1:8548]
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


def handler(node: str | None, port: int, node1: str | None = None):
    with open(os.path.join(WEB, "deployments.json"), encoding="utf-8") as f:
        deployments = json.load(f)
    nodes = {}  # relay path: (node URL, its funding path, its funding function)
    lock = threading.Lock()

    def address_of(body: dict) -> str:
        address = str(body.get("address", ""))
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise ValueError("address is required")
        return address

    if node:
        hg, state = sdk_test_server.local_hegota(node)
        deployments[LOCAL_KEY] = {
            "name": "hegota-devnet-0 dev node (this machine)", "profile": "frame-proof", "chainId": 1337,
            "relay": "/rpc/hegota", "devFaucet": "/api/hegota/fund",
            "frameOps": state["frame_ops"], "verifier": state["verifier"], "wallet": state["wallet"],
            "note": "served by tools/hegota_site.py only; not in the site's file",
        }

        def fund(body: dict) -> dict:
            address = address_of(body)
            with lock:
                dev = hg.rpc("eth_accounts")[0]
                h = hg.rpc("eth_sendTransaction", [{"from": dev, "to": address, "value": hex(10**18)}])
                hg.wait_receipt(h)
            return {"txHash": h}

        nodes["/rpc/hegota"] = (node, "/api/hegota/fund", fund)
    if node1:
        state1, _, send1, _ = sdk_test_server.local_hegota1(node1)
        deployments[LOCAL_KEY + "-1"] = {
            "name": "hegota-devnet-1 node (this machine)", "profile": "frame-claim", "txHash": "raw", "chainId": 1338,
            "relay": "/rpc/hegota1", "devFaucet": "/api/hegota1/fund",
            "frameOps": state1["frame_ops"], "verifier": state1["verifier"], "wallet": state1["wallet"],
            "note": "served by tools/hegota_site.py only; not in the site's file (reth names a frame transaction by keccak256 of its raw bytes)",
        }

        def fund1(body: dict) -> dict:
            address = address_of(body)
            with lock:
                r = send1(to=address, value=10**18)
            return {"txHash": r["transactionHash"]}

        nodes["/rpc/hegota1"] = (node1, "/api/hegota1/fund", fund1)
    funds = {path: f for _, path, f in nodes.values()}
    listing = json.dumps(deployments, indent=1).encode()
    origins = {f"http://{h}:{port}" for h in ("127.0.0.1", "localhost")}
    hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost")}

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
            if self.path not in nodes and self.path not in funds:
                return self.reply(404, b'{"error":"not here"}')
            if self.headers.get("Origin") not in origins or self.headers.get("Host") not in hosts:
                # only this server's own pages: another page could otherwise use the node's unlocked dev account
                return self.reply(403, b'{"error":"local pages only"}')
            if self.path in nodes:
                if not relayable(raw):
                    return self.reply(403, b'{"error":{"code":-32601,"message":"method not relayed here"}}')
                req = urllib.request.Request(nodes[self.path][0], data=raw, headers={"content-type": "application/json"})
                try:
                    resp = urllib.request.urlopen(req, timeout=60)
                    return self.reply(resp.status, resp.read())
                except urllib.error.HTTPError as e:
                    return self.reply(e.code, e.read())
                except OSError as e:
                    return self.reply(502, json.dumps({"error": {"message": f"relay: {type(e).__name__}"}}).encode())
            try:
                return self.reply(200, json.dumps(funds[self.path](json.loads(raw))).encode())
            except (ValueError, SystemExit) as e:
                return self.reply(400, json.dumps({"error": str(e)}).encode())
            except Exception as e:  # noqa: BLE001 - answer instead of dropping the connection
                return self.reply(500, json.dumps({"error": f"{type(e).__name__}: {e}"}).encode())

    return functools.partial(Handler, directory=WEB)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port", nargs="?", type=int, default=8098)
    p.add_argument("--node", default="http://127.0.0.1:8547", help="the local hegota-devnet-0 dev node, or none")
    p.add_argument("--node1", help="the local hegota-devnet-1 node of tools/hegota1_node.py (http://127.0.0.1:8548)")
    args = p.parse_args()
    node0 = None if args.node in ("", "none") else args.node
    if not node0 and not args.node1:
        sys.exit("give a node: --node, --node1 or both")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler(node0, args.port, args.node1))
    server.daemon_threads = True
    print(f"hegota page: http://127.0.0.1:{args.port}/hegota/ (nodes: {', '.join(x for x in (node0, args.node1) if x)})", flush=True)
    server.serve_forever()
