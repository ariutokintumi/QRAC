"""
A local hegota-devnet-1 node for tests: ethpandaops/reth:hegota-devnet-1 in --dev mode (a block a second), chain id
1338, Bogota from genesis (EIP-8141 as planned for hegota-devnet-1, EIP-7851, EIP-8037 state gas), from
tools/data/hegota1-local-genesis.json. The chain lives inside the container: stop (or start again) and it is gone.

    .venv\\Scripts\\python tools/hegota1_node.py start      then http://127.0.0.1:8548 (chain id 1338)
    .venv\\Scripts\\python tools/hegota1_node.py stop

A throwaway key in .devnet/hegota1/local-reth.json (made on the first start, outside git) holds the chain's only funds;
tools/sdk_test_server.py --hegota1 deploys and funds with it. Listens on 127.0.0.1 only. Test chain only.
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GENESIS = os.path.join(HERE, "data", "hegota1-local-genesis.json")
STATE = os.path.join(ROOT, ".devnet", "hegota1", "local-reth.json")
NAME = "qrac-hegota1-reth"
# the image a local run of 19 Dec 2026 used (reth 2.12.1-8e77317, built 18 Dec 16:28 UTC); --image for a newer one
IMAGE = "ethpandaops/reth@sha256:3659b096cb881ab4508bea83b70ffbc60eaf7f9796ac36f708959813a1ce6553"
PORT = 8548
CHAIN_ID = 1338


def rpc(url: str, method: str, params=()):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(),
                                 {"content-type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=10))
    if "error" in r:
        raise RuntimeError(f"{method}: {r['error']}")
    return r["result"]


def throwaway_key() -> dict:
    """The local chain's funding key: made once, kept outside git (.devnet/)."""
    if not os.path.exists(STATE):
        from eth_account import Account  # noqa: PLC0415

        acct = Account.create()
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        with open(STATE, "w", encoding="utf-8") as f:
            json.dump({"eoa_key": acct.key.hex(), "eoa": acct.address, "chain_id": CHAIN_ID}, f, indent=1)
    with open(STATE, encoding="utf-8") as f:
        return json.load(f)


def stop() -> None:
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


def start(image: str, port: int) -> None:
    key = throwaway_key()
    with open(GENESIS, encoding="utf-8") as f:
        g = json.load(f)
    g.pop("_about", None)
    g["timestamp"] = hex(int(time.time()) - 10)
    g["alloc"][key["eoa"]] = {"balance": hex(10**24)}
    work = os.path.join(os.path.dirname(STATE), "cfg")  # one folder, rewritten on each start (outside git)
    os.makedirs(work, exist_ok=True)
    with open(os.path.join(work, "genesis.json"), "w", encoding="utf-8") as f:
        json.dump(g, f)
    stop()
    run = subprocess.run(["docker", "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{port}:8545", "-v", f"{work.replace(os.sep, '/')}:/cfg:ro",
                          image, "node", "--chain", "/cfg/genesis.json", "--datadir", "/tmp/db", "--dev", "--dev.block-time", "1s",
                          "--http", "--http.addr", "0.0.0.0", "--http.port", "8545", "--http.api", "eth,net,web3,txpool",
                          "--disable-discovery"], capture_output=True, text=True)
    if run.returncode:
        sys.exit(f"docker run failed: {run.stderr.strip()[-400:]}")
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if int(rpc(url, "eth_blockNumber"), 16) >= 1:
                break
        except Exception:  # noqa: BLE001 - still starting
            pass
        time.sleep(1)
    else:
        logs = subprocess.run(["docker", "logs", "--tail", "20", NAME], capture_output=True, text=True, encoding="utf-8", errors="replace")
        sys.exit(f"the node did not start: {(logs.stdout + logs.stderr)[-1500:]}")
    if int(rpc(url, "eth_chainId"), 16) != CHAIN_ID:
        sys.exit("unexpected chain id")
    print(f"hegota-devnet-1 local node: {url} (chain id {CHAIN_ID}, {rpc(url, 'web3_clientVersion')}); funding key {key['eoa']}", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("start", "stop"))
    p.add_argument("--image", default=IMAGE, help="the reth image (default: the hegota-devnet-1 build of 18 Dec 2026)")
    p.add_argument("--port", type=int, default=PORT)
    a = p.parse_args()
    if a.command == "stop":
        stop()
    else:
        start(a.image, a.port)
