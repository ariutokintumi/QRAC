"""Read-only chain checks: QRAC contracts still live on Sepolia and on the EIP-8141 devnet, endpoints up, key
transactions still known. Usage (from the repo root): py -I tools/chain_check.py
Networks that no longer answer are reported, not fatal."""
import json, sys, pathlib, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
D = json.loads((ROOT / "apps/web/deployments.json").read_text(encoding="utf-8"))
UA = {"content-type": "application/json", "user-agent": "qrac-review/1.0"}

def rpc(url, method, params=None, timeout=25):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=body, headers=UA, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())

def code_len(url, addr):
    res = rpc(url, "eth_getCode", [addr, "latest"])
    c = res.get("result") or "0x"
    return (len(c) - 2) // 2

print("== Sepolia (11155111)")
sep = D["11155111"]
sep_rpcs = ["https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.drpc.org", "https://1rpc.io/sepolia"]
for url in sep_rpcs:
    try:
        cid = int(rpc(url, "eth_chainId")["result"], 16)
        assert cid == 11155111, cid
        for k in ("verifier", "factory", "implementation"):
            if sep.get(k):
                print(f"  {k:15s} {sep[k]}  code {code_len(url, sep[k]):>6} bytes")
        print(f"  (via {url})")
        break
    except Exception as e:
        print(f"  {url}: {type(e).__name__}: {e}")

print("== Devnet (1337)")
dv = D["1337"]
ex = dv["executionRpc"]
try:
    print(f"  executionRpc {ex}: chainId {int(rpc(ex, 'eth_chainId')['result'], 16)}, block {int(rpc(ex, 'eth_blockNumber')['result'], 16)}")
    for k in ("verifier", "frameImplementation", "frameFactory", "stakingRegistry"):
        if dv.get(k):
            print(f"  {k:20s} {dv[k]}  code {code_len(ex, dv[k]):>6} bytes")
except Exception as e:
    print(f"  executionRpc error: {type(e).__name__}: {e}")

for name in ("altMempoolRpcMiner", "altMempoolRpc"):
    url = dv.get(name)
    try:
        r = rpc(url, "skandha_config")
        cfg = r.get("result") or r.get("error")
        keys = list(cfg.keys())[:6] if isinstance(cfg, dict) else cfg
        print(f"  {name:18s} {url}: skandha_config ok ({keys})")
    except Exception as e:
        print(f"  {name:18s} {url}: {type(e).__name__}: {e}")

HASHES = {
    "submission (qualification) tx": "0x2f414a944f74a803e5d3e59eb98e9bd56f2c0a6e87be9bcf5cfa42e65026f4f0",
    "latest dApp run (block 9056)": "0xbe2c7995f3e19f6c3df6b9db99d9844f0f62fa27217438804683c4c82a3560c3",
}
for label, h in HASHES.items():
    try:
        rc = rpc(ex, "eth_getTransactionReceipt", [h]).get("result")
        on_chain = f"block {int(rc['blockNumber'], 16)}, status {rc.get('status')}" if rc else "no receipt"
    except Exception as e:
        on_chain = f"{type(e).__name__}: {e}"
    try:
        g = rpc(dv["altMempoolRpc"], "skandha_explorer_getTransaction", [h])
        res = g.get("result")
        seen = (res.get("status") or (res.get("entry") or {}).get("status") or "known") if isinstance(res, dict) else ("unknown: " + json.dumps(g.get("error"))[:120])
    except Exception as e:
        seen = f"{type(e).__name__}: {e}"
    print(f"  {label}: chain -> {on_chain} | explorer -> {seen}")
