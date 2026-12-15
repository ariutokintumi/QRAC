"""Read-only chain checks: QRAC contracts still live on Sepolia, on hegota-devnet-0 (705632405), on the Daisugi devnet
(701563864, offline) and on the November 2026 EIP-8141 devnet (1337, offline), endpoints up, key transactions still known.
Usage (from the repo root): py -I tools/chain_check.py
Networks that no longer answer are reported, not fatal."""
import json, sys, pathlib, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
D = json.loads((ROOT / "apps/web/deployments.json").read_text(encoding="utf-8"))
UA = {"content-type": "application/json", "user-agent": "qrac-review/1.0"}

def rpc(url, method, params=None, timeout=8):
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

def hex_int(res):
    return int(res["result"], 16)

print("== hegota-devnet-0 (705632405)")
hg = D["705632405"]
for url in (hg["rpc"], "https://qrac.me" + hg["relay"]):
    try:
        cid = hex_int(rpc(url, 'eth_chainId'))
        print(f"  {url}: chainId {cid}{'' if cid == 705632405 else ' UNEXPECTED, expected 705632405'}, block {hex_int(rpc(url, 'eth_blockNumber'))}")
    except Exception as e:
        print(f"  {url}: not answering ({type(e).__name__}: {e})")
try:
    for k, a in [(k, hg[k]) for k in ("frameOps", "verifier", "wallet")] + [("first account", hg["referenceAccount"]["address"])]:
        print(f"  {k:15s} {a}  code {code_len(hg['rpc'], a):>6} bytes")
except Exception as e:
    print(f"  hegota-devnet-0 error: {type(e).__name__}: {e}")

print("== Daisugi (701563864)")
dg = D["701563864"]
if dg.get("offline"):
    print(f"  offline ({dg['offline']}): skipped")
else:
    dgrpc = dg["rpc"]
    try:
        print(f"  rpc {dgrpc}: chainId {hex_int(rpc(dgrpc, 'eth_chainId'))}, block {hex_int(rpc(dgrpc, 'eth_blockNumber'))}")
        for k in ("verifier", "frameImplementation", "frameFactory"):
            print(f"  {k:20s} {dg[k]}  code {code_len(dgrpc, dg[k]):>6} bytes")
        impl = rpc(dgrpc, "eth_call", [{"to": dg["frameFactory"], "data": "0x5c60da1b"}, "latest"]).get("result") or "0x"
        got = "0x" + impl[-40:]
        ok = got.lower() == dg["frameImplementation"].lower()
        print(f"  factory implementation() = {got}  {'matches frameImplementation' if ok else 'DOES NOT MATCH'}")
        ref = dg["referenceAccount"]
        from eth_utils import keccak
        slot = keccak(bytes.fromhex(ref["address"][2:]).rjust(32, b"\x00") + int(ref["usedNonceKey"]).to_bytes(32, "big"))
        val = rpc(dgrpc, "eth_getStorageAt", ["0x8250968C12e01A19d6F667b9B2F3b3A4d0e51cB7", "0x" + slot.hex(), "latest"]).get("result")
        print(f"  NONCE_MANAGER slot of {ref['address']} key {ref['usedNonceKey']}: {int(val, 16)}  {'ok (used)' if int(val, 16) == 1 else 'UNEXPECTED, expected 1'}")
        bal = hex_int(rpc(dgrpc, "eth_getBalance", [ref["address"], "latest"]))
        print(f"  reference account balance {bal / 1e18:.6f} ETH")
    except Exception as e:
        print(f"  Daisugi error: {type(e).__name__}: {e}")
    relay = "https://qrac.me" + dg["relay"]
    try:
        print(f"  site relay {relay}: chainId {hex_int(rpc(relay, 'eth_chainId'))}, answers")
    except Exception as e:
        print(f"  site relay {relay}: not answering ({type(e).__name__}: {e})")

print("== Devnet (1337, November 2026, offline)")
dv = D["1337"]
ex = dv["executionRpc"]
offline = bool(dv.get("offline"))
if offline:
    print(f"  offline ({dv['offline']}): skipped")

def dv_call(url, method, params=None):
    """Calls to the 1337 devnet: after the first failure every other call is skipped."""
    global offline
    if offline:
        raise ConnectionError("skipped, devnet offline")
    try:
        return rpc(url, method, params)
    except Exception:
        offline = True
        print("  1337 devnet is offline (first call failed): skipping the rest")
        raise

try:
    print(f"  executionRpc {ex}: chainId {hex_int(dv_call(ex, 'eth_chainId'))}, block {hex_int(dv_call(ex, 'eth_blockNumber'))}")
    for k in ("verifier", "frameImplementation", "frameFactory", "stakingRegistry"):
        if dv.get(k):
            c = (dv_call(ex, "eth_getCode", [dv[k], "latest"]).get("result") or "0x")
            print(f"  {k:20s} {dv[k]}  code {(len(c) - 2) // 2:>6} bytes")
except Exception as e:
    if not offline:
        print(f"  executionRpc error: {type(e).__name__}: {e}")

if not offline:
    for name in ("altMempoolRpcMiner", "altMempoolRpc"):
        url = dv.get(name)
        try:
            r = dv_call(url, "skandha_config")
            cfg = r.get("result") or r.get("error")
            keys = list(cfg.keys())[:6] if isinstance(cfg, dict) else cfg
            print(f"  {name:18s} {url}: skandha_config ok ({keys})")
        except Exception as e:
            if not offline:
                print(f"  {name:18s} {url}: {type(e).__name__}: {e}")

    HASHES = {
        "submission (qualification) tx": "0x2f414a944f74a803e5d3e59eb98e9bd56f2c0a6e87be9bcf5cfa42e65026f4f0",
        "latest dApp run (block 9056)": "0xbe2c7995f3e19f6c3df6b9db99d9844f0f62fa27217438804683c4c82a3560c3",
    }
    for label, h in HASHES.items():
        if offline:
            break
        try:
            rc = dv_call(ex, "eth_getTransactionReceipt", [h]).get("result")
            on_chain = f"block {int(rc['blockNumber'], 16)}, status {rc.get('status')}" if rc else "no receipt"
        except Exception as e:
            on_chain = f"{type(e).__name__}: {e}"
        try:
            g = dv_call(dv["altMempoolRpc"], "skandha_explorer_getTransaction", [h])
            res = g.get("result")
            seen = (res.get("status") or (res.get("entry") or {}).get("status") or "known") if isinstance(res, dict) else ("unknown: " + json.dumps(g.get("error"))[:120])
        except Exception as e:
            seen = f"{type(e).__name__}: {e}"
        print(f"  {label}: chain -> {on_chain} | explorer -> {seen}")
