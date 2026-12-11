"""
QRAC on hegota-devnet-0: EIP-8141 frame transactions with PROOF frames (spec at EIPs commit 4ac9c0fd), no EIP-8250.
The LMS signature travels in a PROOF frame checked by QRACLMSClaimVerifier; the account (QRACProofAccount) approves
in its VERIFY frame when HASCLAIM finds that claim over the transaction's signature hash. Draft tooling, ready for the
launch: nothing here has run against the live network yet.

    .venv\\Scripts\\python tools/hegota.py [--rpc URL] <command>

Commands (in order):
    init        create a throwaway EOA and a QRAC LMS key                        (state in .devnet/hegota/, git-ignored)
    status      node, chain id, addresses, balances, account nonce and key window, one-time keys used
    deploy      deploy QRACFrameOps (opcode helper), QRACLMSClaimVerifier and a QRACProofAccount, then fund the account
    send        PQ-signed frame transaction from the account (--dry-run builds and prints it without spending a key)
    inspect     decode a raw type 0x06 transaction and print its hashes and gas

The EOA only pays for deployment and funding; it has no power over the account. RPC: --rpc, or the HEGOTA_RPC
environment variable (the ethpandaops name is a guess until the launch page lists it).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from dataclasses import replace

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from eth_abi import decode  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import to_checksum_address  # noqa: E402

from qrac import frametx_proof as fp  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import calldata, compile_contracts, compile_yul  # noqa: E402

RPC = os.environ.get("HEGOTA_RPC", "https://rpc.hegota-devnet-0.ethpandaops.io")
PRIORITY_FEE = 2 * 10**9
EXPIRY_SECONDS = 600
STATE_DIR = os.path.join(ROOT, ".devnet", "hegota")
STATE = os.path.join(STATE_DIR, "state.json")
LMS_TYPE, OTS_TYPE = lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4


# ------------------------------------------------------------------------------------------------ plumbing

class RpcError(Exception):
    def __init__(self, err):
        super().__init__(err.get("message") if isinstance(err, dict) else str(err))
        self.err = err


def rpc(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC, data=body, headers={"content-type": "application/json", "user-agent": "qrac"})
    try:
        out = json.loads(urllib.request.urlopen(req, timeout=120).read())
    except urllib.error.HTTPError as e:
        try:
            out = json.loads(e.read())
        except ValueError:
            raise RpcError({"message": f"HTTP {e.code}"}) from None
    if "error" in out:
        raise RpcError(out["error"])
    return out["result"]


def load():
    if not os.path.exists(STATE):
        sys.exit("no hegota state: run `init` first")
    with open(STATE, encoding="utf-8") as f:
        return json.load(f)


def save(s):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in s.items() if not k.startswith("_")}, f, indent=1)
    os.replace(tmp, STATE)


def chain_id():
    return int(rpc("eth_chainId"), 16)


def balance(addr):
    return int(rpc("eth_getBalance", [to_checksum_address(addr), "latest"]), 16)


def base_fee():
    return int(rpc("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)


def code_size(addr):
    return len(rpc("eth_getCode", [to_checksum_address(addr), "latest"])) // 2 - 1


def wait_receipt(h, timeout=240):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            r = rpc("eth_getTransactionReceipt", [h])
        except RpcError:
            r = None
        if r:
            return r
        time.sleep(3)
    raise TimeoutError(f"{h} not included after {timeout}s")


def send_plain(s, to, data=b"", value=0):
    """An ordinary EIP-1559 transaction from the throwaway EOA (deployments and funding only)."""
    acct = Account.from_key(s["eoa_key"])
    tx = {"from": acct.address, "value": hex(value), "data": "0x" + data.hex()}
    if to:
        tx["to"] = to_checksum_address(to)
    gas = int(int(rpc("eth_estimateGas", [tx]), 16) * 1.2) + 30_000
    signed = acct.sign_transaction({
        "chainId": s["chain_id"], "type": 2, "nonce": int(rpc("eth_getTransactionCount", [acct.address, "pending"]), 16),
        "maxFeePerGas": 2 * base_fee() + PRIORITY_FEE, "maxPriorityFeePerGas": PRIORITY_FEE, "gas": gas,
        "to": to_checksum_address(to) if to else b"", "value": value, "data": data,
    })
    raw = signed.raw_transaction if hasattr(signed, "raw_transaction") else signed.rawTransaction
    h = rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
    r = wait_receipt(h)
    if r["status"] != "0x1":
        raise SystemExit(f"transaction {h} reverted")
    return h, r


def call(to, sig, types=(), args=(), out=None):
    res = rpc("eth_call", [{"to": to_checksum_address(to), "data": "0x" + calldata(sig, list(types), list(args)).hex()}, "latest"])
    return decode(out, bytes.fromhex(res[2:])) if out else res


def lms_key(s):
    if "_lms" not in s:
        s["_lms"] = lms.lms_keygen(LMS_TYPE, OTS_TYPE, bytes.fromhex(s["lms_I"]), bytes.fromhex(s["lms_seed"]))
    return s["_lms"]


def used_keys(s, epoch):
    return {e["q"] for e in s.get("journal", []) if e["epoch"] == epoch}


def reserve_key(s, epoch, nonce, window):
    """Journal rule: reserve and persist the one-time key BEFORE signing; never release it. Within the nonce's window of
    four keys, the first one never reserved (a re-send of the same nonce takes the next one)."""
    free = [q for q in window if q not in used_keys(s, epoch)]
    if not free:
        sys.exit(f"the four keys of nonce {nonce} are used: wait for one of those transactions or rotate the key tree")
    q = free[0]
    s.setdefault("journal", []).append({"epoch": epoch, "q": q, "nonce": nonce, "status": "reserved",
                                        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    save(s)
    return q


def note(s, epoch, q, **kw):
    for e in s["journal"]:
        if e["epoch"] == epoch and e["q"] == q:
            e.update(kw)
    save(s)


def opcode_helper(a):
    """QRACFrameOps compiled with the opcode numbers given (default: the spec's at 4ac9c0fd)."""
    swap = {}
    for name, default in (("txparam", "b0"), ("hasclaim", "b4"), ("approve", "aa")):
        value = getattr(a, name, None)
        if value and value.lower() != default:
            swap[f'hex"{default}"'] = f'hex"{value.lower()}"'
    return compile_yul("hegota/QRACFrameOps.yul", swap)


# ------------------------------------------------------------------------------------------------ QRAC transactions

def account_state(s):
    acct = s["account"]
    epoch = call(acct, "epoch()", out=["uint64"])[0]
    base = call(acct, "epochNonceBase()", out=["uint64"])[0]
    scheme = call(acct, "scheme()", out=["uint8"])[0]
    nonce = int(rpc("eth_getTransactionCount", [acct, "pending"]), 16)
    return epoch, base, scheme, nonce


def build(s, to, value, q, nonce, deadline):
    """Unsigned transfer with the PROOF frame limit fitted to this key's hash-chain steps, and the fee from it."""
    fee = 2 * base_fee() + PRIORITY_FEE
    action = fp.Frame(fp.MODE_SENDER, 0, to, fp.SEND_GAS, 0, value)

    def at(limit):
        tx = fp.qrac_proof_tx(s["chain_id"], s["account"], nonce, q, bytes.fromhex(s["public_key"]), s["verifier"],
                              [action], limit, 0, PRIORITY_FEE, deadline)
        return replace(tx, max_fee=tx.max_gas() * fee)

    tx, steps = fp.fit_claim_gas(at, lms_key(s), q)
    return tx.check(), steps


def describe(tx, steps=None):
    print(f"  frames      {', '.join(('DEFAULT', 'VERIFY', 'SENDER', 'PROOF')[f.mode] for f in tx.frames)}")
    if steps is not None:
        print(f"  claim       {steps} hash-chain steps, PROOF frame limit {tx.frames[0].execution_gas:,} gas")
    print(f"  gas         intrinsic {tx.intrinsic_gas():,}, floor {tx.floor_gas():,}, max {tx.max_gas():,}")
    print(f"  max fee     {tx.max_fee / 1e18:.6f} ETH | sig hash 0x{tx.sig_hash().hex()}")
    if not tx.fits_public_mempool():
        print(f"  mempool     validation prefix over MAX_VERIFY_GAS ({fp.MAX_VERIFY_GAS:,}): the public mempool may refuse"
              " it; it needs a node that includes it directly")


# ------------------------------------------------------------------------------------------------ commands

def cmd_init(a):
    if os.path.exists(STATE) and not a.force:
        sys.exit("state exists (.devnet/hegota/state.json); use --force to start over")
    acct = Account.create()
    s = {"eoa_key": acct.key.hex(), "eoa": acct.address, "lms_seed": secrets.token_bytes(32).hex(),
         "lms_I": secrets.token_bytes(16).hex(), "journal": []}
    s["public_key"] = lms_key(s).public_key().hex()
    save(s)
    print("throwaway EOA (pays for setup only):", acct.address)
    print("QRAC LMS key created (H10/W4, 1,024 one-time keys). State: .devnet/hegota/state.json (git-ignored)")


def cmd_status(a):
    s = load()
    print("rpc", RPC)
    print("node", rpc("web3_clientVersion"), "| chain", chain_id(), "| block", int(rpc("eth_blockNumber"), 16),
          "| base fee", base_fee() / 1e9, "gwei")
    print("expiry verifier", "deployed" if code_size(fp.EXPIRY_VERIFIER) > 0 else "NOT deployed (send uses no expiry)")
    print("EOA", s["eoa"], balance(s["eoa"]) / 1e18, "ETH")
    for k in ("frame_ops", "verifier", "account"):
        if k in s:
            print(f"{k:10s} {s[k]}  code {code_size(s[k])} bytes")
    if "account" in s:
        epoch, base, scheme, nonce = account_state(s)
        print(f"account balance {balance(s['account']) / 1e18} ETH | scheme {scheme} | epoch {epoch} | nonce {nonce} | "
              f"keys for this nonce {list(fp.key_window(nonce - base))}")
    print("one-time keys reserved:", len(s.get("journal", [])))


def cmd_deploy(a):
    s = load()
    s["chain_id"] = chain_id()
    if "account" in s and not a.force:
        sys.exit("already deployed; --force deploys a new set")
    ops = opcode_helper(a)
    h, r = send_plain(s, None, bytes.fromhex(ops["bin"]))
    s["frame_ops"] = to_checksum_address(r["contractAddress"])
    print("QRACFrameOps", s["frame_ops"], "tx", h)
    verifier = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
    h, r = send_plain(s, None, bytes.fromhex(verifier))
    s["verifier"] = to_checksum_address(r["contractAddress"])
    print("QRACLMSClaimVerifier", s["verifier"], "tx", h)
    acct = compile_contracts("hegota/QRACProofAccountCore.sol", "hegota/QRACProofAccount.sol")["QRACProofAccount"]["bin"]
    from eth_abi import encode
    init = bytes.fromhex(acct) + encode(["address", "address", "bytes"],
                                        [s["verifier"], s["frame_ops"], bytes.fromhex(s["public_key"])])
    h, r = send_plain(s, None, init)
    s["account"] = to_checksum_address(r["contractAddress"])
    print("QRACProofAccount", s["account"], "tx", h)
    save(s)
    value = int(float(a.amount) * 10**18)
    if value:
        h, _ = send_plain(s, s["account"], value=value)
        print(f"funded the account with {a.amount} ETH, tx {h}")


def cmd_send(a):
    s = load()
    if "account" not in s:
        sys.exit("run `deploy` first")
    if chain_id() != s["chain_id"]:
        sys.exit("the RPC serves another chain than the one deployed to")
    epoch, base, scheme, nonce = account_state(s)
    if scheme != 1:
        sys.exit("this tool only signs LMS transactions")
    window = fp.key_window(nonce - base)
    deadline = None if a.no_expiry or code_size(fp.EXPIRY_VERIFIER) == 0 else int(time.time()) + EXPIRY_SECONDS
    to = to_checksum_address(a.to)
    value = int(float(a.value) * 10**18)
    if a.dry_run:
        q = next((k for k in window if k not in used_keys(s, epoch)), window[0])
        tx, steps = build(s, to, value, q, nonce, deadline)
        print(f"dry run: nonce {nonce}, one-time key {q} (not reserved, nothing signed)")
        describe(tx, steps)
        return
    q = reserve_key(s, epoch, nonce, window)
    tx, steps = build(s, to, value, q, nonce, deadline)
    signed = fp.sign_claim(tx, lms_key(s), q)
    note(s, epoch, q, status="signed", sig_hash="0x" + tx.sig_hash().hex(), tx_hash="0x" + signed.tx_hash().hex())
    print(f"nonce {nonce}, one-time key {q} of epoch {epoch}")
    describe(signed, steps)
    try:
        h = rpc("eth_sendRawTransaction", ["0x" + signed.raw().hex()])
    except RpcError as e:
        note(s, epoch, q, status="refused by the node", error=str(e))
        sys.exit(f"refused: {e.err}  (key {q} stays used: a re-send takes the next key of this nonce)")
    if h.lower() != "0x" + signed.tx_hash().hex():
        print(f"  WARNING the node returned {h}, our identifying hash is 0x{signed.tx_hash().hex()}")
    note(s, epoch, q, status="submitted")
    r = wait_receipt(h)
    note(s, epoch, q, status="included", block=int(r["blockNumber"], 16))
    print(f"included in block {int(r['blockNumber'], 16)}: {h}")


def cmd_inspect(a):
    tx = fp.FrameTx.from_raw(bytes.fromhex(a.raw[2:] if a.raw.startswith("0x") else a.raw))
    print(f"chain {tx.chain_id} | sender {tx.sender} | nonce {tx.nonce}")
    print(f"  tx hash     0x{tx.tx_hash().hex()}")
    describe(tx)


def main():
    global RPC
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rpc", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("--force", action="store_true")
    sub.add_parser("status")
    d = sub.add_parser("deploy")
    d.add_argument("--amount", default="0.1", help="ETH sent from the EOA to the new account")
    d.add_argument("--force", action="store_true")
    for name, default in (("txparam", "b0"), ("hasclaim", "b4"), ("approve", "aa")):
        d.add_argument(f"--{name}", default=default, help=f"opcode byte in hex if the client differs (spec: {default})")
    sn = sub.add_parser("send")
    sn.add_argument("--to", required=True)
    sn.add_argument("--value", default="0.001", help="ETH")
    sn.add_argument("--no-expiry", action="store_true")
    sn.add_argument("--dry-run", action="store_true")
    sub.add_parser("inspect").add_argument("raw")
    a = p.parse_args()
    if a.rpc:
        RPC = a.rpc
    {"init": cmd_init, "status": cmd_status, "deploy": cmd_deploy, "send": cmd_send, "inspect": cmd_inspect}[a.cmd](a)


if __name__ == "__main__":
    main()
