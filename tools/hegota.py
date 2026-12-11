"""
QRAC on hegota-devnet-0: EIP-8141 frame transactions with PROOF frames (spec at EIPs commit 4ac9c0fd), no EIP-8250.
The LMS signature travels in a PROOF frame checked by QRACLMSClaimVerifier; the account (QRACProofAccount) approves
in its VERIFY frame when HASCLAIM finds that claim over the transaction's signature hash. Draft tooling, ready for the
launch: nothing here has run against the live network yet.

    .venv\\Scripts\\python tools/hegota.py [--rpc URL] <command>

Commands (in order):
    init        create a throwaway EOA and a QRAC LMS key                        (state in .devnet/hegota/, git-ignored)
    status      node, chain id, addresses, balances, account nonce and key window, journal
    deploy      deploy QRACFrameOps (opcode helper), QRACLMSClaimVerifier and a QRACProofAccount, then fund the account
    send        PQ-signed frame transaction from the account (--dry-run builds and prints it without spending a key)
    inspect     decode a raw type 0x06 transaction and print its hashes and gas

One-time keys: the account accepts four keys per account nonce, and four burnt keys at one nonce lock it for good. So
`send` builds and checks everything before it reserves a key, keeps the signed bytes, and re-sends those same bytes for
the same nonce until they are included or expire (pass --new-key to sign a replacement with the next key, with fees
10% higher). The last key of a nonce needs --last-key and is signed without expiry, so it can always be re-sent.

The EOA only pays for deployment and funding; it has no power over the account. RPC: --rpc, or the HEGOTA_RPC
environment variable (the ethpandaops name is a guess until the launch page lists it).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import replace
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from eth_abi import decode, encode  # noqa: E402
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
LOCK = os.path.join(STATE_DIR, "send.lock")
LMS_TYPE, OTS_TYPE = lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4
# Never deploy or send on a chain with real funds.
PUBLIC_CHAINS = {1, 10, 56, 100, 137, 250, 324, 1101, 5000, 8453, 34443, 42161, 42170, 43114, 59144, 81457, 534352,
                 7777777}


class SendRefused(Exception):
    pass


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
    """Write the state durably: the journal must be on disk before any signature leaves this process."""
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in s.items() if not k.startswith("_")}, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE)


def archive_state(tag):
    """Keep a copy of the current state (keys and journal) before anything replaces it."""
    if os.path.exists(STATE):
        dst = os.path.join(STATE_DIR, f"state.{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.{tag}.json")
        shutil.copy2(STATE, dst)
        print("previous state kept in", os.path.relpath(dst, ROOT))


@contextmanager
def state_lock():
    """One `send` at a time: two processes reading the same journal could pick the same key."""
    os.makedirs(STATE_DIR, exist_ok=True)
    try:
        fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        sys.exit("another `send` is running, or one crashed: if none is running, delete .devnet/hegota/send.lock")
    try:
        os.write(fd, str(os.getpid()).encode())
        yield
    finally:
        os.close(fd)
        os.remove(LOCK)


def wei(eth: str) -> int:
    v = Decimal(eth) * 10**18
    if v != v.to_integral_value() or v < 0:
        raise SystemExit(f"bad ETH amount: {eth}")
    return int(v)


def chain_id():
    return int(rpc("eth_chainId"), 16)


def guard_chain(cid):
    if cid in PUBLIC_CHAINS:
        sys.exit(f"chain {cid} is a public chain with real funds: this tool only runs on test networks")


def balance(addr):
    return int(rpc("eth_getBalance", [to_checksum_address(addr), "latest"]), 16)


def latest_block():
    return rpc("eth_getBlockByNumber", ["latest", False])


def base_fee():
    return int(latest_block()["baseFeePerGas"], 16)


def chain_time():
    return int(latest_block()["timestamp"], 16)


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


def new_lms_key(s):
    s["lms_seed"], s["lms_I"] = secrets.token_bytes(32).hex(), secrets.token_bytes(16).hex()
    s.pop("_lms", None)
    s["public_key"] = lms_key(s).public_key().hex()
    s["journal"] = []


# ------------------------------------------------------------------------------------------------ journal

def used_keys(s):
    """Every key this state's tree ever reserved. One tree per state file, so nothing read from the chain or the RPC
    can make a used key look free."""
    return {e["q"] for e in s.get("journal", [])}


def reserve_key(s, nonce, q, epoch=0):
    """Journal rule: reserve and persist the one-time key BEFORE signing; never release it."""
    if q in used_keys(s):
        raise SendRefused(f"key {q} is already in the journal")
    s.setdefault("journal", []).append({"q": q, "nonce": nonce, "epoch": epoch, "status": "reserved",
                                        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    save(s)


def note(s, q, **kw):
    for e in s["journal"]:
        if e["q"] == q:
            e.update(kw)
    save(s)


def plan_send(journal, nonce, window, now, new_key=False, last_key=False):
    """What `send` does at this nonce, from the local journal only.

    ("resend", entry): bytes already signed for this nonce that may still be included; send them again, no signature.
    ("sign", q, expires, outbid): sign with key q; `expires` says whether an expiry frame is allowed (never for the
    last key of the nonce); `outbid` is the live entry a replacement must beat by 10% on both fees, or None.
    """
    live = [e for e in journal if e.get("nonce") == nonce and e.get("raw")
            and (e.get("deadline") is None or e["deadline"] > now)]
    if live and not new_key:
        return ("resend", live[-1])
    used = {e["q"] for e in journal}
    free = [q for q in window if q not in used]
    if not free:
        raise SendRefused(f"the keys of nonce {nonce} are all used: re-send a signed one, or wait for it")
    if len(free) == 1 and not last_key:
        raise SendRefused(f"only key {free[0]} is left for nonce {nonce}: pass --last-key to use it (it is signed "
                          "without expiry so the same bytes can be re-sent until included)")
    outbid = max(live, key=lambda e: e.get("max_fee", 0)) if live else None
    return ("sign", free[0], len(free) > 1, outbid)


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
    # "latest", not "pending": a transaction waiting in one node's pool must not move us to the next window
    nonce = int(rpc("eth_getTransactionCount", [acct, "latest"]), 16)
    return epoch, base, scheme, nonce


def build(s, to, value, q, nonce, deadline, claim_gas=fp.FIRST_SEND_CLAIM_GAS, outbid=None):
    """Unsigned transfer. The PROOF frame limit starts at `claim_gas` (fitted upward to the key's hash-chain steps if
    lower), the fee follows from it, and a replacement beats `outbid` by 10% on both fees."""
    priority = PRIORITY_FEE
    floor_max_fee = 0
    if outbid:
        priority = max(priority, outbid["max_priority_fee_per_gas"] * 11 // 10 + 1)
        floor_max_fee = outbid["max_fee"] * 11 // 10 + 1
    fee = 2 * base_fee() + priority
    # value sent to an address that does not exist costs state gas at frame entry; unused state gas is refunded
    action = fp.Frame(fp.MODE_SENDER, 0, to, fp.SEND_GAS, fp.NEW_ACCOUNT_STATE_GAS if value else 0, value)

    def at(limit):
        tx = fp.qrac_proof_tx(s["chain_id"], s["account"], nonce, q, bytes.fromhex(s["public_key"]), s["verifier"],
                              [action], limit, 0, priority, deadline)
        return replace(tx, max_fee=max(tx.max_gas() * fee, floor_max_fee))

    tx, steps = fp.fit_claim_gas(at, lms_key(s), q, start=claim_gas)
    return tx.check(), steps


def preflight(s, tx, q, value):
    """Everything that would make the transaction fail, checked before a key is spent."""
    acct = s["account"]
    have = balance(acct)
    if have < tx.max_fee + value:
        raise SendRefused(f"the account holds {have / 1e18} ETH, it needs {(tx.max_fee + value) / 1e18} (fee budget + value)")
    if call(acct, "claimKey(uint32)", ["uint32"], [q], ["bytes32"])[0] != fp.claim_key(bytes.fromhex(s["public_key"]), q):
        raise SendRefused("the account's LMS key is not this state's key")
    if call(acct, "lmsClaimVerifier()", out=["address"])[0].lower() != s["verifier"].lower():
        raise SendRefused("the account uses another claim verifier")
    if code_size(s["verifier"]) == 0 or code_size(s["frame_ops"]) == 0:
        raise SendRefused("the verifier or the opcode helper has no code on this chain")


def frame_statuses(receipt):
    """Per-frame statuses (the receipt has no transaction-level status). None if this client names them otherwise."""
    for k in ("frameReceipts", "frames", "frameResults", "frameStatuses"):
        v = receipt.get(k)
        if isinstance(v, list):
            out = []
            for f in v:
                st = f.get("status") if isinstance(f, dict) else f
                out.append(int(st, 16) if isinstance(st, str) else st)
            return out
    return None


def broadcast(s, entry):
    try:
        h = rpc("eth_sendRawTransaction", [entry["raw"]])
    except RpcError as e:
        note(s, entry["q"], status="refused by the node", error=str(e))
        sys.exit(f"refused: {e.err}\nkey {entry['q']} stays used. `send` again re-sends these same bytes (no new "
                 "signature), for example through another --rpc; --new-key signs a replacement with the next key.")
    if h.lower() != entry["tx_hash"]:
        print(f"  WARNING the node returned {h}, our identifying hash is {entry['tx_hash']}")
    note(s, entry["q"], status="submitted")
    r = wait_receipt(h)
    block = int(r["blockNumber"], 16)
    statuses = frame_statuses(r)
    note(s, entry["q"], status="included", block=block, frames=statuses)
    print(f"included in block {block}: {h}")
    if statuses is None:
        print("  frame statuses not found in the receipt; raw receipt:")
        print(json.dumps(r, indent=1)[:4000])
        sys.exit(2)
    for i, st in enumerate(statuses):
        print(f"  frame {i}: status {st}")
    if any(st != 1 for st in statuses):
        sys.exit("a frame failed: the nonce and the key are consumed, but its action did not happen")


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
    if os.path.exists(STATE):
        if not a.force:
            sys.exit("state exists (.devnet/hegota/state.json); use --force to start over")
        archive_state("before-init")
    acct = Account.create()
    s = {"eoa_key": acct.key.hex(), "eoa": acct.address}
    new_lms_key(s)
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
    for e in s.get("journal", []):
        print(f"  key {e['q']:4d}  nonce {e['nonce']}  {e['status']}" + (f"  {e['tx_hash']}" if e.get("tx_hash") else ""))


def cmd_deploy(a):
    s = load()
    s["chain_id"] = chain_id()
    guard_chain(s["chain_id"])
    if "account" in s:
        if not a.force:
            sys.exit("already deployed; --force deploys a new set with a NEW LMS key (the old state is kept)")
        # a new contract starts at nonce 1 again: the old tree's journal would collide with its windows
        archive_state("before-redeploy")
        for k in ("frame_ops", "verifier", "account"):
            s.pop(k, None)
        new_lms_key(s)
    save(s)
    if "frame_ops" not in s:
        ops = opcode_helper(a)
        h, r = send_plain(s, None, bytes.fromhex(ops["bin"]))
        s["frame_ops"] = to_checksum_address(r["contractAddress"])
        save(s)
        print("QRACFrameOps", s["frame_ops"], "tx", h)
    if "verifier" not in s:
        verifier = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
        h, r = send_plain(s, None, bytes.fromhex(verifier))
        s["verifier"] = to_checksum_address(r["contractAddress"])
        save(s)
        print("QRACLMSClaimVerifier", s["verifier"], "tx", h)
    acct = compile_contracts("hegota/QRACProofAccountCore.sol", "hegota/QRACProofAccount.sol")["QRACProofAccount"]["bin"]
    init = bytes.fromhex(acct) + encode(["address", "address", "bytes"],
                                        [s["verifier"], s["frame_ops"], bytes.fromhex(s["public_key"])])
    h, r = send_plain(s, None, init)
    s["account"] = to_checksum_address(r["contractAddress"])
    s["epoch"] = 0
    save(s)
    print("QRACProofAccount", s["account"], "tx", h)
    value = wei(a.amount)
    if value:
        h, _ = send_plain(s, s["account"], value=value)
        print(f"funded the account with {a.amount} ETH, tx {h}")


def cmd_send(a):
    s = load()
    if "account" not in s:
        sys.exit("run `deploy` first")
    cid = chain_id()
    guard_chain(cid)
    if cid != s["chain_id"]:
        sys.exit("the RPC serves another chain than the one deployed to")
    with state_lock():
        s = load()  # under the lock: the journal as it is now
        epoch, base, scheme, nonce = account_state(s)
        if scheme != 1:
            sys.exit("this tool only signs LMS transactions")
        if epoch != s.get("epoch", 0):
            sys.exit("the account rotated to another key tree: this state file holds one tree only")
        to = to_checksum_address(a.to)
        value = wei(a.value)
        now = chain_time()
        try:
            plan = plan_send(s.get("journal", []), nonce, fp.key_window(nonce - base), now, a.new_key, a.last_key)
        except SendRefused as e:
            sys.exit(str(e))
        if plan[0] == "resend":
            entry = plan[1]
            if a.dry_run:
                print(f"dry run: would re-send the bytes already signed for nonce {nonce} (key {entry['q']})")
                return
            print(f"re-sending the transaction already signed for nonce {nonce} (key {entry['q']}, no new signature)")
            return broadcast(s, entry)
        _, q, expires, outbid = plan
        use_expiry = expires and not a.no_expiry and code_size(fp.EXPIRY_VERIFIER) > 0
        deadline = now + EXPIRY_SECONDS if use_expiry else None
        tx, steps = build(s, to, value, q, nonce, deadline, a.claim_gas, outbid)
        try:
            preflight(s, tx, q, value)
        except SendRefused as e:
            sys.exit(f"not sent, no key used: {e}")
        if a.dry_run:
            print(f"dry run: nonce {nonce}, one-time key {q} (not reserved, nothing signed)")
            describe(tx, steps)
            return
        reserve_key(s, nonce, q, epoch)  # on disk before the signature exists
        signed = fp.sign_claim(tx, lms_key(s), q)
        entry = {"q": q, "raw": "0x" + signed.raw().hex(), "tx_hash": "0x" + signed.tx_hash().hex()}
        note(s, q, status="signed", raw=entry["raw"], tx_hash=entry["tx_hash"], sig_hash="0x" + tx.sig_hash().hex(),
             deadline=deadline, max_fee=tx.max_fee, max_priority_fee_per_gas=tx.max_priority_fee_per_gas)
        print(f"nonce {nonce}, one-time key {q}" + ("" if deadline else " (no expiry)"))
        describe(signed, steps)
        broadcast(s, entry)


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
    d.add_argument("--force", action="store_true", help="deploy a new set with a new LMS key; the old state is kept")
    for name, default in (("txparam", "b0"), ("hasclaim", "b4"), ("approve", "aa")):
        d.add_argument(f"--{name}", default=default, help=f"opcode byte in hex if the client differs (spec: {default})")
    sn = sub.add_parser("send")
    sn.add_argument("--to", required=True)
    sn.add_argument("--value", default="0.001", help="ETH")
    sn.add_argument("--no-expiry", action="store_true")
    sn.add_argument("--dry-run", action="store_true")
    sn.add_argument("--new-key", action="store_true", help="sign a replacement with the next key (fees 10%% higher)")
    sn.add_argument("--last-key", action="store_true", help="allow the last key of this nonce (signed without expiry)")
    sn.add_argument("--claim-gas", type=int, default=fp.FIRST_SEND_CLAIM_GAS,
                    help="PROOF frame limit to start from (default %(default)s until the devnet's real cost is known)")
    sub.add_parser("inspect").add_argument("raw")
    a = p.parse_args()
    if a.rpc:
        RPC = a.rpc
    {"init": cmd_init, "status": cmd_status, "deploy": cmd_deploy, "send": cmd_send, "inspect": cmd_inspect}[a.cmd](a)


if __name__ == "__main__":
    main()
