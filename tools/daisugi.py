"""
QRAC on the Daisugi devnet (chain 701563864): EIP-8141 frame transactions with the signature inside and EIP-8250
keyed nonces (profile `frame-sig-8250`). The contracts are the November ones, unchanged: LMSVerifier, the locked
QRACFrameAccount implementation and QRACFrameFactory.

    .venv\\Scripts\\python tools/daisugi.py <command>

Commands (in order):
    init        create a throwaway Daisugi EOA key and a QRAC LMS key            (state in .devnet/daisugi/, git-ignored)
    status      addresses, balances, one-time keys used
    probe       plain EOA frame transaction signed with SECP256K1 over our sig hash: proves the codec on the live chain
    deploy      deploy LMSVerifier, the locked QRACFrameAccount implementation and QRACFrameFactory
    mint        mint the QRAC account through the factory and fund it
    send        PQ-signed frame transaction from the QRAC account (eth_estimateGas first; --dry-run stops there)
    attacks     replay, tampering, wrong nonce key, ECDSA signer: every one must be rejected
    nonce-proof a new transaction reusing a consumed EIP-8250 nonce key is refused by the protocol
    self-deploy a second account created by its own first frame transaction (deploy frame), no ECDSA key at all

The EOA only pays for deployment and minting. QRAC frame transactions carry no ECDSA signature: the account checks its
own post-quantum (LMS) signature in its VERIFY frame and pays its own gas. Every QRAC transaction carries an expiry
frame, so a retry with a new one-time key is only signed after the previous attempt can no longer be included.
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

from eth_abi import decode, encode  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import keccak, to_checksum_address  # noqa: E402

from qrac import frametx_sig as ft  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import calldata, compile_contracts  # noqa: E402

CHAIN_ID = 701563864
RPC = "https://rpc.daisugi-devnet-0.ethpandaops.io"  # forwards eth_sendRawTransaction to the Nethermind nodes
EXPLORER = "https://explorer.daisugi.fyi"
FAUCET = "https://faucet.daisugi-devnet-0.ethpandaops.io"
PRIORITY_FEE = 2 * 10**9
EXPIRY_SECONDS = 600
INTRINSIC_MARGIN = 150_000
STATE_DIR = os.path.join(ROOT, ".devnet", "daisugi")
STATE = os.path.join(STATE_DIR, "state.json")
LEGACY = os.path.join(ROOT, "legacy", "erc8421-devnet-2026-11", "contracts")

V = "vendor/hegota-support/"
SOURCES = ("LMSVerifier.sol", "QRACAccount.sol", "QRACFrameAccount.sol", "QRACFrameFactory.sol",
           V + "HegotaSupport.sol", V + "Devnet.sol", V + "Opcode.sol", V + "Params.sol",
           V + "internal/HelperCalls.sol", V + "generated/HelperCode.sol")
LMS_TYPE, OTS_TYPE = lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4
SIG_LEN = lms.lms_signature_length(LMS_TYPE, OTS_TYPE)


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
    except urllib.error.HTTPError as e:  # the RPC proxy answers some node errors with HTTP 500 and a JSON-RPC body
        try:
            out = json.loads(e.read())
        except ValueError:
            raise RpcError({"message": f"HTTP {e.code}"}) from None
        if "error" not in out:
            raise RpcError({"message": f"HTTP {e.code}"}) from None
    if "error" in out:
        raise RpcError(out["error"])
    return out["result"]


def load():
    if not os.path.exists(STATE):
        sys.exit("no Daisugi state: run `init` first")
    with open(STATE, encoding="utf-8") as f:
        return json.load(f)


def save(s):
    os.makedirs(STATE_DIR, exist_ok=True)
    path = s.get("_path", STATE)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in s.items() if not k.startswith("_")}, f, indent=1)
    os.replace(tmp, path)


def eoa(s):
    return Account.from_key(s["eoa_key"])


def balance(addr):
    return int(rpc("eth_getBalance", [to_checksum_address(addr), "latest"]), 16)


def base_fee():
    return int(rpc("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)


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
    """An ordinary EIP-1559 transaction from the Daisugi EOA (deployments, minting, funding)."""
    acct = eoa(s)
    tx = {"from": acct.address, "value": hex(value), "data": "0x" + data.hex()}
    if to:
        tx["to"] = to_checksum_address(to)
    gas = int(int(rpc("eth_estimateGas", [tx]), 16) * 1.2) + 30_000
    signed = acct.sign_transaction({
        "chainId": CHAIN_ID, "type": 2, "nonce": int(rpc("eth_getTransactionCount", [acct.address, "pending"]), 16),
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


def reserve_leaf(s, purpose):
    """Journal rule: reserve and persist the one-time key BEFORE signing; never release it."""
    leaf = s["next_leaf"]
    if leaf >= 1024:
        sys.exit("all 1,024 one-time keys of this LMS key are used")
    s["next_leaf"] = leaf + 1
    s.setdefault("journal", []).append({"leaf": leaf, "purpose": purpose, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    save(s)
    return leaf


def note(s, leaf, **kw):
    for e in s["journal"]:
        if e["leaf"] == leaf:
            e.update(kw)
    save(s)


def fees(frames):
    total = sum(f.execution_gas + f.state_gas for f in frames)
    return total * (2 * base_fee() + PRIORITY_FEE), PRIORITY_FEE


def record_deployment(s):
    path = os.path.join(ROOT, "apps", "web", "deployments.json")
    with open(path, encoding="utf-8") as f:
        known = json.load(f)
    entry = known.setdefault(str(CHAIN_ID), {})
    entry.update({"name": "Daisugi devnet", "profile": "frame-sig-8250", "rpc": RPC, "explorer": EXPLORER,
                  "verifier": s["verifier"], "frameImplementation": s["implementation"], "frameFactory": s["factory"]})
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(known, f, indent=1)
        f.write("\n")
    print("updated apps/web/deployments.json (chain", CHAIN_ID, ")")


# ------------------------------------------------------------------------------------------------ QRAC transactions

def build_unsigned(s, to, value, leaf, epoch, deadline):
    """A QRAC transfer for one-time key `leaf`, with a zero placeholder of the final signature length."""
    action = ft.Frame(ft.MODE_SENDER, 0, to, 60_000, 0, value)
    tx = ft.qrac_tx(CHAIN_ID, s["account"], epoch, leaf, [action], SIG_LEN, 0, PRIORITY_FEE, deadline=deadline,
                    verify_gas=s.get("verify_gas", ft.VERIFY_GAS), verify_state_gas=s.get("verify_state_gas", ft.VERIFY_STATE_GAS))
    # max_fee is a total budget: frame limits plus the intrinsic gas (12k, the 2.5 KB signature as calldata, nonce key)
    return replace(tx, max_fee=(tx.total_gas() + INTRINSIC_MARGIN) * (2 * base_fee() + PRIORITY_FEE))


def lms_sign(s, tx, leaf):
    """Sign `tx` with one-time key `leaf`: the caller must have reserved it in the journal first."""
    h = tx.sig_hash()
    message = ft.frame_message(h)
    if call(s["account"], "frameMessage(bytes32)", ["bytes32"], [h], ["bytes"])[0] != message:
        raise SystemExit("frameMessage mismatch between the codec and the deployed account")
    return ft.with_signature(tx, 0, lms_key(s).sign(leaf, message))


def build_signed(s, to, value, leaf, epoch, deadline):
    return lms_sign(s, build_unsigned(s, to, value, leaf, epoch, deadline), leaf)


def estimate(tx):
    try:
        return int(rpc("eth_estimateGas", [tx.rpc_json()]), 16), None
    except RpcError as e:
        return None, e.err


def submit(tx):
    return rpc("eth_sendRawTransaction", ["0x" + tx.raw().hex()])


# ------------------------------------------------------------------------------------------------ commands

def cmd_init(a):
    if os.path.exists(STATE) and not a.force:
        sys.exit("state exists (.devnet/daisugi/state.json); use --force to start over")
    acct = Account.create()
    s = {"chain_id": CHAIN_ID, "eoa_key": acct.key.hex(), "eoa": acct.address,
         "lms_seed": secrets.token_bytes(32).hex(), "lms_I": secrets.token_bytes(16).hex(), "next_leaf": 0, "journal": []}
    save(s)
    print("Daisugi EOA (pays for setup only):", acct.address)
    print("QRAC LMS key created (H10/W4, 1,024 one-time keys). State: .devnet/daisugi/state.json (git-ignored)")
    print("Fund the EOA at", FAUCET)


def cmd_status(a):
    s = load()
    print("chain", int(rpc("eth_chainId"), 16), "block", int(rpc("eth_blockNumber"), 16), "base fee", base_fee() / 1e9, "gwei")
    print("EOA", s["eoa"], balance(s["eoa"]) / 1e18, "ETH")
    for k in ("verifier", "implementation", "factory", "account"):
        if k in s:
            print(f"{k:15s} {s[k]}  code {len(rpc('eth_getCode', [s[k], 'latest'])) // 2 - 1} bytes")
    if "account" in s:
        print("account balance", balance(s["account"]) / 1e18, "ETH | epoch", call(s["account"], "epoch()", out=["uint64"])[0])
    print("one-time keys reserved:", s["next_leaf"])


def cmd_probe(a):
    """EOA frame transaction: VERIFY on a codeless sender runs the default code, which needs a SECP256K1 signature
    over the canonical sig hash. Inclusion proves the payload layout and the sig hash rule on the live chain."""
    s = load()
    acct = eoa(s)
    nonce = int(rpc("eth_getTransactionCount", [acct.address, "pending"]), 16)
    frames = [ft.Frame(ft.MODE_VERIFY, ft.SCOPE_EXECUTION_AND_PAYMENT, None, 30_000),
              ft.Frame(ft.MODE_SENDER, 0, acct.address, 30_000, 0, 1)]
    max_fee, prio = fees(frames)
    tx = ft.FrameTx(CHAIN_ID, acct.address, frames, [ft.Signature(ft.SCHEME_SECP256K1, signature=bytes(65))],
                    nonce_keys=[], nonce=nonce, max_fee=max_fee, max_priority_fee_per_gas=prio)
    sig = acct.unsafe_sign_hash(tx.sig_hash())
    tx = ft.with_signature(tx, 0, bytes([sig.v - 27 if sig.v >= 27 else sig.v]) + sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big"))
    print("estimate:", *estimate(tx))
    h = submit(tx)
    print("accepted", h, "| our tx hash", "0x" + tx.tx_hash().hex(), "| match:", h.lower() == "0x" + tx.tx_hash().hex())
    r = wait_receipt(h)
    print("included in block", int(r["blockNumber"], 16), "status", r["status"], "gas", int(r["gasUsed"], 16))


def cmd_deploy(a):
    s = load()
    c = compile_contracts(*SOURCES)
    if "verifier" not in s:
        _, r = send_plain(s, None, bytes.fromhex(c["LMSVerifier"]["bin"]))
        s["verifier"] = to_checksum_address(r["contractAddress"]); save(s)
        print("LMSVerifier", s["verifier"], "gas", int(r["gasUsed"], 16), r["transactionHash"])
    if "implementation" not in s:
        _, r = send_plain(s, None, bytes.fromhex(c["QRACFrameAccount"]["bin"]) + encode(["address", "bytes"], [s["verifier"], b""]))
        s["implementation"] = to_checksum_address(r["contractAddress"]); save(s)
        print("QRACFrameAccount implementation (locked)", s["implementation"], "gas", int(r["gasUsed"], 16), r["transactionHash"])
    if "factory" not in s:
        _, r = send_plain(s, None, bytes.fromhex(c["QRACFrameFactory"]["bin"]) + encode(["address"], [s["implementation"]]))
        s["factory"] = to_checksum_address(r["contractAddress"]); save(s)
        print("QRACFrameFactory", s["factory"], "gas", int(r["gasUsed"], 16), r["transactionHash"])
    record_deployment(s)


def cmd_mint(a):
    s = load()
    pk = lms_key(s).public_key()
    predicted = to_checksum_address(call(s["factory"], "predictAddress(bytes)", ["bytes"], [pk], ["address"])[0])
    if rpc("eth_getCode", [predicted, "latest"]) in ("0x", ""):
        h, r = send_plain(s, s["factory"], calldata("mint(bytes)", ["bytes"], [pk]))
        print("minted", predicted, "tx", h, "gas", int(r["gasUsed"], 16))
    s["account"] = predicted; save(s)
    amount = int(float(a.amount) * 1e18)
    if amount:
        h, r = send_plain(s, predicted, value=amount)
        print(f"funded the account with {a.amount} ETH: {h}; balance {balance(predicted) / 1e18} ETH")


def cmd_send(a):
    s = load()
    pending = [e for e in s["journal"] if e.get("result") == "accepted" and "block" not in e and e.get("deadline", 0) > time.time()]
    if pending and not a.dry_run:
        sys.exit(f"one-time key #{pending[-1]['leaf']} is still pending until its deadline; wait before a new attempt")
    epoch = call(s["account"], "epoch()", out=["uint64"])[0]
    deadline = int(time.time()) + EXPIRY_SECONDS
    leaf = reserve_leaf(s, "frame tx" + (" (dry run)" if a.dry_run else ""))
    tx = build_signed(s, a.to or s["eoa"], int(float(a.value) * 1e18), leaf, epoch, deadline)
    note(s, leaf, sig_hash="0x" + tx.sig_hash().hex(), tx_hash="0x" + tx.tx_hash().hex(), deadline=deadline,
         nonce_key=hex(ft.frame_nonce_key(epoch, leaf)))
    print(f"one-time key #{leaf} (epoch {epoch}) -> nonce key {hex(ft.frame_nonce_key(epoch, leaf))}, seq 0, expires {deadline}")
    print("sig hash 0x" + tx.sig_hash().hex(), "| LMS signature", SIG_LEN, "bytes | ECDSA signatures: 0")
    gas, err = estimate(tx)
    print("eth_estimateGas:", gas if err is None else json.dumps(err)[:800])
    if a.dry_run or err is not None:
        note(s, leaf, result="not sent", estimate=gas, error=err)
        return
    try:
        h = submit(tx)
    except RpcError as e:
        note(s, leaf, result="rejected", error=e.err)
        print("REJECTED:", json.dumps(e.err)[:800])
        return
    note(s, leaf, result="accepted", submitted_hash=h, raw="0x" + tx.raw().hex())
    print("ACCEPTED by the public mempool:", h)
    r = wait_receipt(h)
    note(s, leaf, block=int(r["blockNumber"], 16), status=r["status"], gas_used=int(r["gasUsed"], 16))
    print("included in block", int(r["blockNumber"], 16), "status", r["status"], "gas", int(r["gasUsed"], 16))
    print("explorer:", f"{EXPLORER}/tx/{h}")


def _try(label, tx_or_raw):
    raw = tx_or_raw if isinstance(tx_or_raw, str) else "0x" + tx_or_raw.raw().hex()
    try:
        res = rpc("eth_sendRawTransaction", [raw])
        print(f"  [{label}] UNEXPECTEDLY ACCEPTED: {res}")
        return False
    except RpcError as e:
        msg = e.err.get("message", str(e.err)) if isinstance(e.err, dict) else str(e.err)
        print(f"  [{label}] rejected: {msg[:260]}")
        return True


def cmd_attacks(a):
    """Attacks against the live account through the public mempool. Every one must be rejected."""
    s = load()
    epoch = call(s["account"], "epoch()", out=["uint64"])[0]
    deadline = int(time.time()) + EXPIRY_SECONDS
    ok = True

    done = [e for e in s["journal"] if e.get("status") == "0x1" and e.get("raw")]
    if done:
        ok &= _try("replay of an included tx (its nonce key is used)", done[-1]["raw"])

    leaf = reserve_leaf(s, "attack: tamper after signing")
    tx = build_signed(s, s["eoa"], 10**12, leaf, epoch, deadline)
    tx.frames[-1].target, tx.frames[-1].value = "0x000000000000000000000000000000000000dEaD", 10**16
    ok &= _try("recipient and amount changed after signing", tx)

    leaf = reserve_leaf(s, "attack: wrong nonce key")
    tx = build_unsigned(s, s["eoa"], 10**12, leaf, epoch, deadline)
    tx.nonce_keys = [ft.frame_nonce_key(epoch, leaf) + 1000]  # signed WITH this key: only the account's binding refuses it
    ok &= _try("valid PQ signature over a nonce key not bound to its one-time key", lms_sign(s, tx, leaf))

    acct = eoa(s)
    tx = build_unsigned(s, acct.address, balance(s["account"]) // 2, 1023, epoch, deadline)  # no LMS signature made
    tx.signatures = [ft.Signature(ft.SCHEME_SECP256K1, bytes.fromhex(acct.address[2:]), signature=bytes(65))]
    sig = acct.unsafe_sign_hash(tx.sig_hash())
    tx = ft.with_signature(tx, 0, bytes([sig.v - 27 if sig.v >= 27 else sig.v]) + sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big"))
    ok &= _try("ECDSA-signed frame tx draining the account", tx)

    print("ALL ATTACKS REJECTED" if ok else "SOME ATTACK WAS ACCEPTED: investigate")


NONCE_MANAGER = "0x8250968C12e01A19d6F667b9B2F3b3A4d0e51cB7"


def nonce_seq(account, key):
    slot = keccak(bytes(12) + bytes.fromhex(account[2:]) + key.to_bytes(32, "big"))
    return int(rpc("eth_getStorageAt", [NONCE_MANAGER, "0x" + slot.hex(), "latest"]), 16)


def cmd_nonce_proof(a):
    """EIP-8250 itself retires a used one-time key. A NEW transaction reusing the nonce key of an included one is
    refused by the protocol's nonce check before the account code runs. No LMS signature is made: the signature
    bytes are a placeholder that only carries the leaf number, so no one-time key is reused."""
    s = load()
    epoch = call(s["account"], "epoch()", out=["uint64"])[0]
    done = [e for e in s["journal"] if e.get("status") == "0x1"]
    if not done:
        sys.exit("no included QRAC transaction yet: run `send` first")
    leaf = done[-1]["leaf"]
    key = ft.frame_nonce_key(epoch, leaf)
    seq = nonce_seq(s["account"], key)
    print(f"one-time key #{leaf} -> nonce key {hex(key)}: NONCE_MANAGER sequence now {seq} (0 before its transaction)")
    tx = build_unsigned(s, s["eoa"], 10**12, leaf, epoch, int(time.time()) + EXPIRY_SECONDS)
    tx = ft.with_signature(tx, 0, leaf.to_bytes(4, "big") + bytes(SIG_LEN - 4))
    ok = _try("new tx with the used nonce key at sequence 0 (protocol nonce check)", tx)
    ok &= _try(f"same nonce key at its current sequence {seq} (the account requires 0)", replace(tx, nonce=seq))
    print("USED ONE-TIME KEY REFUSED" if ok else "UNEXPECTED: investigate")


SELF_STATE = os.path.join(STATE_DIR, "self-deploy.json")
DEPLOY_GAS, DEPLOY_STATE_GAS, SELF_VERIFY_GAS = 160_000, 200_000, 310_000  # prefix execution: 5k + 160k + 310k + 100 <= 500k


def self_deploy_tx(factory, account, public_key, leaf, deadline, actions,
                   deploy_gas=DEPLOY_GAS, deploy_state_gas=DEPLOY_STATE_GAS, verify_gas=SELF_VERIFY_GAS):
    """[expiry, deploy (factory.mint), VERIFY, actions]: the account's first transaction creates it. The deploy frame is
    DEFAULT mode with no approval scope, right behind the expiry frame; the pool lets it CREATE2 only at tx.sender and
    write only tx.sender storage, which is exactly what mint does (clone at the predicted address, then initialize)."""
    tx = ft.qrac_tx(CHAIN_ID, account, 0, leaf, actions, SIG_LEN, 0, PRIORITY_FEE, deadline=deadline,
                    verify_gas=verify_gas, verify_state_gas=ft.VERIFY_STATE_GAS)
    tx.frames.insert(1, ft.Frame(ft.MODE_DEFAULT, 0, factory, deploy_gas, deploy_state_gas, 0,
                                 calldata("mint(bytes)", ["bytes"], [public_key])))
    return replace(tx, max_fee=(tx.total_gas() + INTRINSIC_MARGIN) * (2 * base_fee() + PRIORITY_FEE))


def cmd_self_deploy(a):
    """A second QRAC account, created by its own first frame transaction. ETH goes first to its predicted address
    (here from the setup EOA, as a sponsor would), then the account's first transaction deploys it through the factory,
    checks its LMS signature and pays its own gas. The account never needs an ECDSA key, not even to be created."""
    s = load()
    if os.path.exists(SELF_STATE):
        with open(SELF_STATE, encoding="utf-8") as f:
            t = json.load(f)
    else:
        t = {"lms_seed": secrets.token_bytes(32).hex(), "lms_I": secrets.token_bytes(16).hex(), "next_leaf": 0, "journal": []}
    t["_path"] = SELF_STATE
    save(t)
    pk = lms_key(t).public_key()
    account = to_checksum_address(call(s["factory"], "predictAddress(bytes)", ["bytes"], [pk], ["address"])[0])
    t["account"] = account
    save(t)
    if rpc("eth_getCode", [account, "latest"]) not in ("0x", ""):
        print("account", account, "already has code; balance", balance(account) / 1e18, "ETH")
        return
    pending = [e for e in t["journal"] if e.get("result") == "accepted" and "block" not in e and e.get("deadline", 0) > time.time()]
    if pending and not a.dry_run:
        sys.exit(f"one-time key #{pending[-1]['leaf']} is still pending until its deadline; wait before a new attempt")
    want = int(float(a.amount) * 1e18)
    have = balance(account)
    print("predicted account", account, "| code: none | balance", have / 1e18, "ETH")
    if have < want and not a.dry_run:
        h, _ = send_plain(s, account, value=want - have)
        print(f"funded {(want - have) / 1e18} ETH to the predicted address: {h}")
    deadline = int(time.time()) + EXPIRY_SECONDS
    leaf = reserve_leaf(t, "self-deploy frame tx" + (" (dry run)" if a.dry_run else ""))
    action = ft.Frame(ft.MODE_SENDER, 0, s["eoa"], 60_000, 0, int(float(a.value) * 1e18))
    tx = self_deploy_tx(s["factory"], account, pk, leaf, deadline, [action])
    h = tx.sig_hash()
    message = ft.frame_message(h)
    if call(s["implementation"], "frameMessage(bytes32)", ["bytes32"], [h], ["bytes"])[0] != message:
        raise SystemExit("frameMessage mismatch between the codec and the deployed implementation")
    tx = ft.with_signature(tx, 0, lms_key(t).sign(leaf, message))
    note(t, leaf, sig_hash="0x" + h.hex(), tx_hash="0x" + tx.tx_hash().hex(), deadline=deadline,
         nonce_key=hex(ft.frame_nonce_key(0, leaf)))
    print(f"one-time key #{leaf} -> nonce key {hex(ft.frame_nonce_key(0, leaf))} | frames:",
          ", ".join(f"{['DEFAULT', 'VERIFY', 'SENDER'][f.mode]}({f.execution_gas}+{f.state_gas})" for f in tx.frames))
    gas, err = estimate(tx)
    print("eth_estimateGas:", gas if err is None else json.dumps(err)[:800])
    if a.dry_run or err is not None:
        note(t, leaf, result="not sent", estimate=gas, error=err)
        return
    try:
        sent = submit(tx)
    except RpcError as e:
        note(t, leaf, result="rejected", error=e.err)
        print("REJECTED:", json.dumps(e.err)[:800])
        return
    note(t, leaf, result="accepted", submitted_hash=sent, raw="0x" + tx.raw().hex())
    print("ACCEPTED by the public mempool:", sent)
    r = wait_receipt(sent)
    note(t, leaf, block=int(r["blockNumber"], 16), status=r["status"], gas_used=int(r["gasUsed"], 16))
    print("included in block", int(r["blockNumber"], 16), "status", r["status"], "gas", int(r["gasUsed"], 16), "payer", r.get("payer"))
    for i, fr in enumerate(r.get("frameReceipts", [])):
        print(f"  frame {i}: status {fr['status']} execution {int(fr['executionGasUsed'], 16)} state {int(fr['stateGasUsed'], 16)}")
    print("account code now", len(rpc("eth_getCode", [account, "latest"])) // 2 - 1, "bytes | balance", balance(account) / 1e18, "ETH")
    print("explorer:", f"{EXPLORER}/tx/{sent}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("--force", action="store_true")
    sub.add_parser("status")
    sub.add_parser("probe")
    sub.add_parser("deploy")
    m = sub.add_parser("mint"); m.add_argument("--amount", default="0.1")
    sd = sub.add_parser("send")
    sd.add_argument("--dry-run", action="store_true")
    sd.add_argument("--to", default=None)
    sd.add_argument("--value", default="0.000001")
    sub.add_parser("attacks")
    sub.add_parser("nonce-proof")
    sf = sub.add_parser("self-deploy")
    sf.add_argument("--dry-run", action="store_true")
    sf.add_argument("--amount", default="0.1")
    sf.add_argument("--value", default="0.000001")
    a = p.parse_args()
    globals()["cmd_" + a.cmd.replace("-", "_")](a)


if __name__ == "__main__":
    main()
