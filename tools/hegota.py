"""
QRAC on hegota-devnet-0: EIP-8141 frame transactions with PROOF frames (spec at EIPs commit 2a8d5a46), no EIP-8250.
Two kinds of key:

- LMS: the signature travels in a PROOF frame checked by QRACLMSClaimVerifier; the account (QRACProofAccount) approves
  in its VERIFY frame when HASCLAIM finds that claim over the transaction's signature hash. A contract checking LMS
  costs about 180,000 to 215,000 gas, over the public mempool's MAX_VERIFY_GAS (100,000): nodes refuse these.
- leanSPHINCS: the protocol's LEANSPHINCS_VERIFIER (0x81a3, 21,200 gas) checks the claim, so sends and migrations fit
  the public mempool. Stateless: no one-time keys, a profile limit of 340,000 signatures per key.

Live on hegota-devnet-0 (chain 705632405, deployments/705632405.md).

    .venv\\Scripts\\python tools/hegota.py [--rpc URL] [--state NAME] <command>

Commands (in order):
    init           create a throwaway EOA and a QRAC LMS key                     (state in .devnet/hegota/, git-ignored)
    status         node, chain id, addresses, balances, account nonce and key window, journal
    deploy         deploy QRACFrameOps (opcode helper), QRACLMSClaimVerifier and a QRACProofAccount, then fund it
    deploy-lean    deploy a QRACProofAccount with a new leanSPHINCS key (helper and verifier too if missing) and fund
                   it (state .devnet/hegota/lean.json); then `--state lean send` sends from it
    send           PQ-signed frame transaction from the account (--dry-run builds and prints it without signing)
    deploy-wallet  deploy QRACDelegateWallet, the code an existing EOA delegates to (EIP-7851)
    migrate        create a second throwaway EOA, fund it, and move it to the wallet with a new key (LMS, or
                   leanSPHINCS with --lean): one frame transaction signed by its ECDSA key turns ECDSA off for good
                   and keeps its address (state .devnet/hegota/migrated.json, or migrated-lean.json); then
                   `--state migrated send` (or migrated-lean) sends from it
    inspect        decode a raw type 0x06 transaction and print its hashes and gas

--state NAME picks the state file .devnet/hegota/NAME.json (default: state).

One-time keys (LMS): the account accepts four keys per account nonce, and four burnt keys at one nonce lock it for good.
So `send` builds and checks everything before it reserves a key, keeps the signed bytes, and re-sends those same bytes
for the same nonce until they are included or expire (pass --new-key to sign a replacement with the next key, with fees
10% higher). The last key of a nonce needs --last-key and is signed without expiry, so it can always be re-sent.

leanSPHINCS: `send` also keeps the signed bytes and re-sends them for the same nonce; --replace signs a new transaction
with fees 10% higher. The signature count goes on disk before each signature.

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
from qrac import leansphincs as lean  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import calldata, compile_contracts, compile_yul  # noqa: E402

RPC = os.environ.get("HEGOTA_RPC", "https://rpc.hegota-devnet-0.ethpandaops.io")
PRIORITY_FEE = 2 * 10**9
EXPIRY_SECONDS = 600
STATE_DIR = os.path.join(ROOT, ".devnet", "hegota")
STATE = os.path.join(STATE_DIR, "state.json")
LMS_TYPE, OTS_TYPE = lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4
# Never deploy or send on a chain with real funds.
OPCODES = (("txparam", "b0"), ("hasclaim", "b4"), ("approve", "aa"), ("setselfdelegate", "a7"))
PUBLIC_CHAINS = {1, 10, 56, 100, 137, 250, 324, 1101, 5000, 8453, 34443, 42161, 42170, 43114, 59144, 81457, 534352,
                 7777777}
# leanSPHINCS keys use the standard profile (the signer keeps 2^10 leaves of the top tree): 340,000 signatures per key
LEAN_PROFILE_BITS, LEAN_SIGNATURE_LIMIT = lean.PROFILES["standard"]
SCHEME_LMS, SCHEME_LEANSPHINCS = 1, 2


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


def rel(path):
    """A path relative to the repository, for messages (as is when it is on another drive)."""
    try:
        return os.path.relpath(path, ROOT)
    except ValueError:
        return path


def state_path(name):
    if not name.replace("-", "").replace("_", "").isalnum():
        sys.exit(f"bad state name: {name}")
    return os.path.join(STATE_DIR, f"{name}.json")


def load(path=None):
    path = path or STATE
    if not os.path.exists(path):
        sys.exit(f"no hegota state {rel(path)}: run `init` (or `migrate`) first")
    with open(path, encoding="utf-8") as f:
        s = json.load(f)
    s["_path"] = path
    return s


def entry_id(e):
    """A journal entry is an LMS one-time key (q) or a leanSPHINCS signature (n, a counter that never repeats)."""
    return ("q", e.get("q"), e.get("nonce")) if "q" in e else ("n", e.get("n"))


def save(s):
    """Write the state durably: the journal must be on disk before any signature leaves this process. Refuses to drop
    a journal entry of the same key that is on disk but not in memory (another command wrote it meanwhile), or to
    lower a leanSPHINCS signature count."""
    path = s.get("_path", STATE)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            disk = json.load(f)
        if (disk.get("public_key"), disk.get("lean_public_key")) == (s.get("public_key"), s.get("lean_public_key")):
            mine = {entry_id(e) for e in s.get("journal", [])}
            lost = sorted({str(entry_id(e)[1]) for e in disk.get("journal", []) if entry_id(e) not in mine})
            if lost or disk.get("lean_signed", 0) > s.get("lean_signed", 0):
                raise SystemExit(f"not saved: {rel(path)} has journal entries ({', '.join(lost) or 'a higher signature '
                                 'count'}) that this command did not load; another command wrote it meanwhile. Run the "
                                 "command again.")
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in s.items() if not k.startswith("_")}, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def archive_state(tag, path=None):
    """Keep a copy of a state file (keys and journal) before anything replaces it."""
    path = path or STATE
    if os.path.exists(path):
        name = os.path.basename(path)[:-len(".json")]
        dst = os.path.join(STATE_DIR, f"{name}.{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.{tag}.json")
        shutil.copy2(path, dst)
        print("previous state kept in", rel(dst))


@contextmanager
def state_lock(path=None):
    """One signing command per state file at a time: two processes reading the same journal could pick the same key."""
    lock = (path or STATE)[:-len(".json")] + ".lock"
    os.makedirs(STATE_DIR, exist_ok=True)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        sys.exit(f"another command is signing with this state, or one crashed: if none is running, delete "
                 f"{rel(lock)}")
    try:
        os.write(fd, str(os.getpid()).encode())
        yield
    finally:
        os.close(fd)
        os.remove(lock)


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


_LEAN_KEYS = {}  # seed -> key: building one takes about two seconds


def is_lean(s):
    return s.get("scheme") == "leansphincs"


def lean_key(s):
    seed = s["lean_seed"]
    if seed not in _LEAN_KEYS:
        key = lean.keygen(bytes.fromhex(seed), LEAN_PROFILE_BITS)
        if key.public_key.hex() != s["lean_public_key"]:
            raise SystemExit("the leanSPHINCS seed in the state does not give its public key: do not sign")
        _LEAN_KEYS[seed] = key
    return _LEAN_KEYS[seed]


def new_lean_key(s):
    """A random leanSPHINCS key (throwaway, like the LMS keys here); its count of signatures starts at 0."""
    seed = secrets.token_bytes(32)
    key = lean.keygen(seed, LEAN_PROFILE_BITS)
    _LEAN_KEYS[seed.hex()] = key
    s.update(scheme="leansphincs", lean_seed=seed.hex(), lean_public_key=key.public_key.hex(), lean_signed=0, journal=[])


def lean_claim(s):
    """What the account stores for a leanSPHINCS key: keccak256 of the 36-byte public key."""
    return fp.leansphincs_claim_key(bytes.fromhex(s["lean_public_key"]))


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


def note(s, entry, **kw):
    """Update a journal entry, given as an LMS key q or as the entry itself."""
    want = entry_id(entry if isinstance(entry, dict) else {"q": entry})
    for e in s["journal"]:
        if entry_id(e)[:2] == want[:2]:
            e.update(kw)
    save(s)


def plan_send(journal, nonce, window, now, new_key=False, last_key=False):
    """What `send` does at this nonce, from the local journal only.

    ("resend", entry): bytes already signed for this nonce that may still be included; send them again, no signature.
    ("sign", q, expires, outbid): sign with key q; `expires` says whether an expiry frame is allowed (never for the
    last key of the nonce); `outbid` is the live entry a replacement must beat by 10% on both fees, or None.
    """
    live = [e for e in journal if e.get("nonce") == nonce and e.get("raw") and e.get("status") != "included"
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


def plan_lean(journal, nonce, now, kind, replace_live=False):
    """What a leanSPHINCS `send` or `migrate` does at this nonce: ("resend", entry) for bytes already signed that may
    still be included, else ("sign", outbid) where outbid is the live entry a replacement must beat by 10%, or None.
    No one-time keys: re-signing is safe, re-sending only keeps the node from seeing two transactions at one nonce."""
    live = [e for e in journal if e.get("kind") == kind and e.get("nonce") == nonce and e.get("raw")
            and e.get("status") != "included"  # included bytes are never sent again (a dev chain that restarted)
            and (e.get("deadline") is None or e["deadline"] > now)]
    if live and not replace_live:
        return ("resend", live[-1])
    return ("sign", max(live, key=lambda e: e.get("max_fee", 0)) if live else None)


def count_lean_signature(s):
    """The key's signature count goes on disk before the signature exists: the profile's bound is per key."""
    n = s.get("lean_signed", 0)
    if n >= LEAN_SIGNATURE_LIMIT:
        raise SendRefused(f"this leanSPHINCS key has made {n:,} signatures, its profile's limit: use a new key")
    s["lean_signed"] = n + 1
    save(s)
    return n


def lean_entry(n, nonce, kind, tx, signed, deadline, **extra):
    return {"n": n, "nonce": nonce, "kind": kind, "status": "signed", "raw": "0x" + signed.raw().hex(),
            "tx_hash": "0x" + signed.tx_hash().hex(), "sig_hash": "0x" + tx.sig_hash().hex(), "deadline": deadline,
            "max_fee": tx.max_fee, "max_priority_fee_per_gas": tx.max_priority_fee_per_gas,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **extra}


def locked(command):
    """Run a command that writes the main state file under its lock (one writer at a time)."""
    def run(a):
        with state_lock():
            return command(a)
    return run


def opcode_helper(a):
    """QRACFrameOps compiled with the opcode numbers given (default: EIP-8141 at 4ac9c0fd, EIP-7851 at 7620737a)."""
    swap = {}
    for name, default in OPCODES:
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


def fees(outbid=None):
    """(priority fee, fee per gas, max_fee floor): a replacement beats `outbid` by 10% on both fees."""
    priority, floor_max_fee = PRIORITY_FEE, 0
    if outbid:
        priority = max(priority, outbid["max_priority_fee_per_gas"] * 11 // 10 + 1)
        floor_max_fee = outbid["max_fee"] * 11 // 10 + 1
    return priority, 2 * base_fee() + priority, floor_max_fee


def transfer(to, value):
    # value sent to an address that does not exist costs state gas at frame entry; unused state gas is refunded
    return fp.Frame(fp.MODE_SENDER, 0, to, fp.SEND_GAS, fp.NEW_ACCOUNT_STATE_GAS if value else 0, value)


def build(s, to, value, q, nonce, deadline, claim_gas=fp.FIRST_SEND_CLAIM_GAS, outbid=None):
    """Unsigned transfer. The PROOF frame limit starts at `claim_gas` (fitted upward to the key's hash-chain steps if
    lower), the fee follows from it, and a replacement beats `outbid` by 10% on both fees."""
    priority, fee, floor_max_fee = fees(outbid)
    action = transfer(to, value)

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


def build_lean(s, to, value, nonce, deadline, outbid=None):
    """Unsigned transfer from a leanSPHINCS account; a replacement beats `outbid` by 10% on both fees."""
    priority, fee, floor_max_fee = fees(outbid)
    tx = fp.lean_send_tx(s["chain_id"], s["account"], nonce, bytes.fromhex(s["lean_public_key"]), [transfer(to, value)],
                         0, priority, deadline)
    return replace(tx, max_fee=max(tx.max_gas() * fee, floor_max_fee)).check()


def preflight_lean(s, tx, value):
    """Everything that would make a leanSPHINCS send fail, checked before signing."""
    acct = s["account"]
    if code_size(acct) == 0:
        raise SendRefused("the account has no code on this chain (a dev chain that restarted? run `deploy-lean` again)")
    have = balance(acct)
    if have < tx.max_fee + value:
        raise SendRefused(f"the account holds {have / 1e18} ETH, it needs {(tx.max_fee + value) / 1e18} (fee budget + value)")
    if call(acct, "scheme()", out=["uint8"])[0] != SCHEME_LEANSPHINCS:
        raise SendRefused("the account's scheme is not leanSPHINCS")
    if call(acct, "leanPublicKey()", out=["bytes32"])[0] != lean_claim(s):
        raise SendRefused("the account's leanSPHINCS key is not this state's key")
    if call(acct, "frameOps()", out=["address"])[0].lower() != s["frame_ops"].lower():
        raise SendRefused("the account uses another opcode helper")
    if code_size(s["frame_ops"]) == 0:
        raise SendRefused("the opcode helper has no code on this chain")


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


ALREADY_KNOWN = ("already known", "known transaction", "alreadyknown", "already in pool", "already imported")


def record_receipt(s, entry, r):
    block = int(r["blockNumber"], 16)
    statuses = frame_statuses(r)
    note(s, entry, status="included", block=block, frames=statuses)
    return block, statuses


def refresh_journal(s):
    """Ask the node for the receipt of every journal entry that was signed but not seen included (a timeout, an
    interrupted run, a send through another node). Returns the entries found included now."""
    found = []
    for e in s.get("journal", []):
        if e.get("tx_hash") and e.get("status") != "included":
            try:
                r = rpc("eth_getTransactionReceipt", [e["tx_hash"]])
            except RpcError:
                r = None
            if r:
                record_receipt(s, e, r)
                found.append(e)
    return found


def stop_if_included_meanwhile(s):
    """A transaction of an earlier run that was included meanwhile: report it and send nothing new this time (running
    `send` again after a timeout must not pay twice)."""
    found = refresh_journal(s)
    for e in found:
        print(f"an earlier transaction was included meanwhile: {e['tx_hash']} (nonce {e['nonce']}, block {e['block']}, "
              f"frame statuses {e['frames']})")
    if found:
        sys.exit("nothing new sent: run the command again to send another transaction")


def same_transfer(entry, to, value):
    """Signed bytes are re-sent as they are: only for the same recipient and value (entries from before this check
    have neither recorded)."""
    if entry.get("to") is not None and (entry["to"].lower() != to.lower() or entry.get("value") != value):
        sys.exit(f"nonce {entry['nonce']} already has a signed transaction, to {entry['to']} of {entry['value'] / 1e18} "
                 "ETH, which this command re-sends as it is: run it with that --to and --value, or sign a replacement ("
                 + ("--new-key, which uses the next one-time key)" if "q" in entry else "--replace)"))


def broadcast(s, entry):
    h = entry["tx_hash"]
    try:
        got = rpc("eth_sendRawTransaction", [entry["raw"]])
        if got.lower() != entry["tx_hash"]:
            print(f"  WARNING the node returned {got}, our identifying hash is {entry['tx_hash']}")
        h = got
    except RpcError as e:
        if not any(word in str(e).lower() for word in ALREADY_KNOWN):
            note(s, entry, status="refused by the node", error=str(e))
            if "q" in entry:
                sys.exit(f"refused: {e.err}\nkey {entry['q']} stays used. Running the command again re-sends these "
                         "same bytes (no new signature), for example through another --rpc; --new-key (send) or "
                         "--new-tree (migrate) signs a replacement.")
            sys.exit(f"refused: {e.err}\nleanSPHINCS has no one-time keys, so nothing is used up. Running the command "
                     "again re-sends these same bytes; --replace signs a new transaction with fees 10% higher.")
        print(f"the node already has this transaction ({e}): waiting for it")
    note(s, entry, status="submitted")
    try:
        r = wait_receipt(h)
    except TimeoutError:
        sys.exit(f"{h} is not included yet. Running the command again first asks the node for its receipt, then "
                 "re-sends the same bytes.")
    block, statuses = record_receipt(s, entry, r)
    print(f"included in block {block}: {h}")
    if statuses is None:
        print("  frame statuses not found in the receipt; raw receipt:")
        print(json.dumps(r, indent=1)[:4000])
        sys.exit(2)
    for i, st in enumerate(statuses):
        print(f"  frame {i}: status {st}")
    if any(st != 1 for st in statuses):
        if "q" in entry:
            sys.exit("a frame failed: the nonce and the key are consumed, but its action did not happen")
        if entry.get("kind") == "migration":
            sys.exit("a frame failed: the EOA's nonce is used but it did not migrate (ECDSA stays on). Running the "
                     "command again signs a new migration at the next nonce.")
        sys.exit("a frame failed: the nonce is used, but its action did not happen")


def warn_tree_end(relative_nonce):
    if relative_nonce >= 240:
        print(f"WARNING relative nonce {relative_nonce} of 255: this key tree is nearly used up. Rotate to a new tree "
              "(rotateLms) before it ends; this tool cannot rotate yet.")


def describe(tx, steps=None, claim_index=0):
    print(f"  frames      {', '.join(('DEFAULT', 'VERIFY', 'SENDER', 'PROOF')[f.mode] for f in tx.frames)}")
    if steps is not None:
        print(f"  claim       {steps} hash-chain steps, PROOF frame limit {tx.frames[claim_index].execution_gas:,} gas")
    for f in tx.frames:
        if f.mode == fp.MODE_PROOF and fp._same_address(f.target, fp.LEANSPHINCS_VERIFIER):
            print(f"  claim       leanSPHINCS at the protocol verifier, PROOF frame limit {f.execution_gas:,} gas")
    print(f"  gas         intrinsic {tx.intrinsic_gas():,}, floor {tx.floor_gas():,}, max {tx.max_gas():,}")
    print(f"  max fee     {tx.max_fee / 1e18:.6f} ETH | sig hash 0x{tx.sig_hash().hex()}")
    if tx.fits_public_mempool():
        print(f"  mempool     validation prefix {sum(f.execution_gas for f in tx.validation_prefix()):,} gas, within "
              f"MAX_VERIFY_GAS ({fp.MAX_VERIFY_GAS:,})")
    else:
        print(f"  mempool     validation prefix over MAX_VERIFY_GAS ({fp.MAX_VERIFY_GAS:,}): the public mempool refuses"
              " it, and geth hegota-devnet-0 refuses it at eth_sendRawTransaction too; it needs a node that includes"
              " it directly (--over-limit)")


# An LMS claim verified by a contract costs about 180,000 to 215,000 gas (measured on geth hegota-devnet-0, 12 Dec), so
# every LMS transaction is over MAX_VERIFY_GAS. geth hegota-devnet-0 refuses such a transaction at eth_sendRawTransaction
# ("frame validation prefix exceeds gas limit"), and reth and ethrex carry the same rule. Signing it there would only
# reserve a one-time key for nothing, so send and migrate stop before reserving unless --over-limit says this RPC
# includes such transactions.
OVER_LIMIT = ("not sent, no key used: the validation prefix is over MAX_VERIFY_GAS ({:,}), and public mempool nodes "
              "refuse it (geth hegota-devnet-0 does at eth_sendRawTransaction). Pass --over-limit only with an RPC that "
              "includes such transactions directly.")


def over_limit_refused(tx, a):
    return not tx.fits_public_mempool() and not getattr(a, "over_limit", False)


# ------------------------------------------------------------------------------------------------ commands

def cmd_init(a):
    if os.path.exists(STATE):
        old = load()
        if "migrated" in old:
            sys.exit("this is a migrated EOA's state: its key is its only key, never replace it")
        if is_lean(old):
            sys.exit("this is a leanSPHINCS account's state: `init` makes the setup state (no --state)")
        if not a.force:
            sys.exit(f"state exists ({rel(STATE)}); use --force to start over")
        archive_state("before-init")
    acct = Account.create()
    s = {"eoa_key": acct.key.hex(), "eoa": acct.address}
    new_lms_key(s)
    save(s)
    print("throwaway EOA (pays for setup only):", acct.address)
    print(f"QRAC LMS key created (H10/W4, 1,024 one-time keys). State: {rel(STATE)} (git-ignored)")


def cmd_status(a):
    s = load()
    print("rpc", RPC)
    print("node", rpc("web3_clientVersion"), "| chain", chain_id(), "| block", int(rpc("eth_blockNumber"), 16),
          "| base fee", base_fee() / 1e9, "gwei")
    print("expiry verifier", "deployed" if code_size(fp.EXPIRY_VERIFIER) > 0 else "NOT deployed (send uses no expiry)")
    if "eoa" in s:
        print("EOA", s["eoa"], balance(s["eoa"]) / 1e18, "ETH")
    for k in ("frame_ops", "verifier", "wallet", "account"):
        if k in s:
            print(f"{k:10s} {s[k]}  code {code_size(s[k])} bytes")
    if is_lean(s):
        print(f"leanSPHINCS key 0x{s['lean_public_key']} (claim key 0x{lean_claim(s).hex()}) | signatures made "
              f"{s.get('lean_signed', 0):,} of {LEAN_SIGNATURE_LIMIT:,}")
    if s.get("migrated") is False:
        print("not migrated yet: run `migrate`" + (" --lean" if is_lean(s) else ""))
    elif "account" in s and code_size(s["account"]) == 0:
        print("the account has no code on this chain (a dev chain that restarted, or an RPC behind the chain)")
    elif "account" in s:
        epoch, base, scheme, nonce = account_state(s)
        line = f"account balance {balance(s['account']) / 1e18} ETH | scheme {scheme} | epoch {epoch} | nonce {nonce}"
        if is_lean(s):
            mine = call(s["account"], "leanPublicKey()", out=["bytes32"])[0] == lean_claim(s)
            print(line + (" | key is this state's" if mine else " | the account holds ANOTHER key than this state's"))
        else:
            print(line + f" | keys for this nonce {list(fp.key_window(nonce - base))}")
            warn_tree_end(nonce - base)
    for e in s.get("journal", []):
        who = f"key {e['q']:4d}" if "q" in e else f"sig {e['n']:4d}  {e.get('kind', '')}"
        print(f"  {who}  nonce {e['nonce']}  {e['status']}" + (f"  {e['tx_hash']}" if e.get("tx_hash") else ""))


def setup_state(command):
    s = load()
    if "migrated" in s or is_lean(s):
        sys.exit(f"`{command}` runs with the setup state (no --state, or the state `init` made)")
    return s


def deploy_infra(s, a):
    """The opcode helper and the LMS claim verifier, if the state has none. If the state's ones have no code on this
    chain (a local dev node that restarted, or an RPC that lags behind), only --force replaces them, keeping a copy of
    the state first: the accounts deployed with them depend on those addresses."""
    gone = [k for k in ("frame_ops", "verifier") if s.get(k) and code_size(s[k]) == 0]
    if gone:
        if not getattr(a, "force", False):
            sys.exit(f"the state's {' and '.join(gone)} ({', '.join(s[k] for k in gone)}) have no code on this chain: "
                     "a dev chain that restarted, or an RPC behind the chain. --force deploys new ones (the state is "
                     "kept as a copy first).")
        archive_state("before-new-helper", s["_path"])
        for k in gone:
            s.pop(k)
    if not s.get("frame_ops"):
        ops = opcode_helper(a)
        h, r = send_plain(s, None, bytes.fromhex(ops["bin"]))
        s["frame_ops"] = to_checksum_address(r["contractAddress"])
        s["opcodes"] = {name: getattr(a, name, default) for name, default in OPCODES}
        save(s)
        print("QRACFrameOps", s["frame_ops"], "tx", h)
    if not s.get("verifier"):
        verifier = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
        h, r = send_plain(s, None, bytes.fromhex(verifier))
        s["verifier"] = to_checksum_address(r["contractAddress"])
        save(s)
        print("QRACLMSClaimVerifier", s["verifier"], "tx", h)


def account_bin():
    return compile_contracts("hegota/QRACProofAccountCore.sol", "hegota/QRACFrameOpsClient.sol",
                             "hegota/QRACProofAccount.sol")["QRACProofAccount"]["bin"]


def cmd_deploy(a):
    s = setup_state("deploy")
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
    deploy_infra(s, a)
    init = bytes.fromhex(account_bin()) + encode(["address", "address", "bytes"],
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


def cmd_deploy_lean(a):
    main = setup_state("deploy-lean")
    cid = chain_id()
    guard_chain(cid)
    if main.get("chain_id", cid) != cid:
        sys.exit("the RPC serves another chain than the setup state's")
    main["chain_id"] = cid
    path = state_path(a.name)
    if path == main["_path"]:
        sys.exit("the leanSPHINCS account needs its own state file (--name)")
    with state_lock(path):
        s = load(path) if os.path.exists(path) else {"_path": path}
        if os.path.exists(path) and (not is_lean(s) or "migrated" in s):
            sys.exit(f"{rel(path)} is not a leanSPHINCS account's state: pick another --name")
        if s.get("account"):
            if not a.force:
                where = "" if code_size(s["account"]) > 0 else (" (no code on this chain now: a dev chain that "
                                                                 "restarted, or an RPC behind the chain)")
                sys.exit(f"already deployed at {s['account']}{where}; --force deploys a new account with a new key "
                         "(the old state is kept)")
            # a new account (or the same address on a dev chain that restarted) starts at nonce 1 again: the old
            # journal's bytes must not be re-sent there, so it gets a new key and a new state; the old one is kept
            archive_state("before-redeploy", path)
            s = {"_path": path}
        if not s.get("lean_seed"):
            new_lean_key(s)
            save(s)  # the key is on disk before any contract holds it
            print(f"new leanSPHINCS key (standard profile, {LEAN_SIGNATURE_LIMIT:,} signatures). State: {rel(path)}")
        save(main)
        deploy_infra(main, a)
        s.update(chain_id=cid, frame_ops=main["frame_ops"], verifier=main["verifier"], epoch=0)
        save(s)
        init = bytes.fromhex(account_bin()) + encode(["address", "address", "bytes"],
                                                     [main["verifier"], main["frame_ops"], lean_claim(s)])
        h, r = send_plain(main, None, init)
        s["account"] = to_checksum_address(r["contractAddress"])
        save(s)
        print("QRACProofAccount (leanSPHINCS)", s["account"], "tx", h)
        if (call(s["account"], "scheme()", out=["uint8"])[0] != SCHEME_LEANSPHINCS
                or call(s["account"], "leanPublicKey()", out=["bytes32"])[0] != lean_claim(s)):
            sys.exit("the new account does not hold this state's leanSPHINCS key: do not use it")
        value = wei(a.amount)
        if value:
            h, _ = send_plain(main, s["account"], value=value)
            print(f"funded the account with {a.amount} ETH, tx {h}")
        print(f"send from it with `--state {a.name} send --to ADDRESS`")


def cmd_send(a):
    s = load()
    if "account" not in s:
        sys.exit("run `deploy` (or `deploy-lean`) first")
    if s.get("migrated") is False:
        sys.exit("this EOA is not migrated yet: run `migrate` first")
    cid = chain_id()
    guard_chain(cid)
    if cid != s["chain_id"]:
        sys.exit("the RPC serves another chain than the one deployed to")
    if is_lean(s):
        if a.new_key or a.last_key:
            sys.exit("a leanSPHINCS key has no one-time keys: --replace signs a replacement")
        return send_lean(a, s)
    if getattr(a, "replace", False):
        sys.exit("--replace is for leanSPHINCS accounts; with LMS, --new-key signs a replacement with the next key")
    with state_lock(s["_path"]):
        s = load(s["_path"])  # under the lock: the journal as it is now
        stop_if_included_meanwhile(s)
        epoch, base, scheme, nonce = account_state(s)
        if scheme != SCHEME_LMS:
            sys.exit(f"the account's scheme is {scheme}, not LMS (1): this state holds an LMS key")
        if epoch != s.get("epoch", 0):
            sys.exit("the account rotated to another key tree: this state file holds one tree only")
        warn_tree_end(nonce - base)
        to = to_checksum_address(a.to)
        value = wei(a.value)
        now = chain_time()
        try:
            plan = plan_send(s.get("journal", []), nonce, fp.key_window(nonce - base), now, a.new_key, a.last_key)
        except SendRefused as e:
            sys.exit(str(e))
        if plan[0] == "resend":
            entry = plan[1]
            same_transfer(entry, to, value)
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
        if over_limit_refused(tx, a):
            sys.exit(OVER_LIMIT.format(fp.MAX_VERIFY_GAS))
        reserve_key(s, nonce, q, epoch)  # on disk before the signature exists
        signed = fp.sign_claim(tx, lms_key(s), q)
        entry = {"q": q, "raw": "0x" + signed.raw().hex(), "tx_hash": "0x" + signed.tx_hash().hex()}
        note(s, q, status="signed", raw=entry["raw"], tx_hash=entry["tx_hash"], sig_hash="0x" + tx.sig_hash().hex(),
             deadline=deadline, max_fee=tx.max_fee, max_priority_fee_per_gas=tx.max_priority_fee_per_gas, to=to,
             value=value)
        print(f"nonce {nonce}, one-time key {q}" + ("" if deadline else " (no expiry)"))
        describe(signed, steps)
        broadcast(s, entry)


def send_lean(a, s):
    """A transfer signed with the account's leanSPHINCS key; the claim is checked by the protocol (LEANSPHINCS_VERIFIER),
    so the transaction fits the public mempool."""
    with state_lock(s["_path"]):
        s = load(s["_path"])  # under the lock: the journal and the signature count as they are now
        stop_if_included_meanwhile(s)
        to = to_checksum_address(a.to)
        value = wei(a.value)
        nonce = int(rpc("eth_getTransactionCount", [s["account"], "latest"]), 16)
        now = chain_time()
        plan = plan_lean(s.get("journal", []), nonce, now, "send", getattr(a, "replace", False))
        if plan[0] == "resend":
            entry = plan[1]
            same_transfer(entry, to, value)
            if a.dry_run:
                print(f"dry run: would re-send the bytes already signed for nonce {nonce} (signature {entry['n']})")
                return
            print(f"re-sending the transaction already signed for nonce {nonce} (no new signature; --replace signs "
                  "another with fees 10% higher)")
            return broadcast(s, entry)
        outbid = plan[1]
        use_expiry = not a.no_expiry and code_size(fp.EXPIRY_VERIFIER) > 0
        deadline = now + EXPIRY_SECONDS if use_expiry else None
        tx = build_lean(s, to, value, nonce, deadline, outbid)
        try:
            preflight_lean(s, tx, value)
        except SendRefused as e:
            sys.exit(f"not sent, nothing signed: {e}")
        if a.dry_run:
            print(f"dry run: nonce {nonce} (nothing signed)")
            describe(tx)
            return
        if over_limit_refused(tx, a):
            sys.exit(OVER_LIMIT.format(fp.MAX_VERIFY_GAS))
        try:
            n = count_lean_signature(s)  # on disk before the signature exists
        except SendRefused as e:
            sys.exit(f"not sent: {e}")
        signed = fp.sign_lean_claim(tx, lean_key(s))
        entry = lean_entry(n, nonce, "send", tx, signed, deadline, to=to, value=value)
        s.setdefault("journal", []).append(entry)
        save(s)
        print(f"nonce {nonce}, leanSPHINCS signature {n + 1:,} of {LEAN_SIGNATURE_LIMIT:,}"
              + ("" if deadline else " (no expiry)"))
        describe(signed)
        broadcast(s, entry)


def wallet_bin():
    return compile_contracts("hegota/QRACProofAccountCore.sol", "hegota/QRACFrameOpsClient.sol",
                             "hegota/QRACDelegateWalletCore.sol", "hegota/QRACDelegateWallet.sol")["QRACDelegateWallet"]["bin"]


def cmd_deploy_wallet(a):
    s = setup_state("deploy-wallet")
    for k in ("frame_ops", "verifier"):
        if k not in s:
            sys.exit("run `deploy` or `deploy-lean` first (the wallet uses the same opcode helper and claim verifier)")
    cid = chain_id()
    guard_chain(cid)
    if cid != s["chain_id"]:
        sys.exit("the RPC serves another chain than the one deployed to")
    if code_size(s["frame_ops"]) == 0 or code_size(s["verifier"]) == 0:
        sys.exit("the opcode helper or the claim verifier has no code on this chain: run `deploy-lean --force` (or "
                 "`deploy --force`) first")
    if s.get("wallet") and not a.force:
        where = "" if code_size(s["wallet"]) > 0 else " (no code on this chain now)"
        sys.exit(f"QRACDelegateWallet already deployed at {s['wallet']}{where}; --force deploys another one")
    init = bytes.fromhex(wallet_bin()) + encode(["address", "address"], [s["verifier"], s["frame_ops"]])
    h, r = send_plain(s, None, init)
    s["wallet"] = to_checksum_address(r["contractAddress"])
    save(s)
    print("QRACDelegateWallet", s["wallet"], "tx", h)
    if call(s["wallet"], "scheme()", out=["uint8"])[0] != 255:
        sys.exit("the implementation is not locked: do not use it")


def migration_entry(m):
    live = [e for e in m.get("journal", []) if e.get("kind") == "migration" and e.get("raw")]
    return live[-1] if live else None


OLD_KEY_BLOCKS = 5
ECDSA_REFUSALS = ("7851", "ecdsa", "delegat", "disabled", "eoa", "invalid sender")


def check_ecdsa_off(m):
    """Ask the node to take an ordinary ECDSA transaction from the migrated EOA: EIP-7851 makes it invalid. A node that
    does not check leaves it in its pool at the account's next nonce: opt-in (--check-ecdsa), right after migrating."""
    acct = Account.from_key(m["eoa_key"])
    nonce = int(rpc("eth_getTransactionCount", [acct.address, "latest"]), 16)
    signed = acct.sign_transaction({
        "chainId": m["chain_id"], "type": 2, "nonce": nonce, "maxFeePerGas": 2 * base_fee() + PRIORITY_FEE,
        "maxPriorityFeePerGas": PRIORITY_FEE, "gas": 21_000, "to": acct.address, "value": 0, "data": b""})
    raw = signed.raw_transaction if hasattr(signed, "raw_transaction") else signed.rawTransaction
    try:
        h = rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
    except RpcError as e:
        if any(word in str(e).lower() for word in ECDSA_REFUSALS):
            print(f"ECDSA is off: the node refused an ordinary transaction signed by the old key ({e})")
            return True
        print(f"inconclusive: the node refused it for another reason ({e})")
        return None
    # some nodes keep it in their pool without checking EIP-7851: what counts is that no block can include it
    print(f"this node's pool took the old key's transaction {h} without checking EIP-7851; watching {OLD_KEY_BLOCKS} blocks")
    start = int(rpc("eth_blockNumber"), 16)
    t0 = time.time()
    while time.time() - t0 < 300:
        if rpc("eth_getTransactionReceipt", [h]):
            print(f"WARNING a block included a transaction signed by the old ECDSA key: {h}. ECDSA is NOT off")
            return False
        if int(rpc("eth_blockNumber"), 16) >= start + OLD_KEY_BLOCKS:
            print(f"ECDSA is off: {OLD_KEY_BLOCKS} blocks later none has included it")
            return True
        time.sleep(3)
    print("inconclusive: no new blocks to check the old key with")
    return None


def verify_migrated(m, args):
    code = rpc("eth_getCode", [m["eoa"], "latest"]).lower()
    want = ("0xef0101" + m["wallet"][2:]).lower()
    if code != want:
        sys.exit(f"the account's code is {code}, expected {want}")
    scheme = call(m["eoa"], "scheme()", out=["uint8"])[0]
    base = call(m["eoa"], "epochNonceBase()", out=["uint64"])[0]
    print(f"migrated: {m['eoa']} delegates to {m['wallet']} with ECDSA off | scheme {scheme} | first nonce {base}")
    if is_lean(m):
        want_scheme = SCHEME_LEANSPHINCS
        if scheme == want_scheme and call(m["eoa"], "leanPublicKey()", out=["bytes32"])[0] != lean_claim(m):
            sys.exit("the account installed another leanSPHINCS key than this state's: do not send from this state")
    else:
        want_scheme = SCHEME_LMS
        if call(m["eoa"], "lmsPublicKey()", out=["bytes"])[0].hex() != m["public_key"]:
            sys.exit("the account installed another LMS tree than this state's: an earlier signed migration was "
                     "included. Its keys are in the archived migrated.*.json; restore that file before sending.")
    nonces = {e["nonce"] for e in m.get("journal", []) if e.get("kind") == "migration"}
    if scheme != want_scheme or base not in {n + 1 for n in nonces}:
        print(f"ALERT the account reads scheme {scheme} and first nonce {base}, expected {want_scheme} and "
              f"{sorted(n + 1 for n in nonces)}: the opcode helper may read TXPARAM wrong on this network. Do not send; "
              "check the helper first.")
        sys.exit(2)
    m["migrated"] = True
    m["epoch"] = 0
    save(m)
    if getattr(args, "check_ecdsa", False):
        check_ecdsa_off(m)


def proven_by(main):
    """The hash of an included send whose frames all succeeded, from any state on this chain that uses the setup
    state's opcode helper: proof that the helper reads TXPARAM, HASCLAIM and APPROVE right on this network. Checked
    against the node's receipt, not the journal alone: a local dev chain forgets everything when it restarts, and its
    addresses repeat."""
    states = [main]
    for name in sorted(os.listdir(STATE_DIR)):
        path = os.path.join(STATE_DIR, name)
        if name.endswith(".json") and name.count(".") == 1 and path != main["_path"]:  # not the archived copies
            try:
                states.append(load(path))
            except (ValueError, OSError):
                continue
    for st in states:
        if st.get("chain_id") != main["chain_id"] or str(st.get("frame_ops", "")).lower() != main["frame_ops"].lower():
            continue
        for e in st.get("journal", []):
            if e.get("kind", "send") != "send" or not e.get("tx_hash"):
                continue
            try:
                r = rpc("eth_getTransactionReceipt", [e["tx_hash"]])
            except RpcError:
                r = None
            statuses = frame_statuses(r) if r else None
            if statuses and all(x == 1 for x in statuses):
                return e["tx_hash"]
    return None


def check_helper(m, main):
    """Migrating turns ECDSA off for good: only with an opcode helper that is proven on this network."""
    if not proven_by(main):
        sys.exit("not sent: first include one transaction from an account that uses this opcode helper (`send`, with "
                 "`deploy-lean` and `--state lean send` on a public mempool), so the helper is proven on this network. "
                 "Migrating turns ECDSA off for good.")
    expected = opcode_helper(argparse.Namespace(**main.get("opcodes", {})))["runtime"].lower()
    if rpc("eth_getCode", [m["frame_ops"], "latest"]).lower() != "0x" + expected:
        sys.exit("not sent: the opcode helper on chain is not the one this tool compiles (all four instructions)")


def check_wallet(m):
    if code_size(m["wallet"]) == 0 or call(m["wallet"], "scheme()", out=["uint8"])[0] != 255:
        sys.exit("not sent: no locked QRACDelegateWallet at " + m["wallet"])
    if (call(m["wallet"], "lmsClaimVerifier()", out=["address"])[0].lower() != m["verifier"].lower()
            or call(m["wallet"], "frameOps()", out=["address"])[0].lower() != m["frame_ops"].lower()):
        sys.exit("not sent: the wallet uses another verifier or opcode helper")


def migration_setup(a, lean_key_):
    """The setup state, the chain, and the migrated EOA's state file (created with a new key if missing)."""
    main = setup_state("migrate")
    for k in ("frame_ops", "verifier", "wallet"):
        if k not in main:
            sys.exit("run `deploy` (or `deploy-lean`) and `deploy-wallet` first")
    cid = chain_id()
    guard_chain(cid)
    if cid != main["chain_id"]:
        sys.exit("the RPC serves another chain than the one deployed to")
    name = a.name or ("migrated-lean" if lean_key_ else "migrated")
    path = state_path(name)
    if path == main["_path"]:
        sys.exit("the migrated EOA needs its own state file (it is never the funding EOA)")
    with state_lock(path):  # two first runs at once must not each write a new EOA
        if os.path.exists(path):
            old = load(path)
            if "migrated" not in old:
                # a setup state or a deploy-lean account: its key already belongs to another account
                sys.exit(f"{rel(path)} is not a migrated EOA's state: pick another --name")
            if is_lean(old) != lean_key_:
                sys.exit(f"{rel(path)} holds a migration with {'an LMS' if lean_key_ else 'a leanSPHINCS'} key: pick "
                         "another --name")
        else:
            acct = Account.create()
            m = {"_path": path, "eoa_key": acct.key.hex(), "eoa": acct.address, "account": acct.address,
                 "chain_id": cid, "verifier": main["verifier"], "frame_ops": main["frame_ops"], "wallet": main["wallet"],
                 "epoch": 0, "migrated": False}
            if lean_key_:
                new_lean_key(m)
            else:
                new_lms_key(m)
            save(m)
            print("throwaway EOA to migrate:", acct.address, "| new",
                  "leanSPHINCS key." if lean_key_ else "LMS key (H10/W4).", "State:", rel(path))
    return main, cid, name, path


def eoa_secret(m):
    return bytes.fromhex(m["eoa_key"][2:] if m["eoa_key"].startswith("0x") else m["eoa_key"])


def fund_eoa(main, m, a):
    if balance(m["eoa"]) < wei(a.amount) // 2:
        if a.dry_run:
            print(f"dry run: would fund {m['eoa']} with {a.amount} ETH from the setup EOA")
        else:
            h, _ = send_plain(main, m["eoa"], value=wei(a.amount))
            print(f"funded {m['eoa']} with {a.amount} ETH from the setup EOA, tx {h}")


def cmd_migrate(a):
    if getattr(a, "lean", False):
        return cmd_migrate_lean(a)
    if getattr(a, "replace", False):
        sys.exit("--replace is for --lean; an LMS migration signs a replacement with --new-tree")
    main, cid, name, path = migration_setup(a, False)
    with state_lock(path):
        m = load(path)
        refresh_journal(m)
        if m.get("migrated"):
            sys.exit(f"{m['eoa']} is already migrated: send with `--state {name} send`")
        code = rpc("eth_getCode", [m["eoa"], "latest"]).lower()
        if code == ("0xef0101" + m["wallet"][2:]).lower():
            return verify_migrated(m, a)
        if code not in ("0x", "0x0"):
            sys.exit(f"{m['eoa']} has code {code[:20]}...: only an account without code can migrate this way")
        check_helper(m, main)
        check_wallet(m)  # before re-sending signed bytes too: they delegate to it (a dev chain restarts)
        live = migration_entry(m)
        possession_used = any(e["q"] == fp.POSSESSION_KEY for e in m.get("journal", []))
        if possession_used and not live and not a.new_tree:
            sys.exit(f"key {fp.POSSESSION_KEY} of this tree is reserved but nothing was signed (an interrupted run): "
                     "run again with --new-tree")
        if live and not a.new_tree:
            if a.dry_run:
                print("dry run: would re-send the migration already signed (no new signature)")
                return
            print("re-sending the migration already signed (no new signature); --new-tree signs another with a new tree")
            broadcast(m, live)
            return verify_migrated(m, a)
        outbid = None
        if possession_used and a.new_tree:
            # the old signed bytes may still be included: keep its tree, and beat its fees by 10%
            archive_state("before-new-tree", path)
            outbid = live
            new_lms_key(m)
            save(m)
        fund_eoa(main, m, a)
        nonce = int(rpc("eth_getTransactionCount", [m["eoa"], "latest"]), 16)
        priority, fee, floor_max_fee = fees(outbid)
        pk = bytes.fromhex(m["public_key"])

        def at(limit):
            tx = fp.migration_tx(cid, m["eoa"], nonce, m["wallet"], pk, m["verifier"], limit, 0, priority)
            return replace(tx, max_fee=max(tx.max_gas() * fee, floor_max_fee))

        tx, steps = fp.fit_claim_gas(at, lms_key(m), fp.POSSESSION_KEY, start=a.claim_gas)
        tx.check()
        if balance(m["eoa"]) < tx.max_fee and not a.dry_run:
            sys.exit(f"not sent, no key used: the EOA holds {balance(m['eoa']) / 1e18} ETH, it needs "
                     f"{tx.max_fee / 1e18} (fee budget)")
        print(f"migration of {m['eoa']} at nonce {nonce}: possession key {fp.POSSESSION_KEY} of the new tree")
        describe(tx, steps, claim_index=1)
        if a.dry_run:
            print("dry run: nothing reserved, nothing signed")
            return
        if over_limit_refused(tx, a):
            sys.exit(OVER_LIMIT.format(fp.MAX_VERIFY_GAS))
        try:
            reserve_key(m, nonce, fp.POSSESSION_KEY)  # on disk before the signature exists
        except SendRefused as e:
            sys.exit(f"not sent: {e}")
        signed = fp.sign_claim(fp.sign_secp256k1(tx, eoa_secret(m)), lms_key(m), fp.POSSESSION_KEY, proof_index=1)
        entry = {"q": fp.POSSESSION_KEY, "raw": "0x" + signed.raw().hex(), "tx_hash": "0x" + signed.tx_hash().hex()}
        note(m, fp.POSSESSION_KEY, status="signed", kind="migration", raw=entry["raw"], tx_hash=entry["tx_hash"],
             sig_hash="0x" + tx.sig_hash().hex(), deadline=None, max_fee=tx.max_fee,
             max_priority_fee_per_gas=tx.max_priority_fee_per_gas)
        broadcast(m, entry)
        verify_migrated(m, a)


def cmd_migrate_lean(a):
    """The EOA moves to the wallet with a leanSPHINCS key: ECDSA proof (frame 0), the key's protocol claim over the
    same signature hash (frame 1, the wallet's proof of possession), the default code's approval, set-delegate and
    initialize(keccak256(pk)). It fits the public mempool. Without one-time keys, a replacement is signed with the
    same key (--replace), so whichever copy is included installs this state's key."""
    if a.new_tree:
        sys.exit("--new-tree is for LMS; a leanSPHINCS migration signs a replacement with the same key: --replace")
    main, cid, name, path = migration_setup(a, True)
    with state_lock(path):
        m = load(path)
        refresh_journal(m)
        if m.get("migrated"):
            sys.exit(f"{m['eoa']} is already migrated: send with `--state {name} send`")
        if m["wallet"].lower() != main["wallet"].lower():
            print(f"note: this state migrates to the wallet it was made for, {m['wallet']} (the setup state now "
                  f"names {main['wallet']})")
        code = rpc("eth_getCode", [m["eoa"], "latest"]).lower()
        if code == ("0xef0101" + m["wallet"][2:]).lower():
            return verify_migrated(m, a)
        if code not in ("0x", "0x0"):
            sys.exit(f"{m['eoa']} has code {code[:20]}...: only an account without code can migrate this way")
        check_helper(m, main)
        check_wallet(m)  # before re-sending signed bytes too: they delegate to it (a dev chain restarts)
        nonce = int(rpc("eth_getTransactionCount", [m["eoa"], "latest"]), 16)
        plan = plan_lean(m.get("journal", []), nonce, chain_time(), "migration", getattr(a, "replace", False))
        if plan[0] == "resend":
            if a.dry_run:
                print("dry run: would re-send the migration already signed (no new signature)")
                return
            print("re-sending the migration already signed (no new signature); --replace signs another with fees 10% "
                  "higher, with the same key")
            broadcast(m, plan[1])
            return verify_migrated(m, a)
        fund_eoa(main, m, a)
        priority, fee, floor_max_fee = fees(plan[1])
        tx = fp.lean_migration_tx(cid, m["eoa"], nonce, m["wallet"], bytes.fromhex(m["lean_public_key"]), 0, priority)
        tx = replace(tx, max_fee=max(tx.max_gas() * fee, floor_max_fee)).check()
        if balance(m["eoa"]) < tx.max_fee and not a.dry_run:
            sys.exit(f"not sent, nothing signed: the EOA holds {balance(m['eoa']) / 1e18} ETH, it needs "
                     f"{tx.max_fee / 1e18} (fee budget)")
        print(f"migration of {m['eoa']} at nonce {nonce} with leanSPHINCS key 0x{m['lean_public_key']}")
        describe(tx)
        if a.dry_run:
            print("dry run: nothing signed")
            return
        if over_limit_refused(tx, a):
            sys.exit(OVER_LIMIT.format(fp.MAX_VERIFY_GAS))
        try:
            n = count_lean_signature(m)  # on disk before the signature exists
        except SendRefused as e:
            sys.exit(f"not sent: {e}")
        signed = fp.sign_lean_claim(fp.sign_secp256k1(tx, eoa_secret(m)), lean_key(m), proof_index=1)
        entry = lean_entry(n, nonce, "migration", tx, signed, None, wallet=m["wallet"])
        m.setdefault("journal", []).append(entry)
        save(m)
        broadcast(m, entry)
        verify_migrated(m, a)


def cmd_inspect(a):
    tx = fp.FrameTx.from_raw(bytes.fromhex(a.raw[2:] if a.raw.startswith("0x") else a.raw))
    print(f"chain {tx.chain_id} | sender {tx.sender} | nonce {tx.nonce}")
    print(f"  tx hash     0x{tx.tx_hash().hex()}")
    describe(tx)


def main():
    global RPC, STATE
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rpc", default=None)
    p.add_argument("--state", default="state", help="state file .devnet/hegota/NAME.json (default: state)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("--force", action="store_true")
    sub.add_parser("status")
    d = sub.add_parser("deploy")
    d.add_argument("--amount", default="0.1", help="ETH sent from the EOA to the new account")
    d.add_argument("--force", action="store_true", help="deploy a new set with a new LMS key; the old state is kept")
    for name, default in OPCODES:
        d.add_argument(f"--{name}", default=default, help=f"opcode byte in hex if the client differs (spec: {default})")
    dl = sub.add_parser("deploy-lean")
    dl.add_argument("--name", default="lean", help="state file of the leanSPHINCS account (default: lean)")
    dl.add_argument("--amount", default="0.1", help="ETH sent from the EOA to the new account")
    dl.add_argument("--force", action="store_true", help="deploy a new account with a new key; the old state is kept")
    for name, default in OPCODES:
        dl.add_argument(f"--{name}", default=default, help=f"opcode byte in hex if the client differs (spec: {default})")
    sn = sub.add_parser("send")
    sn.add_argument("--to", required=True)
    sn.add_argument("--value", default="0.001", help="ETH")
    sn.add_argument("--no-expiry", action="store_true")
    sn.add_argument("--dry-run", action="store_true")
    sn.add_argument("--new-key", action="store_true", help="sign a replacement with the next key (fees 10%% higher)")
    sn.add_argument("--last-key", action="store_true", help="allow the last key of this nonce (signed without expiry)")
    sn.add_argument("--replace", action="store_true",
                    help="leanSPHINCS: sign a new transaction for this nonce with fees 10%% higher instead of re-sending")
    sn.add_argument("--over-limit", action="store_true",
                    help="sign even though the validation prefix is over MAX_VERIFY_GAS: only with an RPC that includes "
                         "such transactions directly (public mempool nodes refuse them)")
    sn.add_argument("--claim-gas", type=int, default=fp.FIRST_SEND_CLAIM_GAS,
                    help="LMS: PROOF frame limit to start from (default %(default)s until the devnet's real cost is "
                         "known)")
    dw = sub.add_parser("deploy-wallet")
    dw.add_argument("--force", action="store_true", help="deploy another QRACDelegateWallet")
    mg = sub.add_parser("migrate")
    mg.add_argument("--name", default=None,
                    help="state file of the migrated EOA (default: migrated, or migrated-lean with --lean)")
    mg.add_argument("--lean", action="store_true",
                    help="migrate with a leanSPHINCS key (checked by the protocol: fits the public mempool)")
    mg.add_argument("--replace", action="store_true",
                    help="--lean: sign a new migration with the same key and fees 10%% higher instead of re-sending")
    mg.add_argument("--amount", default="0.1", help="ETH sent from the setup EOA to the EOA before it migrates")
    mg.add_argument("--dry-run", action="store_true")
    mg.add_argument("--new-tree", action="store_true",
                    help="sign another migration with a new LMS tree (fees 10%% higher) instead of re-sending")
    mg.add_argument("--check-ecdsa", action="store_true",
                    help="afterwards, ask the node to take an ordinary ECDSA transaction from the migrated EOA (it "
                         "must refuse it)")
    mg.add_argument("--over-limit", action="store_true",
                    help="sign even though the validation prefix is over MAX_VERIFY_GAS: only with an RPC that includes "
                         "such transactions directly (public mempool nodes refuse them)")
    mg.add_argument("--claim-gas", type=int, default=fp.FIRST_SEND_CLAIM_GAS)
    sub.add_parser("inspect").add_argument("raw")
    a = p.parse_args()
    if a.rpc:
        RPC = a.rpc
    STATE = state_path(a.state)
    {"init": locked(cmd_init), "status": cmd_status, "deploy": locked(cmd_deploy),
     "deploy-lean": locked(cmd_deploy_lean), "send": cmd_send,
     "deploy-wallet": locked(cmd_deploy_wallet), "migrate": cmd_migrate, "inspect": cmd_inspect}[a.cmd](a)


if __name__ == "__main__":
    main()
