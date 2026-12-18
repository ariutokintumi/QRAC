"""
Cross-vectors of the length-prefixed claim codec (tools/qrac/frametx_claim.py) for its JavaScript port
(packages/sdk/src/frametx-claim.js): hashes, gas, mempool fit and HASCLAIM answers of a few synthetic transactions.
tools/tests/test_frametx_claim.py checks the stored file against this generator; packages/sdk/test/offline.mjs checks
the JavaScript port against the file. From the repository root:

    .venv\\Scripts\\python tools/gen_claim_vectors.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from qrac import frametx_claim as fc  # noqa: E402

OUT = os.path.join(HERE, "tests", "data", "frametx-claim-cross.json")
SENDER = "0x1111111111111111111111111111111111111111"
OTHER = "0x2222222222222222222222222222222222222222"
TO = "0x3333333333333333333333333333333333333333"


def h(b: bytes) -> str:
    return "0x" + bytes(b).hex()


def cases():
    lean_key = bytes(range(1, 41))
    lms_key = bytes(range(5, 37))
    eoa_key = bytes(12) + bytes.fromhex(SENDER[2:])
    txs = {
        # a leanSPHINCS send of the 40-byte proposal: 40-byte key, zero 40-byte msg, 6,772-byte signature
        "lean-send": fc.FrameTx(705632405, SENDER, [
            fc.proof_frame(fc.LEANSPHINCS_VERIFIER, lean_key, bytes([7]) * 6772, 23_600, bytes(40)),
            fc.expiry_frame(1_800_000_000),
            fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 40_000),
            fc.Frame(fc.MODE_SENDER, 0, TO, 50_000, 183_600, 10**15)], nonce=7, max_fee=10**16, max_priority_fee_per_gas=10**9),
        # an LMS claim through a contract verifier: 32-byte key, zero 32-byte msg, publicKey || signature as proof
        "lms-send": fc.FrameTx(1337, SENDER, [
            fc.proof_frame(OTHER, lms_key, bytes([0, 0, 0, 6]) + bytes([9]) * 2560, 210_000),
            fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 60_000),
            fc.Frame(fc.MODE_SENDER, 0, None, 50_000)], nonce=1, max_fee=10**15),
        # two claims, a literal 41-byte msg and a secp256k1 claim over the 32-byte hash, a value to the sender itself
        "mixed": fc.FrameTx(1, SENDER, [
            fc.proof_frame(fc.SECP256K1_VERIFIER, eoa_key, bytes([1]) + bytes([2]) * 64, 3_100),
            fc.proof_frame(OTHER, lms_key, b"", 5_000, bytes([0]) * 41),
            fc.Frame(fc.MODE_VERIFY, fc.SCOPE_EXECUTION_AND_PAYMENT, None, 30_000),
            fc.Frame(fc.MODE_SENDER, fc.FLAG_ATOMIC_BATCH, SENDER, 20_000, 0, 5),
            fc.Frame(fc.MODE_SENDER, 0, TO, 20_000, 0, 6)], nonce=0, max_fee=1),
    }
    out = []
    for name, tx in txs.items():
        tx.check()
        h40 = tx.sig_hash_40()
        probes = []
        for verifier, key, msg in [(fc.LEANSPHINCS_VERIFIER, lean_key, bytes(40)), (fc.LEANSPHINCS_VERIFIER, lean_key, h40),
                                   (fc.LEANSPHINCS_VERIFIER, lean_key, bytes(32)), (OTHER, lms_key, bytes(32)),
                                   (OTHER, lms_key, h40[:32]), (OTHER, lms_key, bytes([0]) * 41),
                                   (fc.SECP256K1_VERIFIER, eoa_key, bytes(32)), (SENDER, eoa_key, bytes(32))]:
            s = fc.encode_claim(key, msg)
            probes.append({"verifier": verifier, "slice": h(s), "found": tx.has_claim(verifier, s)})
        out.append({
            "name": name, "rawTransaction": h(tx.raw()), "wideSigHash": h(h40), "sigHash": h(tx.sig_hash()),
            "txHash": h(tx.tx_hash()), "txHashSighash": h(tx.tx_hash(mode="sighash")),
            "intrinsicGas": tx.intrinsic_gas(), "floorGas": tx.floor_gas(), "maxGas": tx.max_gas(),
            "fitsPublicMempool": tx.fits_public_mempool(), "hasClaim": probes,
        })
    return out


if __name__ == "__main__":
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cases(), f, indent=1)
        f.write("\n")
    print(f"wrote {OUT}")
