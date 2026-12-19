"""
packages/sdk/test/hegota1-vectors.json: transactions of the V2 contracts (hegota-devnet-1) built and signed by the
Python reference (tools/qrac/hegota1.py) with public test keys, for the SDK's port (packages/sdk/src/hegota1.js) to
match byte for byte: LMS sends in both claim forms, a leanSPHINCS:160-v1 send and rotation, and the two migrations.

packages/sdk/src/hegota1-bytecode.js: the creation code of QRACProofAccountV2 and the keccak of the QRACFrameOpsV2 and
QRACLMSClaimVerifierV2 runtimes (contracts/hegota/v2).

    .venv\\Scripts\\python tools/gen_hegota1_vectors.py

tools/tests/test_hegota1_tx.py rebuilds both and compares; packages/sdk/test/offline.mjs checks the port against the
vectors under Node.js.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

from qrac import frametx_claim as fc  # noqa: E402
from qrac import frametx_proof as fp  # noqa: E402
from qrac import hegota1 as h1  # noqa: E402
from qrac import leansphincs160 as ls160  # noqa: E402
from qrac import lms  # noqa: E402
from qrac.evm import compile_contracts, compile_yul  # noqa: E402

OUT = os.path.join(ROOT, "packages", "sdk", "test", "hegota1-vectors.json")
BYTECODE_OUT = os.path.join(ROOT, "packages", "sdk", "src", "hegota1-bytecode.js")
CHAIN_ID = 7_000_001
EOA_KEY = bytes([7]) * 32  # public test value
ACCOUNT = "0x1111111111111111111111111111111111111111"
WALLET = "0x8943545177806ED17B9F23F0a21ee5948eCaa776"
VERIFIER = "0x96F12dA4773144d23cb5ECea18C97921f11DaE1D"
FRAME_OPS = "0x2222222222222222222222222222222222222222"
TO = "0x5a5A5a5a5A5a5a5a5a5A5a5A5A5a5a5A5A5A5A5A"
LMS_I, LMS_SEED = bytes(range(40, 56)), bytes([3]) * 32  # public test values
LEAN_SEEDS, LEAN_B = (bytes([0x42]) * 32, bytes([0x43]) * 32), 2  # public test values; a small profile keeps it fast
DEADLINE = 1_900_000_000


def h(b: bytes) -> str:
    return "0x" + bytes(b).hex()


def send(value: int) -> fc.Frame:
    return fc.Frame(fc.MODE_SENDER, 0, TO, fp.SEND_GAS, 0, value, b"")


def tx_out(unsigned: fc.FrameTx, signed: fc.FrameTx) -> dict:
    return {"unsignedRaw": h(unsigned.raw()), "sigHash40": h(unsigned.sig_hash_40()), "signedRaw": h(signed.raw()),
            "txHash": h(signed.tx_hash()), "txHashSigHash": h(signed.tx_hash("sighash")),
            "fitsPublicMempool": signed.fits_public_mempool()}


def build() -> dict:
    tree = lms.lms_keygen(lms.LMS_SHA256_M32_H10, lms.LMOTS_SHA256_N32_W4, LMS_I, LMS_SEED)
    pk = tree.public_key()
    lean, lean2 = (ls160.keygen(s, LEAN_B) for s in LEAN_SEEDS)
    eoa = Account.from_key(EOA_KEY).address
    out = {"chainId": CHAIN_ID, "account": ACCOUNT, "wallet": WALLET, "verifier": VERIFIER, "frameOps": FRAME_OPS,
           "to": TO, "deadline": DEADLINE, "eoaKey": h(EOA_KEY), "eoa": eoa, "lmsI": h(LMS_I), "lmsSeed": h(LMS_SEED),
           "lmsPublicKey": h(pk), "leanSeeds": [h(s) for s in LEAN_SEEDS], "leanB": LEAN_B,
           "leanPublicKeys": [h(lean.public_key), h(lean2.public_key)], "maxFee": 10**15, "priority": 10**9,
           "sendValue": 10**15}
    for m in (32, 40):
        build_ = lambda limit, m=m: h1.lms_send_tx(CHAIN_ID, ACCOUNT, 6, 25, pk, VERIFIER, [send(10**15)], limit,  # noqa: E731
                                                   10**15, 10**9, claim_bytes=m, deadline=DEADLINE)
        tx, steps = h1.fit_claim_gas(build_, tree, 25, m)
        out[f"lmsSend{m}"] = {"nonce": 6, "q": 25, "claimGasLimit": tx.frames[0].execution_gas, "steps": steps,
                              **tx_out(tx, h1.sign_lms_claim(tx, tree, 25))}
    tx = h1.lean_send_tx(CHAIN_ID, ACCOUNT, 3, lean.public_key, [send(10**15)], 10**15, 10**9, deadline=DEADLINE)
    out["leanSend"] = {"nonce": 3, **tx_out(tx, h1.sign_lean_claim(tx, lean))}
    tx = h1.lean_rotation_tx(CHAIN_ID, ACCOUNT, 9, lean.public_key, lean2.public_key, 10**15, 10**9)
    out["leanRotation"] = {"nonce": 9, **tx_out(tx, h1.sign_lean_claim(h1.sign_lean_claim(tx, lean, 0), lean2, 1))}
    build_ = lambda limit: h1.lms_migration_tx(CHAIN_ID, eoa, 4, WALLET, pk, VERIFIER, limit, 10**15, 10**9,  # noqa: E731
                                               claim_bytes=40)
    tx, steps = h1.fit_claim_gas(build_, tree, fp.POSSESSION_KEY, 40)
    out["lmsMigration40"] = {"nonce": 4, "claimGasLimit": tx.frames[1].execution_gas, "steps": steps,
                             **tx_out(tx, h1.sign_lms_claim(h1.sign_secp256k1(tx, EOA_KEY, 0), tree, fp.POSSESSION_KEY, 1))}
    tx = h1.lean_migration_tx(CHAIN_ID, eoa, 0, WALLET, lean.public_key, 10**15, 10**9, claim_bytes=32)
    out["leanMigration32"] = {"nonce": 0, **tx_out(tx, h1.sign_lean_claim(h1.sign_secp256k1(tx, EOA_KEY, 0), lean, 1))}
    out["creationArgs"] = {"lms32": h(h1.account_creation_args(VERIFIER, FRAME_OPS, pk, 32)),
                           "lean40": h(h1.account_creation_args(VERIFIER, FRAME_OPS, lean.public_key, 40))}
    out["initializeData"] = {"lms40": h(h1.initialize_data(pk, 40)), "lean32": h(h1.initialize_data(lean.public_key, 32))}
    return out


def bytecode_module() -> str:
    c = compile_contracts("hegota/v2/QRACProofAccountCoreV2.sol", "hegota/v2/QRACFrameOpsClientV2.sol",
                          "hegota/v2/QRACProofAccountV2.sol")
    verifier = compile_contracts("hegota/v2/QRACLMSClaimVerifierV2.sol")["QRACLMSClaimVerifierV2"]["runtime"]
    ops = compile_yul("hegota/v2/QRACFrameOpsV2.yul")["runtime"]
    return ("// Generated by tools/gen_hegota1_vectors.py from contracts/hegota/v2: do not edit. tools/tests/test_hegota1_tx.py\n"
            "// compiles the contracts again and compares.\n\n"
            "/** QRACProofAccountV2 creation code; append abi.encode(address claimVerifier, address frameOps, bytes key,\n"
            " *  uint8 lmsClaimBytes). */\n"
            f"export const PROOF_ACCOUNT_V2_CREATION = '0x{c['QRACProofAccountV2']['bin']}';\n\n"
            "/** keccak256 of the QRACFrameOpsV2 runtime (no immutables: the deployed code is exactly this). */\n"
            f"export const FRAME_OPS_V2_RUNTIME_KECCAK = '{h(keccak(bytes.fromhex(ops)))}';\n\n"
            "/** keccak256 of the QRACLMSClaimVerifierV2 runtime (no immutables). */\n"
            f"export const CLAIM_VERIFIER_V2_RUNTIME_KECCAK = '{h(keccak(bytes.fromhex(verifier)))}';\n")


if __name__ == "__main__":
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(build(), f, indent=1)
        f.write("\n")
    print("wrote", OUT)
    with open(BYTECODE_OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(bytecode_module())
    print("wrote", BYTECODE_OUT)
