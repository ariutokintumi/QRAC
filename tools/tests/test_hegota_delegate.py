"""
Draft for hegota-devnet-0: QRACDelegateWallet, the code an existing EOA delegates to (EIP-8141 set-delegate operation,
EIP-7851 ECDSA-disabled delegation) to keep its address and move from its ECDSA key to an LMS key, on a local EVM.

- QRACDelegateWalletCore, through a test harness that plays the delegating account and stands in for TXPARAM /
  HASCLAIM / APPROVE, for the account's raw code (the delegation indicator) and for SETSELFDELEGATE: initialize() only
  by the account itself, only with an ECDSA-disabled delegation to this very contract, only once, only with the new
  tree's proof of possession; nothing approves before it; then the account works as a QRACProofAccount;
  changeDelegate() only by the account, after set-up, to code that exists.
- The network build QRACDelegateWallet: the deployed implementation is locked; with the frame-ops mock, the migration
  call, a validation and a delegate change run through QRACFrameOpsClient as the account; storage sits at the ERC-7201
  location.

Delegation itself (0xef0101) is not available locally; nothing here is deployed.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from eth_utils import keccak, to_checksum_address  # noqa: E402

from qrac.evm import CONTRACTS, Chain, calldata, compile_contracts, decode_output  # noqa: E402

DELEGATE_FILES = ("hegota/QRACProofAccountCore.sol", "hegota/QRACFrameOpsClient.sol",
                  "hegota/QRACDelegateWalletCore.sol", "hegota/QRACDelegateWallet.sol")
LEANSPHINCS = to_checksum_address("0x" + "00" * 18 + "81a3")
H10W4 = bytes.fromhex("0000000600000003")


def pk(n: int) -> bytes:
    return H10W4 + bytes([n]) * 16 + bytes([n + 1]) * 32


def claim_key(public_key: bytes, q: int) -> bytes:
    return keccak(public_key + q.to_bytes(4, "big"))


def indicator(prefix: str, address: str) -> bytes:
    return bytes.fromhex(prefix) + bytes.fromhex(address[2:])


def topic(sig: str) -> str:
    return "0x" + keccak(text=sig).hex()


class DelegateWalletTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts(*DELEGATE_FILES, "hegota/test/QRACDelegateWalletHarness.sol")
        cls.bin = c["QRACDelegateWalletHarness"]["bin"]
        cls.verifier_bin = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
        cls.pk = pk(1)

    def setUp(self):
        self.chain = Chain()
        self.verifier = self.chain.deploy(self.verifier_bin)
        self.acct = self.chain.deploy(self.bin, ["address"], [self.verifier])
        self.set_code(indicator("ef0101", self.acct))

    # -------------------------------------------------------------- helpers

    def send(self, sig, types=(), args=()):
        return self.chain.transact(self.acct, calldata(sig, list(types), list(args)))

    def get(self, sig, out, types=(), args=()):
        return decode_output(out, self.chain.call(self.acct, calldata(sig, list(types), list(args))))[0]

    def tx(self, nonce, h):
        self.send("setTx(uint256,bytes32)", ["uint256", "bytes32"], [nonce, h])

    def claim(self, verifier, key, h, present=True):
        self.send("setClaim(address,bytes32,bytes32,bool)", ["address", "bytes32", "bytes32", "bool"],
                  [verifier, key, h, present])

    def set_code(self, code: bytes):
        self.send("setCode(bytes)", ["bytes"], [code])

    def self_call(self, data: bytes):
        return self.send("selfCall(bytes)", ["bytes"], [data])

    def initialize(self, public_key, nonce=7, label=b"migration", possession=True):
        """The migration transaction at `nonce`; with `possession`, the new tree's key 1023 signed it."""
        h = keccak(label)
        self.tx(nonce, h)
        if possession:
            self.claim(self.verifier, claim_key(public_key, 1023), h)
        return self.self_call(calldata("initialize(bytes)", ["bytes"], [public_key]))

    def validates(self, nonce, q, public_key=None) -> bool:
        h = keccak(b"tx %d %d " % (nonce, q) + (public_key or self.pk))
        self.tx(nonce, h)
        self.claim(self.verifier, claim_key(public_key or self.pk, q), h)
        return self.send("validate(uint32)", ["uint32"], [q]).status == 1

    # -------------------------------------------------------------- initialize

    def test_initialize_sets_up_the_account_from_the_next_nonce(self):
        r = self.initialize(self.pk, nonce=7)
        self.assertEqual(r.status, 1)
        self.assertEqual(self.get("scheme()", ["uint8"]), 1)
        self.assertEqual(self.get("epoch()", ["uint64"]), 0)
        self.assertEqual(self.get("epochNonceBase()", ["uint64"]), 8)
        self.assertEqual(self.get("lmsPublicKey()", ["bytes"]), self.pk)
        self.assertTrue(self.get("lmsKeyUsed(bytes32)", ["bool"], ["bytes32"], [keccak(self.pk)]))
        ev = [lg for lg in r.logs if lg["topics"][0] == topic("Initialized(bytes32,uint64)")]
        self.assertEqual(len(ev), 1)
        # the migration's own nonce is before the epoch; the next one has keys 0..3; 1023 never approves
        self.assertFalse(self.validates(7, 0))
        self.assertEqual([q for q in range(0, 6) if self.validates(8, q)], [0, 1, 2, 3])
        self.assertFalse(self.validates(8 + 255, 1023))

    def test_initialize_only_by_the_account(self):
        h = keccak(b"migration")
        self.tx(7, h)
        self.claim(self.verifier, claim_key(self.pk, 1023), h)
        self.assertEqual(self.send("initialize(bytes)", ["bytes"], [self.pk]).status, 0)
        self.assertEqual(self.get("scheme()", ["uint8"]), 0)

    def test_initialize_needs_an_ecdsa_disabled_delegation_to_this_contract(self):
        other = to_checksum_address("0x" + "ab" * 20)
        for code in (b"", indicator("ef0100", self.acct), indicator("ef0101", other),
                     indicator("ef0101", self.acct) + b"\x00", bytes.fromhex("6080604052")):
            self.set_code(code)
            self.assertEqual(self.initialize(self.pk).status, 0, code.hex())
        self.set_code(indicator("ef0101", self.acct))
        self.assertEqual(self.initialize(self.pk).status, 1)

    def test_initialize_needs_possession_and_an_h10_w4_key(self):
        self.assertEqual(self.initialize(self.pk, possession=False).status, 0)
        h = keccak(b"migration")
        self.tx(7, h)
        self.claim(self.verifier, claim_key(self.pk, 1022), h)  # another key of the tree: not the possession key
        self.claim(self.verifier, claim_key(self.pk, 1023), keccak(b"another transaction"))
        self.assertEqual(self.self_call(calldata("initialize(bytes)", ["bytes"], [self.pk])).status, 0)
        h15 = bytes.fromhex("0000000700000003") + bytes(range(16)) + bytes([9]) * 32
        self.assertEqual(self.initialize(h15).status, 0)
        self.assertEqual(self.initialize(self.pk[:55]).status, 0)
        self.assertEqual(self.get("scheme()", ["uint8"]), 0)

    def lean_initialize(self, lean, nonce=7, label=b"lean migration", possession=True):
        """The migration transaction with a leanSPHINCS key: its protocol claim over the same signature hash."""
        h = keccak(label)
        self.tx(nonce, h)
        if possession:
            self.claim(LEANSPHINCS, lean, h)
        return self.self_call(calldata("initialize(bytes)", ["bytes"], [lean]))

    def test_initialize_with_a_leansphincs_key(self):
        lean = keccak(b"a 36-byte leanSPHINCS public key")
        self.assertEqual(self.lean_initialize(lean, possession=False).status, 0)  # no claim by the key
        h = keccak(b"lean migration")
        self.claim(self.verifier, lean, h)  # a claim of that key at another verifier does not count
        self.assertEqual(self.self_call(calldata("initialize(bytes)", ["bytes"], [lean])).status, 0)
        self.assertEqual(self.lean_initialize(bytes(32)).status, 0)  # a zero key
        r = self.lean_initialize(lean, nonce=7)
        self.assertEqual(r.status, 1)
        self.assertEqual((self.get("scheme()", ["uint8"]), self.get("leanPublicKey()", ["bytes32"]),
                          self.get("epochNonceBase()", ["uint64"])), (2, lean, 8))
        self.assertEqual(len([lg for lg in r.logs if lg["topics"][0] == topic("Initialized(bytes32,uint64)")]), 1)
        # from here a protocol leanSPHINCS claim of the key approves; an LMS one-time key does not
        h2 = keccak(b"first leanSPHINCS send")
        self.tx(8, h2)
        self.assertEqual(self.send("validate(uint32)", ["uint32"], [0]).status, 0)
        self.claim(self.verifier, claim_key(self.pk, 0), h2)
        self.assertEqual(self.send("validate(uint32)", ["uint32"], [0]).status, 0)
        self.claim(LEANSPHINCS, lean, h2)
        self.assertEqual(self.send("validate(uint32)", ["uint32"], [0]).status, 1)
        # once only, whatever the key type
        self.assertEqual(self.initialize(self.pk, nonce=9, label=b"again").status, 0)
        self.assertEqual(self.lean_initialize(keccak(b"other"), nonce=9, label=b"again lean").status, 0)
        # and back to LMS with a new tree, with its proof of possession
        h3 = keccak(b"back to LMS")
        self.tx(9, h3)
        self.claim(self.verifier, claim_key(pk(5), 1023), h3)
        self.assertEqual(self.self_call(calldata("rotateLms(bytes)", ["bytes"], [pk(5)])).status, 1)
        self.assertEqual(self.get("scheme()", ["uint8"]), 1)

    def test_initialize_only_once(self):
        self.assertEqual(self.initialize(self.pk, nonce=7).status, 1)
        self.assertEqual(self.initialize(pk(2), nonce=8, label=b"again").status, 0)
        self.assertEqual(self.get("lmsPublicKey()", ["bytes"]), self.pk)
        self.assertEqual(self.get("epochNonceBase()", ["uint64"]), 8)

    def test_nothing_approves_or_changes_before_initialize(self):
        self.assertFalse(self.validates(8, 0))
        h = keccak(b"early rotation")
        self.tx(7, h)
        self.claim(self.verifier, claim_key(self.pk, 1023), h)
        self.claim(LEANSPHINCS, keccak(b"lean"), h)
        self.assertEqual(self.self_call(calldata("rotateLms(bytes)", ["bytes"], [self.pk])).status, 0)
        self.assertEqual(self.self_call(calldata("switchToLeanSphincs(bytes32)", ["bytes32"], [keccak(b"lean")])).status, 0)
        self.assertEqual(self.self_call(calldata("changeDelegate(address)", ["address"], [self.verifier])).status, 0)
        self.assertEqual(self.get("scheme()", ["uint8"]), 0)

    def test_rotation_after_initialize(self):
        self.assertEqual(self.initialize(self.pk, nonce=7).status, 1)
        new = pk(3)
        h = keccak(b"rotation")
        self.tx(10, h)
        self.claim(self.verifier, claim_key(new, 1023), h)
        self.assertEqual(self.self_call(calldata("rotateLms(bytes)", ["bytes"], [new])).status, 1)
        self.assertEqual(self.get("epoch()", ["uint64"]), 1)
        self.assertEqual(self.get("epochNonceBase()", ["uint64"]), 11)
        self.assertTrue(self.validates(11, 2, new))
        self.assertFalse(self.validates(11, 2, self.pk))
        h = keccak(b"back to the first tree")
        self.tx(11, h)
        self.claim(self.verifier, claim_key(self.pk, 1023), h)
        self.assertEqual(self.self_call(calldata("rotateLms(bytes)", ["bytes"], [self.pk])).status, 0)

    # -------------------------------------------------------------- changeDelegate

    def test_change_delegate(self):
        change = calldata("changeDelegate(address)", ["address"], [self.verifier])
        self.assertEqual(self.initialize(self.pk).status, 1)
        self.assertEqual(self.chain.transact(self.acct, change).status, 0)  # an outsider
        for bad in (to_checksum_address("0x" + "00" * 20), to_checksum_address("0x" + "ab" * 20)):  # zero, no code
            self.assertEqual(self.self_call(calldata("changeDelegate(address)", ["address"], [bad])).status, 0)
        self.assertEqual(int(self.get("recordedDelegate()", ["address"]), 16), 0)
        r = self.self_call(change)
        self.assertEqual(r.status, 1)
        self.assertEqual(to_checksum_address(self.get("recordedDelegate()", ["address"])), self.verifier)
        self.assertEqual(len([lg for lg in r.logs if lg["topics"][0] == topic("DelegateChanging(address)")]), 1)

    def test_receives_tokens_like_an_eoa(self):
        """safeTransferFrom calls these hooks on an account with code; an EOA had no code and took every transfer."""
        sel = lambda sig: keccak(text=sig)[:4]  # noqa: E731
        for sig, types, args in (
                ("onERC721Received(address,address,uint256,bytes)", ["address", "address", "uint256", "bytes"],
                 [self.verifier, self.verifier, 1, b""]),
                ("onERC1155Received(address,address,uint256,uint256,bytes)",
                 ["address", "address", "uint256", "uint256", "bytes"], [self.verifier, self.verifier, 1, 2, b""]),
                ("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
                 ["address", "address", "uint256[]", "uint256[]", "bytes"], [self.verifier, self.verifier, [1], [2], b""])):
            self.assertEqual(self.get(sig, ["bytes4"], types, args), sel(sig))
        supports = lambda i: self.get("supportsInterface(bytes4)", ["bool"], ["bytes4"], [bytes.fromhex(i)])  # noqa: E731
        self.assertTrue(supports("01ffc9a7") and supports("150b7a02") and supports("4e2312e0"))
        self.assertFalse(supports("ffffffff") or supports("1626ba7e"))  # no ERC-1271: it cannot check a claim outside a tx

    def test_takes_eth_like_an_eoa_and_refuses_a_nonce_overflow(self):
        self.assertEqual(self.chain.transact(self.acct, b"", value=5).status, 1)
        self.assertEqual(self.chain.transact(self.acct, b"\x12\x34\x56\x78 any data", value=7).status, 1)
        self.assertEqual(self.chain.balance(self.acct), 12)
        self.assertEqual(self.initialize(self.pk, nonce=2**64 - 1).status, 0)  # the next nonce would wrap
        self.assertEqual(self.initialize(self.pk, nonce=2**64 - 2).status, 1)
        self.assertEqual(self.get("epochNonceBase()", ["uint64"]), 2**64 - 1)

    def test_delegation_checks(self):
        me, other = self.acct, to_checksum_address("0x" + "cd" * 20)
        disabled = lambda code, d: self.get("isDisabledDelegation(bytes,address)", ["bool"], ["bytes", "address"], [code, d])  # noqa: E731
        any_indicator = lambda code: self.get("isDelegationIndicator(bytes)", ["bool"], ["bytes"], [code])  # noqa: E731
        self.assertTrue(disabled(indicator("ef0101", me), me))
        self.assertFalse(disabled(indicator("ef0101", me), other))
        self.assertFalse(disabled(indicator("ef0100", me), me))
        self.assertFalse(disabled(indicator("ef0102", me), me))
        self.assertFalse(disabled(indicator("ef0101", me)[:22], me))
        self.assertFalse(disabled(b"", me))
        self.assertTrue(any_indicator(indicator("ef0100", other)) and any_indicator(indicator("ef0101", other)))
        self.assertFalse(any_indicator(indicator("ef0101", other) + b"\x00"))
        self.assertFalse(any_indicator(bytes.fromhex("6080604052") + bytes(18)))


class DelegateWalletNetworkTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        c = compile_contracts(*DELEGATE_FILES, "hegota/test/QRACDelegateWalletHarness.sol",
                              "hegota/test/QRACFrameOpsMock.sol")
        cls.wallet_bin = c["QRACDelegateWallet"]["bin"]
        cls.wallet_size = c["QRACDelegateWallet"]["runtime_size"]
        cls.harness_bin = c["QRACDelegateWalletNetworkHarness"]["bin"]
        cls.mock_bin = c["QRACFrameOpsMock"]["bin"]
        cls.verifier_bin = compile_contracts("hegota/QRACLMSClaimVerifier.sol")["QRACLMSClaimVerifier"]["bin"]
        cls.pk = pk(1)

    def setUp(self):
        self.chain = Chain()
        self.verifier = self.chain.deploy(self.verifier_bin)
        self.mock = self.chain.deploy(self.mock_bin)

    def mock_tx(self, nonce, h):
        self.chain.transact(self.mock, calldata("setTx(uint256,bytes32)", ["uint256", "bytes32"], [nonce, h]))

    def mock_claim(self, key, h):
        self.chain.transact(self.mock, calldata("setClaim(address,bytes32,bytes32,bool)",
                                                ["address", "bytes32", "bytes32", "bool"], [self.verifier, key, h, True]))

    def test_the_implementation_is_locked(self):
        wallet = self.chain.deploy(self.wallet_bin, ["address", "address"], [self.verifier, self.mock])
        get = lambda sig, out: decode_output(out, self.chain.call(wallet, calldata(sig, [], [])))[0]  # noqa: E731
        self.assertEqual(get("scheme()", ["uint8"]), 255)
        self.assertEqual(to_checksum_address(get("implementation()", ["address"])), to_checksum_address(wallet))
        h = keccak(b"tx")
        self.mock_tx(1, h)
        self.mock_claim(claim_key(self.pk, 1023), h)
        self.assertEqual(self.chain.transact(wallet, calldata("initialize(bytes)", ["bytes"], [self.pk])).status, 0)
        self.assertEqual(self.chain.transact(wallet, calldata("validate(uint32)", ["uint32"], [0])).status, 0)
        # what reaches the implementation would be lost: it refuses ETH, calldata and NFT hooks
        self.assertEqual(self.chain.transact(wallet, b"", value=1).status, 0)
        self.assertEqual(self.chain.transact(wallet, b"\x01\x02\x03\x04", value=1).status, 0)
        hook = calldata("onERC721Received(address,address,uint256,bytes)", ["address", "address", "uint256", "bytes"],
                        [self.mock, self.mock, 1, b""])
        self.assertEqual(self.chain.transact(wallet, hook).status, 0)
        for bad in ([to_checksum_address("0x" + "ab" * 20), self.mock], [self.verifier, to_checksum_address("0x" + "ab" * 20)]):
            with self.assertRaises(Exception):
                self.chain.deploy(self.wallet_bin, ["address", "address"], bad)
        print(f"\n  [hegota] network build: QRACDelegateWallet {self.wallet_size:,} bytes")

    def test_migration_validation_and_delegate_change_through_the_helper(self):
        acct = self.chain.deploy(self.harness_bin, ["address", "address"], [self.verifier, self.mock])
        self.chain.transact(acct, calldata("setCode(bytes)", ["bytes"], [indicator("ef0101", acct)]))
        self_call = lambda data: self.chain.transact(acct, calldata("selfCall(bytes)", ["bytes"], [data]))  # noqa: E731
        h = keccak(b"migration")
        self.mock_tx(3, h)
        self.mock_claim(claim_key(self.pk, 1023), h)
        r = self_call(calldata("initialize(bytes)", ["bytes"], [self.pk]))
        self.assertEqual(r.status, 1)
        print(f"\n  [hegota] initialize() on the local EVM: {r.gas_used:,} gas for the whole call (Cancun pricing)")
        # storage at the ERC-7201 location: scheme 1, epoch 0 and epochNonceBase 4 packed in its first slot
        location = int.from_bytes(keccak((int.from_bytes(keccak(text="qrac.proofaccount.v1"), "big") - 1)
                                         .to_bytes(32, "big")), "big") & ~0xFF
        with open(os.path.join(CONTRACTS, "hegota", "QRACProofAccountCore.sol"), encoding="utf-8") as f:
            self.assertIn(f"0x{location:064x}", f.read())
        stored = self.chain.t.get_storage_at(acct, hex(location))
        self.assertEqual(int(stored, 16) if isinstance(stored, str) else int.from_bytes(stored, "big"), 1 | (4 << 72))
        # the next nonce validates through HASCLAIM and APPROVE, as the account
        h2 = keccak(b"first PQ transaction")
        self.mock_tx(4, h2)
        self.mock_claim(claim_key(self.pk, 2), h2)
        r = self.chain.transact(acct, calldata("validate(uint32)", ["uint32"], [2]))
        self.assertEqual(r.status, 1)
        approved = [lg for lg in r.logs if lg["topics"][0] == topic("Approved(uint256)")]
        self.assertEqual([lg["address"].lower() for lg in approved], [acct.lower()])
        # a delegate change reaches SETSELFDELEGATE as the account, with the new delegate
        r = self_call(calldata("changeDelegate(address)", ["address"], [self.verifier]))
        self.assertEqual(r.status, 1)
        moved = [lg for lg in r.logs if lg["topics"][0] == topic("SelfDelegated(address)")]
        self.assertEqual(len(moved), 1)
        self.assertEqual(moved[0]["address"].lower(), acct.lower())
        self.assertEqual(int(moved[0]["data"], 16), int(self.verifier, 16))


if __name__ == "__main__":
    unittest.main()
