"""
packages/sdk (@qrac/sdk) stays in step with the site until the site imports it: the shared modules are byte-identical
copies of apps/web/js, the bundled BIP-39 wordlist is the official one, the network registry matches
apps/web/deployments.json, and the package's entry points exist. The SDK's own behaviour is tested in a browser
(packages/sdk/test/, served by tools/sdk_test_server.py) against the same vectors as the site's self-test.
"""

import hashlib
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SDK = os.path.join(ROOT, "packages", "sdk")
WEB = os.path.join(ROOT, "apps", "web")
SHARED = ("sha256.js", "lms.js", "lms-worker.js", "derive.js", "encoding.js", "frametx-sig.js", "frametx-proof.js")


def read(*parts, mode="r"):
    with open(os.path.join(*parts), mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        return f.read()


class SdkTest(unittest.TestCase):

    def test_shared_modules_are_copies_of_the_site(self):
        for name in SHARED:
            self.assertEqual(read(SDK, "src", name, mode="rb").replace(b"\r\n", b"\n"),
                             read(WEB, "js", name, mode="rb").replace(b"\r\n", b"\n"), name)

    def test_wordlist_is_the_official_one(self):
        text = read(WEB, "assets", "bip39-english.txt", mode="rb")
        self.assertEqual(hashlib.sha256(text).hexdigest(),
                         "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")
        module = read(SDK, "src", "bip39-english.js")
        body = module[module.index("Object.freeze((") + len("Object.freeze(("):module.index(").split(' ')")]
        words = "".join(re.findall(r"'([^']*)'", body)).split(" ")
        self.assertEqual(words, text.decode().split())

    def test_networks_match_the_deployments(self):
        deployed = json.loads(read(WEB, "deployments.json"))
        module = read(SDK, "src", "networks.js")
        found = dict(re.findall(r"(\w+): '(0x[0-9a-fA-F]{40})'", module))  # last value per name: check per network
        blocks = {int(m.group(1)): m.group(2) for m in re.finditer(r"(\d+): Object\.freeze\(\{(.*?)\}\)", module, re.S)}
        self.assertEqual(sorted(blocks), [11155111, 701563864, 705632405])
        pairs = {11155111: {"verifier": "verifier", "factory": "factory", "implementation": "implementation"},
                 701563864: {"verifier": "verifier", "factory": "frameFactory", "implementation": "frameImplementation"},
                 705632405: {"verifier": "verifier", "frameOps": "frameOps", "wallet": "wallet"}}
        for chain, names in pairs.items():
            values = dict(re.findall(r"(\w+): '(0x[0-9a-fA-F]{40})'", blocks[chain]))
            for sdk_name, deployed_name in names.items():
                self.assertEqual(values[sdk_name], deployed[str(chain)][deployed_name], f"{chain} {sdk_name}")
        self.assertTrue(found)

    def test_relay_abis_are_the_compiled_ones(self):
        module = read(SDK, "src", "relay-abi.js")
        for name, const in (("QRACAccount", "ACCOUNT_ABI"), ("QRACFactory", "FACTORY_ABI")):
            line = next(ln for ln in module.splitlines() if ln.startswith(f"export const {const} = "))
            sdk_abi = json.loads(line[len(f"export const {const} = "):].rstrip(";"))
            self.assertEqual(sdk_abi, json.loads(read(WEB, "artifacts", f"{name}.json"))["abi"], name)

    def test_daisugi_rules_match_the_page(self):
        """The SDK's Daisugi flow keeps the page's limits: same keys ahead, deadlines, fees and gas, same lock texts' rules."""
        page = read(WEB, "js", "daisugi-app.js")
        sdk = read(SDK, "src", "daisugi.js")
        names = ("PRIORITY_FEE", "INTRINSIC_MARGIN", "EXPIRY_SECONDS", "SENDER_GAS", "ACTIVATION_GAS", "STALE_RESERVED_MS",
                 "MAX_AHEAD", "RESTORE_GAP")
        for name in names:
            on_page = re.search(rf"^const {name} = ([^;]+);", page, re.M)
            in_sdk = re.search(rf"^export const {name} = ([^;]+);", sdk, re.M)
            self.assertTrue(on_page and in_sdk, name)
            self.assertEqual(in_sdk.group(1).strip(), on_page.group(1).strip(), name)
        self.assertIn("const BLOCKING = ['signed', 'submitted', 'rejected'];", page)
        self.assertIn("const BLOCKING = ['signed', 'submitted', 'rejected'];", sdk)
        self.assertIn("F.anchorTx(CHAIN, a.address, leaf, SIG_LEN)", page)
        self.assertIn("F.anchorTx(CHAIN, a.address, leaf, SIG_LEN)", sdk)  # restoring signs the frozen ANCHOR_V1 bytes

    def test_test_server_serves_only_allowed_paths(self):
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        from sdk_test_server import allowed
        for ok in ("/packages/sdk/test/", "/packages/sdk/src/daisugi.js?x=1", "/apps/web/test/fixtures.json",
                   "/apps/web/vendor/ethers-6.13.4.min.js", "/apps/web/assets/bip39-english.txt"):
            self.assertTrue(allowed(ok), ok)
        for bad in ("/", "/README.md", "/.devnet/daisugi/state.json", "/packages/sdk/../../README.md",
                    "/packages/sdk/%2e%2e/%2e%2e/README.md", "/packages/sdk/%2E%2E/%2E%2E/.devnet/daisugi/state.json",
                    "/apps/web/assets/bip39-english.txt%2f%2e%2e%2f%2e%2e%2findex.html",
                    "/apps/web/assets/bip39-english.txt/../../index.html", "/apps/web/assets/bip39-english.txtx",
                    "/packages/sdk/..%5c..%5cREADME.md", "/packages/sdk\\..\\..\\README.md", "/packages/sdkx/a.js",
                    "/_local/context/STATUS.md", "/packages/sdk/./../../CLAUDE.md"):
            self.assertFalse(allowed(bad), bad)

    def test_hegota_migration_vectors_are_current(self):
        """The SDK's migration vector and its opcode-helper hash come from the Python reference and the compiler."""
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        import gen_sdk_vectors
        stored = json.loads(read(SDK, "test", "hegota-migration-vectors.json"))
        self.assertEqual(stored, json.loads(json.dumps(gen_sdk_vectors.build())))
        module = read(SDK, "src", "hegota.js")
        self.assertIn(f"export const FRAME_OPS_RUNTIME_KECCAK = '{stored['frameOpsRuntimeKeccak']}';", module)
        self.assertIn(f"export const CLAIM_VERIFIER_RUNTIME_KECCAK = '{stored['claimVerifierRuntimeKeccak']}';", module)
        for name, value in (("SECP256K1_PROOF_GAS", "6_100n"), ("DEFAULT_VERIFY_GAS", "10_000n"), ("SET_DELEGATE_GAS", "15_000n"),
                            ("INITIALIZE_GAS", "200_000n"), ("POSSESSION_KEY", "1023")):
            self.assertIn(f"export const {name} = {value};", module, name)

    def test_proof_account_creation_code_is_current(self):
        """deployLeanAccount sends the compiled QRACProofAccount: the generated module must match the compiler."""
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        import gen_sdk_vectors
        self.assertEqual(read(SDK, "src", "hegota-bytecode.js").replace("\r\n", "\n"), gen_sdk_vectors.bytecode_module())

    def test_site_serves_the_sdk(self):
        """apps/web/sdk is the SDK as it is (eth.js aside, which loads the site's pinned ethers build)."""
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        import sync_site_sdk
        self.assertEqual(sync_site_sdk.differences(), [])
        self.assertIn("export * from '../vendor/ethers-", read(WEB, "sdk", "eth.js"))

    def test_local_hegota_relay_passes_only_the_pages_methods(self):
        """tools/hegota_site.py relays to a node whose dev account is unlocked: only reads and raw sends get through."""
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        from hegota_site import relayable

        def req(*methods):
            calls = [{"jsonrpc": "2.0", "id": n, "method": m, "params": []} for n, m in enumerate(methods)]
            return json.dumps(calls[0] if len(calls) == 1 else calls).encode()

        for ok in (req("eth_chainId"), req("eth_sendRawTransaction"), req("eth_call", "eth_getCode")):
            self.assertTrue(relayable(ok))
        for bad in (req("eth_sendTransaction"), req("eth_accounts"), req("debug_traceTransaction"), req("personal_unlockAccount"),
                    req("eth_chainId", "eth_sign"), b"[]", b"not json", b'{"method": 1}', b'"eth_chainId"'):
            self.assertFalse(relayable(bad), bad)

    def test_local_devnet1_genesis(self):
        """tools/hegota1_node.py's chain: Bogota from genesis, the EIP-8483 predeploys and the devnet-0 system contracts,
        and no funds: the node adds only its own throwaway key."""
        g = json.loads(read(ROOT, "tools", "data", "hegota1-local-genesis.json"))
        self.assertEqual((g["config"]["chainId"], g["config"]["bogotaTime"]), (1338, 0))
        alloc = {k.lower(): v for k, v in g["alloc"].items()}
        for a in ("0x8874c93c00294137fc7f76089058d1cdf40a8483", "0xb02e5e352e1abbd14ebb6968110cac90270b8483",
                  "0x0435cdb9d078c10dd7bf49838f916c1a260c8483", "0x81413f0cf12e9b6a49b1d0439e081c577d57ffff"):
            self.assertGreater(len(alloc[a]["code"]), 2, a)
        self.assertTrue(all(v.get("code") and int(v.get("balance", "0x0"), 16) == 0 for v in alloc.values()))

    def test_package_entry_points_exist_and_version(self):
        pkg = json.loads(read(SDK, "package.json"))
        self.assertEqual(pkg["name"], "@qrac/sdk")
        for target in pkg["exports"].values():
            self.assertTrue(os.path.exists(os.path.join(SDK, target)), target)
        self.assertIn(f"export const VERSION = '{pkg['version']}';", read(SDK, "src", "index.js"))
        self.assertEqual(pkg["peerDependencies"], {"ethers": "^6.13.0"})

    def test_only_one_dependency_point(self):
        """Every module reaches ethers through src/eth.js, the one file a user may replace."""
        for name in os.listdir(os.path.join(SDK, "src")):
            text = read(SDK, "src", name)
            imports = re.findall(r"^(?:import|export)[^;]*? from '([^']+)'", text, re.M | re.S)
            outside = [i for i in imports if not i.startswith("./")]
            self.assertEqual(outside, ["ethers"] if name == "eth.js" else [], name)


if __name__ == "__main__":
    unittest.main()
