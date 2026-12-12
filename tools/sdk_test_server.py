"""
Local static server for the SDK's browser tests (packages/sdk/test/index.html). It serves only the SDK, the site's
test vectors and the vendored ethers build, nothing else of the repository (no .devnet, no private folders).

    .venv\\Scripts\\python tools/sdk_test_server.py [port]             then open http://127.0.0.1:8094/packages/sdk/test/
    .venv\\Scripts\\python tools/sdk_test_server.py [port] --daisugi   also runs the Daisugi checks

With --daisugi it also relays POST /rpc/daisugi to the Daisugi devnet and answers POST /api/daisugi/fund with the local
sponsor of tools/daisugi_sponsor.py (the throwaway devnet key in .devnet/daisugi/state.json; 0.02 devnet ETH per new
test account, 16-bit proof of work, its own registry). Test network only; listens on 127.0.0.1 only.
"""

import argparse
import functools
import http.server
import os
import posixpath
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ALLOWED = ("/packages/sdk/", "/apps/web/test/", "/apps/web/vendor/", "/apps/web/assets/bip39-english.txt")
TEST_POW_BITS = 16


def allowed(raw_path: str) -> bool:
    """Is this request path inside ALLOWED, as the file it would serve? The served files have plain names, so any
    percent-encoding, backslash or '..' is refused: SimpleHTTPRequestHandler decodes and normalizes the path after this
    check, and '%2e%2e' would otherwise climb out of ALLOWED to any file under the repository root."""
    path = raw_path.split("?", 1)[0].split("#", 1)[0]
    if "%" in path or "\\" in path or ".." in path:
        return False
    norm = posixpath.normpath(path)
    if path.endswith("/") and norm != "/":
        norm += "/"
    return any(norm == a or (a.endswith("/") and norm.startswith(a)) for a in ALLOWED)


def only_allowed(base):
    class Handler(base):
        extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

        def send_head(self):
            if not allowed(self.path):
                self.send_error(404, "not served")
                return None
            return super().send_head()

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

    return Handler


def daisugi_handler(port: int):
    sys.path.insert(0, HERE)
    import daisugi_sponsor as ds  # noqa: PLC0415 - only with --daisugi (needs eth_account and the devnet key)

    a = argparse.Namespace(
        rpc=ds.UPSTREAM, amount="0.02", per_ip=200, per_day=200, pow_bits=TEST_POW_BITS,
        deployments=os.path.join(ROOT, "apps", "web", "deployments.json"),
        key_file=os.path.join(ROOT, ".devnet", "daisugi", "state.json"),
        state=os.path.join(ROOT, ".devnet", "daisugi", "sponsor-sdk-test.json"),
    )
    origins = {f"http://{h}:{port}" for h in ("127.0.0.1", "localhost")}
    # static_dir=ROOT turns the relay on; only_allowed() keeps every GET inside ALLOWED
    return ds.make_handler(ds.Sponsor(a), ROOT, trust_proxy=False, upstream=a.rpc, origins=origins)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port", nargs="?", type=int, default=8094)
    p.add_argument("--daisugi", action="store_true", help="relay and sponsor for the Daisugi checks")
    args = p.parse_args()
    if args.daisugi:
        handler = only_allowed(daisugi_handler(args.port))  # serves ROOT itself
    else:
        handler = functools.partial(only_allowed(http.server.SimpleHTTPRequestHandler), directory=ROOT)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    server.daemon_threads = True
    print(f"SDK tests: http://127.0.0.1:{args.port}/packages/sdk/test/" + (" (with the Daisugi relay and sponsor)" if args.daisugi else ""), flush=True)
    server.serve_forever()
