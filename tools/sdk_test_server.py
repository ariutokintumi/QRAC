"""
Local static server for the SDK's browser tests (packages/sdk/test/index.html). It serves only the SDK, the site's
test vectors and the vendored ethers build, nothing else of the repository (no .devnet, no private folders).

    .venv\\Scripts\\python tools/sdk_test_server.py [port]        then open http://127.0.0.1:8094/packages/sdk/test/
"""

import functools
import http.server
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED = ("/packages/sdk/", "/apps/web/test/", "/apps/web/vendor/", "/apps/web/assets/bip39-english.txt")


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

    def send_head(self):
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if ".." in path or not any(path == a or path.startswith(a) for a in ALLOWED):
            self.send_error(404, "not served")
            return None
        return super().send_head()

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8094
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(Handler, directory=ROOT))
    print(f"SDK tests: http://127.0.0.1:{port}/packages/sdk/test/", flush=True)
    server.serve_forever()
