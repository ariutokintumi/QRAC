"""
Copy the SDK (packages/sdk/src) into the site (apps/web/sdk), so the site's pages run the same code. Every file is
copied as it is except eth.js: the SDK imports the bare specifier "ethers", which a browser resolves only with an
import map, an inline script the site's CSP does not allow. The site's eth.js loads the pinned ethers build it already
serves (apps/web/vendor) instead.

    .venv\\Scripts\\python tools/sync_site_sdk.py           copy (and remove files the SDK no longer has)
    .venv\\Scripts\\python tools/sync_site_sdk.py --check   only report differences (tools/tests/test_sdk.py runs this)

After a copy, the changed files under apps/web/sdk/ need uploading to qrac.me.
"""

import glob
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "packages", "sdk", "src")
DST = os.path.join(ROOT, "apps", "web", "sdk")


def eth_adapter() -> bytes:
    builds = sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "apps", "web", "vendor", "ethers-*.min.js")))
    if len(builds) != 1:
        raise SystemExit(f"expected one ethers build in apps/web/vendor, found {builds}")
    return ("// The site's copy of the SDK (tools/sync_site_sdk.py). Its only external dependency, ethers v6, is the pinned\n"
            "// build this site serves (see ../vendor/README.md).\n"
            f"export * from '../vendor/{builds[0]}';\n").encode()


def expected() -> dict[str, bytes]:
    out = {}
    for name in sorted(os.listdir(SRC)):
        if name.endswith(".js"):
            with open(os.path.join(SRC, name), "rb") as f:
                out[name] = f.read()
    out["eth.js"] = eth_adapter()
    return out


def differences() -> list[str]:
    want = expected()
    have = sorted(os.listdir(DST)) if os.path.isdir(DST) else []
    diff = [f"{name}: not in the SDK any more" for name in have if name not in want]
    for name, data in want.items():
        path = os.path.join(DST, name)
        if not os.path.exists(path):
            diff.append(f"{name}: missing")
        else:
            with open(path, "rb") as f:  # line endings aside (git may check files out with CRLF)
                if f.read().replace(b"\r\n", b"\n") != data.replace(b"\r\n", b"\n"):
                    diff.append(f"{name}: differs")
    return diff


def main():
    diff = differences()
    if "--check" in sys.argv[1:]:
        for d in diff:
            print(d)
        sys.exit(1 if diff else 0)
    os.makedirs(DST, exist_ok=True)
    want = expected()
    for name in os.listdir(DST):
        if name not in want:
            os.remove(os.path.join(DST, name))
    for name, data in want.items():
        with open(os.path.join(DST, name), "wb") as f:
            f.write(data)
    print("\n".join(diff) if diff else "already in sync")
    print(f"apps/web/sdk: {len(want)} files")


if __name__ == "__main__":
    main()
