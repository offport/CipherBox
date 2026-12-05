#!/usr/bin/env python3
"""Build cipherbox.html from the files in src/.  Developers only: users just open cipherbox.html.

    python build.py
"""
import base64
import hashlib
import pathlib
import re

VERSION = "0.1.0"
ROOT = pathlib.Path(__file__).parent
SRC = ROOT / "src"


def read(name):
    return (SRC / name).read_text(encoding="utf-8").strip("\n")


def main():
    html = read("index.template.html")
    parts = {
        "STYLE": read("style.css"),
        "FIGURE": (ROOT / "docs" / "overview.svg").read_text(encoding="utf-8").replace(' xmlns="http://www.w3.org/2000/svg"', "").strip(),
        "ARGON2": read("vendor/argon2.umd.min.js"),
        "CORE": read("core.js"),
        "WORDS": read("wordlist.txt").strip(),
        "APP": read("app.js"),
        "VERSION": VERSION,
    }
    for key, text in parts.items():
        if "</script" in text.lower():
            raise SystemExit(f"{key} contains a closing script tag")
    csp_slot = "{{CSP}}"
    for key, text in parts.items():
        html = html.replace("{{" + key + "}}", text)

    # Allow exactly the scripts in this file, by hash, and nothing from the network.
    hashes = []
    for body in re.findall(r"<script>(.*?)</script>", html, flags=re.S):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        hashes.append(f"'sha256-{digest}'")
    csp = ("default-src 'none'; script-src " + " ".join(hashes) + " 'wasm-unsafe-eval'; "
           "style-src 'unsafe-inline'; img-src data:; connect-src 'none'; "
           "form-action 'none'; base-uri 'none'")
    html = html.replace(csp_slot, csp)

    out = ROOT / "cipherbox.html"
    data = html.encode("utf-8")
    out.write_bytes(data)                      # bytes, so line endings are identical on every system
    sha = hashlib.sha256(data).hexdigest()
    (ROOT / "cipherbox.html.sha256").write_text(f"{sha}  cipherbox.html\n", encoding="utf-8", newline="\n")
    print(f"cipherbox.html  {len(data):,} bytes  sha256 {sha}")


if __name__ == "__main__":
    main()
