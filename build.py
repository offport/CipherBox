#!/usr/bin/env python3
"""Build cipherbox.html from the files in src/.  Developers only: users just open cipherbox.html.

    python build.py            # write cipherbox.html and cipherbox.html.sha256
    python build.py --check    # fail if either one is stale
"""
import base64
import hashlib
import pathlib
import re
import sys

VERSION = "0.1.0"
ROOT = pathlib.Path(__file__).parent
SRC = ROOT / "src"


def read(name):
    return (SRC / name).read_text(encoding="utf-8").strip("\n")


def licences():
    own = (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
    vendor = read("vendor/hash-wasm-LICENSE.txt")
    end = "IN THE\nSOFTWARE."                      # the licence itself, without the thank-you list
    vendor = vendor[:vendor.index(end) + len(end)]
    text = ("CipherBox\n\n" + own + "\n\nIncludes hash-wasm (Argon2id), https://github.com/Daninet/hash-wasm\n\n" + vendor +
            "\n\nIncludes the EFF large word list by the Electronic Frontier Foundation, https://www.eff.org/dice,\n"
            "licensed CC BY 3.0 US, https://creativecommons.org/licenses/by/3.0/us/ (words joined into one line).")
    if "-->" in text:
        raise SystemExit("a licence text would end the HTML comment")
    return text


def build():
    html = read("index.template.html")
    parts = {
        "STYLE": read("style.css"),
        "FIGURE": (ROOT / "docs" / "overview.svg").read_text(encoding="utf-8").replace(' xmlns="http://www.w3.org/2000/svg"', "").strip(),
        "ARGON2": read("vendor/argon2.umd.min.js"),
        "CORE": read("core.js"),
        "WORDS": read("wordlist.txt").strip(),
        "APP": read("app.js"),
        "VERSION": VERSION,
        "LICENCES": licences(),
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

    return html.encode("utf-8")


def main():
    data = build()
    sha = hashlib.sha256(data).hexdigest()
    out, sums = ROOT / "cipherbox.html", ROOT / "cipherbox.html.sha256"
    line = f"{sha}  cipherbox.html\n".encode("utf-8")
    if "--check" in sys.argv:
        stale = [p.name for p, want in ((out, data), (sums, line)) if not p.exists() or p.read_bytes() != want]
        if stale:
            raise SystemExit("stale: " + ", ".join(stale) + " (run python build.py)")
        print("up to date")
        return
    out.write_bytes(data)                      # bytes, so line endings are identical on every system
    sums.write_bytes(line)
    print(f"cipherbox.html  {len(data):,} bytes  sha256 {sha}")


if __name__ == "__main__":
    main()
