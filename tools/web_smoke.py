#!/usr/bin/env python3
"""Smoke test of the browser calculator in a real headless Chrome: loads crates/sec-web/www over HTTP, runs a few commands through the
WebAssembly module and checks the page's output. Needs `crates/sec-web/build.sh` to have run and `google-chrome` (or CHROME=…).

Run:  python3 -I tools/web_smoke.py
"""
import functools
import html
import http.server
import os
import re
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
WWW = os.path.join(HERE, "..", "crates", "sec-web", "www")
CHROME = os.environ.get("CHROME", "google-chrome")


def page(base, query_and_hash):
    out = subprocess.run(
        [CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=10000", "--dump-dom", base + query_and_hash],
        capture_output=True, text=True, timeout=120,
    ).stdout
    ready = re.search(r'data-ready="(\w+)"', out)
    pre = re.search(r'<pre id="out"([^>]*)>(.*?)</pre>', out, re.S)
    code = re.search(r'data-code="(\d+)"', pre.group(1)) if pre else None
    return {
        "ready": ready.group(1) if ready else None,
        "out": html.unescape(re.sub(r"<[^>]+>", "", pre.group(2))) if pre else "",
        "code": int(code.group(1)) if code else None,
        "tabs": len(re.findall(r'role="tab"', out)),
    }


def main():
    if not os.path.exists(os.path.join(WWW, "pkg", "sec_web.js")):
        sys.exit("build the module first: crates/sec-web/build.sh")
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a, **k):
            pass

    handler = functools.partial(Quiet, directory=WWW)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/"
    failures = []

    def check(name, cond, detail=""):
        print(("ok   " if cond else "FAIL ") + name)
        if not cond:
            failures.append(f"{name}: {detail[:600]}")

    r = page(base, "?run#/selftest")
    check("module loads and the page is ready", r["ready"] == "true", str(r))
    check("14 or more command tabs", r["tabs"] >= 14, str(r["tabs"]))
    m = re.search(r"total\s+(\d+) pass, (\d+) fail, (\d+) skipped", r["out"])
    check("self-test runs in the browser: no failures", bool(m) and m.group(2) == "0" and int(m.group(1)) >= 700, r["out"][-400:])
    check("self-test exit code 0", r["code"] == 0, str(r["code"]))

    r = page(base, "?example&run#/suci/conceal")
    check("SUCI C.4.3.1 example reproduces the specification's MAC tag", "cddd9e730ef3fa87" in r["out"], r["out"])

    r = page(base, "?example&run#/suci/keygen")
    keys = re.findall(r"(?:private|public)_key\s+([0-9a-f]+)", r["out"])
    check("random numbers work (crypto.getRandomValues): a fresh key pair", len(keys) == 2 and len(keys[0]) == 64, r["out"])

    r = page(base, "?example&run#/nas/decrypt")
    check("NAS MAC verified and message deciphered", "MAC verified" in r["out"] and "7e005eb695369d4b" in r["out"], r["out"])

    r = page(base, "?run#/suci/decode")
    check("an invalid input shows the error and exit code 1", r["code"] == 1 and "exactly one of" in r["out"], str(r))

    r = page(base, "?example&run#/mobility/n2")
    check("handover keys: RAN and UE agree", "UE KgNB = RAN KNG-RAN*" in r["out"] and "yes" in r["out"], r["out"])

    srv.shutdown()
    if failures:
        print("\n".join(failures))
        sys.exit(1)
    print("all browser checks passed")


main()
