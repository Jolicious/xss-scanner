#!/usr/bin/env python3
"""js-extract regression: API literals must come back with their param names.

Locks in the case that matters for real targets: a minified ServiceNow bundle
calls ``n.get("/api/now/sp/consent/getConsentDetails",{params:{portal_id:...}})``
and the scanner has to turn that into ``...?portal_id=1`` without anyone seeding
the URL by hand.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HELPER = os.path.join(ROOT, "xss-queue.py")

CASES = [
    (
        'n.get("/api/now/sp/consent/getConsentDetails",'
        '{params:{portal_id:NOW.portal_id}})',
        "/api/now/sp/consent/getConsentDetails?portal_id=1",
    ),
    (
        'axios.post("/api/v1/orders",{params:{orderId:e.id,filter:f}})',
        "/api/v1/orders?filter=1&orderId=1",
    ),
    (
        'fetch("/api/v2/search?q=x",{method:"GET"})',
        "/api/v2/search?q=x",
    ),
]

failures = 0


def run_case(body, want):
    global failures
    tmp = tempfile.mkdtemp(prefix="jsext-")
    with open(os.path.join(tmp, "b.js"), "w", encoding="utf-8") as fh:
        fh.write("#SRC https://example.test/main.js\n")
        fh.write(body)
    proc = subprocess.run(
        [sys.executable, HELPER, "js-extract", tmp],
        capture_output=True, text=True,
    )
    found = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    target = "https://example.test" + want
    ok = target in found
    print(("PASS" if ok else "FAIL") + " js-extract " + want)
    if not ok:
        failures += 1
        print("  stdout: " + " | ".join(found)[:400])
        print("  stderr: " + proc.stderr.strip()[:300])


for body, want in CASES:
    run_case(body, want)

sys.exit(1 if failures else 0)
