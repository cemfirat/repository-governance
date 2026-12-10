"""Reproducible, central-only synthetic raw JSON decoder resource measurements.

Run on Linux: python3 -I scripts/security_npm_report_resource_probe.py
No scanner invocation, target data, network, or production thresholds. Each
case runs in a fresh bounded-duration child; peak RSS includes interpreter and
fixture allocation. Samples do not prove a global worst-case memory/CPU bound.
"""

import json
from pathlib import Path
import resource
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import security_npm_report_json as decoder

CASES = (
    "ascii-byte-cap", "unicode-byte-cap", "byte-overflow", "structural-cap",
    "structural-overflow", "numeric-dense", "depth-cap", "depth-overflow",
)
REJECTIONS = {
    "byte-overflow": "Scanner JSON byte size outside policy",
    "structural-overflow": "Scanner JSON structural budget exceeded",
    "depth-overflow": "Scanner JSON depth exceeds policy",
}


def sample(case):
    if case in ("ascii-byte-cap", "unicode-byte-cap", "byte-overflow"):
        prefix, suffix = b'{"payload":"', b'"}'
        # A late non-BMP character stresses the decoder's Unicode allocation.
        tail = "\U0001f600".encode("utf-8") if case == "unicode-byte-cap" else b""
        size = decoder.MAX_BYTES + int(case == "byte-overflow")
        return prefix + b"a" * (size - len(prefix) - len(suffix) - len(tail)) + tail + suffix
    if case in ("structural-cap", "structural-overflow"):
        # {"items":[{"x":0},...]} has exactly 5*n+5 preflight tokens.
        n = (decoder.MAX_STRUCTURAL - 5) // 5 + int(case == "structural-overflow")
        return b'{"items":[' + b'{"x":0},' * (n - 1) + b'{"x":0}]}'
    if case == "numeric-dense":
        prefix, suffix = b'{"items":[', b']}'
        number = b"9" * decoder.MAX_NUMBER_CHARS
        n = (decoder.MAX_BYTES - len(prefix) - len(suffix) + 1) // (len(number) + 1)
        return prefix + (number + b",") * (n - 1) + number + suffix
    if case in ("depth-cap", "depth-overflow"):
        n = decoder.MAX_DEPTH - 1 + int(case == "depth-overflow")
        return b'{"items":' + b"[" * n + b"null" + b"]" * n + b"}"
    raise ValueError("Unknown fixed resource probe case")


def child(case):
    raw = sample(case)
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    start_cpu, start_wall = time.process_time(), time.monotonic()
    error = None
    try:
        report = decoder.decode_report(raw)
    except decoder.ReportJSONError as exc:
        error = str(exc)
    cpu = time.process_time() - start_cpu
    wall = time.monotonic() - start_wall
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if error != REJECTIONS.get(case):
        raise RuntimeError("Unexpected fixed resource probe result")
    if error is None and not isinstance(report, dict):
        raise RuntimeError("Unexpected fixed resource probe object")
    print(json.dumps({"case": case, "bytes": len(raw), "outcome": "rejected" if error else "accepted",
                      "cpu_seconds": round(cpu, 4), "wall_seconds": round(wall, 4),
                      "peak_rss_kib": peak, "pre_decode_peak_rss_kib": before}, sort_keys=True))


def main():
    if sys.platform != "linux":
        raise SystemExit("Resource probe requires Linux for KiB RSS units")
    if len(sys.argv) == 3 and sys.argv[1] == "--case" and sys.argv[2] in CASES:
        child(sys.argv[2])
    elif len(sys.argv) == 1:
        for case in CASES:
            proc = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--case", case],
                                  capture_output=True, text=True, timeout=30, check=True)
            result = json.loads(proc.stdout)
            if result.get("case") != case:
                raise RuntimeError("Unexpected resource probe case")
            print(json.dumps(result, sort_keys=True), flush=True)
    else:
        raise SystemExit("Invalid fixed resource probe arguments")


if __name__ == "__main__":
    main()
