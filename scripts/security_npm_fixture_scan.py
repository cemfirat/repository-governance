"""Bounded scanner invocation for the fixed CENTRAL npm registry fixture only.

The central CI job supplies the checksum-verified Trivy executable. No target
code, settings, credentials or arbitrary scanner arguments are accepted here.
The private fixture and executable ancestors must be exclusively controlled
by the caller. Trusted Trivy must complete without leaving detached writers.
The limits below are trial limits, NOT production limits or aggregate quotas.
In particular the file limit accommodates the advisory database; report
ingestion has the separate 32 MiB raw decoder limit. Parent decoding, total
cache/disk use, and all-process resource containment are not bounded here.
"""

import datetime
import os
from pathlib import Path
import resource
import stat
import time

from security_bounded_process import Limits, run_bounded
from security_npm_report_json import read_report

FIXTURE_LIMITS = Limits(wall_seconds=540, cpu_seconds=480,
                        address_space_bytes=12 * 1024**3, file_bytes=4 * 1024**3)


class FixtureScanError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise FixtureScanError(message)


def private_directory(path):
    require(isinstance(path, Path) and path.is_absolute()
            and path == path.resolve(strict=True), "Invalid fixture scanner directory")
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Fixture scanner directory is not private")


def run_fixture_scanner(binary, work, target, kind):
    """Use a fresh private scanner/cache directory; read only after success.

    Return a parsed report for BOTH existing independent evidence verifiers.
    Caller must independently check exact fixture inputs before and after.
    This is not a reusable target scanner or a production resource policy.
    """
    try:
        private_directory(work)
        private_directory(work.parent)
        private_directory(target)
        require(kind == "vuln" and work.name == "scanner" and target.name == "fixture"
                and target.parent == work.parent and not any(work.iterdir())
                and isinstance(binary, Path) and work.parent not in binary.parents,
                "Invalid fixed fixture scanner scope")
        output = work / "vuln-report.json"
        cache = work / "cache"
        config = work / "secret-config.yaml"
        # Same fixed config/flags as the pinned baseline, no caller config.
        config.write_text("skip-patterns: []\ndisable-allow-rules:\n  - markdown\n", encoding="utf-8")
        args = ["fs", "--config=", "--ignorefile=", "--secret-config", str(config),
                "--cache-dir", str(cache), "--disable-telemetry", "--skip-version-check",
                "--offline-scan", "--scanners", "vuln", "--format", "json", "--list-all-pkgs",
                "--include-dev-deps", "--no-progress", "--exit-code", "0",
                "--timeout", "8m", "--output", str(output), str(target)]
    except Exception:
        raise FixtureScanError("Bounded fixture scanner scope unavailable") from None
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    try:
        run_bounded(binary, args, work, FIXTURE_LIMITS)
    except Exception:
        # Never inspect any report/cache after execution failure.
        raise FixtureScanError("Bounded fixture scanner execution failed") from None
    elapsed = time.monotonic() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
    try:
        decode_started = time.monotonic()
        report = read_report(output)
        decode_elapsed = time.monotonic() - decode_started
        size = output.lstat().st_size
        output.unlink()
    except Exception:
        raise FixtureScanError("Bounded fixture scanner report rejected") from None
    try:
        metadata_path = cache / "db" / "metadata.json"
        require(metadata_path == metadata_path.resolve(strict=True), "Invalid fixture database path")
        metadata = read_report(metadata_path)
        updated = datetime.datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
        require(updated.utcoffset() is not None, "Missing fixture database timezone")
        age = datetime.datetime.now(datetime.timezone.utc) - updated
        require(datetime.timedelta(hours=-1) <= age <= datetime.timedelta(hours=72),
                "Fixture database timestamp outside accepted window")
    except Exception:
        raise FixtureScanError("Bounded fixture advisory database evidence rejected") from None
    # Resource samples only, no report contents. Child CPU delta assumes
    # exclusive child lifecycle. Linux RSS fields are process-lifetime high
    # water marks (children include earlier npm runs; parent includes setup).
    print("Advisory database updated:", updated.isoformat(), flush=True)
    print(f"Bounded fixture scan samples: report_bytes={size} scan_wall_s={elapsed:.3f} "
          f"child_cpu_s={child_cpu:.3f} report_read_decode_wall_s={decode_elapsed:.3f} "
          f"fixture_children_peak_rss_kib={after.ru_maxrss} "
          f"fixture_parent_peak_rss_kib={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}", flush=True)
    print("Bounded fixture scanner and strict raw JSON reader completed", flush=True)
    return report
