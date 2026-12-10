"""Bounded raw JSON decoder for trusted npm scanner report ingestion.

Only for reports from a trusted scanner in a caller-owned private directory.
This does not authenticate the scanner, bind a report to staged source, or
limit scanner execution/disk usage. Production wiring is deliberately separate.
"""

import json
import math
import os
import re
import stat

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
MAX_STRUCTURAL = 1_000_000
MAX_NUMBER_CHARS = 128
SURROGATE = re.compile(r"[\ud800-\udfff]")


class ReportJSONError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ReportJSONError(message)


def preflight(raw):
    """Bound nesting and structural expansion before allocating JSON objects.

    This is not a JSON grammar parser. Strings and escaped quotes/backslashes
    are tracked so structural bytes inside strings do not affect the limits.
    The standard decoder subsequently checks syntax and duplicate object keys.
    """
    depth = structural = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
            continue
        if byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            require(depth <= MAX_DEPTH, "Scanner JSON depth exceeds policy")
        elif byte in (93, 125):
            depth -= 1
            require(depth >= 0, "Malformed scanner JSON")
        elif byte not in (44, 58):
            continue
        structural += 1
        require(structural <= MAX_STRUCTURAL, "Scanner JSON structural budget exceeded")
    require(depth == 0 and not quoted, "Malformed scanner JSON")


def object_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate scanner JSON member")
        result[key] = value
    return result


def parse_constant(_):
    raise ReportJSONError("Nonstandard scanner JSON numeric constant")


def parse_int(token):
    require(len(token) <= MAX_NUMBER_CHARS, "Scanner JSON number exceeds policy")
    return int(token)


def parse_float(token):
    require(len(token) <= MAX_NUMBER_CHARS, "Scanner JSON number exceeds policy")
    result = float(token)
    require(math.isfinite(result), "Nonfinite scanner JSON number")
    return result


def check_unicode(value):
    # Python's JSON decoder permits escaped isolated UTF-16 surrogates. Reject
    # them everywhere, including unused metadata and object keys.
    if isinstance(value, str):
        require(SURROGATE.search(value) is None, "Invalid scanner JSON Unicode scalar")
    elif isinstance(value, list):
        for item in value:
            check_unicode(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            check_unicode(key)
            check_unicode(item)


def decode_report(raw):
    """Decode one bounded UTF-8 JSON object; do not emit report contents."""
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES,
            "Scanner JSON byte size outside policy")
    try:
        preflight(raw)
        text = raw.decode("utf-8", errors="strict")
        report = json.loads(text, object_pairs_hook=object_pairs,
                            parse_constant=parse_constant, parse_int=parse_int,
                            parse_float=parse_float)
        require(isinstance(report, dict), "Scanner JSON must be an object")
        check_unicode(report)
    except ReportJSONError:
        raise
    except (ValueError, RecursionError, OverflowError):
        # Never expose untrusted values or the decoder's original exception.
        raise ReportJSONError("Malformed scanner JSON") from None
    return report


def read_report(path):
    """Read a bounded regular output file, without following a final symlink.

    The caller must own the parent directory and stop the scanner before this
    read. Same-descriptor metadata checks are consistency checks only, not a
    substitute for exclusive ownership or process/report provenance.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    "Scanner JSON output is not a private regular file")
            require(0 < before.st_size <= MAX_BYTES, "Scanner JSON byte size outside policy")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                raw = handle.read(MAX_BYTES + 1)
            after = os.fstat(fd)
            require(len(raw) == before.st_size == after.st_size
                    and before.st_mtime_ns == after.st_mtime_ns
                    and before.st_ctime_ns == after.st_ctime_ns
                    and after.st_nlink == 1, "Scanner JSON changed during read")
        finally:
            os.close(fd)
    except OSError:
        raise ReportJSONError("Scanner JSON output unavailable") from None
    return decode_report(raw)
