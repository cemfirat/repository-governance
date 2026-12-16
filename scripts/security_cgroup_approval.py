"""Dormant D5e two-signature fixture; not an authority or D5d adapter.

Only independently nominated, locally generated synthetic keys and time
are supported. No key enrollment, clock, ledger, dispatch or production use.
"""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from security_cgroup_envelope import EnvelopeError, verify_envelope


MAX_BYTES = 4096
MAX_TICK = (1 << 32) - 1
DOMAIN = b"repository-governance:d5e:approval:v1\x00"
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
OPENSSL = "/usr/bin/openssl"
TIMEOUT_SECONDS = 5


class ApprovalError(RuntimeError):
    """Fixed diagnostics; never echo a record, key, path or signature."""


@dataclass(frozen=True, slots=True)
class TrustedKey:
    actor: str
    role: str
    public_der: bytes
    valid_from: int
    valid_until: int
    revoked: bool


@dataclass(frozen=True, slots=True)
class ApprovalContext:
    authority: str
    epoch: str
    owner: TrustedKey
    reviewer: TrustedKey
    not_before: int
    expires: int
    now: int


def _require(condition, code="INVALID_APPROVAL"):
    if not condition:
        raise ApprovalError(code)


def _reference(value):
    return (type(value) is str and len(value) == 32
            and re.fullmatch(r"[0-9a-f]{32}", value) is not None
            and value != "0" * 32)


def _tick(value):
    return type(value) is int and 0 <= value <= MAX_TICK


def _bytes(value, limit):
    return type(value) is bytes and 0 < len(value) <= limit


def _key(key, role, context):
    _require(type(key) is TrustedKey, "INVALID_TRUST_CONTEXT")
    _require(all(hasattr(key, field) for field in TrustedKey.__slots__),
             "INVALID_TRUST_CONTEXT")
    _require(_reference(key.actor) and type(key.role) is str and key.role == role
             and type(key.public_der) is bytes and len(key.public_der) == 44
             and key.public_der.startswith(SPKI_PREFIX)
             and key.public_der[12:] != bytes(32)
             and type(key.revoked) is bool and not key.revoked,
             "INVALID_TRUST_CONTEXT")
    _require(_tick(key.valid_from) and _tick(key.valid_until)
             and key.valid_from <= context.not_before < context.expires <= key.valid_until,
             "INVALID_TRUST_CONTEXT")


def _context(context):
    _require(type(context) is ApprovalContext, "INVALID_TRUST_CONTEXT")
    _require(all(hasattr(context, field) for field in ApprovalContext.__slots__),
             "INVALID_TRUST_CONTEXT")
    _require(_reference(context.authority) and _reference(context.epoch)
             and all(_tick(t) for t in (context.not_before, context.expires, context.now))
             and context.not_before <= context.now < context.expires,
             "INVALID_TRUST_CONTEXT")
    _key(context.owner, "OWNER", context)
    _key(context.reviewer, "REVIEWER", context)
    _require(context.owner.actor != context.reviewer.actor
             and context.owner.public_der != context.reviewer.public_der,
             "INVALID_TRUST_CONTEXT")


def _record(envelope, expected, context, key, decision_id):
    # D5a has already checked the complete independent immutable expectation.
    # Match exact expected bytes; never parse submitted decision records.
    record = {
        "schema": 1, "kind": "synthetic-approval", "decision": "APPROVE",
        "role": key.role, "actor": key.actor,
        "key_sha256": hashlib.sha256(key.public_der).hexdigest(),
        "authority": context.authority, "epoch": context.epoch,
        "run_id": expected.run_id, "grant_id": expected.grant_id,
        "decision_id": decision_id,
        "envelope_sha256": hashlib.sha256(b"d5d-envelope-v1\x00" + envelope).hexdigest(),
        "run_policy": expected.artifacts.run_policy,
        "not_before": context.not_before, "expires": context.expires,
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _verify(raw, signature, public_der):
    # Fixed local binary, operation, provider, filenames, environment and
    # bounded inputs. This is not a general crypto process or path API.
    try:
        with tempfile.TemporaryDirectory(prefix="d5e-approval-", dir="/tmp") as tmp:
            path = Path(tmp)
            (path / "public.der").write_bytes(public_der)
            (path / "message").write_bytes(DOMAIN + raw)
            (path / "signature").write_bytes(signature)
            result = subprocess.run(
                [OPENSSL, "pkeyutl", "-verify", "-rawin", "-provider", "default",
                 "-pubin", "-keyform", "DER", "-inkey", "public.der",
                 "-in", "message", "-sigfile", "signature"],
                cwd=tmp, env={"PATH": "/usr/bin:/bin", "LANG": "C",
                              "OPENSSL_CONF": "/dev/null"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS, check=False,
            )
    except (OSError, subprocess.SubprocessError):
        raise ApprovalError("VERIFIER_UNAVAILABLE") from None
    _require(result.returncode == 0, "SIGNATURE_REJECTED")


def verify_approval_pair(envelope, owner_record, owner_signature,
                         reviewer_record, reviewer_signature, *, expected, context):
    """Verify two exact one-run fixture approvals; return None or raise.

    The expectation, role/key assignments, authority epoch and synthetic
    time are separately nominated. The caller must not construct them from
    submitted records. A successful repeat is not consumption or permission.
    """
    _context(context)
    _require(_bytes(envelope, MAX_BYTES) and _bytes(owner_record, MAX_BYTES)
             and _bytes(reviewer_record, MAX_BYTES)
             and type(owner_signature) is bytes and len(owner_signature) == 64
             and type(reviewer_signature) is bytes and len(reviewer_signature) == 64)
    try:
        verify_envelope(envelope, expected=expected)
    except EnvelopeError:
        raise ApprovalError("ENVELOPE_MISMATCH") from None
    _require(owner_record == _record(envelope, expected, context, context.owner,
                                     expected.owner_approval_id)
             and reviewer_record == _record(envelope, expected, context, context.reviewer,
                                            expected.review_id), "DECISION_MISMATCH")
    _verify(owner_record, owner_signature, context.owner.public_der)
    _verify(reviewer_record, reviewer_signature, context.reviewer.public_der)
