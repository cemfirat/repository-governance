"""Dormant D5f signed observation fixture; not a ledger admission predicate."""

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
DOMAIN = b"repository-governance:d5f:evidence:v1\x00"
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ADVANCE_FACTS = {
    "RESOURCES_BOUND": ("RESOURCES",),
    "GATED": ("GATES", "IDENTITIES"),
    "PLACED": ("PLACEMENT", "READINESS"),
    "CLEANUP": ("PROBE_COMPLETE",),
}
NEGATIVE_FACTS = ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER",
                  "RELEASE_UNCERTAIN", "RESTART", "CONTRADICTION")


class EvidenceError(RuntimeError):
    """Fixed redacted fixture diagnostics."""


@dataclass(frozen=True, slots=True)
class SourceKey:
    source_id: str
    source_epoch: str
    actor: str
    role: str
    public_der: bytes
    valid_from: int
    valid_until: int
    revoked: bool


@dataclass(frozen=True, slots=True)
class ExpectedEvent:
    authority: str
    authority_epoch: str
    owner_actor: str
    reviewer_actor: str
    owner_key_sha256: str
    reviewer_key_sha256: str
    source_id: str
    source_epoch: str
    source_sequence: int
    evidence_id: str
    request_id: str
    version: int
    previous: str
    instance_id: str
    operation: str
    detail: str
    allocation: str
    observed_tick: int
    observation_sha256: str


def _require(condition, code="INVALID_NOMINATION"):
    if not condition:
        raise EvidenceError(code)


def _complete(value, cls):
    _require(type(value) is cls)
    _require(all(hasattr(value, name) for name in cls.__slots__))


def _hex(value, width=32):
    return (type(value) is str and len(value) == width
            and re.fullmatch(r"[0-9a-f]+", value) is not None
            and value != "0" * width)


def _tick(value):
    return type(value) is int and 0 <= value <= MAX_TICK


def _member(value, choices):
    return type(value) is str and len(value) <= 32 and value in choices


def _bounded(raw):
    return type(raw) is bytes and 0 < len(raw) <= MAX_BYTES


def _digest(domain, raw):
    return hashlib.sha256(domain + b"\x00" + raw).hexdigest()


def _canonical(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False).encode("ascii")
    _require(_bounded(raw))
    return raw


def _scope(event):
    # Closed partial D5d observation grammar, not the full admission policy.
    op, detail, allocation = event.operation, event.detail, event.allocation
    _require(_member(op, ("ADVANCE", "LATCH", "CLEANUP", "INCIDENT")))
    _require(type(allocation) is str and len(allocation) <= 9)
    if op == "LATCH":
        _require(_member(detail, NEGATIVE_FACTS)
                 and _member(allocation, ("NONE", "SUSPECTED", "KNOWN")))
        _require(allocation != "NONE" or event.instance_id == "")
        return "SAFETY_OBSERVER", {"reason": detail, "allocation": allocation}, (detail,)
    _require(allocation == "")
    if op == "ADVANCE":
        _require(_member(detail, ADVANCE_FACTS) and event.instance_id != "")
        return "RUNTIME_OBSERVER", {"successor": detail}, ADVANCE_FACTS[detail]
    if op == "CLEANUP":
        _require(_member(detail, ("NORMAL", "DISPOSITION", "NO_ATTEMPT")))
        if detail == "NORMAL":
            _require(event.instance_id != "")
            return "RUNTIME_OBSERVER", {"kind": detail}, ("NORMAL_CLEANUP", "REAP")
        if detail == "NO_ATTEMPT":
            _require(event.instance_id == "")
            return "DISPOSITION_OBSERVER", {"kind": detail}, ("NO_ALLOCATION",)
    else:
        _require(_member(detail, ("CONTRADICTION", "DISPOSITION")))
        if detail == "CONTRADICTION":
            return "SAFETY_OBSERVER", {"kind": detail}, ("CONTRADICTION",)
    return "DISPOSITION_OBSERVER", {"kind": detail}, ("DISPOSITION", "NO_RESOURCES")


def _nomination(event, source, now):
    _complete(event, ExpectedEvent)
    _complete(source, SourceKey)
    _require(all(_hex(getattr(event, name)) for name in (
        "authority", "authority_epoch", "owner_actor", "reviewer_actor",
        "source_id", "source_epoch", "evidence_id", "request_id")))
    _require(all(_hex(getattr(event, name), 64) for name in (
        "owner_key_sha256", "reviewer_key_sha256", "previous", "observation_sha256")))
    _require(type(event.instance_id) is str
             and (event.instance_id == "" or _hex(event.instance_id)))
    _require(all(_tick(n) for n in (event.version, event.source_sequence,
                                  event.observed_tick, now))
             and event.version > 0 and event.source_sequence > 0)
    _require(all(_hex(n) for n in (source.source_id, source.source_epoch, source.actor)))
    _require(type(source.public_der) is bytes and len(source.public_der) == 44
             and source.public_der.startswith(SPKI_PREFIX)
             and source.public_der[12:] != bytes(32))
    key_hash = hashlib.sha256(source.public_der).hexdigest()
    _require(len({event.owner_actor, event.reviewer_actor, source.actor}) == 3
             and len({event.owner_key_sha256, event.reviewer_key_sha256, key_hash}) == 3)
    _require(type(source.revoked) is bool and not source.revoked
             and _tick(source.valid_from) and _tick(source.valid_until)
             and source.valid_from <= event.observed_tick <= now < source.valid_until)
    _require(type(source.role) is str and len(source.role) <= 32)
    role, data, facts = _scope(event)
    _require(source.source_id == event.source_id and source.source_epoch == event.source_epoch
             and source.role == role, "SOURCE_SCOPE_MISMATCH")
    return key_hash, data, facts


def _verify(record, signature, public_der):
    try:
        with tempfile.TemporaryDirectory(prefix="d5f-evidence-", dir="/tmp") as tmp:
            path = Path(tmp)
            (path / "public.der").write_bytes(public_der)
            (path / "message").write_bytes(DOMAIN + record)
            (path / "signature").write_bytes(signature)
            result = subprocess.run(
                ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-provider", "default",
                 "-pubin", "-keyform", "DER", "-inkey", "public.der",
                 "-in", "message", "-sigfile", "signature"],
                cwd=tmp, env={"PATH": "/usr/bin:/bin", "LANG": "C", "OPENSSL_CONF": "/dev/null"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=5, check=False,
            )
    except (OSError, subprocess.SubprocessError):
        raise EvidenceError("VERIFIER_UNAVAILABLE") from None
    _require(result.returncode == 0, "SIGNATURE_REJECTED")


def verify_source_evidence(envelope, request, observation, record, signature, *,
                           expected, event, source, now):
    """Return None on exact signed fixture match; never admit a D5d operation.

    All expected values, including the observation digest and original request
    identity, must be independently nominated, not derived from submissions.
    The caller owns stable synthetic nominations. No replay or truth claim.
    """
    _require(all(_bounded(raw) for raw in (envelope, request, observation, record))
             and type(signature) is bytes and len(signature) == 64, "INVALID_INPUT")
    key_hash, data, facts = _nomination(event, source, now)
    try:
        verify_envelope(envelope, expected=expected)
    except EnvelopeError:
        raise EvidenceError("ENVELOPE_MISMATCH") from None
    expected_request = {
        "schema": 1, "request_id": event.request_id,
        "run_id": expected.run_id, "grant_id": expected.grant_id,
        "operation": event.operation, "version": event.version, "previous": event.previous,
        "source_id": event.source_id, "source_epoch": event.source_epoch,
        "source_sequence": event.source_sequence, "evidence_id": event.evidence_id, "data": data,
    }
    _require(request == _canonical(expected_request), "REQUEST_MISMATCH")
    _require(_digest(b"d5f-observation-v1", observation) == event.observation_sha256,
             "OBSERVATION_MISMATCH")
    expected_record = {
        **expected_request, "kind": "synthetic-source-evidence",
        "authority": event.authority, "authority_epoch": event.authority_epoch,
        "owner_actor": event.owner_actor, "reviewer_actor": event.reviewer_actor,
        "owner_key_sha256": event.owner_key_sha256, "reviewer_key_sha256": event.reviewer_key_sha256,
        "source_actor": source.actor, "source_role": source.role, "source_key_sha256": key_hash,
        "envelope_sha256": _digest(b"d5d-envelope-v1", envelope),
        "request_sha256": _digest(b"d5f-request-v1", request),
        "instance_id": event.instance_id, "facts": list(facts),
        "observed_tick": event.observed_tick, "observation_sha256": event.observation_sha256,
    }
    _require(record == _canonical(expected_record), "EVIDENCE_MISMATCH")
    _verify(record, signature, source.public_der)
