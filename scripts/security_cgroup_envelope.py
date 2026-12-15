"""Dormant offline equality predicate for the first fixed synthetic lab.

The caller nominates independent trusted expectations. Matching bytes are
not an authorization, authenticated evidence, a live identity proof, a
replay check or a release decision. Never use as a privileged interface.
No external reads, clocks, processes, or lifecycle operations.
"""

from dataclasses import dataclass
import json
import re


MAX_RECORD_BYTES = 4096
MAX_ROLE_ID = (1 << 32) - 2
ARTIFACT_FIELDS = ("supervisor", "image", "manager", "bootstrap", "controller",
                   "worker", "boot_policy", "run_policy")
PURPOSE = "synthetic-two-role-denial"


class EnvelopeError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArtifactDigests:
    supervisor: str
    image: str
    manager: str
    bootstrap: str
    controller: str
    worker: str
    boot_policy: str
    run_policy: str


@dataclass(frozen=True)
class RoleReservation:
    uid: int
    gid: int


@dataclass(frozen=True)
class ExpectedEnvelope:
    run_id: str
    grant_id: str
    review_id: str
    owner_approval_id: str
    artifacts: ArtifactDigests
    controller: RoleReservation
    worker: RoleReservation


def _require(condition, message):
    if not condition:
        raise EnvelopeError(message)


def _hex_identity(value, width):
    _require(type(value) is str and len(value) == width
             and re.fullmatch(r"[0-9a-f]+", value) is not None
             and value != "0" * width, "Invalid synthetic expectation")
    return value


def _role_record(role):
    _require(type(role) is RoleReservation, "Invalid synthetic expectation")
    uid, gid = (getattr(role, field, None) for field in ("uid", "gid"))
    _require(all(type(value) is int and 0 < value <= MAX_ROLE_ID
                 for value in (uid, gid)), "Invalid synthetic expectation")
    return {"uid": uid, "gid": gid}


def _expected_record(expected):
    _require(type(expected) is ExpectedEnvelope, "Invalid synthetic expectation")
    fields = ("run_id", "grant_id", "review_id", "owner_approval_id")
    ids = {field: _hex_identity(getattr(expected, field, None), 32) for field in fields}
    _require(len(set(ids.values())) == len(fields), "Invalid synthetic expectation")
    artifacts = getattr(expected, "artifacts", None)
    _require(type(artifacts) is ArtifactDigests, "Invalid synthetic expectation")
    digests = {field: _hex_identity(getattr(artifacts, field, None), 64)
               for field in ARTIFACT_FIELDS}
    controller = _role_record(getattr(expected, "controller", None))
    worker = _role_record(getattr(expected, "worker", None))
    _require(controller["uid"] != worker["uid"] and controller["gid"] != worker["gid"],
             "Invalid synthetic expectation")
    return {"schema": 1, "purpose": PURPOSE, **ids, "artifacts": digests,
            "roles": {"controller": controller, "worker": worker}}


def _match(raw, record):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_RECORD_BYTES,
             "Invalid synthetic record size or type")
    # Encode only validated expected values. Do not decode, parse, normalize,
    # or derive expectations from candidate bytes. A unique representation
    # rejects duplicate keys, alternate types and all noncanonical variants.
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False).encode("ascii")
    _require(len(canonical) <= MAX_RECORD_BYTES, "Invalid synthetic expectation")
    _require(raw == canonical, "Synthetic record differs")


def verify_envelope(raw, *, expected):
    """Match one pre-allocation synthetic envelope; return None or raise.

    This checks equality only; it neither issues nor consumes a grant.
    The trusted caller must independently obtain all expected values.
    """
    _match(raw, {**_expected_record(expected), "kind": "envelope"})


def verify_evidence_binding(envelope, binding, *, expected, expected_instance_id):
    """Match both records against one expectation and an independent instance.

    The supervisor, not the guest, must nominate the instance expectation.
    No allocation, authenticated control-plane read, phase or replay state
    is checked. Repeated matching records are intentionally still matches.
    """
    record = _expected_record(expected)
    instance_id = _hex_identity(expected_instance_id, 32)
    _match(envelope, {**record, "kind": "envelope"})
    _match(binding, {**record, "kind": "instance-binding", "instance_id": instance_id})
