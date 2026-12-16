"""Bounded replay model for the dormant D5d synthetic persistence lab.

Every authority, source, time and evidence fact is independently nominated
by a trusted *synthetic test harness*. This module authenticates nothing,
dispatches nothing, and makes no operational authorization claim.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
import re

from security_cgroup_envelope import (
    ArtifactDigests, EnvelopeError, ExpectedEnvelope, RoleReservation,
    _expected_record, verify_envelope, verify_evidence_binding,
)
from security_cgroup_lifecycle import Event, LifecycleError, classify_transcript


MAX_BYTES = 4096
MAX_COUNTER = (1 << 32) - 1
MAX_RUNS = 2
ORDINARY_LIMIT = 32
RESERVED_LIMIT = 4
MAX_EVENTS = 9
ZERO_DIGEST = "0" * 64
OPERATIONS = (
    "ADMIT", "CONSUME", "ALLOCATION_INTENT", "BIND", "ADVANCE",
    "RELEASE_INTENT", "OBSERVE_RELEASE", "LATCH", "CLEANUP",
    "FINALIZE", "INCIDENT",
)
NEGATIVE_FACTS = frozenset((
    "FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN",
    "RESTART", "CONTRADICTION",
))
FACTS = NEGATIVE_FACTS | frozenset((
    "APPROVALS", "CURRENT_AUTHORITY", "ELIGIBLE", "NO_ALLOCATION",
    "ALLOC_CONFIRMED", "BOOT", "RESOURCES", "IDENTITIES", "GATES",
    "PLACEMENT", "READINESS", "RELEASE_CONFIRMED", "PROBE_COMPLETE",
    "NORMAL_CLEANUP", "REAP", "DISPOSITION", "NO_RESOURCES",
    "EFFECTS_DISABLED", "SOURCE_CLOSED", "POSITIVE_CONTROL", "WORKER_DENIED",
    "PROTECTED_UNCHANGED",
))
ALLOCATIONS = ("NONE", "SUSPECTED", "KNOWN")
FAILURES = ("FAILURE", "CANCELLED", "EXPIRED")
NORMAL = {
    "PLAN": "AUTHORIZED", "AUTHORIZED": "BOOT_VERIFIED",
    "BOOT_VERIFIED": "RESOURCES_BOUND", "RESOURCES_BOUND": "GATED",
    "GATED": "PLACED", "PLACED": "PROBE_RELEASED",
    "PROBE_RELEASED": "CLEANUP", "CLEANUP": "DISPOSAL_PENDING",
    "DISPOSAL_PENDING": "DISPOSED",
}
TERMINALS = ("REJECTED", "DISPOSED", "DISPOSAL_UNCONFIRMED")
NORMAL_OWNERS = {
    "PLAN": "CONSUME", "AUTHORIZED": "BIND", "BOOT_VERIFIED": "ADVANCE",
    "RESOURCES_BOUND": "ADVANCE", "GATED": "ADVANCE",
    "PLACED": "OBSERVE_RELEASE", "PROBE_RELEASED": "ADVANCE",
    "CLEANUP": "CLEANUP", "DISPOSAL_PENDING": "FINALIZE",
}


class StoreError(RuntimeError):
    """A fixed, redacted failure code; never includes submitted data."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code="INVALID_RECORD"):
    if not condition:
        raise StoreError(code)


def reference(value, width=32, *, zero=False):
    return (type(value) is str and len(value) == width
            and re.fullmatch(r"[0-9a-f]+", value) is not None
            and (zero or value != "0" * width))


def counter(value, *, zero=False):
    return type(value) is int and (0 if zero else 1) <= value <= MAX_COUNTER


def canonical(value):
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise StoreError("INVALID_RECORD") from None
    require(0 < len(encoded) <= MAX_BYTES, "RECORD_LIMIT")
    return encoded


def _pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "DUPLICATE_MEMBER")
        result[key] = value
    return result


def _integer(value):
    require(len(value) <= 10 and value.isascii() and value.isdigit())
    return int(value)


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "RECORD_LIMIT")
    try:
        text = raw.decode("ascii")
        value = json.loads(text, object_pairs_hook=_pairs, parse_int=_integer,
                           parse_constant=lambda _: require(False))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise StoreError("INVALID_RECORD") from None
    require(canonical(value) == raw, "NONCANONICAL_RECORD")
    return value


def fingerprint(kind, raw):
    return hashlib.sha256(kind.encode("ascii") + b"\x00" + raw).hexdigest()


def envelope_bytes(expected):
    try:
        record = {**_expected_record(expected), "kind": "envelope"}
        raw = canonical(record)
        verify_envelope(raw, expected=expected)
        return raw
    except (EnvelopeError, AttributeError, TypeError):
        raise StoreError("ENVELOPE_MISMATCH") from None


def envelope_digest(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "RECORD_LIMIT")
    return fingerprint("d5d-envelope-v1", raw)


def expected_from_envelope(raw):
    try:
        record = decode(raw)
        require(type(record) is dict)
        roles = record["roles"]
        expected = ExpectedEnvelope(
            record["run_id"], record["grant_id"], record["review_id"],
            record["owner_approval_id"], ArtifactDigests(**record["artifacts"]),
            RoleReservation(**roles["controller"]), RoleReservation(**roles["worker"]),
        )
        verify_envelope(raw, expected=expected)
        return expected
    except (KeyError, TypeError, EnvelopeError):
        raise StoreError("ENVELOPE_MISMATCH") from None


@dataclass(frozen=True, slots=True)
class Witness:
    store_id: str
    epoch: str
    revision: int
    digest: str
    available: bool = True


@dataclass(frozen=True, slots=True)
class Evidence:
    run_id: str
    grant_id: str
    envelope_digest: str
    instance_id: str
    owner_actor: str
    reviewer_actor: str
    source_id: str
    source_epoch: str
    source_sequence: int
    evidence_id: str
    facts: tuple
    authenticated: bool = True


@dataclass(frozen=True, slots=True)
class Receipt:
    request_id: str
    run_id: str
    version: int
    digest: str
    witness: Witness
    outcome: str | None
    historical: bool = False


def validate_witness(witness):
    require(type(witness) is Witness, "CONTINUITY_UNAVAILABLE")
    require(reference(witness.store_id) and reference(witness.epoch)
            and counter(witness.revision, zero=True) and reference(witness.digest, 64)
            and type(witness.available) is bool and witness.available,
            "CONTINUITY_UNAVAILABLE")


def evidence_record(evidence):
    require(type(evidence) is Evidence, "UNVERIFIED_EVIDENCE")
    require(all(reference(getattr(evidence, key)) for key in (
        "run_id", "grant_id", "owner_actor", "reviewer_actor", "source_id",
        "source_epoch", "evidence_id")), "UNVERIFIED_EVIDENCE")
    require(reference(evidence.envelope_digest, 64)
            and type(evidence.instance_id) is str
            and (evidence.instance_id == "" or reference(evidence.instance_id))
            and counter(evidence.source_sequence), "UNVERIFIED_EVIDENCE")
    require(evidence.owner_actor != evidence.reviewer_actor
            and type(evidence.authenticated) is bool and evidence.authenticated,
            "UNVERIFIED_EVIDENCE")
    facts = evidence.facts
    require(type(facts) is tuple and len(facts) <= 32
            and all(type(f) is str and f in FACTS for f in facts)
            and tuple(sorted(set(facts))) == facts, "UNVERIFIED_EVIDENCE")
    record = asdict(evidence)
    record["facts"] = list(facts)
    canonical(record)
    return record


def evidence_from_record(record):
    require(type(record) is dict and set(record) == set(Evidence.__dataclass_fields__))
    require(type(record["facts"]) is list)
    evidence = Evidence(**{**record, "facts": tuple(record["facts"])})
    evidence_record(evidence)
    return evidence


REQUEST_KEYS = frozenset((
    "schema", "request_id", "run_id", "grant_id", "operation", "version",
    "previous", "source_id", "source_epoch", "source_sequence", "evidence_id", "data",
))


def validate_request(raw):
    request = decode(raw)
    require(type(request) is dict and set(request) == REQUEST_KEYS)
    require(type(request["schema"]) is int and request["schema"] == 1)
    require(all(reference(request[k]) for k in (
        "request_id", "run_id", "grant_id", "source_id", "source_epoch", "evidence_id")))
    require(type(request["operation"]) is str and request["operation"] in OPERATIONS)
    require(counter(request["version"], zero=True)
            and counter(request["source_sequence"])
            and reference(request["previous"], 64, zero=True))
    data, op = request["data"], request["operation"]
    require(type(data) is dict)
    keys = {
        "ADMIT": {"envelope"}, "BIND": {"binding", "instance_id"},
        "ADVANCE": {"successor"}, "LATCH": {"reason", "allocation"},
        "CLEANUP": {"kind"}, "INCIDENT": {"kind"},
    }.get(op, set())
    require(set(data) == keys)
    if op in ("ADMIT", "BIND"):
        key = "envelope" if op == "ADMIT" else "binding"
        require(type(data[key]) is str and data[key].isascii()
                and 0 < len(data[key]) <= MAX_BYTES)
    if op == "BIND":
        require(reference(data["instance_id"]))
    if op == "ADVANCE":
        require(type(data["successor"]) is str
                and data["successor"] in (*NORMAL, *TERMINALS))
    if op == "LATCH":
        require(type(data["reason"]) is str
                and data["reason"] in NEGATIVE_FACTS)
        require(type(data["allocation"]) is str and data["allocation"] in ALLOCATIONS)
    if op == "CLEANUP":
        require(type(data["kind"]) is str
                and data["kind"] in ("NORMAL", "DISPOSITION", "NO_ATTEMPT", "CLOSURE"))
    if op == "INCIDENT":
        require(type(data["kind"]) is str and data["kind"] in ("CONTRADICTION", "DISPOSITION"))
    return request


def encode_request(*, operation, expected, request_id, version, previous, evidence, data):
    evidence_record(evidence)
    require(type(expected) is ExpectedEnvelope, "ENVELOPE_MISMATCH")
    raw = canonical({
        "schema": 1, "request_id": request_id, "run_id": expected.run_id,
        "grant_id": expected.grant_id, "operation": operation,
        "version": version, "previous": previous, "source_id": evidence.source_id,
        "source_epoch": evidence.source_epoch, "source_sequence": evidence.source_sequence,
        "evidence_id": evidence.evidence_id, "data": data,
    })
    validate_request(raw)
    return raw


def check_nomination(request, evidence, expected):
    evidence_record(evidence)
    expected_raw = envelope_bytes(expected)
    require(request["run_id"] == expected.run_id == evidence.run_id
            and request["grant_id"] == expected.grant_id == evidence.grant_id
            and evidence.envelope_digest == envelope_digest(expected_raw),
            "ENVELOPE_MISMATCH")
    require(all(request[k] == getattr(evidence, k) for k in (
        "source_id", "source_epoch", "source_sequence", "evidence_id")),
        "SOURCE_MISMATCH")
    require("CURRENT_AUTHORITY" in evidence.facts, "UNVERIFIED_EVIDENCE")
    return expected_raw


def phase_operation(phase, successor, outcome, allocation):
    """Exclusive owner of a locally valid labelled edge, or None.

    This is only the edge relation. reduce_record additionally checks the
    full prefix, prior failures, immutable bindings and operation evidence.
    """
    if (type(phase) is not str or phase not in NORMAL
            or type(successor) is not str or successor not in (*NORMAL, *TERMINALS)
            or type(outcome) is not str or outcome not in
            ("NORMAL", *FAILURES, "TAKEOVER", "RELEASE_UNCERTAIN")
            or type(allocation) is not str or allocation not in ALLOCATIONS):
        return None
    if outcome == "NORMAL":
        if successor != NORMAL[phase]:
            return None
        if phase == "PLAN" and allocation != "NONE":
            return None
        if phase == "AUTHORIZED" and allocation != "KNOWN":
            return None
        return NORMAL_OWNERS[phase]
    if phase == "PLAN":
        if outcome in FAILURES:
            target = "REJECTED" if allocation == "NONE" else "DISPOSAL_PENDING"
            return ("FINALIZE" if target == "REJECTED" else "LATCH") if successor == target else None
        if outcome == "TAKEOVER" and allocation != "NONE" and successor == "DISPOSAL_PENDING":
            return "LATCH"
        return None
    if outcome == "TAKEOVER":
        return "LATCH" if phase != "DISPOSAL_PENDING" and allocation != "NONE" and successor == "DISPOSAL_PENDING" else None
    if outcome == "RELEASE_UNCERTAIN":
        return "LATCH" if phase == "PLACED" and successor == "CLEANUP" else None
    if outcome in FAILURES:
        if phase == "DISPOSAL_PENDING":
            return "FINALIZE" if successor in ("DISPOSED", "DISPOSAL_UNCONFIRMED") else None
        return "LATCH" if successor == ("DISPOSAL_PENDING" if phase == "CLEANUP" else "CLEANUP") else None
    return None


def _edge(state, operation, successor, outcome, allocation):
    require(phase_operation(state["phase"], successor, outcome, allocation) == operation,
            "WRONG_OPERATION")
    require(len(state["events"]) < MAX_EVENTS, "EVENT_LIMIT")
    require(ALLOCATIONS.index(allocation) >= ALLOCATIONS.index(state["allocation"]),
            "ALLOCATION_REGRESSION")
    projected_failure = any(e["outcome"] != "NORMAL" for e in state["events"])
    require(not projected_failure or state["phase"] in ("CLEANUP", "DISPOSAL_PENDING"),
            "INVALID_PREFIX")
    state["events"].append({"phase": state["phase"], "successor": successor,
                            "outcome": outcome, "allocation": allocation})
    state["phase"], state["allocation"] = successor, allocation


def _facts(evidence, *required):
    require(set(required).issubset(evidence.facts), "MISSING_EVIDENCE")


def _normal(state, evidence):
    require(not state["failed"] and not state["release_disabled"], "FAILED_RUN")
    _facts(evidence, "ELIGIBLE")


def _operation_id(run_id, slot):
    return fingerprint("d5d-effect-v1", (run_id + ":" + slot).encode("ascii"))[:32]


def empty_model(store_id, epoch, location):
    genesis = fingerprint("d5d-genesis-v1", canonical({
        "schema": 1, "store_id": store_id, "epoch": epoch, "location": location}))
    return {"store_id": store_id, "epoch": epoch, "revision": 0, "digest": genesis,
            "runs": {}, "reservations": {}, "tombstones": {}, "effects": {},
            "results": {}, "incidents": [], "sources": {}, "requests": {},
            "past": {}, "source_events": set(), "journal": []}


def reduce_record(model, request, evidence, session_id, *, digest, witness):
    """Validate and derive one event; all authority inputs are synthetic."""
    require(reference(session_id) and reference(digest, 64))
    op, data, run_id = request["operation"], request["data"], request["run_id"]
    require(request["request_id"] not in model["requests"], "REQUEST_CONFLICT")
    source_key = (evidence.source_id, evidence.source_epoch)
    require(evidence.source_sequence == model["sources"].get(source_key, 0) + 1,
            "SOURCE_SEQUENCE")
    source_event = (*source_key, evidence.evidence_id)
    require(source_event not in model["source_events"], "SOURCE_REUSE")
    negatives = set(evidence.facts) & NEGATIVE_FACTS
    allowed_negative = ({data["reason"]} if op == "LATCH" else
                        {"CONTRADICTION"} if op == "INCIDENT" and data["kind"] == "CONTRADICTION" else set())
    require(negatives <= allowed_negative, "CONTRADICTORY_EVIDENCE")
    if op == "ADMIT":
        require(run_id not in model["runs"], "RUN_REUSE")
        require(len(model["runs"]) < MAX_RUNS, "RUN_LIMIT")
        raw = data["envelope"].encode("ascii")
        expected = expected_from_envelope(raw)
        check_nomination(request, evidence, expected)
        require(request["version"] == 0 and request["previous"] == ZERO_DIGEST, "STALE_HEAD")
        require(evidence.instance_id == "", "INSTANCE_MISMATCH")
        _facts(evidence, "APPROVALS", "NO_ALLOCATION")
        require(not any(r["grant_id"] == expected.grant_id or
                        r["owner_approval_id"] == expected.owner_approval_id
                        for r in model["reservations"].values()), "AUTHORITY_REUSE")
        state = {
            "run_id": run_id, "grant_id": expected.grant_id,
            "owner_approval_id": expected.owner_approval_id, "review_id": expected.review_id,
            "envelope_digest": envelope_digest(raw), "owner_actor": evidence.owner_actor,
            "reviewer_actor": evidence.reviewer_actor, "session_id": session_id,
            "version": 0, "digest": ZERO_DIGEST, "phase": "PLAN", "allocation": "NONE",
            "failed": False, "cancelled": False, "expired": False,
            "release_disabled": False, "consumed": False, "allocation_intent": False,
            "release_intent": False, "release_confirmed": False, "instance_id": "",
            "normal_cleanup": False, "disposition": False, "no_attempt": True,
            "closure": False, "invalidated": False, "final": None,
            "ordinary": 0, "reserved": 0, "events": [],
        }
        model["runs"][run_id] = {"envelope": raw, "state": state}
        model["past"][run_id] = {0: ZERO_DIGEST}
        model["reservations"][run_id] = {
            "run_id": run_id, "grant_id": expected.grant_id,
            "owner_approval_id": expected.owner_approval_id,
            "binding": fingerprint("d5d-approval-binding-v1", canonical({
                "envelope": state["envelope_digest"], "owner_actor": evidence.owner_actor,
                "reviewer_actor": evidence.reviewer_actor,
            })),
        }
    else:
        require(run_id in model["runs"], "UNKNOWN_RUN")
        record = model["runs"][run_id]
        expected = expected_from_envelope(record["envelope"])
        check_nomination(request, evidence, expected)
        state = record["state"]
        require(evidence.owner_actor == state["owner_actor"]
                and evidence.reviewer_actor == state["reviewer_actor"], "ACTOR_MISMATCH")
        stale_cancel = op == "LATCH" and data["reason"] == "CANCELLED"
        if stale_cancel:
            require(model["past"][run_id].get(request["version"]) == request["previous"], "STALE_HEAD")
        else:
            require(request["version"] == state["version"]
                    and request["previous"] == state["digest"], "STALE_HEAD")
        require(not state["final"] or op == "INCIDENT", "TERMINAL_RUN")
        if state["session_id"] != session_id:
            require((op == "LATCH" and data["reason"] == "RESTART")
                    or (state["final"] is not None and op == "INCIDENT"), "RECOVERY_REQUIRED")
        if op != "BIND":
            require(evidence.instance_id == state["instance_id"], "INSTANCE_MISMATCH")
        phase = state["phase"]
        if op == "CONSUME":
            _normal(state, evidence)
            _facts(evidence, "APPROVALS")
            require(phase == "PLAN" and state["allocation"] == "NONE"
                    and not state["consumed"] and run_id not in model["tombstones"], "CONSUMPTION_GUARD")
            state["consumed"] = True
            model["tombstones"][run_id] = {**model["reservations"][run_id],
                "request_id": request["request_id"], "version": state["version"] + 1,
                "digest": digest}
            _edge(state, op, "AUTHORIZED", "NORMAL", "NONE")
        elif op == "ALLOCATION_INTENT":
            _normal(state, evidence)
            require(phase == "AUTHORIZED" and state["consumed"]
                    and not state["allocation_intent"], "ALLOCATION_GUARD")
            state["allocation_intent"], state["no_attempt"] = True, False
            state["allocation"] = "SUSPECTED"
            model["effects"][(run_id, "allocation")] = {
                "run_id": run_id, "slot": "allocation", "operation_id": _operation_id(run_id, "allocation"),
                "intent_version": state["version"] + 1, "request_id": request["request_id"],
                "status": "INTENT", "observed_version": 0,
            }
        elif op == "BIND":
            _normal(state, evidence)
            _facts(evidence, "ALLOC_CONFIRMED", "BOOT")
            require(phase == "AUTHORIZED" and state["consumed"] and state["allocation_intent"]
                    and not state["instance_id"], "BINDING_GUARD")
            require(data["instance_id"] == evidence.instance_id
                    and not any(r["state"]["instance_id"] == evidence.instance_id
                                for r in model["runs"].values()), "INSTANCE_REUSE")
            try:
                verify_evidence_binding(record["envelope"], data["binding"].encode("ascii"),
                                        expected=expected, expected_instance_id=evidence.instance_id)
            except EnvelopeError:
                raise StoreError("INSTANCE_MISMATCH") from None
            state["instance_id"] = evidence.instance_id
            model["effects"][(run_id, "allocation")].update(
                status="OBSERVED", observed_version=state["version"] + 1)
            _edge(state, op, "BOOT_VERIFIED", "NORMAL", "KNOWN")
        elif op == "ADVANCE":
            _normal(state, evidence)
            required = {
                "BOOT_VERIFIED": ("RESOURCES",), "RESOURCES_BOUND": ("IDENTITIES", "GATES"),
                "GATED": ("PLACEMENT", "READINESS"), "PROBE_RELEASED": ("PROBE_COMPLETE",),
            }
            require(phase in required, "WRONG_OPERATION")
            _facts(evidence, *required[phase])
            _edge(state, op, data["successor"], "NORMAL", state["allocation"])
        elif op == "RELEASE_INTENT":
            _normal(state, evidence)
            _facts(evidence, "IDENTITIES", "GATES", "PLACEMENT", "READINESS")
            require(phase == "PLACED" and state["consumed"] and state["instance_id"]
                    and not state["release_intent"], "RELEASE_GUARD")
            state["release_intent"] = True
            model["effects"][(run_id, "release")] = {
                "run_id": run_id, "slot": "release", "operation_id": _operation_id(run_id, "release"),
                "intent_version": state["version"] + 1, "request_id": request["request_id"],
                "status": "INTENT", "observed_version": 0,
            }
        elif op == "OBSERVE_RELEASE":
            _normal(state, evidence)
            _facts(evidence, "RELEASE_CONFIRMED")
            require(phase == "PLACED" and state["release_intent"]
                    and not state["release_confirmed"], "RELEASE_GUARD")
            state["release_confirmed"] = True
            model["effects"][(run_id, "release")].update(
                status="OBSERVED", observed_version=state["version"] + 1)
            _edge(state, op, "PROBE_RELEASED", "NORMAL", state["allocation"])
        elif op == "LATCH":
            reason, allocation = data["reason"], data["allocation"]
            _facts(evidence, reason)
            require(ALLOCATIONS.index(allocation) >= ALLOCATIONS.index(state["allocation"]),
                    "ALLOCATION_REGRESSION")
            if allocation != state["allocation"] or reason == "CONTRADICTION":
                # Earlier noncreation/disposal evidence cannot cover newly
                # discovered or contradicted facts; require reconciliation.
                state["disposition"] = False
            label = "FAILURE" if reason in ("RESTART", "CONTRADICTION") else reason
            if reason == "RELEASE_UNCERTAIN":
                require(phase == "PLACED" and state["release_intent"], "RELEASE_GUARD")
            if label == "TAKEOVER":
                require(allocation != "NONE" and phase != "DISPOSAL_PENDING", "INVALID_PREFIX")
                target = "DISPOSAL_PENDING"
            elif phase == "PLAN":
                target = "PLAN" if allocation == "NONE" else "DISPOSAL_PENDING"
            elif phase == "DISPOSAL_PENDING":
                target = phase
            elif phase == "CLEANUP":
                target = "DISPOSAL_PENDING"
            else:
                target = "CLEANUP"
            if target != phase:
                _edge(state, op, target, label, allocation)
            else:
                require(label in FAILURES and phase in ("PLAN", "DISPOSAL_PENDING"), "INVALID_PREFIX")
                state["allocation"] = allocation
            state["failed"] = state["release_disabled"] = True
            state["cancelled"] |= reason == "CANCELLED"
            state["expired"] |= reason == "EXPIRED"
            state["closure"] = False
            state["no_attempt"] &= allocation == "NONE" and reason != "CONTRADICTION"
            if reason == "RESTART":
                state["session_id"] = session_id
            for slot in ("allocation", "release"):
                effect = model["effects"].get((run_id, slot))
                if effect and effect["status"] == "INTENT":
                    effect["status"] = "UNCERTAIN"
        elif op == "CLEANUP":
            kind = data["kind"]
            if kind == "NORMAL":
                _facts(evidence, "NORMAL_CLEANUP", "REAP")
                require(phase == "CLEANUP", "WRONG_OPERATION")
                state["normal_cleanup"] = True
                _edge(state, op, "DISPOSAL_PENDING", "NORMAL", state["allocation"])
            elif kind == "DISPOSITION":
                _facts(evidence, "DISPOSITION", "NO_RESOURCES")
                require(phase == "DISPOSAL_PENDING", "DISPOSITION_GUARD")
                state["disposition"] = True
            elif kind == "NO_ATTEMPT":
                _facts(evidence, "NO_ALLOCATION")
                require(phase == "PLAN" and not state["consumed"]
                        and not state["allocation_intent"] and state["allocation"] == "NONE", "DISPOSITION_GUARD")
                state["no_attempt"] = True
            else:
                _normal(state, evidence)
                _facts(evidence, "EFFECTS_DISABLED", "SOURCE_CLOSED", "REAP", "POSITIVE_CONTROL",
                       "WORKER_DENIED", "PROTECTED_UNCHANGED")
                require(phase == "DISPOSAL_PENDING" and state["disposition"]
                        and state["normal_cleanup"] and state["release_confirmed"], "CLOSURE_GUARD")
                state["closure"] = True
        elif op == "FINALIZE":
            if phase == "PLAN":
                require(state["failed"] and not state["consumed"] and not state["allocation_intent"]
                        and state["allocation"] == "NONE" and state["no_attempt"], "FINAL_GUARD")
                target, label, outcome = "REJECTED", "FAILURE", "SYNTHETIC_REJECTED"
            else:
                require(phase == "DISPOSAL_PENDING", "FINAL_GUARD")
                if state["failed"]:
                    target = "DISPOSED" if state["disposition"] else "DISPOSAL_UNCONFIRMED"
                    label = "CANCELLED" if state["cancelled"] else "EXPIRED" if state["expired"] else "FAILURE"
                    outcome = "SYNTHETIC_FAILED_DISPOSED" if state["disposition"] else "SYNTHETIC_DISPOSAL_UNCONFIRMED"
                else:
                    _normal(state, evidence)
                    require(state["closure"] and state["disposition"] and state["normal_cleanup"]
                            and state["release_confirmed"] and state["consumed"]
                            and state["allocation"] == "KNOWN", "FINAL_GUARD")
                    target, label, outcome = "DISPOSED", "NORMAL", "SYNTHETIC_PASS_PATH"
            _edge(state, op, target, label, state["allocation"])
            events = tuple(Event(1, run_id, state["grant_id"], **event) for event in state["events"])
            try:
                projected = classify_transcript(events, expected_run_id=run_id,
                                                expected_grant_id=state["grant_id"])
            except LifecycleError:
                raise StoreError("UNFAITHFUL_HISTORY") from None
            require(projected == outcome, "UNFAITHFUL_HISTORY")
            state["final"], state["release_disabled"] = outcome, True
            model["results"][run_id] = {
                "run_id": run_id, "outcome": outcome, "version": state["version"] + 1,
                "digest": digest, "evidence_id": evidence.evidence_id,
                "disposition": state["disposition"], "closure": state["closure"],
                "request_id": request["request_id"],
            }
        elif op == "INCIDENT":
            require(state["final"] is not None, "INCIDENT_GUARD")
            if data["kind"] == "CONTRADICTION":
                _facts(evidence, "CONTRADICTION")
                state["invalidated"] = state["failed"] = True
            else:
                _facts(evidence, "DISPOSITION", "NO_RESOURCES")
            model["incidents"].append({"run_id": run_id, "kind": data["kind"],
                "version": state["version"] + 1, "digest": digest,
                "request_id": request["request_id"], "evidence_id": evidence.evidence_id})
        else:
            raise StoreError("WRONG_OPERATION")
    state = model["runs"][run_id]["state"]
    require(state["version"] < MAX_COUNTER, "COUNTER_LIMIT")
    emergency = (op in ("LATCH", "INCIDENT") or
                 (op == "FINALIZE" and state["final"] != "SYNTHETIC_PASS_PATH") or
                 (op == "CLEANUP" and state["failed"]))
    if state["ordinary"] < ORDINARY_LIMIT:
        state["ordinary"] += 1
    else:
        require(emergency and state["reserved"] < RESERVED_LIMIT, "JOURNAL_LIMIT")
        state["reserved"] += 1
    state["version"] += 1
    state["digest"] = digest
    canonical(state)
    model["sources"][source_key] = evidence.source_sequence
    model["source_events"].add(source_event)
    model["past"][run_id][state["version"]] = digest
    receipt = Receipt(request["request_id"], run_id, state["version"], digest, witness, state["final"])
    model["requests"][request["request_id"]] = (canonical(request), canonical(evidence_record(evidence)), receipt)
    return receipt
