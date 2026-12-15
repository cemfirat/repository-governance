"""Dormant, pure synthetic transcript classifier for the D4 lifecycle.

The caller independently nominates run/grant references and owns stable
synthetic facts. Neither an event nor a matching transcript authenticates
an approval, live evidence, a deadline, actual release or resource disposal.
No external operations, persisted state, or authority to execute work.
"""

from dataclasses import dataclass
import re


MAX_EVENTS = 9
NORMAL = {
    "PLAN": "AUTHORIZED",
    "AUTHORIZED": "BOOT_VERIFIED",
    "BOOT_VERIFIED": "RESOURCES_BOUND",
    "RESOURCES_BOUND": "GATED",
    "GATED": "PLACED",
    "PLACED": "PROBE_RELEASED",
    "PROBE_RELEASED": "CLEANUP",
    "CLEANUP": "DISPOSAL_PENDING",
    "DISPOSAL_PENDING": "DISPOSED",
}
TERMINALS = ("REJECTED", "DISPOSED", "DISPOSAL_UNCONFIRMED")
PHASES = tuple(NORMAL) + TERMINALS
OUTCOMES = ("NORMAL", "FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER",
            "RELEASE_UNCERTAIN")
ALLOCATIONS = ("NONE", "SUSPECTED", "KNOWN")
FAILURES = ("FAILURE", "CANCELLED", "EXPIRED")
TAKEOVER_PHASES = ("AUTHORIZED", "BOOT_VERIFIED", "RESOURCES_BOUND",
                   "GATED", "PLACED", "PROBE_RELEASED", "CLEANUP")


class LifecycleError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class Event:
    schema: int
    run_id: str
    grant_id: str
    phase: str
    successor: str
    outcome: str
    allocation: str


def _require(condition, message="Invalid synthetic lifecycle transcript"):
    if not condition:
        raise LifecycleError(message)


def _reference(value):
    return (type(value) is str and len(value) == 32
            and re.fullmatch(r"[0-9a-f]{32}", value) is not None
            and value != "0" * 32)


def _member(value, choices):
    # Reject foreign objects before invoking equality or hashing.
    return type(value) is str and len(value) <= 32 and value in choices


def _read_event(event, run_id, grant_id):
    _require(type(event) is Event)
    schema = getattr(event, "schema", None)
    _require(type(schema) is int and schema == 1)
    for key, expected in (("run_id", run_id), ("grant_id", grant_id)):
        value = getattr(event, key, None)
        _require(_reference(value) and value == expected)
    values = tuple(getattr(event, key, None) for key in
                   ("phase", "successor", "outcome", "allocation"))
    _require(all(_member(value, choices) for value, choices in zip(
        values, (PHASES, PHASES, OUTCOMES, ALLOCATIONS))))
    return values


def _allowed(phase, successor, outcome, allocation):
    # Allocation describes cumulative knowledge, not current existence.
    if phase == "PLAN":
        if outcome == "NORMAL":
            return allocation == "NONE" and successor == "AUTHORIZED"
        if outcome in FAILURES:
            return successor == ("REJECTED" if allocation == "NONE"
                                 else "DISPOSAL_PENDING")
        return (outcome == "TAKEOVER" and allocation != "NONE"
                and successor == "DISPOSAL_PENDING")
    if outcome == "NORMAL":
        return (successor == NORMAL[phase]
                and (phase != "AUTHORIZED" or allocation == "KNOWN"))
    if outcome == "TAKEOVER":
        return (phase in TAKEOVER_PHASES and allocation != "NONE"
                and successor == "DISPOSAL_PENDING")
    if outcome == "RELEASE_UNCERTAIN":
        return phase == "PLACED" and successor == "CLEANUP"
    if outcome in FAILURES:
        if phase == "DISPOSAL_PENDING":
            # A failed run can still have independently confirmed disposal.
            return successor in ("DISPOSED", "DISPOSAL_UNCONFIRMED")
        if phase == "CLEANUP":
            return successor == "DISPOSAL_PENDING"
        return successor == "CLEANUP"
    return False


def classify_transcript(events, *, expected_run_id, expected_grant_id):
    """Classify one complete bounded synthetic transcript, never execute it.

    Return a fixed SYNTHETIC_* terminal classification, or raise a fixed
    LifecycleError for invalid/incomplete input. Start at PLAN on every
    call. No caller-supplied prior state or claimed PASS is accepted.
    NORMAL asserts only the nominated synthetic phase prerequisites;
    DISPOSED asserts synthetic independent disposition, not a real proof.
    The trusted caller must separately establish D5a bindings, actual
    evidence authenticity, durable one-use authority and lifecycle safety.
    """
    _require(_reference(expected_run_id) and _reference(expected_grant_id)
             and expected_run_id != expected_grant_id,
             "Invalid synthetic lifecycle expectation")
    _require(type(events) is tuple and 0 < len(events) <= MAX_EVENTS)
    current, allocation = "PLAN", "NONE"
    failed = released = cleanup_confirmed = False
    for event in events:
        phase, successor, outcome, observed = _read_event(
            event, expected_run_id, expected_grant_id)
        _require(current in NORMAL and phase == current)
        _require(ALLOCATIONS.index(observed) >= ALLOCATIONS.index(allocation))
        _require(not failed or phase in ("CLEANUP", "DISPOSAL_PENDING"))
        _require(_allowed(phase, successor, outcome, observed))
        if successor == "PROBE_RELEASED":
            _require(phase == "PLACED" and outcome == "NORMAL"
                     and not failed and not released)
            released = True
        if phase == "CLEANUP" and outcome == "NORMAL":
            cleanup_confirmed = True
        failed = failed or outcome != "NORMAL"
        current, allocation = successor, observed
    _require(current in TERMINALS, "Incomplete synthetic lifecycle transcript")
    if current == "REJECTED":
        _require(failed and allocation == "NONE" and not released)
        return "SYNTHETIC_REJECTED"
    if current == "DISPOSAL_UNCONFIRMED":
        _require(failed)
        return "SYNTHETIC_DISPOSAL_UNCONFIRMED"
    if failed:
        return "SYNTHETIC_FAILED_DISPOSED"
    _require(released and cleanup_confirmed and allocation == "KNOWN")
    return "SYNTHETIC_PASS_PATH"
