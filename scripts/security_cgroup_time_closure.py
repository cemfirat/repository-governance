"""Dormant D5g synthetic time and closure predicates; no admission authority."""

from dataclasses import asdict, dataclass
import hashlib
import json
import re

MAX_TICK = (1 << 32) - 1
MAX_INTERVAL = 2
MAX_REGISTRY_AGE = 8
MAX_CUT_AGE = 4
MAX_EVENTS = 8  # per dedicated source epoch
ROLES = ("DISPOSITION_OBSERVER", "RUNTIME_OBSERVER", "SAFETY_OBSERVER")
NEGATIVE = ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN",
            "RESTART", "CONTRADICTION")


class TrustError(RuntimeError):
    """Fixed redacted fixture diagnostics; failure never permits reliance."""


@dataclass(frozen=True, slots=True)
class Scope:
    authority: str
    authority_epoch: str
    run_id: str
    grant_id: str
    envelope_sha256: str
    head_version: int
    head_sha256: str
    clock_epoch: str
    not_before: int
    expires: int


@dataclass(frozen=True, slots=True)
class Anchor:
    scope: Scope
    sequence: int
    lower: int
    upper: int
    registry_revision: int
    registry_sha256: str
    cut_sha256: str


@dataclass(frozen=True, slots=True)
class Source:
    source_id: str
    source_epoch: str
    actor: str
    role: str
    key_sha256: str
    valid_from: int
    valid_until: int
    revoked: bool


@dataclass(frozen=True, slots=True)
class Registry:
    scope_sha256: str
    revision: int
    clock_sequence: int
    observed_tick: int
    sources: tuple


@dataclass(frozen=True, slots=True)
class Window:
    source_id: str
    source_epoch: str
    last_sequence: int
    transcript_sha256: str


@dataclass(frozen=True, slots=True)
class Cut:
    scope_sha256: str
    registry_revision: int
    registry_sha256: str
    clock_sequence: int
    lower: int
    upper: int
    windows: tuple


@dataclass(frozen=True, slots=True)
class Event:
    scope_sha256: str
    source_id: str
    source_epoch: str
    key_sha256: str
    sequence: int
    evidence_id: str
    lower: int
    upper: int
    kind: str
    evidence_sha256: str


def _require(condition, code="INVALID_NOMINATION"):
    if not condition:
        raise TrustError(code)


def _complete(value, cls):
    _require(type(value) is cls)
    _require(all(hasattr(value, name) for name in cls.__slots__))


def _hex(value, width=32):
    return (type(value) is str and len(value) == width
            and re.fullmatch(r"[0-9a-f]+", value) is not None
            and value != "0" * width)


def _tick(value):
    return type(value) is int and 0 <= value <= MAX_TICK


def _counter(value):
    return _tick(value) and value > 0


def _member(value, choices):
    return type(value) is str and len(value) <= 32 and value in choices


def _interval(lower, upper):
    _require(_tick(lower) and _tick(upper) and 0 <= upper - lower <= MAX_INTERVAL)


def _digest(domain, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(domain + b"\x00" + raw).hexdigest()


def _scope(scope):
    _complete(scope, Scope)
    _require(all(_hex(getattr(scope, field)) for field in
                 ("authority", "authority_epoch", "run_id", "grant_id", "clock_epoch")))
    _require(_hex(scope.envelope_sha256, 64) and _hex(scope.head_sha256, 64)
             and _counter(scope.head_version))
    _require(_tick(scope.not_before) and _tick(scope.expires)
             and scope.not_before < scope.expires)
    return _digest(b"d5g-scope-v1", asdict(scope))


def _anchor(anchor):
    _complete(anchor, Anchor)
    scope_hash = _scope(anchor.scope)
    _interval(anchor.lower, anchor.upper)
    _require(_counter(anchor.sequence) and _counter(anchor.registry_revision)
             and _hex(anchor.registry_sha256, 64) and _hex(anchor.cut_sha256, 64))
    return scope_hash


def _registry(registry, anchor, scope_hash):
    _complete(registry, Registry)
    _require(_hex(registry.scope_sha256, 64) and _counter(registry.revision)
             and _counter(registry.clock_sequence) and _tick(registry.observed_tick))
    _require(type(registry.sources) is tuple and len(registry.sources) == len(ROLES))
    for source, role in zip(registry.sources, ROLES):
        _complete(source, Source)
        _require(all(_hex(x) for x in (source.source_id, source.source_epoch, source.actor))
                 and _hex(source.key_sha256, 64) and _member(source.role, ROLES)
                 and source.role == role)
        _require(_tick(source.valid_from) and _tick(source.valid_until)
                 and source.valid_from < source.valid_until and type(source.revoked) is bool)
    for field in ("source_id", "actor", "key_sha256"):
        _require(len({getattr(s, field) for s in registry.sources}) == len(ROLES))
    _require(registry.scope_sha256 == scope_hash and registry.revision == anchor.registry_revision
             and _digest(b"d5g-registry-v1", asdict(registry)) == anchor.registry_sha256,
             "REGISTRY_MISMATCH")
    _require(registry.clock_sequence <= anchor.sequence and registry.observed_tick <= anchor.lower
             and (registry.clock_sequence != anchor.sequence or registry.observed_tick == anchor.lower),
             "TIME_ORDER")
    _require(anchor.upper - registry.observed_tick <= MAX_REGISTRY_AGE, "STALE_REGISTRY")


def _cut(cut, anchor, scope_hash):
    _complete(cut, Cut)
    _require(_hex(cut.scope_sha256, 64) and _hex(cut.registry_sha256, 64)
             and _counter(cut.registry_revision) and _counter(cut.clock_sequence))
    _interval(cut.lower, cut.upper)
    _require(type(cut.windows) is tuple and len(cut.windows) == len(ROLES))
    for window in cut.windows:
        _complete(window, Window)
        _require(_hex(window.source_id) and _hex(window.source_epoch)
                 and _tick(window.last_sequence) and window.last_sequence <= MAX_EVENTS
                 and _hex(window.transcript_sha256, 64))
    _require(len({w.source_id for w in cut.windows}) == len(ROLES))
    _require(cut.scope_sha256 == scope_hash
             and _digest(b"d5g-cut-v1", asdict(cut)) == anchor.cut_sha256, "CUT_MISMATCH")
    if cut.clock_sequence == anchor.sequence:
        _require((cut.lower, cut.upper) == (anchor.lower, anchor.upper), "TIME_ORDER")
    else:
        _require(cut.clock_sequence < anchor.sequence and cut.upper <= anchor.lower, "TIME_ORDER")
    _require(anchor.scope.not_before <= cut.lower and cut.upper < anchor.scope.expires, "DEADLINE")


def _key(source, lower, upper, anchor):
    _require(not source.revoked and source.valid_from <= lower <= upper < source.valid_until
             and source.valid_from <= anchor.lower <= anchor.upper < source.valid_until,
             "KEY_INELIGIBLE")


def _event(event, scope_hash):
    _complete(event, Event)
    _require(_hex(event.scope_sha256, 64) and _hex(event.key_sha256, 64)
             and _hex(event.evidence_sha256, 64)
             and all(_hex(x) for x in (event.source_id, event.source_epoch, event.evidence_id))
             and _counter(event.sequence) and _member(event.kind, ("OBSERVATION", *NEGATIVE)))
    _interval(event.lower, event.upper)
    _require(event.scope_sha256 == scope_hash, "SOURCE_MISMATCH")


def _match(event, source, anchor):
    _require((event.source_id, event.source_epoch, event.key_sha256) ==
             (source.source_id, source.source_epoch, source.key_sha256), "SOURCE_MISMATCH")
    _require(event.kind == "OBSERVATION" or source.role == "SAFETY_OBSERVER", "SOURCE_MISMATCH")
    _key(source, event.lower, event.upper, anchor)


def verify_closure(anchor, registry, cut, events):
    """Match one complete synthetic cut, not PASS or current execution eligibility.

    Anchor and source/window commitments must come from independent, stable
    fixture nominations, never from the submitted events. No state is changed.
    """
    scope_hash = _anchor(anchor)
    _registry(registry, anchor, scope_hash)
    _cut(cut, anchor, scope_hash)
    _require(cut.registry_revision == anchor.registry_revision
             and cut.registry_sha256 == anchor.registry_sha256, "REGISTRY_MISMATCH")
    _require(registry.clock_sequence <= cut.clock_sequence and registry.observed_tick <= cut.lower
             and (registry.clock_sequence != cut.clock_sequence or registry.observed_tick == cut.lower),
             "TIME_ORDER")
    _require(anchor.upper - cut.lower <= MAX_CUT_AGE, "STALE_CUT")
    _require(type(events) is tuple and len(events) <= len(ROLES) * MAX_EVENTS)
    _require(len(events) == sum(w.last_sequence for w in cut.windows), "WINDOW_MISMATCH")
    seen = set()
    offset = 0
    for source, window in zip(registry.sources, cut.windows):
        _require((window.source_id, window.source_epoch) == (source.source_id, source.source_epoch),
                 "SOURCE_MISMATCH")
        _key(source, cut.lower, cut.upper, anchor)
        portion = events[offset:offset + window.last_sequence]
        previous = anchor.scope.not_before
        for sequence, event in enumerate(portion, 1):
            _event(event, scope_hash)
            _match(event, source, anchor)
            _require(event.sequence == sequence and event.evidence_id not in seen, "WINDOW_MISMATCH")
            _require(previous <= event.lower and event.upper <= cut.lower, "TIME_ORDER")
            _require(event.kind == "OBSERVATION", "NEGATIVE_FACT")
            seen.add(event.evidence_id)
            previous = event.upper
        material = {"scope_sha256": scope_hash, "source_id": source.source_id,
                    "source_epoch": source.source_epoch, "events": [asdict(e) for e in portion]}
        _require(_digest(b"d5g-window-v1", material) == window.transcript_sha256, "WINDOW_MISMATCH")
        offset += window.last_sequence


def classify_late_negative(anchor, registry, cut, event, *, expected_event_sha256):
    """Classify independently nominated late evidence; never amend a result.

    A fresh registry can differ from the historical cut's registry. No
    current positive approvals or complete success windows are required.
    """
    scope_hash = _anchor(anchor)
    _registry(registry, anchor, scope_hash)
    _cut(cut, anchor, scope_hash)
    _require(cut.registry_revision <= registry.revision
             and (cut.registry_revision != registry.revision
                  or cut.registry_sha256 == anchor.registry_sha256), "REGISTRY_MISMATCH")
    if registry.clock_sequence < cut.clock_sequence:
        _require(registry.observed_tick <= cut.lower, "TIME_ORDER")
    elif registry.clock_sequence == cut.clock_sequence:
        _require(registry.observed_tick == cut.lower, "TIME_ORDER")
    else:
        _require(registry.observed_tick >= cut.upper, "TIME_ORDER")
    _event(event, scope_hash)
    _require(_hex(expected_event_sha256, 64))
    _require(_digest(b"d5g-late-v1", asdict(event)) == expected_event_sha256, "EVENT_MISMATCH")
    _require(event.kind in NEGATIVE, "SOURCE_MISMATCH")
    source = registry.sources[-1]
    _match(event, source, anchor)
    _require(event.upper <= anchor.lower, "TIME_ORDER")
    if event.kind == "CONTRADICTION" or event.upper <= cut.lower:
        return "WITHDRAW_RELIANCE"
    if event.kind == "CANCELLED" and event.lower > cut.upper:
        for window in cut.windows:
            if (window.source_id, window.source_epoch) == (event.source_id, event.source_epoch):
                if event.sequence <= window.last_sequence:
                    return "BLOCK_RELIANCE"
        return "AFTER_CUT_CANCEL_NO_REOPEN"
    return "BLOCK_RELIANCE"
