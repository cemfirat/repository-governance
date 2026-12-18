"""D5h1 disposable serialized admission fixture; not operational authority."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from threading import Lock

from security_cgroup_approval import ApprovalError, verify_approval_pair
from security_cgroup_envelope import EnvelopeError, verify_envelope
from security_cgroup_source_evidence import ADVANCE_FACTS, EvidenceError, verify_source_evidence
from security_cgroup_time_closure import TrustError, _scope, _registry, _interval, _counter, _hex
from security_cgroup_store import LabStore, Evidence, Receipt, StoreError, Witness
from security_cgroup_store_model import validate_request, validate_witness

MAX_OBSERVATION_AGE = 4  # synthetic ticks, normal advancement only
MAX_CLOCK_HISTORY = 64  # unresolved anchor intervals per supervisor lifetime


class AdmissionError(RuntimeError):
    """Fixed fixture diagnostics, never submitted material."""


@dataclass(frozen=True, slots=True)
class HistoricalActors:
    owner_actor: str
    reviewer_actor: str
    owner_key_sha256: str
    reviewer_key_sha256: str


@dataclass(frozen=True, slots=True)
class Current:
    # Independently nominated current head, not a D5g historical closure cut.
    scope: object
    sequence: int
    lower: int
    upper: int
    registry_revision: int
    registry_sha256: str
    registry: object
    witness: Witness
    approval_context: object


@dataclass(frozen=True, slots=True)
class ApprovalPair:
    owner_record: bytes
    owner_signature: bytes
    reviewer_record: bytes
    reviewer_signature: bytes


@dataclass(frozen=True, slots=True)
class Submission:
    request: bytes
    observation: bytes
    record: bytes
    signature: bytes
    approvals: ApprovalPair | None


def _require(condition, code="INVALID_ADMISSION"):
    if not condition:
        raise AdmissionError(code)


def _complete(value, cls):
    _require(type(value) is cls and all(hasattr(value, name) for name in cls.__slots__))


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _actor_tuple(actors):
    _complete(actors, HistoricalActors)
    _require(_hex(actors.owner_actor) and _hex(actors.reviewer_actor)
             and actors.owner_actor != actors.reviewer_actor
             and _hex(actors.owner_key_sha256, 64) and _hex(actors.reviewer_key_sha256, 64)
             and actors.owner_key_sha256 != actors.reviewer_key_sha256)
    return (actors.owner_actor, actors.reviewer_actor,
            actors.owner_key_sha256, actors.reviewer_key_sha256)


def _current(current, expected, envelope):
    _complete(current, Current)
    scope_hash = _scope(current.scope)
    _interval(current.lower, current.upper)
    _require(_counter(current.sequence) and _counter(current.registry_revision)
             and _hex(current.registry_sha256, 64))
    _complete(current.witness, Witness)
    validate_witness(current.witness)
    verify_envelope(envelope, expected=expected)
    scope = current.scope
    _require((scope.authority, scope.authority_epoch) ==
             (current.witness.store_id, current.witness.epoch), "AUTHORITY_MISMATCH")
    _require((scope.run_id, scope.grant_id, scope.envelope_sha256) ==
             (expected.run_id, expected.grant_id, _hash(b"d5d-envelope-v1\x00" + envelope)),
             "SCOPE_MISMATCH")
    # Reuse D5g's exact scope and current sample validation. No invented
    # cut digest, verify_closure call or SOURCE_CLOSED fact for active work.
    _registry(current.registry, current, scope_hash)


def _immutable(scope):
    return (scope.authority, scope.authority_epoch, scope.run_id, scope.grant_id,
            scope.envelope_sha256, scope.clock_epoch, scope.not_before, scope.expires)


def _derive(current, expected, envelope, actors, submission, event, source):
    _current(current, expected, envelope)
    identities = _actor_tuple(actors)
    _complete(submission, Submission)
    # D5f validates exact nominations, types, request bytes, observation,
    # facts, source key and signature before any event/source dereference here.
    verify_source_evidence(envelope, submission.request, submission.observation,
                           submission.record, submission.signature, expected=expected,
                           event=event, source=source, now=current.upper)
    scope = current.scope
    _require(event.operation in ("ADVANCE", "LATCH"), "OUT_OF_SCOPE")
    _require((event.authority, event.authority_epoch) ==
             (scope.authority, scope.authority_epoch), "AUTHORITY_MISMATCH")
    _require((event.owner_actor, event.reviewer_actor, event.owner_key_sha256,
              event.reviewer_key_sha256) == identities, "ACTOR_MISMATCH")
    registered = current.registry.sources[1 if event.operation == "ADVANCE" else 2]
    _require((source.source_id, source.source_epoch, source.actor, source.role,
              _hash(source.public_der), source.valid_from, source.valid_until, source.revoked) ==
             (registered.source_id, registered.source_epoch, registered.actor, registered.role,
              registered.key_sha256, registered.valid_from, registered.valid_until, registered.revoked),
             "REGISTRY_SOURCE_MISMATCH")
    _require(event.observed_tick <= current.lower, "TIME_ORDER")
    # Stale authenticated cancellation is resolved by the D5d replay model
    # against a known historical head; no other stale operation is eligible.
    if (event.operation, event.detail) != ("LATCH", "CANCELLED"):
        _require((event.version, event.previous) == (scope.head_version, scope.head_sha256), "STALE_HEAD")
    if event.operation == "ADVANCE":
        _require(scope.not_before <= event.observed_tick <= current.lower
                 and current.upper < scope.expires
                 and current.upper - event.observed_tick <= MAX_OBSERVATION_AGE, "INELIGIBLE_TIME")
        pair = submission.approvals
        _complete(pair, ApprovalPair)
        context = current.approval_context
        verify_approval_pair(envelope, pair.owner_record, pair.owner_signature,
                             pair.reviewer_record, pair.reviewer_signature,
                             expected=expected, context=context)
        _require((context.authority, context.epoch, context.not_before, context.expires, context.now) ==
                 (scope.authority, scope.authority_epoch, scope.not_before, scope.expires, current.upper),
                 "APPROVAL_CONTEXT_MISMATCH")
        _require((context.owner.actor, context.reviewer.actor, _hash(context.owner.public_der),
                  _hash(context.reviewer.public_der)) == identities, "ACTOR_MISMATCH")
        facts = ("CURRENT_AUTHORITY", "ELIGIBLE", *ADVANCE_FACTS[event.detail])
    else:
        # Never inspect positive approval material or the original deadline.
        facts = ("CURRENT_AUTHORITY", event.detail)
    return Evidence(expected.run_id, expected.grant_id, scope.envelope_sha256,
                    event.instance_id, event.owner_actor, event.reviewer_actor,
                    event.source_id, event.source_epoch, event.source_sequence,
                    event.evidence_id, tuple(sorted(facts)), authenticated=True)


class FixtureSupervisor:
    """One trusted in-process fixture owner; no multiprocess fencing claim.

    All nominations are stable independent fixture inputs. Only the harness
    owns this object, the disposable store and publish(). Do not expose it
    or D5d's raw apply to a guest. No real clock or key registry is acquired.
    """

    def __init__(self, *, current, expected, envelope, actors):
        _current(current, expected, envelope)
        _actor_tuple(actors)
        self._lock = Lock()
        self._current = current
        self._expected, self._envelope, self._actors = expected, envelope, actors
        self._witness = current.witness
        self._head = (current.scope.head_version, current.scope.head_sha256)
        self._blocked = False
        self._normal_blocked = False
        self._clock_history = ((current.sequence, current.lower, current.upper),)

    def _clock_require(self, condition, code="TIME_ORDER"):
        if not condition:
            # Trusted same-scope publication conflicts/overflow cannot be
            # resolved by another publish. Retain the last accepted snapshot;
            # independently authenticated safety admission remains separate.
            self._normal_blocked = True
            raise AdmissionError(code)

    @contextmanager
    def _exclusive(self):
        _require(self._lock.acquire(blocking=False), "SUPERVISOR_BUSY")
        try:
            yield
        finally:
            self._lock.release()

    def publish(self, current):
        """Nominate a fresh current snapshot, not an automatically extended grant."""
        with self._exclusive():
            _require(not self._blocked, "RECONCILIATION_REQUIRED")
            _current(current, self._expected, self._envelope)
            old = self._current
            _require(_immutable(current.scope) == _immutable(old.scope), "SCOPE_MISMATCH")
            _require(current.witness == self._witness and
                     (current.scope.head_version, current.scope.head_sha256) == self._head,
                     "STALE_NOMINATION")
            _require(current.registry_revision >= old.registry_revision and
                     (current.registry_revision != old.registry_revision or
                      current.registry_sha256 == old.registry_sha256), "REGISTRY_MISMATCH")
            self._clock_require((current.sequence == old.sequence and
                                 (current.lower, current.upper) == (old.lower, old.upper)) or
                                (current.sequence > old.sequence and current.lower >= old.upper))
            sample, prior = current.registry, old.registry
            self._clock_require((sample.clock_sequence == prior.clock_sequence and
                                 sample.observed_tick == prior.observed_tick) or
                                (sample.clock_sequence > prior.clock_sequence and
                                 sample.observed_tick >= prior.observed_tick))
            for sequence, lower, upper in self._clock_history:
                if sample.clock_sequence < sequence:
                    self._clock_require(sample.observed_tick <= lower)
                elif sample.clock_sequence == sequence:
                    self._clock_require(sample.observed_tick == lower)
                else:
                    self._clock_require(sample.observed_tick >= upper)
            # Only discard intervals strictly overtaken by a validated sample.
            # Future samples cannot precede that sequence or lower tick, so
            # every discarded upper bound remains satisfied. Retain equal
            # sequence intervals for their upper bound on the next sample.
            history = tuple(item for item in self._clock_history if item[0] >= sample.clock_sequence)
            if current.sequence != old.sequence:
                history += ((current.sequence, current.lower, current.upper),)
            self._clock_require(len(history) <= MAX_CLOCK_HISTORY, "TIME_HISTORY_LIMIT")
            self._clock_history, self._current = history, current

    def admit(self, store, submission, *, event, source):
        """Execute one actual D5d transaction with a fixed in-lock recheck."""
        _require(type(store) is LabStore)
        with self._exclusive():
            _require(not self._blocked, "RECONCILIATION_REQUIRED")
            current = self._current
            _require(current.witness == self._witness and
                     (current.scope.head_version, current.scope.head_sha256) == self._head,
                     "STALE_NOMINATION")
            args = (current, self._expected, self._envelope, self._actors, submission, event, source)
            evidence = _derive(*args)
            _require(event.operation != "ADVANCE" or not self._normal_blocked,
                     "TIME_RECONCILIATION_REQUIRED")
            request = validate_request(submission.request)
            snapshot = store.snapshot(witness=self._witness)
            run = snapshot["runs"].get(self._expected.run_id)
            _require(run is not None and run["envelope"].encode("ascii") == self._envelope,
                     "SCOPE_MISMATCH")
            state = run["state"]
            _require((state["version"], state["digest"]) == self._head, "STALE_HEAD")
            _require((state["owner_actor"], state["reviewer_actor"]) ==
                     (self._actors.owner_actor, self._actors.reviewer_actor), "ACTOR_MISMATCH")
            _require(not any(row["record"]["request"]["request_id"] == request["request_id"]
                             for row in snapshot["journal"]), "REQUEST_REPLAY")
            checked = None
            hook_state = "WAIT_BEFORE"

            def recheck(stage, receipt):
                nonlocal checked, hook_state
                previous = hook_state
                # Poison the hook sequence before validating each transition;
                # even a swallowed callback error cannot later yield success.
                hook_state = "INVALID"
                _require(type(stage) is str, "RECEIPT_MISMATCH")
                if stage == "before_commit":
                    _require(previous == "WAIT_BEFORE", "RECEIPT_MISMATCH")
                    # D5d is in BEGIN IMMEDIATE with uncommitted changes;
                    # its replay and compare-and-set already succeeded.
                    _require(self._current is current and self._witness == current.witness,
                             "STALE_NOMINATION")
                    _require(_derive(*args) == evidence, "EVIDENCE_CHANGED")
                    _require(type(receipt) is Receipt and not receipt.historical and
                             receipt.request_id == request["request_id"] and
                             receipt.run_id == current.scope.run_id and
                             receipt.version == current.scope.head_version + 1 and
                             receipt.witness.store_id == current.witness.store_id and
                             receipt.witness.epoch == current.witness.epoch and
                             receipt.witness.revision == current.witness.revision + 1,
                             "RECEIPT_MISMATCH")
                    validate_witness(receipt.witness)
                    checked = receipt
                    hook_state = "WAIT_AFTER"
                else:
                    _require(stage == "after_commit_before_ack" and previous == "WAIT_AFTER"
                             and checked is not None and checked is receipt, "RECEIPT_MISMATCH")
                    hook_state = "ACKNOWLEDGED"

            # Fail closed through the entire commit/acknowledgment boundary.
            # Clear only after the actual receipt updates the fixture witness,
            # or D5d confirms a known precommit denial/rollback.
            self._blocked = True
            try:
                receipt = store.apply(submission.request, expected=self._expected,
                                      evidence=evidence, witness=self._witness, fault=recheck)
            except (StoreError, AdmissionError, ApprovalError, EvidenceError, TrustError, EnvelopeError):
                # A denial alone is not proof of rollback. Re-read the complete
                # committed snapshot under the original independent witness.
                # A poisoned connection or ambiguous commit cannot clear this.
                try:
                    if store.snapshot(witness=self._witness) == snapshot:
                        self._blocked = False
                except Exception:
                    pass
                raise
            # D5d's historical duplicate path bypasses the before-commit hook.
            # It is deliberately not a fresh admission here.
            _require(hook_state == "ACKNOWLEDGED" and checked is not None
                     and receipt is checked and not receipt.historical, "RECONCILIATION_REQUIRED")
            self._witness = receipt.witness
            self._head = (receipt.version, receipt.digest)
            self._blocked = False
            return receipt
