"""D5h2. Disposable, one-owner authenticated historical readback."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from threading import Lock

from security_cgroup_admission import (
    ApprovalPair, Current, FixtureSupervisor, Submission, _complete, _derive,
    _immutable, _require,
)
from security_cgroup_source_evidence import ExpectedEvent, SourceKey
from security_cgroup_store import LabStore, MAX_JOURNAL
from security_cgroup_store_model import (
    Receipt, Witness, canonical, evidence_record, fingerprint,
    validate_request, validate_witness,
)


@dataclass(frozen=True, slots=True)
class _Entry:
    current: Current
    event: ExpectedEvent
    source: SourceKey
    submission: Submission
    receipt: Receipt


def _match(submission, original):
    # No equality dispatch to caller-defined objects or mutable byte aliases.
    _complete(submission, Submission)
    for field in ("request", "observation", "record", "signature"):
        value = getattr(submission, field)
        _require(type(value) is bytes and value == getattr(original, field), "HISTORY_CONFLICT")
    pair = submission.approvals
    if original.approvals is None:
        _require(pair is None, "HISTORY_CONFLICT")
    else:
        _complete(pair, ApprovalPair)
        for field in ApprovalPair.__slots__:
            value = getattr(pair, field)
            _require(type(value) is bytes and value == getattr(original.approvals, field),
                     "HISTORY_CONFLICT")


def _reconstruct(entry, snapshot, proof, request):
    old = entry.current.witness
    scope = entry.current.scope
    rows = snapshot["journal"]
    _require(0 < old.revision < len(rows), "HISTORY_POSITION")
    row = rows[old.revision]
    record = row["record"]
    _require(row["revision"] == old.revision + 1 and record["previous_store"] == old.digest
             and row["run_id"] == scope.run_id and row["seq"] == scope.head_version + 1
             and canonical(record["request"]) == entry.submission.request
             and canonical(record["evidence"]) == canonical(evidence_record(proof)),
             "HISTORY_POSITION")
    # Cancellation may have been signed against a much earlier head.
    prior = next((r for r in reversed(rows[:old.revision]) if r["run_id"] == scope.run_id), None)
    _require(prior is not None and (prior["seq"], prior["digest"]) ==
             (scope.head_version, scope.head_sha256), "HISTORY_POSITION")
    digest = fingerprint("d5d-position-v1", (old.digest + row["digest"]).encode("ascii"))
    position = Witness(old.store_id, old.epoch, row["revision"], digest)
    result = Receipt(request["request_id"], scope.run_id, row["seq"], row["digest"], position, None)
    ack = entry.receipt
    _complete(ack, Receipt)
    validate_witness(ack.witness)
    # Dataclass equality can dispatch to a field's custom comparison.
    # Both admitted operations are nonterminal, including stale cancellation.
    _require(type(ack.request_id) is str and type(ack.run_id) is str
             and type(ack.digest) is str and ack.outcome is None
             and type(ack.version) is int and ack.historical is False and ack == result,
             "HISTORY_RECEIPT")
    return replace(result, historical=True)


class HistoryFixture:
    """Trusted harness owns this wrapper exclusively, including its store."""

    def __init__(self, *, store, current, expected, envelope, actors):
        _require(type(store) is LabStore)
        self._store = store
        self._owner = FixtureSupervisor(current=current, expected=expected,
                                        envelope=envelope, actors=actors)
        self._gate = Lock()
        self._entries = {}

    @contextmanager
    def _exclusive(self):
        _require(self._gate.acquire(blocking=False), "SUPERVISOR_BUSY")
        try:
            yield
        finally:
            self._gate.release()

    def publish(self, current):
        with self._exclusive():
            self._owner.publish(current)

    def admit(self, submission, *, event, source):
        with self._exclusive():
            current = self._owner._current
            ack = self._owner.admit(self._store, submission, event=event, source=source)
            # Archive availability never gates admission, especially LATCH.
            entries = self._entries
            if entries is not None and len(entries) < MAX_JOURNAL and ack.request_id not in entries:
                if event.operation == "LATCH":
                    submission = replace(submission, approvals=None)
                    current = replace(current, approval_context=None)
                entries[ack.request_id] = _Entry(current, event, source, submission, ack)
            return ack

    def historical(self, submission):
        """Read a prior acknowledgment at the current witnessed snapshot."""
        with self._exclusive():
            owner = self._owner
            _require(not owner._blocked and not owner._normal_blocked, "RECONCILIATION_REQUIRED")
            _complete(submission, Submission)
            request = validate_request(submission.request)
            entries = self._entries
            entry = None if entries is None else entries.get(request["request_id"])
            _require(entry is not None, "HISTORY_UNAVAILABLE")
            _match(submission, entry.submission)
            _require(_immutable(entry.current.scope) == _immutable(owner._current.scope),
                     "SCOPE_MISMATCH")
            proof = _derive(entry.current, owner._expected, owner._envelope, owner._actors,
                            submission, entry.event, entry.source)
            # The acknowledged head advances before the next publish. Never
            # use the last published Current as the live continuity witness.
            # D5d snapshot owns its BEGIN/rollback. Never enter it over
            # an existing transaction on the harness connection.
            self._store._usable()
            _require(not self._store._connection.in_transaction, "STORE_BUSY")
            snapshot = self._store.snapshot(witness=owner._witness)
            run = snapshot["runs"].get(owner._expected.run_id)
            _require(run is not None and run["envelope"].encode("ascii") == owner._envelope,
                     "SCOPE_MISMATCH")
            state = run["state"]
            _require((state["version"], state["digest"]) == owner._head, "STALE_HEAD")
            return _reconstruct(entry, snapshot, proof, request)
