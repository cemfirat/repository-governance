"""Real disposable SQLite and Ed25519 tests for historical readback."""

from collections import UserString
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import json
import sqlite3
import sys
import unittest
from unittest.mock import ANY, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_security_cgroup_admission as fixtures
import security_cgroup_admission as admission
import security_cgroup_history as history
from security_cgroup_admission import AdmissionError
from security_cgroup_store import LabStore, StoreError
from security_cgroup_store_model import envelope_bytes

ident = fixtures.ident


class HistoryTests(unittest.TestCase):
    # Reuse the accepted key generation and packet construction without
    # inheriting or discovering the 27 admission tests a second time.
    openssl = staticmethod(fixtures.AdmissionTests.openssl)
    sign = fixtures.AdmissionTests.sign
    seed = fixtures.AdmissionTests.seed
    nominate = fixtures.AdmissionTests.nominate
    packet = fixtures.AdmissionTests.packet
    make_approvals = fixtures.AdmissionTests.make_approvals
    snapshot = fixtures.AdmissionTests.snapshot
    refresh = fixtures.AdmissionTests.refresh

    @classmethod
    def setUpClass(cls):
        fixtures.AdmissionTests.setUpClass.__func__(cls)
        print(f"D5h2 synthetic runtime Python: {sys.version.split()[0]}, SQLite: {sqlite3.sqlite_version}")

    def new_supervisor(self, current):
        return history.HistoryFixture(store=self.store, current=current, expected=self.expected,
                                      envelope=self.envelope, actors=self.actors)

    def setUp(self):
        fixtures.AdmissionTests.setUp(self)
        self.db = self.store._connection
        self.owner = self.supervisor._owner
        self.lookup = self.supervisor.historical
        self.first = self.packet()

    def commit(self, packet):
        submission, event, source = packet
        self.receipt = self.supervisor.admit(submission, event=event, source=source)
        return self.receipt

    def state(self):
        return (self.snapshot(), self.db.total_changes, self.owner._current, self.owner._head,
                self.owner._witness, self.owner._clock_history, self.owner._blocked,
                self.owner._normal_blocked, dict(self.supervisor._entries))

    def test_exact_immediate_and_later_read_only(self):
        original = self.commit(self.first)
        self.assertEqual(self.lookup(self.first[0]), replace(original, historical=True))
        self.refresh(original)
        second = self.packet(detail="GATED", seq=2, request_id=301, evidence_id=401)
        latest = self.commit(second)
        self.db.execute("PRAGMA query_only=ON")
        before = self.state()
        with patch.object(LabStore, "apply", side_effect=AssertionError), \
             patch.object(admission, "verify_source_evidence", wraps=admission.verify_source_evidence) as src, \
             patch.object(admission, "verify_approval_pair", wraps=admission.verify_approval_pair) as pair:
            for _ in range(2):
                for packet, receipt in ((self.first, original), (second, latest)):
                    self.assertEqual(self.lookup(packet[0]), replace(receipt, historical=True))
        self.assertEqual((src.call_count, pair.call_count), (4, 4))
        self.assertEqual(before, self.state())
        self.assertFalse(self.db.in_transaction)

    def test_stale_cancellation_after_expiry_keeps_failure(self):
        late = self.packet(operation="LATCH", detail="CANCELLED", request_id=301, evidence_id=401)
        original = self.commit(self.first)
        self.refresh(original, sequence=11, lower=90, upper=91, context=None)
        result = self.commit(late)
        self.assertEqual(result.version, late[1].version + 2)
        before = self.state()
        with patch.object(admission, "verify_approval_pair", side_effect=AssertionError):
            self.assertEqual(self.lookup(replace(late[0], approvals=None)), replace(result, historical=True))
            with self.assertRaises(AdmissionError):
                self.lookup(late[0])
        self.assertEqual(self.lookup(self.first[0]), replace(original, historical=True))
        self.assertEqual(before, self.state())
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])
        self.refresh(result, sequence=11, lower=90, upper=91, context=None)
        with self.assertRaisesRegex(AdmissionError, "REQUEST_REPLAY"):
            self.commit(late)

    def test_other_run_offsets_global_revision(self):
        first_run = self.receipt
        saved = self.expected, self.envelope, self.envelope_hash
        self.expected = replace(self.expected, run_id=ident(71), grant_id=ident(72),
                                review_id=ident(73), owner_approval_id=ident(74))
        self.envelope = envelope_bytes(self.expected)
        self.envelope_hash = fixtures.digest("d5d-envelope-v1", self.envelope)
        self.receipt = None
        self.seed("ADMIT", {"envelope": self.envelope.decode()}, ("APPROVALS", "NO_ALLOCATION"), "")
        self.expected, self.envelope, self.envelope_hash = saved
        self.receipt = replace(first_run, witness=self.witness)
        self.supervisor = self.new_supervisor(self.nominate(self.receipt))
        result = self.commit(self.first)
        self.assertEqual((result.version, result.witness.revision), (5, 6))
        self.assertEqual(self.supervisor.historical(self.first[0]), replace(result, historical=True))

    def test_same_id_substitutions_and_unknown_never_apply(self):
        self.commit(self.first)
        s = self.first[0]
        before = self.state()
        variants = [self.packet(tick=38)[0], self.packet(request_id=999)[0],
                    self.packet(operation="LATCH", detail="FAILURE")[0],
                    replace(s, approvals=None), replace(s, signature=bytearray(s.signature))]
        for name in ("request", "observation", "record", "signature"):
            variants.append(replace(s, **{name: getattr(s, name) + b"x"}))
        for name in admission.ApprovalPair.__slots__:
            variants.append(replace(s, approvals=replace(s.approvals, **{name: b"x"})))
        seed = self.snapshot()["journal"][0]["record"]["request"]
        variants.append(replace(s, request=fixtures.raw(seed)))
        with patch.object(LabStore, "apply", side_effect=AssertionError):
            for i, variant in enumerate(variants):
                with self.subTest(case=i), self.assertRaises((AdmissionError, StoreError)):
                    self.lookup(variant)
        self.assertEqual(before, self.state())

    def test_private_context_reverification(self):
        result = self.commit(self.first)
        entry = self.supervisor._entries[result.request_id]
        c = entry.current
        bad = [replace(entry, source=replace(entry.source, revoked=True)),
               replace(entry, event=replace(entry.event, owner_actor=ident(100))),
               replace(entry, current=replace(c, registry_sha256="b"*64)),
               replace(entry, current=replace(c, scope=replace(c.scope, grant_id=ident(77)))),
               replace(entry, current=replace(c, witness=replace(c.witness, digest="f"*64))),
               replace(entry, current=replace(c, witness=replace(c.witness, revision=3)))]
        for i, variant in enumerate(bad):
            with self.subTest(case=i), patch.dict(self.supervisor._entries, {result.request_id: variant}):
                with self.assertRaises((AdmissionError, admission.EvidenceError, admission.TrustError, StoreError)):
                    self.lookup(self.first[0])
        with patch.object(self.owner, "_envelope", self.envelope + b"x"):
            with self.assertRaises((AdmissionError, admission.EnvelopeError, StoreError)):
                self.lookup(self.first[0])

    def test_every_ack_field_matters(self):
        r = self.commit(self.first)
        entry = self.supervisor._entries[r.request_id]
        changes = dict(request_id=ident(1), run_id=ident(2), version=6, digest="a"*64,
                       historical=True, outcome="FAILURE")
        variants = [replace(r, **{k: v}) for k, v in changes.items()]
        for key, value in dict(store_id=ident(50), epoch=ident(51), revision=4,
                               digest="b"*64, available=False).items():
            variants.append(replace(r, witness=replace(r.witness, **{key: value})))
        for i, receipt in enumerate(variants):
            with self.subTest(case=i), patch.dict(self.supervisor._entries,
                                                  {r.request_id: replace(entry, receipt=receipt)}):
                with self.assertRaises((AdmissionError, StoreError)):
                    self.lookup(self.first[0])

    def test_validly_resigned_substitutions_and_archive_signature_recheck(self):
        r = self.commit(self.first)
        original = self.first[0]
        record = json.loads(original.approvals.owner_record)
        record["decision_id"] = ident(555)
        body = fixtures.raw(record)
        sig = self.sign(0, "repository-governance:d5e:approval:v1", body)
        altered = replace(original, approvals=replace(original.approvals, owner_record=body,
                                                       owner_signature=sig))
        with self.assertRaisesRegex(AdmissionError, "HISTORY_CONFLICT"):
            self.lookup(altered)
        entry = self.supervisor._entries[r.request_id]
        for packet, error in ((altered, admission.ApprovalError),
                              (replace(original, signature=b"x"*64), admission.EvidenceError)):
            with patch.dict(self.supervisor._entries, {r.request_id: replace(entry, submission=packet)}):
                with self.assertRaises(error):
                    self.lookup(packet)

    def test_later_revocation_does_not_restore_authority(self):
        first = self.commit(self.first)
        sources = list(self.current.registry.sources)
        sources[1] = replace(sources[1], revoked=True)
        self.refresh(first, sources=tuple(sources))
        before = self.state()
        self.assertEqual(self.lookup(self.first[0]), replace(first, historical=True))
        self.assertEqual(before, self.state())
        with self.assertRaisesRegex(AdmissionError, "REGISTRY_SOURCE_MISMATCH"):
            self.commit(self.packet(detail="GATED", seq=2, request_id=301, evidence_id=401))
        self.assertEqual(before, self.state())

    def test_negative_lookup_never_restores_normal_progress(self):
        failure = self.packet(operation="LATCH", detail="FAILURE")
        result = self.commit(failure)
        self.refresh(result)
        self.assertEqual(self.lookup(replace(failure[0], approvals=None)), replace(result, historical=True))
        before = self.state()
        with self.assertRaisesRegex(StoreError, "FAILED_RUN"):
            self.commit(self.packet(request_id=301, evidence_id=401))
        self.assertEqual(before, self.state())

    def _reject_ack_fields(self, packet, receipt, variants):
        entries = self.supervisor._entries
        entry = entries[receipt.request_id]
        before = self.state()
        for field, value in variants:
            bad = replace(receipt, **{field: value})
            with self.subTest(field=field, kind=type(value).__name__), patch.dict(
                    entries, {receipt.request_id: replace(entry, receipt=bad)}):
                with self.assertRaisesRegex(AdmissionError, "^HISTORY_RECEIPT$"):
                    self.lookup(packet)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.lookup(packet), replace(receipt, historical=True))

    def test_wildcard_ack_fields_are_not_exact_values(self):
        r = self.commit(self.first)
        self._reject_ack_fields(self.first[0], r, [(field, ANY) for field in
                                ("request_id", "run_id", "digest", "outcome")])

    def test_equal_string_wrappers_are_not_receipt_strings(self):
        class DerivedString(str):
            pass

        r = self.commit(self.first)
        self._reject_ack_fields(self.first[0], r, [
            (field, wrapper(getattr(r, field)))
            for wrapper in (UserString, DerivedString)
            for field in ("request_id", "run_id", "digest")
        ])

    def test_latch_ack_rejects_before_field_comparison(self):
        class ComparisonTrap:
            def __eq__(self, other):
                raise AssertionError("unexpected field comparison")

            __ne__ = __eq__

        packet = self.packet(operation="LATCH", detail="FAILURE")
        r = self.commit(packet)
        self._reject_ack_fields(replace(packet[0], approvals=None), r, [
            (field, ComparisonTrap()) for field in
            ("request_id", "run_id", "digest", "outcome", "version", "historical")
        ])

    def test_malformed_outcome_delivered_through_real_commit(self):
        original = self.store.apply
        delivered = []
        stages = []

        def substitute(*args, fault, **kwargs):
            def forward(stage, receipt):
                stages.append((stage, self.db.in_transaction))
                if stage == "before_commit":
                    delivered.append(replace(receipt, outcome=ANY))
                fault(stage, delivered[0])

            actual = original(*args, fault=forward, **kwargs)
            self.assertIsNone(actual.outcome)
            self.assertEqual(replace(delivered[0], outcome=None), actual)
            return delivered[0]

        with patch.object(self.store, "apply", side_effect=substitute):
            r = self.commit(self.first)
        self.assertEqual(stages, [("before_commit", True), ("after_commit_before_ack", False)])
        self.assertIs(self.supervisor._entries[r.request_id].receipt, delivered[0])
        self.assertIs(r.outcome, ANY)
        self.assertEqual(self.snapshot()["revision"], 5)
        before = self.state()
        with patch.object(LabStore, "apply", side_effect=AssertionError):
            with self.assertRaisesRegex(AdmissionError, "^HISTORY_RECEIPT$"):
                self.lookup(self.first[0])
        self.assertEqual(self.state(), before)

    def test_bad_live_witness_and_head(self):
        old = self.witness
        r = self.commit(self.first)
        for w in (old, replace(r.witness, available=False), replace(r.witness, epoch=ident(71)),
                  replace(r.witness, store_id=ident(70)), replace(r.witness, digest="c"*64)):
            with self.subTest(w=w), patch.object(self.owner, "_witness", w):
                with self.assertRaises(StoreError):
                    self.lookup(self.first[0])
        with patch.object(self.owner, "_head", (r.version - 1, r.digest)):
            with self.assertRaisesRegex(AdmissionError, "STALE_HEAD"):
                self.lookup(self.first[0])
        with patch.object(self.owner, "_normal_blocked", True):
            with self.assertRaisesRegex(AdmissionError, "RECONCILIATION_REQUIRED"):
                self.lookup(self.first[0])
            self.assertTrue(self.owner._normal_blocked)

    def test_competing_commit_before_snapshot(self):
        r = self.commit(self.first)
        self.witness = r.witness
        with LabStore.open(self.directory.name, session_id=self.session) as other:
            with patch.object(self, "store", other):
                self.seed("LATCH", {"reason": "FAILURE", "allocation": "KNOWN"}, ("FAILURE",), self.instance)
        with self.assertRaisesRegex(StoreError, "CONTINUITY_MISMATCH"):
            self.lookup(self.first[0])
        self.assertEqual(self.owner._witness, r.witness)
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_no_rollback_of_existing_transaction_and_writer_lock(self):
        r = self.commit(self.first)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            with self.assertRaisesRegex(AdmissionError, "STORE_BUSY"):
                self.lookup(self.first[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.execute("ROLLBACK")
        with LabStore.open(self.directory.name, session_id=self.session) as other:
            other._connection.execute("BEGIN EXCLUSIVE")
            try:
                with self.assertRaisesRegex(StoreError, "STORAGE_FAILURE"):
                    self.lookup(self.first[0])
            finally:
                other._connection.execute("ROLLBACK")
        self.assertEqual(self.lookup(self.first[0]), replace(r, historical=True))

    def test_read_excludes_publish_admit_and_read(self):
        result = self.commit(self.first)
        current = self.nominate(result, revision=2)
        original = self.store._replay
        calls = []

        def observe(witness):
            self.assertTrue(self.db.in_transaction)
            with ThreadPoolExecutor(max_workers=1) as pool:
                for fn, arg in ((self.supervisor.publish, current), (self.commit, self.first),
                                (self.lookup, self.first[0])):
                    with self.assertRaisesRegex(AdmissionError, "SUPERVISOR_BUSY"):
                        pool.submit(fn, arg).result(timeout=5)
                    calls.append(fn)
            return original(witness)

        with patch.object(self.store, "_replay", side_effect=observe):
            self.assertEqual(self.lookup(self.first[0]), replace(result, historical=True))
        self.assertEqual(len(calls), 3)

    def test_corrupt_journal(self):
        self.commit(self.first)
        self.db.execute("UPDATE journal SET record=? WHERE revision=1", (b"{}",))
        before = self.db.total_changes
        with self.assertRaisesRegex(StoreError, "CORRUPT_HISTORY"):
            self.lookup(self.first[0])
        self.assertEqual(before, self.db.total_changes)

    def test_corrupt_projection(self):
        self.commit(self.first)
        self.db.execute("DELETE FROM sources")
        before = self.db.total_changes
        with self.assertRaisesRegex(StoreError, "CORRUPT_PROJECTION"):
            self.lookup(self.first[0])
        self.assertEqual(before, self.db.total_changes)

    def test_capacity_preserves_earlier_receipt_and_safety(self):
        with patch.object(history, "MAX_JOURNAL", 1):
            first = self.commit(self.first)
            self.refresh(first)
            latch = self.packet(operation="LATCH", detail="FAILURE", request_id=310, evidence_id=410)
            self.commit(latch)
        self.assertEqual(len(self.supervisor._entries), 1)
        self.assertEqual(self.lookup(self.first[0]), replace(first, historical=True))
        with self.assertRaisesRegex(AdmissionError, "HISTORY_UNAVAILABLE"):
            self.lookup(replace(latch[0], approvals=None))
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_archive_absence_and_new_owner(self):
        first = self.commit(self.first)
        other = self.new_supervisor(self.nominate(first, revision=2))
        with self.assertRaisesRegex(AdmissionError, "HISTORY_UNAVAILABLE"):
            other.historical(self.first[0])
        self.refresh(first)
        self.supervisor._entries = None
        with self.assertRaisesRegex(AdmissionError, "HISTORY_UNAVAILABLE"):
            self.lookup(self.first[0])
        self.commit(self.packet(operation="LATCH", detail="FAILURE", request_id=320, evidence_id=420))
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_precommit_denial_creates_no_entry(self):
        bad = self.packet(seq=2)
        before = self.state()
        with self.assertRaisesRegex(StoreError, "SOURCE_SEQUENCE"):
            self.commit(bad)
        with self.assertRaisesRegex(AdmissionError, "HISTORY_UNAVAILABLE"):
            self.lookup(bad[0])
        self.assertEqual(before, self.state())

    def test_lost_ack_blocks_even_prior_reads_and_preserves_safety_path(self):
        first = self.commit(self.first)
        self.refresh(first)
        next_packet = self.packet(detail="GATED", seq=2, request_id=302, evidence_id=402)
        original = self.store.apply
        committed = []

        def lose(*args, **kwargs):
            committed.append(original(*args, **kwargs))
            raise OSError("lost acknowledgment")

        with patch.object(self.store, "apply", side_effect=lose):
            with self.assertRaises(OSError):
                self.commit(next_packet)
        self.assertEqual(list(self.supervisor._entries), [first.request_id])
        for packet in (self.first, next_packet):
            with self.assertRaisesRegex(AdmissionError, "RECONCILIATION_REQUIRED"):
                self.lookup(packet[0])
        self.assertTrue(self.owner._blocked)
        self.receipt, self.witness = committed[0], committed[0].witness
        self.seed("LATCH", {"reason": "FAILURE", "allocation": "KNOWN"}, ("FAILURE",), self.instance)
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_missing_postcommit_hook_is_not_archived(self):
        original = self.store.apply

        def omit(*args, fault, **kwargs):
            def forward(stage, receipt):
                if stage == "before_commit":
                    fault(stage, receipt)
            return original(*args, fault=forward, **kwargs)

        with patch.object(self.store, "apply", side_effect=omit):
            with self.assertRaisesRegex(AdmissionError, "RECONCILIATION_REQUIRED"):
                self.commit(self.first)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM journal").fetchone(), (5,))
        self.assertEqual(self.supervisor._entries, {})
        with self.assertRaisesRegex(AdmissionError, "RECONCILIATION_REQUIRED"):
            self.lookup(self.first[0])


if __name__ == "__main__":
    unittest.main()
