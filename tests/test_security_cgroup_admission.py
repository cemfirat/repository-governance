"""Actual disposable D5d transactions with ephemeral D5e/D5f signatures."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_admission as admission
from security_cgroup_admission import AdmissionError, ApprovalPair, Current, FixtureSupervisor, HistoricalActors, Submission
from security_cgroup_approval import ApprovalContext, ApprovalError, TrustedKey
from security_cgroup_envelope import ArtifactDigests, ExpectedEnvelope, RoleReservation
from security_cgroup_source_evidence import EvidenceError, ExpectedEvent, SourceKey
from security_cgroup_store import LabStore, StoreError
from security_cgroup_store_model import Evidence, ZERO_DIGEST, encode_request, envelope_bytes
from security_cgroup_time_closure import Registry, Scope, Source, TrustError


def ident(n):
    return f"{n:032x}"


def raw(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def digest(domain, value):
    return sha(domain.encode("ascii") + b"\x00" + value)


class AdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        print(f"D5h1 synthetic runtime Python: {sys.version.split()[0]}, SQLite: {sqlite3.sqlite_version}", flush=True)
        subprocess.run(["/usr/bin/openssl", "version"], check=True, timeout=5)
        cls.keys = tempfile.TemporaryDirectory(prefix="d5h-keys-", dir="/tmp")
        cls.addClassCleanup(cls.keys.cleanup)
        cls.der = []
        for n in range(5):
            name = Path(cls.keys.name) / str(n)
            cls.openssl("genpkey", "-algorithm", "ED25519", "-out", str(name))
            cls.der.append(cls.openssl("pkey", "-in", str(name), "-pubout", "-outform", "DER"))

    @staticmethod
    def openssl(*args):
        return subprocess.run(["/usr/bin/openssl", *args], check=True, timeout=5,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C",
                                                            "OPENSSL_CONF": "/dev/null"}).stdout

    def sign(self, n, domain, body):
        with tempfile.TemporaryDirectory(prefix="d5h-sign-", dir="/tmp") as directory:
            message = Path(directory) / "message"
            message.write_bytes(domain.encode("ascii") + b"\x00" + body)
            return self.openssl("pkeyutl", "-sign", "-rawin", "-inkey",
                                str(Path(self.keys.name) / str(n)), "-in", str(message))

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="d5h-db-", dir="/tmp")
        self.addCleanup(self.directory.cleanup)
        self.authority, self.epoch, self.session, self.clock = map(ident, (6, 7, 8, 9))
        self.expected = ExpectedEnvelope(ident(1), ident(2), ident(3), ident(4),
                                        ArtifactDigests(*(f"{n:064x}" for n in range(1, 9))),
                                        RoleReservation(1001, 1001), RoleReservation(1002, 1002))
        self.instance = ident(5)
        self.envelope = envelope_bytes(self.expected)
        self.envelope_hash = digest("d5d-envelope-v1", self.envelope)
        self.actors = HistoricalActors(ident(10), ident(11), sha(self.der[0]), sha(self.der[1]))
        self.source_keys = tuple(SourceKey(ident(20+n), ident(30+n), ident(40+n), role,
                                           self.der[n], 0, 200, False)
                                 for n, role in enumerate(("DISPOSITION_OBSERVER", "RUNTIME_OBSERVER",
                                                           "SAFETY_OBSERVER"), 2))
        self.store = LabStore.create(self.directory.name, store_id=self.authority, epoch=self.epoch,
                                     session_id=self.session)
        self.addCleanup(self.store.close)
        self.receipt = None
        self.seed_seq = 0
        self.witness = self.store.initial_witness
        self.seed("ADMIT", {"envelope": self.envelope.decode()}, ("APPROVALS", "NO_ALLOCATION"), "")
        self.seed("CONSUME", {}, ("ELIGIBLE", "APPROVALS"), "")
        self.seed("ALLOCATION_INTENT", {}, ("ELIGIBLE",), "")
        binding = raw({**json.loads(self.envelope), "kind": "instance-binding", "instance_id": self.instance})
        self.seed("BIND", {"instance_id": self.instance, "binding": binding.decode()},
                  ("ELIGIBLE", "ALLOC_CONFIRMED", "BOOT"), self.instance)
        self.current = self.nominate(self.receipt)
        self.supervisor = self.new_supervisor(self.current)
        self.approvals = self.make_approvals()

    def seed(self, operation, data, facts, instance):
        self.seed_seq += 1
        evidence = Evidence(self.expected.run_id, self.expected.grant_id, self.envelope_hash, instance,
                            self.actors.owner_actor, self.actors.reviewer_actor, ident(60), ident(61),
                            self.seed_seq, ident(100+self.seed_seq), tuple(sorted((*facts, "CURRENT_AUTHORITY"))))
        req = encode_request(operation=operation, expected=self.expected, request_id=ident(200+self.seed_seq),
                             version=self.receipt.version if self.receipt else 0,
                             previous=self.receipt.digest if self.receipt else ZERO_DIGEST, evidence=evidence, data=data)
        self.receipt = self.store.apply(req, expected=self.expected, evidence=evidence, witness=self.witness)
        self.witness = self.receipt.witness
        return self.receipt

    def nominate(self, receipt, *, lower=40, upper=41, sequence=10, revision=1,
                 sample=None, sources=None, context=True):
        scope = Scope(self.authority, self.epoch, self.expected.run_id, self.expected.grant_id,
                      self.envelope_hash, receipt.version, receipt.digest, self.clock, 20, 80)
        records = tuple(Source(k.source_id, k.source_epoch, k.actor, k.role, sha(k.public_der),
                               k.valid_from, k.valid_until, k.revoked) for k in self.source_keys)
        reg = Registry(digest("d5g-scope-v1", raw(asdict(scope))), revision,
                       *(sample or (sequence, lower)), records if sources is None else sources)
        if context is True:
            context = ApprovalContext(self.authority, self.epoch,
                                      TrustedKey(self.actors.owner_actor, "OWNER", self.der[0], 0, 200, False),
                                      TrustedKey(self.actors.reviewer_actor, "REVIEWER", self.der[1], 0, 200, False),
                                      20, 80, upper)
        return Current(scope, sequence, lower, upper, revision, digest("d5g-registry-v1", raw(asdict(reg))),
                       reg, receipt.witness, context)

    def new_supervisor(self, current):
        return FixtureSupervisor(current=current, expected=self.expected, envelope=self.envelope, actors=self.actors)

    def make_approvals(self):
        parts = []
        for n, actor, role, decision in ((0, self.actors.owner_actor, "OWNER", self.expected.owner_approval_id),
                                         (1, self.actors.reviewer_actor, "REVIEWER", self.expected.review_id)):
            body = raw(dict(schema=1, kind="synthetic-approval", decision="APPROVE", role=role, actor=actor,
                            key_sha256=sha(self.der[n]), authority=self.authority, epoch=self.epoch,
                            run_id=self.expected.run_id, grant_id=self.expected.grant_id, decision_id=decision,
                            envelope_sha256=self.envelope_hash, run_policy=self.expected.artifacts.run_policy,
                            not_before=20, expires=80))
            parts += [body, self.sign(n, "repository-governance:d5e:approval:v1", body)]
        return ApprovalPair(*parts)

    def packet(self, *, operation="ADVANCE", detail="RESOURCES_BOUND", head=None, seq=1,
               request_id=300, evidence_id=400, tick=39, previous=None):
        head = self.receipt if head is None else head
        source = self.source_keys[2 if operation == "LATCH" else 1]
        if operation == "ADVANCE":
            data = {"successor": detail}
            facts = {"RESOURCES_BOUND": ["RESOURCES"], "GATED": ["GATES", "IDENTITIES"],
                     "PLACED": ["PLACEMENT", "READINESS"], "CLEANUP": ["PROBE_COMPLETE"]}[detail]
        elif operation == "LATCH":
            data, facts = {"reason": detail, "allocation": "KNOWN"}, [detail]
        else:
            data, facts = {"kind": "NORMAL"}, ["NORMAL_CLEANUP", "REAP"]
        observation = b"disposable fixture observation"
        event = ExpectedEvent(self.authority, self.epoch, self.actors.owner_actor, self.actors.reviewer_actor,
                              self.actors.owner_key_sha256, self.actors.reviewer_key_sha256, source.source_id,
                              source.source_epoch, seq, ident(evidence_id), ident(request_id), head.version,
                              previous or head.digest, self.instance, operation, detail,
                              "KNOWN" if operation == "LATCH" else "", tick,
                              digest("d5f-observation-v1", observation))
        req = dict(schema=1, request_id=event.request_id, run_id=self.expected.run_id,
                   grant_id=self.expected.grant_id, operation=operation, version=event.version,
                   previous=event.previous, source_id=source.source_id, source_epoch=source.source_epoch,
                   source_sequence=seq, evidence_id=event.evidence_id, data=data)
        body = raw({**req, "kind": "synthetic-source-evidence", "authority": self.authority,
                    "authority_epoch": self.epoch, "owner_actor": event.owner_actor,
                    "reviewer_actor": event.reviewer_actor, "owner_key_sha256": event.owner_key_sha256,
                    "reviewer_key_sha256": event.reviewer_key_sha256, "source_actor": source.actor,
                    "source_role": source.role, "source_key_sha256": sha(source.public_der),
                    "envelope_sha256": self.envelope_hash, "request_sha256": digest("d5f-request-v1", raw(req)),
                    "instance_id": self.instance, "facts": facts, "observed_tick": tick,
                    "observation_sha256": event.observation_sha256})
        sig = self.sign(4 if operation == "LATCH" else 3, "repository-governance:d5f:evidence:v1", body)
        return Submission(raw(req), observation, body, sig, self.approvals), event, source

    def admit(self, packet, store=None):
        submission, event, source = packet
        return self.supervisor.admit(self.store if store is None else store, submission, event=event, source=source)

    def snapshot(self):
        return self.store.snapshot(witness=self.receipt.witness)

    def refresh(self, receipt, **kwargs):
        self.receipt, self.witness = receipt, receipt.witness
        self.current = self.nominate(receipt, revision=self.current.registry_revision + 1, **kwargs)
        self.supervisor.publish(self.current)

    def denied(self, packet, error, code):
        before = self.snapshot()
        with self.assertRaisesRegex(error, "^" + code + "$"):
            self.admit(packet)
        self.assertEqual(self.snapshot(), before)

    def test_four_normal_edges_and_real_recheck(self):
        prior = self.snapshot()
        calls = []
        original = admission.verify_source_evidence
        def observe(*args, **kwargs):
            calls.append(self.store._connection.in_transaction)
            return original(*args, **kwargs)
        with patch.object(admission, "verify_source_evidence", side_effect=observe), \
             patch.object(admission, "verify_approval_pair", wraps=admission.verify_approval_pair) as approvals:
            result = self.admit(self.packet())
        self.assertEqual(calls, [False, True])
        self.assertEqual(approvals.call_count, 2)
        self.assertIsNone(result.outcome)
        self.assertFalse(result.historical)
        self.refresh(result)
        after = self.snapshot()
        self.assertEqual(after["runs"][self.expected.run_id]["state"]["phase"], "RESOURCES_BOUND")
        self.assertEqual(after["journal"][-1]["record"]["evidence"]["facts"], ["CURRENT_AUTHORITY", "ELIGIBLE", "RESOURCES"])
        for field in ("effects", "tombstones", "reservations", "results", "incidents"):
            self.assertEqual(after[field], prior[field])
        for n, detail in enumerate(("GATED", "PLACED"), 2):
            self.refresh(self.admit(self.packet(detail=detail, seq=n, request_id=300+n, evidence_id=400+n)))
        # These separate D5d fixture-only seed operations are NOT adapter dispatch.
        self.seed("RELEASE_INTENT", {}, ("ELIGIBLE", "IDENTITIES", "GATES", "PLACEMENT", "READINESS"), self.instance)
        self.seed("OBSERVE_RELEASE", {}, ("ELIGIBLE", "RELEASE_CONFIRMED"), self.instance)
        self.current = self.nominate(self.receipt, revision=10)
        self.supervisor = self.new_supervisor(self.current)
        self.refresh(self.admit(self.packet(detail="CLEANUP", seq=4, request_id=304, evidence_id=404)))
        self.assertEqual(self.snapshot()["runs"][self.expected.run_id]["state"]["phase"], "CLEANUP")

    def test_signature_and_byte_substitutions(self):
        packet = self.packet()
        s, e, k = packet
        for field, value, code in (("request", s.request+b" ", "REQUEST_MISMATCH"),
                                   ("observation", b"other", "OBSERVATION_MISMATCH"),
                                   ("record", s.record+b" ", "EVIDENCE_MISMATCH"),
                                   ("signature", bytes(64), "SIGNATURE_REJECTED")):
            self.denied((replace(s, **{field: value}), e, k), EvidenceError, code)
        for field in ("owner_signature", "reviewer_signature"):
            self.denied((replace(s, approvals=replace(s.approvals, **{field: bytes(64)})), e, k),
                        ApprovalError, "SIGNATURE_REJECTED")
        self.denied((s, replace(e, evidence_id=ident(999)), k), EvidenceError, "REQUEST_MISMATCH")

    def test_positive_registry_revocation_and_age(self):
        packet = self.packet()
        records = self.current.registry.sources
        self.supervisor.publish(self.nominate(self.receipt, revision=2, sources=(records[0], replace(records[1], revoked=True), records[2])))
        self.denied(packet, AdmissionError, "REGISTRY_SOURCE_MISMATCH")
        context = replace(self.current.approval_context, owner=replace(self.current.approval_context.owner, revoked=True))
        self.supervisor.publish(self.nominate(self.receipt, revision=3, context=context))
        self.denied(packet, ApprovalError, "INVALID_TRUST_CONTEXT")
        self.supervisor.publish(self.nominate(self.receipt, revision=4, lower=44, upper=45, sequence=11))
        self.denied(packet, AdmissionError, "INELIGIBLE_TIME")
        self.supervisor.publish(self.nominate(self.receipt, revision=5, lower=79, upper=80, sequence=12))
        self.denied(self.packet(tick=79), AdmissionError, "INELIGIBLE_TIME")

    def test_stale_cancellation_after_expiry_without_approvals(self):
        late = self.packet(operation="LATCH", detail="CANCELLED", request_id=311, evidence_id=411)
        advance = self.packet()
        result = self.admit(advance)
        with self.assertRaisesRegex(AdmissionError, "^STALE_NOMINATION$"):
            self.admit(advance)
        records = self.current.registry.sources
        self.receipt = result
        self.current = self.nominate(result, revision=2, lower=90, upper=91, sequence=11,
                                    sources=(replace(records[0], revoked=True), replace(records[1], revoked=True), records[2]), context=None)
        self.supervisor.publish(self.current)
        s, e, k = late
        result = self.admit((replace(s, approvals=None), e, k))
        self.receipt = result
        state = self.snapshot()["runs"][self.expected.run_id]["state"]
        self.assertTrue(state["failed"] and state["cancelled"] and state["release_disabled"])
        self.assertEqual(self.snapshot()["journal"][-1]["record"]["evidence"]["facts"], ["CANCELLED", "CURRENT_AUTHORITY"])
        self.supervisor.publish(self.nominate(result, revision=3, lower=90, upper=91, sequence=11, context=None))
        self.denied((replace(s, approvals=None), e, k), AdmissionError, "REQUEST_REPLAY")

    def test_bad_historical_head_and_sticky_failure(self):
        self.denied(self.packet(operation="LATCH", detail="CANCELLED", previous="a"*64), StoreError, "STALE_HEAD")
        self.refresh(self.admit(self.packet(operation="LATCH", detail="FAILURE")))
        self.denied(self.packet(request_id=301, evidence_id=401), StoreError, "FAILED_RUN")

    def test_stale_non_cancel_and_source_gap(self):
        stale = self.packet(detail="GATED", seq=2, request_id=301, evidence_id=401)
        self.denied(self.packet(seq=2), StoreError, "SOURCE_SEQUENCE")
        self.refresh(self.admit(self.packet()))
        self.denied(stale, AdmissionError, "STALE_HEAD")
        self.denied(self.packet(detail="GATED", seq=1, request_id=301, evidence_id=401), StoreError, "SOURCE_SEQUENCE")

    def test_before_commit_denial_rolls_back_all_rows(self):
        before = self.snapshot()
        original = admission.verify_approval_pair
        calls = []
        def fail_second(*args, **kwargs):
            calls.append(self.store._connection.in_transaction)
            if len(calls) == 2:
                self.assertEqual(self.store._connection.execute("SELECT COUNT(*) FROM journal").fetchone()[0], before["revision"]+1)
                raise ApprovalError("VERIFIER_UNAVAILABLE")
            return original(*args, **kwargs)
        with patch.object(admission, "verify_approval_pair", side_effect=fail_second):
            self.denied(self.packet(), ApprovalError, "VERIFIER_UNAVAILABLE")
        self.assertEqual(calls, [False, True])
        self.assertEqual(self.snapshot(), before)
        self.refresh(self.admit(self.packet(operation="LATCH", detail="FAILURE")))
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_concurrent_supervisor_busy_during_real_transaction(self):
        entered, release = Event(), Event()
        original = admission.verify_source_evidence
        packet = self.packet()
        def worker():
            with LabStore.open(self.directory.name, session_id=self.session) as connection:
                def hold(*args, **kwargs):
                    if connection._connection.in_transaction:
                        entered.set()
                        if not release.wait(5):
                            raise AssertionError("barrier timeout")
                    return original(*args, **kwargs)
                with patch.object(admission, "verify_source_evidence", side_effect=hold):
                    return self.admit(packet, connection)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(worker)
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaisesRegex(AdmissionError, "^SUPERVISOR_BUSY$"):
                    self.supervisor.publish(self.current)
                with self.assertRaisesRegex(AdmissionError, "^SUPERVISOR_BUSY$"):
                    self.admit(packet)
            finally:
                release.set()
            result = pending.result(timeout=10)
        self.refresh(result)
        self.assertEqual(self.snapshot()["revision"], 5)

    def test_lost_ack_blocks_until_independent_reconciliation(self):
        original = LabStore.apply
        committed = []
        def lose(store, *args, **kwargs):
            committed.append(original(store, *args, **kwargs))
            raise OSError("synthetic lost acknowledgment")
        packet = self.packet()
        with patch.object(LabStore, "apply", lose):
            with self.assertRaises(OSError):
                self.admit(packet)
        with self.assertRaisesRegex(AdmissionError, "^RECONCILIATION_REQUIRED$"):
            self.supervisor.publish(self.nominate(committed[0], revision=2))
        with self.assertRaisesRegex(AdmissionError, "^RECONCILIATION_REQUIRED$"):
            self.admit(packet)
        self.receipt, self.witness = committed[0], committed[0].witness
        self.assertEqual(self.snapshot()["revision"], 5)
        # Independent D5d synthetic safety path is not locked by this adapter.
        self.seed("LATCH", {"reason": "FAILURE", "allocation": "KNOWN"}, ("FAILURE",), self.instance)
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_other_writer_before_apply_breaks_witness(self):
        original = LabStore.apply
        changed = []
        def race(store, *args, **kwargs):
            with LabStore.open(self.directory.name, session_id=self.session) as other:
                proof = Evidence(self.expected.run_id, self.expected.grant_id, self.envelope_hash, self.instance,
                                 self.actors.owner_actor, self.actors.reviewer_actor, ident(60), ident(61), 5,
                                 ident(105), ("CURRENT_AUTHORITY", "FAILURE"))
                request = encode_request(operation="LATCH", expected=self.expected, request_id=ident(205),
                                         version=self.receipt.version, previous=self.receipt.digest, evidence=proof,
                                         data={"reason": "FAILURE", "allocation": "KNOWN"})
                changed.append(original(other, request, expected=self.expected, evidence=proof, witness=self.witness))
            return original(store, *args, **kwargs)
        with patch.object(LabStore, "apply", race):
            with self.assertRaisesRegex(StoreError, "^CONTINUITY_MISMATCH$"):
                self.admit(self.packet())
        with self.assertRaisesRegex(AdmissionError, "^RECONCILIATION_REQUIRED$"):
            self.supervisor.publish(self.nominate(changed[0], revision=2))
        self.receipt = changed[0]
        self.assertEqual(self.snapshot()["revision"], 5)
        self.assertTrue(self.snapshot()["runs"][self.expected.run_id]["state"]["failed"])

    def test_registry_clock_revisions_and_nominations(self):
        for current, error, code in (
                (self.nominate(self.receipt, revision=1, sample=(9, 39)), AdmissionError, "REGISTRY_MISMATCH"),
                (self.nominate(self.receipt, revision=2, lower=40, upper=41, sequence=9), AdmissionError, "TIME_ORDER"),
                (self.nominate(self.receipt, revision=2, lower=40, upper=41, sequence=11), AdmissionError, "TIME_ORDER"),
                (self.nominate(self.receipt, revision=2, lower=42, upper=43, sequence=11, sample=(10, 41)), AdmissionError, "TIME_ORDER"),
                (self.nominate(self.receipt, revision=2, lower=48, upper=49, sequence=11, sample=(10, 40)), TrustError, "STALE_REGISTRY")):
            with self.subTest(code=code, current=current.sequence):
                # Separate fixture supervisors for rejected clock nominations.
                # A contradictory accepted-epoch history cannot be reset by publish.
                supervisor = self.new_supervisor(self.current)
                with self.assertRaisesRegex(error, "^"+code+"$"):
                    supervisor.publish(current)
        self.current = self.nominate(self.receipt, revision=2, lower=42, upper=43, sequence=11)
        self.supervisor.publish(self.current)
        self.denied(self.packet(tick=38), AdmissionError, "INELIGIBLE_TIME")
        self.refresh(self.admit(self.packet(tick=42)), lower=42, upper=43, sequence=11)

    def delayed_clock(self):
        start = self.nominate(self.receipt, lower=40, upper=42, sequence=10, sample=(8, 37))
        self.supervisor = self.new_supervisor(start)
        delayed = self.nominate(self.receipt, lower=43, upper=44, sequence=12, sample=(8, 37))
        self.supervisor.publish(delayed)
        self.supervisor.publish(delayed)
        return delayed

    def test_retained_clock_rejects_all_three_historical_conflicts(self):
        before = self.snapshot()
        for sample in ((10, 41), (9, 41), (11, 41)):
            with self.subTest(sample=sample):
                self.delayed_clock()
                contradictory = self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                               revision=2, sample=sample)
                with self.assertRaisesRegex(AdmissionError, "^TIME_ORDER$"):
                    self.supervisor.publish(contradictory)
                self.assertEqual(self.snapshot(), before)
                self.denied(self.packet(tick=43), AdmissionError, "TIME_RECONCILIATION_REQUIRED")
                # A later consistent sample may refresh negative evidence but
                # must not erase the conflict in this supervisor lifetime.
                self.supervisor.publish(self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                                       revision=2, sample=(12, 43)))
                self.denied(self.packet(tick=43), AdmissionError, "TIME_RECONCILIATION_REQUIRED")

    def test_retained_clock_endpoints_and_safe_pruning(self):
        for sample in ((10, 40), (11, 42), (12, 43)):
            with self.subTest(sample=sample):
                self.delayed_clock()
                current = self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                        revision=2, sample=sample)
                self.supervisor.publish(current)
                self.supervisor.publish(current)
                self.assertEqual(self.supervisor._clock_history,
                                 tuple(item for item in ((10, 40, 42), (12, 43, 44)) if item[0] >= sample[0]))
                if sample[0] == 10:
                    # Equal sequence retained its upper bound: a subsequent
                    # sample at 11/41 still overlaps the older interval.
                    with self.assertRaisesRegex(AdmissionError, "^TIME_ORDER$"):
                        self.supervisor.publish(self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                                               revision=3, sample=(11, 41)))
                elif sample[0] == 11:
                    # Pruned intervals cannot be revisited by a regressed sample.
                    with self.assertRaisesRegex(AdmissionError, "^TIME_ORDER$"):
                        self.supervisor.publish(self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                                               revision=3, sample=(10, 40)))
        # Valid endpoint still permits an actual signed transaction.
        result = self.admit(self.packet(tick=43))
        self.assertEqual(result.version, 5)
        self.receipt = result
        self.assertEqual(self.snapshot()["runs"][self.expected.run_id]["state"]["phase"], "RESOURCES_BOUND")

    def test_retained_clock_survives_head_change_and_allows_latch(self):
        self.delayed_clock()
        self.receipt = self.admit(self.packet(tick=43))
        self.witness = self.receipt.witness
        before = self.snapshot()
        # The new head requires a new registry digest/revision. A repeated
        # old registry sample still cannot discard the old anchor interval.
        self.supervisor.publish(self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                               revision=2, sample=(8, 37)))
        with self.assertRaisesRegex(AdmissionError, "^TIME_ORDER$"):
            self.supervisor.publish(self.nominate(self.receipt, lower=43, upper=44, sequence=12,
                                                   revision=3, sample=(10, 41)))
        self.denied(self.packet(detail="GATED", seq=2, request_id=301, evidence_id=401, tick=43),
                    AdmissionError, "TIME_RECONCILIATION_REQUIRED")
        self.assertEqual(self.snapshot(), before)
        records = self.current.registry.sources
        self.supervisor.publish(self.nominate(self.receipt, lower=90, upper=91, sequence=13,
                                               revision=3, context=None,
                                               sources=(replace(records[0], revoked=True),
                                                        replace(records[1], revoked=True), records[2])))
        submission, event, source = self.packet(operation="LATCH", detail="FAILURE",
                                                 request_id=302, evidence_id=402, tick=90)
        self.receipt = self.admit((replace(submission, approvals=None), event, source))
        after = self.snapshot()
        self.assertEqual(after["revision"], before["revision"] + 1)
        self.assertTrue(after["runs"][self.expected.run_id]["state"]["failed"])

    def test_clock_history_capacity_never_evicts_unreconciled_interval(self):
        before = self.snapshot()
        start = self.nominate(self.receipt, lower=40, upper=40, sequence=10, sample=(8, 37))
        self.supervisor = self.new_supervisor(start)
        for sequence in range(11, 74):
            current = self.nominate(self.receipt, lower=40, upper=40, sequence=sequence, sample=(8, 37))
            self.supervisor.publish(current)
        self.supervisor.publish(current)
        self.assertEqual(len(self.supervisor._clock_history), 64)
        with self.assertRaisesRegex(AdmissionError, "^TIME_HISTORY_LIMIT$"):
            self.supervisor.publish(self.nominate(self.receipt, lower=40, upper=40, sequence=74, sample=(8, 37)))
        self.assertEqual(len(self.supervisor._clock_history), 64)
        self.denied(self.packet(tick=40), AdmissionError, "TIME_RECONCILIATION_REQUIRED")
        # A fresh monotone sample overtakes the old intervals, not a blind
        # eviction. It frees space for safety refresh, not normal progress.
        self.supervisor.publish(self.nominate(self.receipt, lower=40, upper=40, sequence=74, revision=2))
        self.assertEqual(self.supervisor._clock_history, ((74, 40, 40),))
        self.denied(self.packet(tick=40), AdmissionError, "TIME_RECONCILIATION_REQUIRED")
        self.assertEqual(self.snapshot(), before)

    def test_hook_duplicate_or_reordered_before_commit_rolls_back(self):
        original = LabStore.apply
        before = self.snapshot()
        for mode in ("duplicate", "early_after", "wrong_stage"):
            with self.subTest(mode=mode):
                def apply(store, *args, fault, **kwargs):
                    def deliver(stage, receipt):
                        if stage == "before_commit":
                            self.assertTrue(store._connection.in_transaction)
                            if mode == "duplicate":
                                fault(stage, receipt)
                                fault(stage, receipt)
                            elif mode == "early_after":
                                fault("after_commit_before_ack", receipt)
                            else:
                                fault("unknown", receipt)
                        else:
                            fault(stage, receipt)
                    return original(store, *args, fault=deliver, **kwargs)
                with patch.object(LabStore, "apply", apply):
                    self.denied(self.packet(), AdmissionError, "RECEIPT_MISMATCH")
                self.assertEqual(self.snapshot(), before)
        # Confirm known complete rollback is not ambiguous commit recovery.
        self.receipt = self.admit(self.packet())
        self.assertEqual(self.snapshot()["revision"], before["revision"] + 1)

    def postcommit_fault(self, mode, code):
        original = LabStore.apply
        before = self.snapshot()
        committed, stages = [], []
        def apply(store, *args, fault, **kwargs):
            def deliver(stage, receipt):
                stages.append(stage)
                if stage == "before_commit":
                    self.assertTrue(store._connection.in_transaction)
                    if mode not in ("missing_before", "missing_both"):
                        fault(stage, receipt)
                    return
                self.assertFalse(store._connection.in_transaction)
                committed.append(receipt)
                if mode in ("missing", "missing_both"):
                    return
                if mode == "mismatch":
                    fault(stage, replace(receipt))
                    return
                fault(stage, receipt)
                if mode == "duplicate":
                    fault(stage, receipt)
                elif mode == "swallowed_duplicate":
                    try:
                        fault(stage, receipt)
                    except AdmissionError as error:
                        self.assertEqual(str(error), "RECEIPT_MISMATCH")
            result = original(store, *args, fault=deliver, **kwargs)
            return replace(result) if mode == "returned_mismatch" else result
        packet = self.packet()
        with patch.object(LabStore, "apply", apply):
            with self.assertRaisesRegex(AdmissionError, "^" + code + "$"):
                self.admit(packet)
        self.assertEqual(stages, ["before_commit", "after_commit_before_ack"])
        self.assertEqual(len(committed), 1)
        # Actual commit, not a fabricated receipt or replacement reducer.
        with LabStore.open(self.directory.name, session_id=self.session) as reader:
            after = reader.snapshot(witness=committed[0].witness)
        self.assertEqual(after["revision"], before["revision"] + 1)
        self.assertEqual(after["runs"][self.expected.run_id]["state"]["phase"], "RESOURCES_BOUND")
        with self.assertRaisesRegex(AdmissionError, "^RECONCILIATION_REQUIRED$"):
            self.supervisor.publish(self.nominate(committed[0], revision=2))
        with self.assertRaisesRegex(AdmissionError, "^RECONCILIATION_REQUIRED$"):
            self.admit(packet)

    def test_missing_after_commit_notification_blocks(self):
        self.postcommit_fault("missing", "RECONCILIATION_REQUIRED")

    def test_missing_before_commit_notification_blocks(self):
        self.postcommit_fault("missing_before", "RECEIPT_MISMATCH")

    def test_missing_both_notifications_blocks(self):
        self.postcommit_fault("missing_both", "RECONCILIATION_REQUIRED")

    def test_duplicate_after_commit_notification_blocks(self):
        self.postcommit_fault("duplicate", "RECEIPT_MISMATCH")

    def test_mismatched_after_commit_notification_blocks(self):
        self.postcommit_fault("mismatch", "RECEIPT_MISMATCH")

    def test_swallowed_duplicate_notification_still_blocks(self):
        self.postcommit_fault("swallowed_duplicate", "RECONCILIATION_REQUIRED")

    def test_mismatched_return_after_valid_notifications_blocks(self):
        self.postcommit_fault("returned_mismatch", "RECONCILIATION_REQUIRED")

    def test_unsupported_signed_operation_and_bad_phase(self):
        self.denied(self.packet(operation="CLEANUP", detail="NORMAL"), AdmissionError, "OUT_OF_SCOPE")
        self.denied(self.packet(detail="GATED"), StoreError, "MISSING_EVIDENCE")
        self.denied(self.packet(tick=41), AdmissionError, "TIME_ORDER")
        self.denied(self.packet(tick=19), AdmissionError, "INELIGIBLE_TIME")


    def test_validly_resigned_wrong_scope_and_instance(self):
        submission, event, source = self.packet()
        for field, value, error, code in (
                ("authority", ident(901), AdmissionError, "AUTHORITY_MISMATCH"),
                ("authority_epoch", ident(902), AdmissionError, "AUTHORITY_MISMATCH"),
                ("owner_actor", ident(903), AdmissionError, "ACTOR_MISMATCH"),
                ("owner_key_sha256", "a"*64, AdmissionError, "ACTOR_MISMATCH"),
                ("instance_id", ident(904), StoreError, "INSTANCE_MISMATCH")):
            with self.subTest(field=field):
                body = raw({**json.loads(submission.record), field: value})
                changed = replace(submission, record=body, signature=self.sign(3, "repository-governance:d5f:evidence:v1", body))
                self.denied((changed, replace(event, **{field: value}), source), error, code)

    def test_unavailable_witness_and_stale_nomination(self):
        before = self.snapshot()
        current = replace(self.current, witness=replace(self.witness, available=False))
        with self.assertRaisesRegex(StoreError, "^CONTINUITY_UNAVAILABLE$"):
            self.new_supervisor(current)
        with self.assertRaisesRegex(AdmissionError, "^STALE_NOMINATION$"):
            self.supervisor.publish(replace(self.current, witness=replace(self.witness, revision=3)))
        self.assertEqual(self.snapshot(), before)
        result = self.admit(self.packet())
        with self.assertRaisesRegex(AdmissionError, "^STALE_NOMINATION$"):
            self.supervisor.publish(self.current)
        self.refresh(result)

    def test_real_sqlite_writer_contention_blocks_connection(self):
        before = self.snapshot()
        with LabStore.open(self.directory.name, session_id=self.session) as other:
            other._connection.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaisesRegex(StoreError, "^STORAGE_FAILURE$"):
                    self.admit(self.packet())
            finally:
                other._connection.execute("ROLLBACK")
            self.assertEqual(other.snapshot(witness=self.witness), before)
        with self.assertRaisesRegex(AdmissionError, "^RECONCILIATION_REQUIRED$"):
            self.supervisor.publish(self.current)


if __name__ == "__main__":
    unittest.main()
