"""Independent acceptance fixtures for the disposable D5d persistence lab.

All records are synthetic. Database reads in this file are deliberate
test observations/corruptions, never an authority or production interface.
"""

from copy import deepcopy
from dataclasses import replace
import json
import itertools
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_envelope as envelope_model
import security_cgroup_store as storage


RUN = "a" * 32
GRANT = "b" * 32
REVIEW = "c" * 32
OWNER = "d" * 32
INSTANCE = "e" * 32
ARTIFACT_VALUES = {
    "supervisor": "1" * 64, "image": "2" * 64, "manager": "3" * 64,
    "bootstrap": "4" * 64, "controller": "5" * 64, "worker": "6" * 64,
    "boot_policy": "7" * 64, "run_policy": "8" * 64,
}
EXPECTED = envelope_model.ExpectedEnvelope(
    RUN, GRANT, REVIEW, OWNER,
    envelope_model.ArtifactDigests(*[char * 64 for char in "12345678"]),
    envelope_model.RoleReservation(2001, 3001),
    envelope_model.RoleReservation(2002, 3002),
)


def canonical(value):
    """Independent encoder: do not call the implementation's request helper."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def envelope_record(expected=EXPECTED, instance=None):
    record = {
        "schema": 1, "purpose": "synthetic-two-role-denial", "kind": "envelope",
        "run_id": expected.run_id, "grant_id": expected.grant_id,
        "review_id": expected.review_id,
        "owner_approval_id": expected.owner_approval_id,
        "artifacts": dict(ARTIFACT_VALUES),
        "roles": {"controller": {"uid": 2001, "gid": 3001},
                  "worker": {"uid": 2002, "gid": 3002}},
    }
    if instance is not None:
        record.update(kind="instance-binding", instance_id=instance)
    return record


def logical_dump(directory):
    """Compare every persisted table, including journal and auxiliary indexes."""
    with sqlite3.connect(str(Path(directory) / "authority.sqlite3")) as db:
        return tuple(db.iterdump())


def other_expected(**overrides):
    values = {"run_id": "1" * 32, "grant_id": "2" * 32,
              "review_id": REVIEW, "owner_approval_id": "3" * 32}
    values.update(overrides)
    return replace(EXPECTED, **values)


STORE_ID, EPOCH, SESSION = "4" * 32, "5" * 32, "6" * 32
SOURCE, SOURCE_EPOCH = "7" * 32, "8" * 32
OWNER_ACTOR, REVIEWER_ACTOR = "9" * 32, "f" * 32
NEGATIVE_FACTS = ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER",
                  "RELEASE_UNCERTAIN", "RESTART", "CONTRADICTION")
NORMAL_STEPS = (
    ("CONSUME", {}),
    ("ALLOCATION_INTENT", {}),
    ("BIND", {"binding": canonical(envelope_record(instance=INSTANCE)).decode("ascii"),
              "instance_id": INSTANCE}),
    ("ADVANCE", {"successor": "RESOURCES_BOUND"}),
    ("ADVANCE", {"successor": "GATED"}),
    ("ADVANCE", {"successor": "PLACED"}),
    ("RELEASE_INTENT", {}),
    ("OBSERVE_RELEASE", {}),
    ("ADVANCE", {"successor": "CLEANUP"}),
    ("CLEANUP", {"kind": "NORMAL"}),
    ("CLEANUP", {"kind": "DISPOSITION"}),
    ("CLEANUP", {"kind": "CLOSURE"}),
    ("FINALIZE", {}),
)


def required_facts(operation, data, phase="PLAN"):
    """Literal test requirements from the accepted contract and public grammar."""
    facts = {
        "ADMIT": ("APPROVALS", "CURRENT_AUTHORITY", "NO_ALLOCATION"),
        "CONSUME": ("APPROVALS", "CURRENT_AUTHORITY", "ELIGIBLE"),
        "ALLOCATION_INTENT": ("CURRENT_AUTHORITY", "ELIGIBLE"),
        "BIND": ("CURRENT_AUTHORITY", "ELIGIBLE", "ALLOC_CONFIRMED", "BOOT"),
        "RELEASE_INTENT": ("CURRENT_AUTHORITY", "ELIGIBLE", "IDENTITIES",
                           "GATES", "PLACEMENT", "READINESS"),
        "OBSERVE_RELEASE": ("CURRENT_AUTHORITY", "ELIGIBLE", "RELEASE_CONFIRMED"),
        "FINALIZE": ("CURRENT_AUTHORITY", "ELIGIBLE"),
    }
    if operation == "ADVANCE":
        extra = {
            "BOOT_VERIFIED": ("RESOURCES",),
            "RESOURCES_BOUND": ("IDENTITIES", "GATES"),
            "GATED": ("PLACEMENT", "READINESS"),
            "PROBE_RELEASED": ("PROBE_COMPLETE",),
        }.get(phase, ())
        return tuple(sorted(("CURRENT_AUTHORITY", "ELIGIBLE", *extra)))
    if operation == "LATCH":
        return tuple(sorted(("CURRENT_AUTHORITY", data["reason"])))
    if operation == "CLEANUP":
        extra = {
            "NORMAL": ("NORMAL_CLEANUP", "REAP"),
            "DISPOSITION": ("DISPOSITION", "NO_RESOURCES"),
            "NO_ATTEMPT": ("NO_ALLOCATION",),
            "CLOSURE": ("EFFECTS_DISABLED", "SOURCE_CLOSED", "REAP",
                        "POSITIVE_CONTROL", "WORKER_DENIED", "PROTECTED_UNCHANGED",
                        "ELIGIBLE"),
        }[data["kind"]]
        return tuple(sorted(("CURRENT_AUTHORITY", *extra)))
    if operation == "INCIDENT":
        extra = (("CONTRADICTION",) if data["kind"] == "CONTRADICTION"
                 else ("DISPOSITION", "NO_RESOURCES"))
        return tuple(sorted(("CURRENT_AUTHORITY", *extra)))
    return tuple(sorted(facts.get(operation, ("CURRENT_AUTHORITY",))))


class Fixture:
    """One explicitly disposable store and separately held synthetic witness."""

    def __init__(self, *, admit=True):
        self.temporary = tempfile.TemporaryDirectory(prefix="governance-d5d-")
        self.directory = Path(self.temporary.name)
        self.store = storage.LabStore.create(
            self.directory, store_id=STORE_ID, epoch=EPOCH, session_id=SESSION)
        self.connections = [self.store]
        self.witness = self.store.initial_witness
        self.sequence = 0
        self.serial = 16
        self.known_runs = set()
        self.last = None
        if admit:
            self.apply("ADMIT", {"envelope": canonical(envelope_record()).decode("ascii")})

    def close(self):
        for connection in reversed(self.connections):
            connection.close()
        self.temporary.cleanup()

    def peer(self, session_id=SESSION):
        connection = storage.LabStore.open(self.directory, session_id=session_id)
        self.connections.append(connection)
        return connection

    def head(self, expected=EXPECTED, *, store=None):
        return (store or self.store).read(
            expected.run_id, expected=expected, witness=self.witness)

    def prepare(self, operation, data=None, *, expected=EXPECTED, facts=None,
                version=None, previous=None, instance=None, request_id=None,
                source_sequence=None, evidence_id=None, evidence_changes=None):
        data = {} if data is None else deepcopy(data)
        if expected.run_id in self.known_runs:
            head = self.head(expected)
        else:
            head = {"version": 0, "digest": storage.ZERO_DIGEST,
                    "phase": "PLAN", "instance_id": ""}
        self.serial += 1
        if operation == "ADMIT":
            head = {"version": 0, "digest": storage.ZERO_DIGEST,
                    "phase": "PLAN", "instance_id": ""}
        instance = (data.get("instance_id", "") if operation == "BIND"
                    else head["instance_id"]) if instance is None else instance
        evidence = storage.Evidence(
            run_id=expected.run_id, grant_id=expected.grant_id,
            envelope_digest=storage.envelope_digest(canonical(envelope_record(expected))),
            instance_id=instance, owner_actor=OWNER_ACTOR, reviewer_actor=REVIEWER_ACTOR,
            source_id=SOURCE, source_epoch=SOURCE_EPOCH,
            source_sequence=self.sequence + 1 if source_sequence is None else source_sequence,
            evidence_id=evidence_id or f"{self.serial + 1000:032x}",
            facts=required_facts(operation, data, head["phase"]) if facts is None else facts,
        )
        if evidence_changes:
            evidence = replace(evidence, **evidence_changes)
        request = {
            "schema": 1, "request_id": request_id or f"{self.serial:032x}",
            "run_id": expected.run_id, "grant_id": expected.grant_id,
            "operation": operation,
            "version": head["version"] if version is None else version,
            "previous": head["digest"] if previous is None else previous,
            "source_id": evidence.source_id, "source_epoch": evidence.source_epoch,
            "source_sequence": evidence.source_sequence,
            "evidence_id": evidence.evidence_id, "data": data,
        }
        return canonical(request), expected, evidence

    def submit(self, prepared, *, store=None, witness=None, fault=None):
        raw, expected, evidence = prepared
        receipt = (store or self.store).apply(
            raw, expected=expected, evidence=evidence,
            witness=self.witness if witness is None else witness, fault=fault)
        if not receipt.historical:
            self.witness = receipt.witness
            self.sequence = evidence.source_sequence
            self.known_runs.add(expected.run_id)
        self.last = prepared
        return receipt

    def apply(self, operation, data=None, **kwargs):
        return self.submit(self.prepare(operation, data, **kwargs))

    def to_phase(self, target, *, expected=EXPECTED, instance=INSTANCE):
        for _ in range(16):
            head = self.head(expected)
            phase = head["phase"]
            if phase == target:
                return
            commands = {
                "PLAN": ("CONSUME", {}),
                "AUTHORIZED": (
                    ("BIND", {"binding": canonical(envelope_record(expected, instance)).decode("ascii"),
                              "instance_id": instance})
                    if head["allocation_intent"] else ("ALLOCATION_INTENT", {})),
                "BOOT_VERIFIED": ("ADVANCE", {"successor": "RESOURCES_BOUND"}),
                "RESOURCES_BOUND": ("ADVANCE", {"successor": "GATED"}),
                "GATED": ("ADVANCE", {"successor": "PLACED"}),
                "PLACED": (("OBSERVE_RELEASE", {}) if head["release_intent"]
                           else ("RELEASE_INTENT", {})),
                "PROBE_RELEASED": ("ADVANCE", {"successor": "CLEANUP"}),
                "CLEANUP": ("CLEANUP", {"kind": "NORMAL"}),
            }
            if phase not in commands:
                raise AssertionError("Unknown requested fixture phase")
            operation, data = commands[phase]
            self.apply(operation, data, expected=expected)
        raise AssertionError("Fixture progression exceeded its fixed bound")

    def fail_to_disposal(self, reason="FAILURE", allocation=None):
        head = self.head()
        allocation = head["allocation"] if allocation is None else allocation
        self.apply("LATCH", {"reason": reason, "allocation": allocation})
        if self.head()["phase"] == "CLEANUP":
            self.apply("LATCH", {"reason": "FAILURE", "allocation": allocation})
        if self.head()["phase"] != "DISPOSAL_PENDING":
            raise AssertionError("Fixture does not have a faithful failure progression")

    def complete_pass(self):
        self.to_phase("DISPOSAL_PENDING")
        self.apply("CLEANUP", {"kind": "DISPOSITION"})
        self.apply("CLEANUP", {"kind": "CLOSURE"})
        return self.apply("FINALIZE")


class StoreTest(unittest.TestCase):
    def fixture(self, **kwargs):
        fixture = Fixture(**kwargs)
        self.addCleanup(fixture.close)
        return fixture

    def unchanged_rejection(self, fixture, action):
        before = logical_dump(fixture.directory)
        with self.assertRaises(storage.StoreError):
            action()
        self.assertEqual(logical_dump(fixture.directory), before)

    def count(self, fixture, table):
        self.assertIn(table, ("meta", "runs", "journal", "reservations", "tombstones",
                              "effects", "results", "incidents", "sources"))
        with sqlite3.connect(str(fixture.directory / "authority.sqlite3")) as db:
            return db.execute('SELECT count(*) FROM "' + table + '"').fetchone()[0]

    def test_runtime_configuration_is_explicit_and_bounded(self):
        fx = self.fixture()
        info = fx.store.runtime_info
        self.assertEqual(info["python"], sys.version.split()[0])
        self.assertEqual(info["sqlite"], sqlite3.sqlite_version)
        self.assertEqual(info["pragmas"], {
            "journal_mode": "delete", "synchronous": 2,
            "foreign_keys": 1, "trusted_schema": 0, "busy_timeout": 250,
            "page_size": 4096, "max_page_count": 512, "mmap_size": 0,
            "temp_store": 2, "cache_size": -1024,
        })
        print("D5d synthetic runtime " + json.dumps(info, sort_keys=True), flush=True)

    def test_all_labelled_d5b_edges_have_one_dedicated_operation_owner(self):
        # Literal relation derived from D5c section 6, independent of both
        # implementation transition tables. This is the pure edge partition;
        # the separate SQLite tests additionally verify stateful guards.
        active = ("PLAN", "AUTHORIZED", "BOOT_VERIFIED", "RESOURCES_BOUND",
                  "GATED", "PLACED", "PROBE_RELEASED", "CLEANUP", "DISPOSAL_PENDING")
        phases = (*active, "REJECTED", "DISPOSED", "DISPOSAL_UNCONFIRMED")
        labels = ("NORMAL", "FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN")
        allocations = ("NONE", "SUSPECTED", "KNOWN")
        expected = {}

        def own(phase, successor, label, observed, operation):
            key = phase, successor, label, observed
            self.assertNotIn(key, expected, "two operation owners for one edge")
            expected[key] = operation

        normal_edges = (
            ("PLAN", "AUTHORIZED", "CONSUME", ("NONE",)),
            ("AUTHORIZED", "BOOT_VERIFIED", "BIND", ("KNOWN",)),
            ("BOOT_VERIFIED", "RESOURCES_BOUND", "ADVANCE", allocations),
            ("RESOURCES_BOUND", "GATED", "ADVANCE", allocations),
            ("GATED", "PLACED", "ADVANCE", allocations),
            ("PLACED", "PROBE_RELEASED", "OBSERVE_RELEASE", allocations),
            ("PROBE_RELEASED", "CLEANUP", "ADVANCE", allocations),
            ("CLEANUP", "DISPOSAL_PENDING", "CLEANUP", allocations),
            ("DISPOSAL_PENDING", "DISPOSED", "FINALIZE", allocations),
        )
        for phase, successor, operation, observations in normal_edges:
            for observed in observations:
                own(phase, successor, "NORMAL", observed, operation)
        for label in ("FAILURE", "CANCELLED", "EXPIRED"):
            own("PLAN", "REJECTED", label, "NONE", "FINALIZE")
            for observed in ("SUSPECTED", "KNOWN"):
                own("PLAN", "DISPOSAL_PENDING", label, observed, "LATCH")
            for observed in allocations:
                for phase in ("AUTHORIZED", "BOOT_VERIFIED", "RESOURCES_BOUND",
                              "GATED", "PLACED", "PROBE_RELEASED"):
                    own(phase, "CLEANUP", label, observed, "LATCH")
                own("CLEANUP", "DISPOSAL_PENDING", label, observed, "LATCH")
                for successor in ("DISPOSED", "DISPOSAL_UNCONFIRMED"):
                    own("DISPOSAL_PENDING", successor, label, observed, "FINALIZE")
        for phase in active[:-1]:
            for observed in ("SUSPECTED", "KNOWN"):
                own(phase, "DISPOSAL_PENDING", "TAKEOVER", observed, "LATCH")
        for observed in allocations:
            own("PLACED", "CLEANUP", "RELEASE_UNCERTAIN", observed, "LATCH")
        checked = 0
        for edge in itertools.product(phases, phases, labels, allocations):
            with self.subTest(edge=edge):
                self.assertEqual(storage.phase_operation(*edge), expected.get(edge))
            checked += 1
        self.assertEqual(len(expected), 132)
        self.assertEqual(checked, 2592)

    def test_create_and_admit_are_distinct_from_consumption(self):
        fx = self.fixture(admit=False)
        self.assertEqual(fx.witness.revision, 0)
        self.assertEqual(self.count(fx, "runs"), 0)
        receipt = fx.apply("ADMIT", {"envelope": canonical(envelope_record()).decode("ascii")})
        head = fx.head()
        self.assertEqual((head["phase"], head["version"], receipt.version), ("PLAN", 1, 1))
        self.assertFalse(head["consumed"])
        self.assertEqual(self.count(fx, "reservations"), 1)
        self.assertEqual(self.count(fx, "tombstones"), 0)
        self.assertEqual(self.count(fx, "effects"), 0)
        self.assertEqual(fx.witness.revision, 1)

    def test_complete_real_store_path_derives_synthetic_pass(self):
        fx = self.fixture()
        result = fx.complete_pass()
        head = fx.head()
        self.assertEqual(result.outcome, "SYNTHETIC_PASS_PATH")
        self.assertEqual(head["phase"], "DISPOSED")
        self.assertEqual(len(head["events"]), 9)
        self.assertFalse(head["failed"])
        self.assertTrue(head["release_disabled"])
        self.assertTrue(head["consumed"])
        self.assertTrue(head["release_confirmed"])
        self.assertTrue(head["normal_cleanup"])
        self.assertTrue(head["disposition"])
        self.assertTrue(head["closure"])
        self.assertEqual(self.count(fx, "tombstones"), 1)
        self.assertEqual(self.count(fx, "effects"), 2)
        self.assertEqual(self.count(fx, "results"), 1)
        self.assertEqual(self.count(fx, "journal"), head["version"])

    def test_b1_plan_rejection_without_success_only_evidence(self):
        fx = self.fixture()
        fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"})
        self.assertEqual(fx.head()["phase"], "PLAN")
        self.assertTrue(fx.head()["failed"])
        fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(result.outcome, "SYNTHETIC_REJECTED")
        self.assertEqual(fx.head()["phase"], "REJECTED")
        self.assertFalse(fx.head()["consumed"])
        self.assertFalse(fx.head()["closure"])
        self.assertEqual(self.count(fx, "tombstones"), 0)
        self.assertEqual(self.count(fx, "reservations"), 1)

    def test_b1_consumed_noncreation_can_fail_with_confirmed_disposition(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        fx.fail_to_disposal()
        fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(result.outcome, "SYNTHETIC_FAILED_DISPOSED")
        head = fx.head()
        self.assertTrue(head["failed"])
        self.assertTrue(head["consumed"])
        self.assertEqual(head["allocation"], "NONE")
        self.assertFalse(head["allocation_intent"])
        self.assertFalse(head["normal_cleanup"])
        self.assertFalse(head["closure"])

    def test_b1_intent_failure_without_disposition_remains_unconfirmed(self):
        fx = self.fixture()
        fx.to_phase("AUTHORIZED")
        fx.apply("ALLOCATION_INTENT")
        fx.fail_to_disposal()
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(result.outcome, "SYNTHETIC_DISPOSAL_UNCONFIRMED")
        head = fx.head()
        self.assertTrue(head["failed"])
        self.assertEqual(head["allocation"], "SUSPECTED")
        self.assertTrue(head["allocation_intent"])
        self.assertFalse(head["disposition"])
        self.assertFalse(head["closure"])

    def test_rejected_plan_keeps_grant_and_owner_decision_globally_reserved(self):
        fx = self.fixture()
        fx.apply("LATCH", {"reason": "CANCELLED", "allocation": "NONE"})
        fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
        fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        for expected in (other_expected(grant_id=GRANT),
                         other_expected(owner_approval_id=OWNER), EXPECTED):
            with self.subTest(run=expected.run_id, grant=expected.grant_id):
                prepared = fx.prepare(
                    "ADMIT", {"envelope": canonical(envelope_record(expected)).decode("ascii")},
                    expected=expected)
                self.unchanged_rejection(fx, lambda: fx.submit(prepared))
        self.assertEqual(self.count(fx, "reservations"), 1)
        self.assertEqual(self.count(fx, "tombstones"), 0)

    def test_two_runs_with_distinct_grants_and_owner_decisions_allow_shared_review(self):
        fx = self.fixture()
        second = other_expected()
        fx.apply("ADMIT", {"envelope": canonical(envelope_record(second)).decode("ascii")},
                 expected=second)
        self.assertEqual(fx.head(second)["review_id"], REVIEW)
        self.assertEqual(self.count(fx, "runs"), 2)
        self.assertEqual(self.count(fx, "reservations"), 2)
        third = other_expected(run_id="4" * 32, grant_id="5" * 32,
                               owner_approval_id="6" * 32)
        prepared = fx.prepare(
            "ADMIT", {"envelope": canonical(envelope_record(third)).decode("ascii")},
            expected=third)
        self.unchanged_rejection(fx, lambda: fx.submit(prepared))

    def test_grant_and_owner_uniqueness_apply_before_and_after_consumption(self):
        for consume in (False, True):
            fx = self.fixture()
            if consume:
                fx.apply("CONSUME")
            for expected in (other_expected(grant_id=GRANT),
                             other_expected(owner_approval_id=OWNER)):
                with self.subTest(consumed=consume, expected=expected):
                    prepared = fx.prepare(
                        "ADMIT", {"envelope": canonical(envelope_record(expected)).decode("ascii")},
                        expected=expected)
                    self.unchanged_rejection(fx, lambda: fx.submit(prepared))

    def test_consumption_and_each_intent_slot_are_one_use(self):
        fx = self.fixture()
        for operation, data in NORMAL_STEPS:
            if operation in ("CONSUME", "ALLOCATION_INTENT", "RELEASE_INTENT"):
                prepared = fx.prepare(operation, data)
                accepted = fx.submit(prepared)
                before = logical_dump(fx.directory)
                historical = fx.submit(prepared)
                self.assertTrue(historical.historical)
                self.assertEqual(historical.version, accepted.version)
                self.assertEqual(logical_dump(fx.directory), before)
                self.unchanged_rejection(fx, lambda: fx.apply(operation, data))
            else:
                fx.apply(operation, data)
        self.assertEqual(self.count(fx, "tombstones"), 1)
        self.assertEqual(self.count(fx, "effects"), 2)

    def test_allocation_intent_requires_durable_consumption(self):
        fx = self.fixture()
        self.unchanged_rejection(fx, lambda: fx.apply("ALLOCATION_INTENT"))
        self.assertFalse(fx.head()["consumed"])
        self.assertFalse(fx.head()["allocation_intent"])

    def test_binding_and_release_observation_require_their_committed_intents(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        binding = NORMAL_STEPS[2][1]
        self.unchanged_rejection(fx, lambda: fx.apply("BIND", binding))
        fx.apply("ALLOCATION_INTENT")
        fx.apply("BIND", binding)
        fx.apply("ADVANCE", {"successor": "RESOURCES_BOUND"})
        fx.apply("ADVANCE", {"successor": "GATED"})
        fx.apply("ADVANCE", {"successor": "PLACED"})
        self.unchanged_rejection(fx, lambda: fx.apply("OBSERVE_RELEASE"))
        fx.apply("RELEASE_INTENT")
        fx.apply("OBSERVE_RELEASE")
        self.assertTrue(fx.head()["release_confirmed"])

    def test_generic_advance_cannot_take_dedicated_normal_edges(self):
        for phase, target in (("PLAN", "AUTHORIZED"),
                              ("AUTHORIZED", "BOOT_VERIFIED"),
                              ("PLACED", "PROBE_RELEASED"),
                              ("CLEANUP", "DISPOSAL_PENDING"),
                              ("DISPOSAL_PENDING", "DISPOSED")):
            fx = self.fixture()
            fx.to_phase(phase)
            with self.subTest(phase=phase, target=target):
                self.unchanged_rejection(
                    fx, lambda: fx.apply("ADVANCE", {"successor": target}))

    def test_generic_advance_only_owns_four_successors(self):
        phases = ("BOOT_VERIFIED", "RESOURCES_BOUND", "GATED", "PROBE_RELEASED")
        targets = ("RESOURCES_BOUND", "GATED", "PLACED", "CLEANUP")
        all_targets = ("PLAN", "AUTHORIZED", "BOOT_VERIFIED", "RESOURCES_BOUND",
                       "GATED", "PLACED", "PROBE_RELEASED", "CLEANUP",
                       "DISPOSAL_PENDING", "DISPOSED", "REJECTED",
                       "DISPOSAL_UNCONFIRMED")
        for phase, allowed in zip(phases, targets):
            fx = self.fixture()
            fx.to_phase(phase)
            for target in all_targets:
                if target != allowed:
                    with self.subTest(phase=phase, target=target):
                        self.unchanged_rejection(
                            fx, lambda: fx.apply("ADVANCE", {"successor": target}))
            fx.apply("ADVANCE", {"successor": allowed})
            self.assertEqual(fx.head()["phase"], allowed)

    def test_generic_advance_cannot_inject_failure_labels_or_other_operation_payloads(self):
        fx = self.fixture()
        fx.to_phase("BOOT_VERIFIED")
        for extra in ({"outcome": "FAILURE"}, {"operation": "CONSUME"},
                      {"allocation": "KNOWN"}, {"kind": "NORMAL"},
                      {"reason": "CANCELLED"}, {"result": "SYNTHETIC_PASS_PATH"}):
            data = {"successor": "RESOURCES_BOUND", **extra}
            with self.subTest(extra=extra):
                self.unchanged_rejection(fx, lambda: fx.apply("ADVANCE", data))

    def test_required_facts_are_not_optional_for_normal_operations(self):
        fx = self.fixture()
        for operation, data in NORMAL_STEPS:
            phase = fx.head()["phase"]
            facts = required_facts(operation, data, phase)
            for omitted in facts:
                with self.subTest(operation=operation, data=data.get("kind"), omitted=omitted):
                    missing = tuple(item for item in facts if item != omitted)
                    self.unchanged_rejection(
                        fx, lambda: fx.apply(operation, data, facts=missing))
            fx.apply(operation, data)

    def test_positive_facts_cannot_mask_contemporaneous_negative_facts(self):
        fx = self.fixture()
        for operation, data in NORMAL_STEPS:
            phase = fx.head()["phase"]
            facts = required_facts(operation, data, phase)
            for negative in NEGATIVE_FACTS:
                contradictory = tuple(sorted((*facts, negative)))
                with self.subTest(operation=operation, kind=data.get("kind"), negative=negative):
                    self.unchanged_rejection(
                        fx, lambda: fx.apply(operation, data, facts=contradictory))
            fx.apply(operation, data)

    def test_contradictory_normal_request_is_rejected_then_correct_cancellation_latches(self):
        fx = self.fixture()
        contradictory = ("APPROVALS", "CANCELLED", "CURRENT_AUTHORITY", "ELIGIBLE")
        self.unchanged_rejection(fx, lambda: fx.apply("CONSUME", facts=contradictory))
        fx.apply("LATCH", {"reason": "CANCELLED", "allocation": "NONE"})
        self.assertTrue(fx.head()["cancelled"])
        self.assertTrue(fx.head()["failed"])
        self.unchanged_rejection(fx, lambda: fx.apply("CONSUME"))

    def test_disposition_evidence_cannot_precede_disposal_phase(self):
        for phase in ("PLAN", "AUTHORIZED", "BOOT_VERIFIED", "RESOURCES_BOUND",
                      "GATED", "PLACED", "PROBE_RELEASED", "CLEANUP"):
            fx = self.fixture()
            fx.to_phase(phase)
            with self.subTest(phase=phase):
                self.unchanged_rejection(
                    fx, lambda: fx.apply("CLEANUP", {"kind": "DISPOSITION"}))
                self.assertFalse(fx.head()["disposition"])

    def test_evidence_only_admission_does_not_advance_phase(self):
        fx = self.fixture()
        before = fx.head()
        fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
        after = fx.head()
        self.assertEqual(after["phase"], "PLAN")
        self.assertEqual(after["events"], before["events"])
        self.assertEqual(after["version"], before["version"] + 1)
        fx.to_phase("DISPOSAL_PENDING")
        before = fx.head()
        fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        after = fx.head()
        self.assertEqual(after["phase"], "DISPOSAL_PENDING")
        self.assertEqual(after["events"], before["events"])

    def test_missing_disposition_and_closure_never_finalize_normal_pass(self):
        fx = self.fixture()
        fx.to_phase("DISPOSAL_PENDING")
        self.unchanged_rejection(fx, lambda: fx.apply("FINALIZE"))
        self.unchanged_rejection(fx, lambda: fx.apply("CLEANUP", {"kind": "CLOSURE"}))
        fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        self.unchanged_rejection(fx, lambda: fx.apply("FINALIZE"))
        fx.apply("CLEANUP", {"kind": "CLOSURE"})
        self.assertEqual(fx.apply("FINALIZE").outcome, "SYNTHETIC_PASS_PATH")

    def test_cancellation_after_closure_prevents_pass_without_success_only_guards(self):
        fx = self.fixture()
        fx.to_phase("DISPOSAL_PENDING")
        fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        fx.apply("CLEANUP", {"kind": "CLOSURE"})
        fx.apply("LATCH", {"reason": "CANCELLED", "allocation": "KNOWN"})
        self.assertTrue(fx.head()["failed"])
        self.assertTrue(fx.head()["cancelled"])
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(result.outcome, "SYNTHETIC_FAILED_DISPOSED")

    def test_late_same_phase_failure_is_sticky_despite_normal_projected_history(self):
        fx = self.fixture()
        fx.to_phase("DISPOSAL_PENDING")
        fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        fx.apply("CLEANUP", {"kind": "CLOSURE"})
        events = fx.head()["events"]
        fx.apply("LATCH", {"reason": "FAILURE", "allocation": "KNOWN"})
        self.assertEqual(fx.head()["events"], events)
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(result.outcome, "SYNTHETIC_FAILED_DISPOSED")

    def test_increased_allocation_knowledge_requires_fresh_disposition(self):
        for reconcile_again in (False, True):
            with self.subTest(fresh_disposition=reconcile_again):
                fx = self.fixture()
                fx.apply("CONSUME")
                fx.apply("ALLOCATION_INTENT")
                fx.fail_to_disposal()
                self.assertEqual(fx.head()["allocation"], "SUSPECTED")
                fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                original = deepcopy(fx.store.snapshot(witness=fx.witness)["journal"])
                self.assertTrue(fx.head()["disposition"])
                fx.apply("LATCH", {"reason": "FAILURE", "allocation": "KNOWN"})
                self.assertFalse(fx.head()["disposition"])
                self.assertEqual(fx.head()["allocation"], "KNOWN")
                self.assertEqual(fx.store.snapshot(witness=fx.witness)["journal"][:-1], original)
                if reconcile_again:
                    fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                receipt = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
                outcome = ("SYNTHETIC_FAILED_DISPOSED" if reconcile_again
                           else "SYNTHETIC_DISPOSAL_UNCONFIRMED")
                self.assertEqual(receipt.outcome, outcome)
                self.assertNotEqual(receipt.outcome, "SYNTHETIC_PASS_PATH")

    def test_active_contradiction_invalidates_disposition_and_closure_at_same_allocation(self):
        for reconcile_again in (False, True):
            with self.subTest(fresh_disposition=reconcile_again):
                fx = self.fixture()
                fx.to_phase("DISPOSAL_PENDING")
                fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                fx.apply("CLEANUP", {"kind": "CLOSURE"})
                before = fx.head()
                original = deepcopy(fx.store.snapshot(witness=fx.witness)["journal"])
                self.assertTrue(before["disposition"])
                self.assertTrue(before["closure"])
                self.assertFalse(before["failed"])
                self.unchanged_rejection(
                    fx, lambda: fx.apply("FINALIZE", facts=(
                        "CONTRADICTION", "CURRENT_AUTHORITY", "ELIGIBLE")))
                fx.apply("LATCH", {"reason": "CONTRADICTION", "allocation": "KNOWN"})
                current = fx.head()
                self.assertEqual(current["allocation"], before["allocation"])
                self.assertEqual(current["session_id"], before["session_id"])
                self.assertEqual(current["events"], before["events"])
                self.assertTrue(current["failed"])
                self.assertTrue(current["release_disabled"])
                self.assertFalse(current["disposition"])
                self.assertFalse(current["closure"])
                journal = fx.store.snapshot(witness=fx.witness)["journal"]
                self.assertEqual(journal[:-1], original)
                self.assertEqual(journal[-1]["record"]["request"]["data"]["reason"],
                                 "CONTRADICTION")
                self.assertIn("CONTRADICTION", journal[-1]["record"]["evidence"]["facts"])
                if reconcile_again:
                    fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                self.unchanged_rejection(
                    fx, lambda: fx.apply("CLEANUP", {"kind": "CLOSURE"}))
                receipt = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
                outcome = ("SYNTHETIC_FAILED_DISPOSED" if reconcile_again
                           else "SYNTHETIC_DISPOSAL_UNCONFIRMED")
                self.assertEqual(receipt.outcome, outcome)
                self.assertEqual(fx.head()["events"][-1]["outcome"], "FAILURE")
                self.assertNotEqual(receipt.outcome, "SYNTHETIC_PASS_PATH")

    def test_active_plan_contradiction_requires_fresh_no_attempt_evidence(self):
        fx = self.fixture()
        admission = fx.last
        before = fx.head()
        original = deepcopy(fx.store.snapshot(witness=fx.witness)["journal"])
        self.assertTrue(before["no_attempt"])
        fx.apply("LATCH", {"reason": "CONTRADICTION", "allocation": "NONE"})
        current = fx.head()
        self.assertEqual((current["phase"], current["allocation"]), ("PLAN", "NONE"))
        self.assertEqual(current["session_id"], before["session_id"])
        self.assertTrue(current["failed"])
        self.assertTrue(current["release_disabled"])
        self.assertFalse(current["no_attempt"])
        self.assertEqual(fx.store.snapshot(witness=fx.witness)["journal"][:-1], original)
        self.unchanged_rejection(
            fx, lambda: fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",)))
        self.assertTrue(fx.submit(admission).historical)
        self.assertFalse(fx.head()["no_attempt"])
        self.unchanged_rejection(fx, lambda: fx.apply("CONSUME"))
        fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
        self.assertTrue(fx.head()["no_attempt"])
        receipt = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(receipt.outcome, "SYNTHETIC_REJECTED")
        self.assertEqual(self.count(fx, "tombstones"), 0)
        self.assertEqual(self.count(fx, "effects"), 0)

    def test_consumed_failure_cannot_use_preconsumption_rejection(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"})
        self.unchanged_rejection(fx, lambda: fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"}))
        self.unchanged_rejection(fx, lambda: fx.apply("FINALIZE"))
        self.assertEqual(fx.head()["phase"], "CLEANUP")

    def test_unexpected_plan_allocation_requires_reconciliation_and_never_rejection(self):
        for allocation in ("SUSPECTED", "KNOWN"):
            fx = self.fixture()
            fx.apply("LATCH", {"reason": "FAILURE", "allocation": allocation})
            self.assertEqual(fx.head()["phase"], "DISPOSAL_PENDING")
            self.unchanged_rejection(fx, lambda: fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"}))
            fx.apply("CLEANUP", {"kind": "DISPOSITION"})
            result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
            self.assertEqual(result.outcome, "SYNTHETIC_FAILED_DISPOSED")
            self.assertFalse(fx.head()["consumed"])

    def test_allocation_knowledge_cannot_be_downgraded(self):
        for phase, prior in (("AUTHORIZED", "SUSPECTED"), ("BOOT_VERIFIED", "KNOWN")):
            fx = self.fixture()
            fx.to_phase(phase)
            if phase == "AUTHORIZED":
                fx.apply("ALLOCATION_INTENT")
            for smaller in ("NONE", "SUSPECTED")[:1 if prior == "SUSPECTED" else 2]:
                with self.subTest(prior=prior, attempted=smaller):
                    self.unchanged_rejection(
                        fx, lambda: fx.apply("LATCH", {"reason": "FAILURE", "allocation": smaller}))

    def test_expiry_and_cancellation_block_new_intents_but_allow_failure_disposition(self):
        for reason in ("EXPIRED", "CANCELLED"):
            fx = self.fixture()
            fx.apply("CONSUME")
            fx.apply("LATCH", {"reason": reason, "allocation": "NONE"})
            self.unchanged_rejection(fx, lambda: fx.apply("ALLOCATION_INTENT"))
            fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"})
            fx.apply("CLEANUP", {"kind": "DISPOSITION"})
            self.assertEqual(fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",)).outcome,
                             "SYNTHETIC_FAILED_DISPOSED")
            self.assertTrue(fx.head()[reason.lower()])

    def test_uncertain_release_remains_failed_and_cannot_be_retried(self):
        fx = self.fixture()
        fx.to_phase("PLACED")
        fx.apply("RELEASE_INTENT")
        fx.apply("LATCH", {"reason": "RELEASE_UNCERTAIN", "allocation": "KNOWN"})
        self.assertTrue(fx.head()["release_intent"])
        self.assertFalse(fx.head()["release_confirmed"])
        for operation in ("RELEASE_INTENT", "OBSERVE_RELEASE"):
            self.unchanged_rejection(fx, lambda: fx.apply(operation))
        fx.apply("LATCH", {"reason": "FAILURE", "allocation": "KNOWN"})
        self.assertEqual(fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",)).outcome,
                         "SYNTHETIC_DISPOSAL_UNCONFIRMED")

    def test_terminal_follow_up_execution_rejected_for_all_four_outcomes(self):
        for outcome in ("pass", "rejected", "failed", "unconfirmed"):
            fx = self.fixture()
            if outcome == "pass":
                fx.complete_pass()
            elif outcome == "rejected":
                fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"})
                fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
                fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
            else:
                fx.apply("CONSUME")
                fx.fail_to_disposal()
                if outcome == "failed":
                    fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
            for operation, data in (
                    ("CONSUME", {}), ("ALLOCATION_INTENT", {}), ("RELEASE_INTENT", {}),
                    ("OBSERVE_RELEASE", {}), ("ADVANCE", {"successor": "AUTHORIZED"}),
                    ("LATCH", {"reason": "FAILURE", "allocation": fx.head()["allocation"]}),
                    ("CLEANUP", {"kind": "DISPOSITION"}), ("FINALIZE", {})):
                with self.subTest(outcome=outcome, operation=operation):
                    self.unchanged_rejection(fx, lambda: fx.apply(operation, data))

    def test_terminal_contradiction_invalidates_without_rewriting_or_promotion(self):
        fx = self.fixture()
        result = fx.complete_pass()
        final = deepcopy(fx.head()["final"])
        events = deepcopy(fx.head()["events"])
        self.unchanged_rejection(
            fx, lambda: fx.apply("LATCH", {"reason": "CONTRADICTION", "allocation": "KNOWN"}))
        fx.apply("INCIDENT", {"kind": "CONTRADICTION"})
        self.assertTrue(fx.head()["invalidated"])
        self.assertEqual(fx.head()["final"], final)
        self.assertEqual(fx.head()["events"], events)
        self.assertEqual(result.outcome, "SYNTHETIC_PASS_PATH")
        fx.apply("INCIDENT", {"kind": "DISPOSITION"})
        self.assertTrue(fx.head()["invalidated"])
        self.assertEqual(fx.head()["final"], final)
        self.assertEqual(self.count(fx, "results"), 1)

    def test_late_disposal_cannot_promote_unconfirmed_terminal_result(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        fx.fail_to_disposal()
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        final = deepcopy(fx.head()["final"])
        fx.apply("INCIDENT", {"kind": "DISPOSITION"})
        self.assertEqual(result.outcome, "SYNTHETIC_DISPOSAL_UNCONFIRMED")
        self.assertEqual(fx.head()["final"], final)
        self.assertEqual(self.count(fx, "results"), 1)

    def test_authenticated_stale_cancellation_resolves_against_current_head(self):
        fx = self.fixture()
        old = fx.head()
        fx.apply("CONSUME")
        fx.apply("ALLOCATION_INTENT")
        prepared = fx.prepare("LATCH", {"reason": "CANCELLED", "allocation": "SUSPECTED"},
                              version=old["version"], previous=old["digest"])
        current = fx.head()
        result = fx.submit(prepared)
        self.assertEqual(result.version, current["version"] + 1)
        self.assertEqual(fx.head()["phase"], "CLEANUP")
        self.assertTrue(fx.head()["cancelled"])
        self.assertTrue(fx.head()["failed"])
        self.assertTrue(fx.head()["allocation_intent"])

    def test_untrusted_failure_cannot_latch_or_mutate_store(self):
        fx = self.fixture()
        prepared = fx.prepare("LATCH", {"reason": "CANCELLED", "allocation": "NONE"},
                              evidence_changes={"authenticated": False})
        self.unchanged_rejection(fx, lambda: fx.submit(prepared))
        self.assertFalse(fx.head()["failed"])

    def test_exact_historical_receipt_is_read_only_after_head_advanced(self):
        fx = self.fixture()
        original = fx.prepare("CONSUME")
        committed = fx.submit(original)
        fx.apply("ALLOCATION_INTENT")
        current = fx.witness
        before = logical_dump(fx.directory)
        historical = fx.submit(original)
        self.assertTrue(historical.historical)
        self.assertEqual(historical.request_id, committed.request_id)
        self.assertEqual(historical.version, committed.version)
        self.assertEqual(historical.digest, committed.digest)
        self.assertEqual(historical.witness, committed.witness)
        self.assertEqual(fx.witness, current)
        self.assertEqual(logical_dump(fx.directory), before)
        self.assertEqual(self.count(fx, "tombstones"), 1)

    def test_changed_request_under_same_identity_is_not_a_historical_success(self):
        fx = self.fixture()
        original = fx.prepare("CONSUME")
        fx.submit(original)
        raw, expected, evidence = original
        request = json.loads(raw)
        for key, value in (("operation", "ALLOCATION_INTENT"),
                           ("previous", "1" * 64), ("version", 0),
                           ("data", {"unexpected": True})):
            changed = canonical({**request, key: value})
            with self.subTest(key=key):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((changed, expected, evidence)))

    def test_changed_nominated_evidence_cannot_reuse_historical_receipt(self):
        fx = self.fixture()
        original = fx.prepare("CONSUME")
        fx.submit(original)
        fx.apply("ALLOCATION_INTENT")
        raw, expected, evidence = original
        changes = (
            {"facts": ("CURRENT_AUTHORITY", "ELIGIBLE")},
            {"facts": tuple(sorted((*evidence.facts, "CANCELLED")))},
            {"owner_actor": "2" * 32}, {"reviewer_actor": "3" * 32},
            {"instance_id": INSTANCE}, {"envelope_digest": "9" * 64},
            {"authenticated": False},
        )
        for change in changes:
            altered = replace(evidence, **change)
            with self.subTest(change=change):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((raw, expected, altered)))

    def test_source_identity_reuse_gap_and_reordering_are_rejected(self):
        fx = self.fixture()
        accepted = fx.last
        original_event = accepted[2].evidence_id
        for changes in ({"source_sequence": fx.sequence},
                        {"source_sequence": fx.sequence + 2},
                        {"evidence_id": original_event}):
            prepared = fx.prepare("CONSUME", **changes)
            with self.subTest(changes=changes):
                self.unchanged_rejection(fx, lambda: fx.submit(prepared))

    def test_current_witness_does_not_override_stale_run_version_or_digest(self):
        fx = self.fixture()
        old = fx.head()
        fx.apply("CONSUME")
        for changes in ({"version": old["version"], "previous": old["digest"]},
                        {"version": old["version"]},
                        {"previous": "1" * 64}):
            prepared = fx.prepare("ALLOCATION_INTENT", **changes)
            with self.subTest(changes=changes):
                self.unchanged_rejection(fx, lambda: fx.submit(prepared))

    def test_two_independent_peer_connections_cannot_commit_the_same_version_twice(self):
        fx = self.fixture()
        peer = fx.peer()
        first = fx.prepare("CONSUME")
        second = fx.prepare("CONSUME")
        old_witness = fx.witness
        fx.submit(first)
        self.unchanged_rejection(
            fx, lambda: fx.submit(second, store=peer, witness=old_witness))
        # Even with current continuity a stale ordinary CAS still cannot win.
        self.unchanged_rejection(fx, lambda: fx.submit(second, store=peer))
        self.assertEqual(self.count(fx, "tombstones"), 1)
        self.assertEqual(fx.head(store=peer)["version"], 2)

    def test_instance_creation_identity_is_globally_unique_even_after_terminal(self):
        for terminal in (False, True):
            fx = self.fixture()
            if terminal:
                fx.complete_pass()
            else:
                fx.to_phase("BOOT_VERIFIED")
            first = deepcopy(fx.head())
            expected = other_expected()
            fx.apply("ADMIT", {"envelope": canonical(envelope_record(expected)).decode("ascii")},
                     expected=expected)
            fx.apply("CONSUME", expected=expected)
            fx.apply("ALLOCATION_INTENT", expected=expected)
            data = {"binding": canonical(envelope_record(expected, INSTANCE)).decode("ascii"),
                    "instance_id": INSTANCE}
            with self.subTest(first_terminal=terminal):
                self.unchanged_rejection(fx, lambda: fx.apply("BIND", data, expected=expected))
                self.assertEqual(fx.head(), first)
                self.assertEqual(fx.head(expected)["instance_id"], "")
            distinct = "0" * 31 + "e"
            fx.apply("BIND", {"binding": canonical(envelope_record(expected, distinct)).decode("ascii"),
                              "instance_id": distinct}, expected=expected)
            self.assertEqual(fx.head(expected)["instance_id"], distinct)

    def test_store_rejects_mismatched_canonical_d5a_records_even_with_matching_digest(self):
        fx = self.fixture(admit=False)
        variants = []
        for field in ("run_id", "grant_id", "review_id", "owner_approval_id"):
            record = envelope_record()
            record[field] = "3" * 32
            variants.append(record)
        record = envelope_record()
        record["artifacts"]["worker"] = "9" * 64
        variants.append(record)
        record = envelope_record()
        record["roles"]["worker"]["uid"] = 4002
        variants.append(record)
        record = envelope_record()
        record["extra"] = True
        variants.append(record)
        for index, record in enumerate(variants):
            raw = canonical(record)
            prepared = fx.prepare(
                "ADMIT", {"envelope": raw.decode("ascii")},
                evidence_changes={"envelope_digest": storage.envelope_digest(raw)})
            with self.subTest(index=index):
                self.unchanged_rejection(fx, lambda: fx.submit(prepared))
        self.assertEqual(self.count(fx, "runs"), 0)
        self.assertEqual(self.count(fx, "reservations"), 0)

    def test_stored_envelope_cannot_be_substituted_by_new_independent_expectation(self):
        fx = self.fixture()
        prepared = fx.prepare("CONSUME")
        changed = (
            replace(EXPECTED, review_id="3" * 32),
            replace(EXPECTED, owner_approval_id="4" * 32),
            replace(EXPECTED, artifacts=replace(EXPECTED.artifacts, image="9" * 64)),
            replace(EXPECTED, worker=replace(EXPECTED.worker, uid=4002)),
        )
        for expected in changed:
            with self.subTest(expected=expected):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((prepared[0], expected, prepared[2])))

    def test_wrong_instance_record_and_independent_nomination_are_rejected(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        fx.apply("ALLOCATION_INTENT")
        record = envelope_record(instance=INSTANCE)
        cases = []
        changed = deepcopy(record)
        changed["instance_id"] = "1" * 32
        cases.append((changed, INSTANCE, INSTANCE))
        changed = deepcopy(record)
        changed["artifacts"]["bootstrap"] = "9" * 64
        cases.append((changed, INSTANCE, INSTANCE))
        changed = deepcopy(record)
        changed["roles"]["controller"]["gid"] = 4001
        cases.append((changed, INSTANCE, INSTANCE))
        cases.append((record, "1" * 32, INSTANCE))
        cases.append((record, INSTANCE, "1" * 32))
        for binding, request_instance, independent_instance in cases:
            prepared = fx.prepare(
                "BIND", {"binding": canonical(binding).decode("ascii"),
                         "instance_id": request_instance},
                instance=independent_instance)
            self.unchanged_rejection(fx, lambda: fx.submit(prepared))
        self.assertEqual(fx.head()["instance_id"], "")

    def test_owner_and_reviewer_must_be_distinct_and_immutable(self):
        fx = self.fixture(admit=False)
        prepared = fx.prepare(
            "ADMIT", {"envelope": canonical(envelope_record()).decode("ascii")},
            evidence_changes={"reviewer_actor": OWNER_ACTOR})
        self.unchanged_rejection(fx, lambda: fx.submit(prepared))
        fx.apply("ADMIT", {"envelope": canonical(envelope_record()).decode("ascii")})
        for changes in ({"owner_actor": "2" * 32}, {"reviewer_actor": "3" * 32}):
            prepared = fx.prepare("CONSUME", evidence_changes=changes)
            self.unchanged_rejection(fx, lambda: fx.submit(prepared))

    def test_wire_source_fields_must_match_independent_evidence(self):
        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        request = json.loads(raw)
        for field, value in (("run_id", "1" * 32), ("grant_id", "2" * 32),
                             ("source_id", "3" * 32), ("source_epoch", "4" * 32),
                             ("evidence_id", "5" * 32), ("source_sequence", 2 ** 16)):
            changed = canonical({**request, field: value})
            with self.subTest(field=field):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((changed, expected, evidence)))

    def test_every_request_field_is_required_and_no_extra_field_is_accepted(self):
        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        request = json.loads(raw)
        for omitted in request:
            changed = {key: value for key, value in request.items() if key != omitted}
            with self.subTest(omitted=omitted):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((canonical(changed), expected, evidence)))
        self.unchanged_rejection(
            fx, lambda: fx.submit((canonical({**request, "extra": False}), expected, evidence)))

    def test_duplicate_keys_noncanonical_json_and_oversized_raw_records(self):
        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        variants = (
            b"", b" " + raw, raw + b"\n", raw + raw, raw[:-1],
            b'{"schema":1,' + raw[1:],
            json.dumps(json.loads(raw)).encode("ascii"),
            raw.replace(b'"schema":1', b'"schema":1.0'),
            raw.replace(b'"schema":1', b'"schema":NaN'),
            raw.replace(b'"schema"', b'"\\u0073chema"'),
            b"\xef\xbb\xbf" + raw,
            b"[" * 2048 + b"]" * 2048,
            b"{" * 2049 + b"}" * 2049,
            b"x" * 4097,
        )
        for variant in variants:
            with self.subTest(length=len(variant)):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((variant, expected, evidence)))

    def test_wire_scalar_types_and_uint32_boundaries_are_strict(self):
        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        request = json.loads(raw)
        cases = {
            "schema": (True, False, 1.0, "1", None, 2),
            "version": (True, False, 1.0, "1", None, -1, 2 ** 32),
            "source_sequence": (True, False, 2.0, "2", None, 0, -1, 2 ** 32),
            "request_id": (True, 16, None, "0" * 32, "A" * 32, "g" * 32, "a" * 31, "a" * 33),
            "previous": (True, 64, None, "A" * 64, "a" * 63, "a" * 65),
            "operation": (True, None, [], {}, "UNKNOWN"),
            "data": (None, [], "", False),
        }
        for field, values in cases.items():
            for value in values:
                altered = canonical({**request, field: value})
                with self.subTest(field=field, value=value):
                    self.unchanged_rejection(
                        fx, lambda: fx.submit((altered, expected, evidence)))

    def test_foreign_raw_objects_are_rejected_without_calling_their_methods(self):
        class Trap:
            def __len__(self):
                raise AssertionError("Untrusted object method invoked")

            def __str__(self):
                raise AssertionError("Untrusted object method invoked")

        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        for value in (None, 1, True, "", [], {}, bytearray(raw), memoryview(raw), Trap()):
            self.unchanged_rejection(
                fx, lambda: fx.submit((value, expected, evidence)))

    def test_nominated_evidence_has_exact_types_and_closed_fact_codes(self):
        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        changes = (
            {"authenticated": 1}, {"authenticated": None},
            {"source_sequence": True}, {"source_sequence": 0},
            {"source_sequence": 2 ** 32},
            {"run_id": "0" * 32}, {"grant_id": "B" * 32},
            {"envelope_digest": "0" * 64}, {"envelope_digest": b"1" * 64},
            {"instance_id": None}, {"owner_actor": "0" * 32},
            {"facts": list(evidence.facts)},
            {"facts": tuple(reversed(evidence.facts))},
            {"facts": tuple(sorted((*evidence.facts, "APPROVALS")))},
            {"facts": tuple(sorted((*evidence.facts, "UNKNOWN")))},
            {"facts": ("APPROVALS",) * 1000},
        )
        for change in changes:
            altered = replace(evidence, **change)
            with self.subTest(field=next(iter(change))):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((raw, expected, altered)))

    def test_evidence_and_witness_reject_subclasses_without_invoking_foreign_methods(self):
        class Poison:
            def __eq__(self, _):
                raise AssertionError("foreign equality was executed")

            def __len__(self):
                raise AssertionError("foreign length was executed")

            def __iter__(self):
                raise AssertionError("foreign iteration was executed")

            def __bool__(self):
                raise AssertionError("foreign truth testing was executed")

            def __str__(self):
                raise AssertionError("foreign string conversion was executed")

        class ForeignString(str):
            def __eq__(self, _):
                raise AssertionError("string subclass equality was executed")

            def __len__(self):
                raise AssertionError("string subclass length was executed")

            __hash__ = str.__hash__

        class ForeignCounter(int):
            def __le__(self, _):
                raise AssertionError("counter subclass comparison was executed")

        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        fields = ("run_id", "grant_id", "envelope_digest", "instance_id",
                  "owner_actor", "reviewer_actor", "source_id", "source_epoch",
                  "evidence_id", "source_sequence", "facts", "authenticated")
        for field in fields:
            for value in (Poison(), ForeignString("1" * 32)):
                with self.subTest(field=field, type=type(value).__name__):
                    altered = replace(evidence, **{field: value})
                    self.unchanged_rejection(
                        fx, lambda: fx.submit((raw, expected, altered)))
        for field, value in (("source_sequence", ForeignCounter(2)),
                             ("facts", (ForeignString("APPROVALS"),)),
                             ("facts", (Poison(),)),
                             ("instance_id", "1" * 4097),
                             ("owner_actor", "1" * 4097),
                             ("facts", ("A" * 4097,))):
            with self.subTest(field=field):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((raw, expected, replace(evidence, **{field: value}))))
        for field in ("store_id", "epoch", "revision", "digest", "available"):
            altered = replace(fx.witness, **{field: Poison()})
            with self.subTest(witness_field=field):
                self.unchanged_rejection(
                    fx, lambda: fx.submit((raw, expected, evidence), witness=altered))

    def test_unknown_or_wrong_continuity_blocks_reads_and_all_mutation(self):
        fx = self.fixture()
        prepared = fx.prepare("CONSUME")
        variants = (
            replace(fx.witness, available=False),
            replace(fx.witness, store_id="1" * 32),
            replace(fx.witness, epoch="2" * 32),
            replace(fx.witness, revision=0),
            replace(fx.witness, digest="1" * 64),
            replace(fx.witness, revision=True),
            replace(fx.witness, revision=2 ** 32),
        )
        for witness in variants:
            with self.subTest(witness=witness):
                self.unchanged_rejection(
                    fx, lambda: fx.submit(prepared, witness=witness))
                with self.assertRaises(storage.StoreError):
                    fx.store.read(RUN, expected=EXPECTED, witness=witness)
                with self.assertRaises(storage.StoreError):
                    fx.store.snapshot(witness=witness)

    def test_continuity_loss_blocks_each_final_outcome_not_only_pass(self):
        for outcome in ("pass", "rejected", "failed", "unconfirmed"):
            fx = self.fixture()
            if outcome == "pass":
                fx.to_phase("DISPOSAL_PENDING")
                fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                fx.apply("CLEANUP", {"kind": "CLOSURE"})
            elif outcome == "rejected":
                fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"})
                fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
            else:
                fx.apply("CONSUME")
                fx.fail_to_disposal()
                if outcome == "failed":
                    fx.apply("CLEANUP", {"kind": "DISPOSITION"})
            prepared = fx.prepare("FINALIZE")
            before = logical_dump(fx.directory)
            unavailable = replace(fx.witness, available=False)
            with self.subTest(outcome=outcome):
                self.unchanged_rejection(
                    fx, lambda: fx.submit(prepared, witness=unavailable))
            self.assertEqual(logical_dump(fx.directory), before)
            self.assertEqual(self.count(fx, "results"), 0)

    def test_new_session_cannot_resume_active_execution(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        restarted = fx.peer(session_id="1" * 32)
        prepared = fx.prepare("ALLOCATION_INTENT")
        self.unchanged_rejection(fx, lambda: fx.submit(prepared, store=restarted))
        prepared = fx.prepare("LATCH", {"reason": "RESTART", "allocation": "NONE"})
        fx.submit(prepared, store=restarted)
        head = fx.head(store=restarted)
        self.assertTrue(head["failed"])
        self.assertTrue(head["release_disabled"])
        self.assertTrue(head["consumed"])
        self.assertEqual(head["phase"], "CLEANUP")
        self.unchanged_rejection(fx, lambda: fx.apply("ALLOCATION_INTENT"))

    def test_terminal_receipt_recovery_is_read_only_in_a_new_session(self):
        fx = self.fixture()
        committed = fx.complete_pass()
        terminal_request = fx.last
        restarted = fx.peer(session_id="1" * 32)
        before = logical_dump(fx.directory)
        receipt = fx.submit(terminal_request, store=restarted)
        self.assertTrue(receipt.historical)
        self.assertEqual(receipt.outcome, committed.outcome)
        self.assertEqual(receipt.version, committed.version)
        self.assertEqual(logical_dump(fx.directory), before)

    def test_ordinary_quota_preserves_four_emergency_records(self):
        fx = self.fixture()
        for _ in range(31):
            fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
        self.assertEqual(fx.head()["ordinary"], 32)
        self.assertEqual(fx.head()["reserved"], 0)
        self.unchanged_rejection(fx, lambda: fx.apply("CONSUME"))
        fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"})
        fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"})
        result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
        self.assertEqual(result.outcome, "SYNTHETIC_REJECTED")
        fx.apply("INCIDENT", {"kind": "CONTRADICTION"})
        self.assertEqual(fx.head()["ordinary"], 32)
        self.assertEqual(fx.head()["reserved"], 4)
        self.assertEqual(self.count(fx, "journal"), 36)
        self.unchanged_rejection(fx, lambda: fx.apply("INCIDENT", {"kind": "DISPOSITION"}))
        historical = fx.submit(fx.last)
        self.assertTrue(historical.historical)

    def test_pass_cannot_use_reserved_failure_capacity(self):
        fx = self.fixture()
        fx.to_phase("DISPOSAL_PENDING")
        while fx.head()["ordinary"] < 31:
            fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        fx.apply("CLEANUP", {"kind": "CLOSURE"})
        self.assertEqual(fx.head()["ordinary"], 32)
        self.assertEqual(fx.head()["reserved"], 0)
        self.unchanged_rejection(fx, lambda: fx.apply("FINALIZE"))
        self.assertEqual(self.count(fx, "results"), 0)

    def test_two_full_run_histories_fit_exactly_seventy_two_rows(self):
        fx = self.fixture()
        first_admission = fx.last
        for index, expected in enumerate((EXPECTED, other_expected())):
            if index:
                fx.apply("ADMIT", {
                    "envelope": canonical(envelope_record(expected)).decode("ascii")},
                    expected=expected)
            for _ in range(31):
                fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"}, expected=expected)
            fx.apply("LATCH", {"reason": "FAILURE", "allocation": "NONE"}, expected=expected)
            fx.apply("CLEANUP", {"kind": "NO_ATTEMPT"}, expected=expected)
            fx.apply("FINALIZE", expected=expected, facts=("CURRENT_AUTHORITY",))
            fx.apply("INCIDENT", {"kind": "CONTRADICTION"}, expected=expected)
            head = fx.head(expected)
            self.assertEqual((head["version"], head["ordinary"], head["reserved"]), (36, 32, 4))
        snapshot = fx.store.snapshot(witness=fx.witness)
        self.assertEqual(snapshot["revision"], 72)
        self.assertEqual(len(snapshot["journal"]), 72)
        self.assertEqual(len(snapshot["runs"]), 2)
        self.assertEqual(len(snapshot["results"]), 2)
        self.assertEqual(len(snapshot["incidents"]), 2)
        self.assertEqual(snapshot["sources"][0]["sequence"], 72)
        before = logical_dump(fx.directory)
        self.assertTrue(fx.submit(first_admission).historical)
        self.assertEqual(logical_dump(fx.directory), before)

    def test_returned_state_and_snapshots_cannot_mutate_persistent_authority(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        before = logical_dump(fx.directory)
        head = fx.head()
        head["consumed"] = False
        head["phase"] = "DISPOSED"
        head["events"].clear()
        snapshot = fx.store.snapshot(witness=fx.witness)
        snapshot.clear()
        self.assertEqual(logical_dump(fx.directory), before)
        self.assertTrue(fx.head()["consumed"])
        self.assertEqual(fx.head()["phase"], "AUTHORIZED")

    def test_failures_have_fixed_redacted_diagnostics(self):
        fx = self.fixture()
        raw, expected, evidence = fx.prepare("CONSUME")
        request = json.loads(raw)
        for bad in (b"private-marker", canonical({**request, "request_id": "private-marker"}),
                    canonical({**request, "data": {"private-marker": "private-marker"}})):
            with self.assertRaises(storage.StoreError) as failure:
                fx.submit((bad, expected, evidence))
            self.assertEqual(str(failure.exception), failure.exception.code)
            self.assertNotIn("private-marker", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
