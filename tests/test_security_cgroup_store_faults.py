"""Deterministic local SQLite crash, race and integrity counterexamples.

Every process and file belongs to a TemporaryDirectory fixture. Pipes
establish the tested windows; elapsed sleeps never establish ordering.
The after-COMMIT pipe explicitly nominates the committed synthetic
witness before the worker dies. Reopening a database does not supply it.
"""

from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest

import test_security_cgroup_store as fixtures


storage = fixtures.storage
IPC_SECONDS = 5
RESTART_SESSION = "1" * 32


def _transaction_worker(directory, session_id, prepared, witness, pipe,
                        stop_at=None):
    """One independently opened connection in a separately spawned process."""
    try:
        with storage.LabStore.open(directory, session_id=session_id) as store:
            pipe.send(("ready", os.getpid()))
            if not pipe.poll(IPC_SECONDS) or pipe.recv() != "apply":
                raise TimeoutError("bounded start barrier")

            def fault(stage, receipt):
                if stage != stop_at:
                    return
                pipe.send(("at_hook", stage, receipt))
                if not pipe.poll(IPC_SECONDS) or pipe.recv() != "continue":
                    raise TimeoutError("bounded commit barrier")

            raw, expected, evidence = prepared
            receipt = store.apply(raw, expected=expected, evidence=evidence,
                                  witness=witness, fault=fault)
            pipe.send(("committed", receipt))
    except storage.StoreError as error:
        pipe.send(("rejected", error.code))
    except BaseException as error:
        # A foreign exception must make the test fail, without copying data.
        pipe.send(("worker_error", type(error).__name__))
    finally:
        pipe.close()


class StoreFaultTest(unittest.TestCase):
    def fixture(self, **kwargs):
        fixture = fixtures.Fixture(**kwargs)
        self.addCleanup(fixture.close)
        return fixture

    def count(self, fixture, table):
        self.assertIn(table, ("runs", "journal", "reservations", "tombstones",
                              "effects", "results", "incidents", "sources"))
        with sqlite3.connect(str(fixture.directory / "authority.sqlite3")) as db:
            return db.execute('SELECT count(*) FROM "' + table + '"').fetchone()[0]

    def receive(self, pipe):
        self.assertTrue(pipe.poll(IPC_SECONDS), "worker missed its bounded pipe barrier")
        message = pipe.recv()
        self.assertNotEqual(message[0], "worker_error", message)
        return message

    def stop_worker(self, process, pipe):
        if process.is_alive():
            process.kill()
        process.join(IPC_SECONDS)
        alive = process.is_alive()
        pipe.close()
        if not alive:
            process.close()
        self.assertFalse(alive, "disposable worker was not reaped")

    def worker(self, fixture, prepared, *, witness=None, stop_at=None):
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        process = context.Process(
            target=_transaction_worker,
            args=(str(fixture.directory), fixtures.SESSION, prepared,
                  fixture.witness if witness is None else witness, child, stop_at),
        )
        process.start()
        child.close()
        self.addCleanup(self.stop_worker, process, parent)
        ready = self.receive(parent)
        self.assertEqual(ready[0], "ready")
        self.assertNotEqual(ready[1], os.getpid())
        return process, parent

    def kill_at(self, fixture, prepared, stage):
        process, pipe = self.worker(fixture, prepared, stop_at=stage)
        pipe.send("apply")
        message = self.receive(pipe)
        self.assertEqual(message[:2], ("at_hook", stage))
        receipt = message[2]
        process.kill()
        process.join(IPC_SECONDS)
        self.assertFalse(process.is_alive())
        self.assertNotEqual(process.exitcode, 0)
        return receipt

    def nominate_commit(self, fixture, prepared, receipt):
        """Accept only the worker's explicit committed pipe observation."""
        self.assertFalse(receipt.historical)
        fixture.witness = receipt.witness
        fixture.sequence = prepared[2].source_sequence
        fixture.known_runs.add(prepared[1].run_id)
        fixture.last = prepared

    def assert_rejected_unchanged(self, fixture, action):
        before = fixtures.logical_dump(fixture.directory)
        with self.assertRaises(storage.StoreError):
            action()
        self.assertEqual(fixtures.logical_dump(fixture.directory), before)

    def test_consumption_killed_before_commit_rolls_back_every_projection(self):
        fx = self.fixture()
        before = fixtures.logical_dump(fx.directory)
        old_witness = fx.witness
        prepared = fx.prepare("CONSUME")
        self.kill_at(fx, prepared, "before_commit")
        self.assertEqual(fx.witness, old_witness)
        restarted = fx.peer(RESTART_SESSION)
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        head = fx.head(store=restarted)
        self.assertEqual((head["phase"], head["version"], head["consumed"]),
                         ("PLAN", 1, False))
        self.assertEqual(self.count(fx, "tombstones"), 0)
        self.assertEqual(self.count(fx, "journal"), 1)
        self.assert_rejected_unchanged(fx, lambda: fx.submit(prepared, store=restarted))
        restart = fx.prepare("LATCH", {"reason": "RESTART", "allocation": "NONE"})
        fx.submit(restart, store=restarted)
        self.assertTrue(fx.head(store=restarted)["failed"])

    def test_consumption_killed_after_commit_has_one_tombstone_and_historical_receipt(self):
        fx = self.fixture()
        old_witness = fx.witness
        prepared = fx.prepare("CONSUME")
        receipt = self.kill_at(fx, prepared, "after_commit_before_ack")
        with self.assertRaises(storage.StoreError):
            fx.store.snapshot(witness=old_witness)
        self.nominate_commit(fx, prepared, receipt)
        restarted = fx.peer(RESTART_SESSION)
        head = fx.head(store=restarted)
        self.assertEqual((head["phase"], head["version"], head["consumed"]),
                         ("AUTHORIZED", 2, True))
        self.assertEqual(self.count(fx, "tombstones"), 1)
        self.assertEqual(self.count(fx, "journal"), 2)
        before = fixtures.logical_dump(fx.directory)
        recovered = fx.submit(prepared, store=restarted)
        self.assertTrue(recovered.historical)
        self.assertEqual(replace(recovered, historical=False), receipt)
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        allocation = fx.prepare("ALLOCATION_INTENT")
        self.assert_rejected_unchanged(fx, lambda: fx.submit(allocation, store=restarted))
        restart = fx.prepare("LATCH", {"reason": "RESTART", "allocation": "NONE"})
        fx.submit(restart, store=restarted)
        self.assertTrue(fx.head(store=restarted)["consumed"])
        self.assert_rejected_unchanged(fx, lambda: fx.submit(allocation, store=restarted))

    def test_effect_intent_crash_windows_never_create_two_synthetic_effects(self):
        for operation, slot, phase in (("ALLOCATION_INTENT", "allocation", "AUTHORIZED"),
                                       ("RELEASE_INTENT", "release", "PLACED")):
            for stage in ("before_commit", "after_commit_before_ack"):
                with self.subTest(operation=operation, stage=stage):
                    fx = self.fixture()
                    fx.to_phase(phase)
                    before = fixtures.logical_dump(fx.directory)
                    head_before = fx.head()
                    count_before = self.count(fx, "effects")
                    prepared = fx.prepare(operation)
                    receipt = self.kill_at(fx, prepared, stage)
                    committed = stage == "after_commit_before_ack"
                    # Harness-only stand-in for an effect observation, with no
                    # process/provider dispatch. A proposed pre-COMMIT receipt
                    # is ineligible; a historical receipt is read-only.
                    synthetic_effect_count = 0
                    if committed:
                        self.nominate_commit(fx, prepared, receipt)
                        synthetic_effect_count += 1
                    else:
                        self.assertEqual(fixtures.logical_dump(fx.directory), before)
                    reopened = fx.peer(RESTART_SESSION)
                    head = fx.head(store=reopened)
                    self.assertEqual(head[slot + "_intent"], committed)
                    self.assertEqual(head["version"], head_before["version"] + int(committed))
                    self.assertEqual(self.count(fx, "effects"), count_before + int(committed))
                    # The count is only a durable synthetic intent count: no dispatch exists.
                    if committed:
                        unchanged = fixtures.logical_dump(fx.directory)
                        for _ in range(2):
                            recovered = fx.submit(prepared, store=reopened)
                            if not recovered.historical:
                                synthetic_effect_count += 1
                            self.assertTrue(recovered.historical)
                            self.assertLessEqual(synthetic_effect_count, 1)
                        self.assertEqual(fixtures.logical_dump(fx.directory), unchanged)
                    else:
                        self.assert_rejected_unchanged(
                            fx, lambda: fx.submit(prepared, store=reopened))
                    restart = fx.prepare("LATCH", {"reason": "RESTART",
                                                   "allocation": head["allocation"]})
                    fx.submit(restart, store=reopened)
                    fresh_retry = fx.prepare(operation)
                    self.assert_rejected_unchanged(
                        fx, lambda: fx.submit(fresh_retry, store=reopened))
                    self.assertEqual(self.count(fx, "effects"), count_before + int(committed))
                    self.assertEqual(synthetic_effect_count, int(committed))

    def test_terminal_commit_kill_is_atomic_and_read_only_on_recovery(self):
        for stage in ("before_commit", "after_commit_before_ack"):
            with self.subTest(stage=stage):
                fx = self.fixture()
                fx.to_phase("DISPOSAL_PENDING")
                fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                fx.apply("CLEANUP", {"kind": "CLOSURE"})
                before = fixtures.logical_dump(fx.directory)
                head_before = fx.head()
                prepared = fx.prepare("FINALIZE")
                receipt = self.kill_at(fx, prepared, stage)
                committed = stage == "after_commit_before_ack"
                if committed:
                    self.nominate_commit(fx, prepared, receipt)
                else:
                    self.assertEqual(fixtures.logical_dump(fx.directory), before)
                restarted = fx.peer(RESTART_SESSION)
                head = fx.head(store=restarted)
                self.assertEqual(self.count(fx, "results"), int(committed))
                self.assertEqual(head["version"], head_before["version"] + int(committed))
                self.assertEqual(len(head["events"]), 8 + int(committed))
                if committed:
                    self.assertEqual(head["final"], "SYNTHETIC_PASS_PATH")
                    committed_dump = fixtures.logical_dump(fx.directory)
                    historical = fx.submit(prepared, store=restarted)
                    self.assertTrue(historical.historical)
                    self.assertEqual(historical.outcome, "SYNTHETIC_PASS_PATH")
                    self.assertEqual(fixtures.logical_dump(fx.directory), committed_dump)
                    self.assert_rejected_unchanged(
                        fx, lambda: fx.submit(fx.prepare("FINALIZE"), store=restarted))
                else:
                    self.assertIsNone(head["final"])
                    self.assert_rejected_unchanged(fx, lambda: fx.submit(prepared, store=restarted))
                    restart = fx.prepare("LATCH", {"reason": "RESTART", "allocation": "KNOWN"})
                    fx.submit(restart, store=restarted)
                    final = fx.prepare("FINALIZE", facts=("CURRENT_AUTHORITY",))
                    result = fx.submit(final, store=restarted)
                    self.assertEqual(result.outcome, "SYNTHETIC_FAILED_DISPOSED")

    def race(self, fixture, prepared):
        """Both connections are open before either apply is released."""
        workers = [self.worker(fixture, item) for item in prepared]
        for _, pipe in workers:
            pipe.send("apply")
        results = [self.receive(pipe) for _, pipe in workers]
        for process, _ in workers:
            process.join(IPC_SECONDS)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode, 0)
        self.assertEqual(sorted(result[0] for result in results), ["committed", "rejected"])
        winner = next(i for i, result in enumerate(results) if result[0] == "committed")
        self.nominate_commit(fixture, prepared[winner], results[winner][1])
        return winner, results

    def test_two_processes_same_version_consume_at_most_once(self):
        fx = self.fixture()
        requests = (fx.prepare("CONSUME"), fx.prepare("CONSUME"))
        winner, _ = self.race(fx, requests)
        self.assertEqual((fx.head()["version"], self.count(fx, "journal"),
                          self.count(fx, "tombstones")), (2, 2, 1))
        self.assert_rejected_unchanged(fx, lambda: fx.submit(requests[1 - winner]))
        fresh = fx.prepare("CONSUME")
        self.assert_rejected_unchanged(fx, lambda: fx.submit(fresh))
        self.assertTrue(fx.submit(requests[winner]).historical)

    def test_two_processes_competing_grant_reservations_cannot_both_admit(self):
        fx = self.fixture(admit=False)
        second = fixtures.other_expected(grant_id=fixtures.GRANT)
        expected = (fixtures.EXPECTED, second)
        prepared = tuple(fx.prepare("ADMIT", {
            "envelope": fixtures.canonical(fixtures.envelope_record(value)).decode("ascii")},
            expected=value) for value in expected)
        winner, _ = self.race(fx, prepared)
        self.assertEqual(self.count(fx, "runs"), 1)
        self.assertEqual(self.count(fx, "reservations"), 1)
        loser = expected[1 - winner]
        # This fresh request has the new witness, source sequence and CAS.
        # It must still lose the globally reserved grant, not merely a race.
        retry = fx.prepare("ADMIT", {
            "envelope": fixtures.canonical(fixtures.envelope_record(loser)).decode("ascii")},
            expected=loser)
        self.assert_rejected_unchanged(fx, lambda: fx.submit(retry))
        self.assertEqual(self.count(fx, "tombstones"), 0)

    def test_finalization_and_authoritative_failure_race_have_one_commit(self):
        fx = self.fixture()
        fx.to_phase("DISPOSAL_PENDING")
        fx.apply("CLEANUP", {"kind": "DISPOSITION"})
        fx.apply("CLEANUP", {"kind": "CLOSURE"})
        before = fx.head()
        requests = (fx.prepare("FINALIZE"),
                    fx.prepare("LATCH", {"reason": "CANCELLED", "allocation": "KNOWN"}))
        winner, _ = self.race(fx, requests)
        self.assertEqual(fx.head()["version"], before["version"] + 1)
        self.assert_rejected_unchanged(fx, lambda: fx.submit(requests[1 - winner]))
        if winner == 1:
            self.assertIsNone(fx.head()["final"])
            self.assertFalse(fx.head()["closure"])
            result = fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
            self.assertEqual(result.outcome, "SYNTHETIC_FAILED_DISPOSED")
        else:
            self.assertEqual(fx.head()["final"], "SYNTHETIC_PASS_PATH")
            fx.apply("INCIDENT", {"kind": "CONTRADICTION"})
            self.assertTrue(fx.head()["invalidated"])
        self.assertEqual(self.count(fx, "results"), 1)

    def test_sqlite_write_lock_times_out_boundedly_without_partial_mutation(self):
        fx = self.fixture()
        prepared = fx.prepare("CONSUME")
        before = fixtures.logical_dump(fx.directory)
        with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            started = time.monotonic()
            with self.assertRaises(storage.StoreError) as error:
                fx.submit(prepared)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, IPC_SECONDS)
            self.assertEqual(str(error.exception), error.exception.code)
            blocker.rollback()
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        reopened = fx.peer()
        self.assertEqual(fx.submit(prepared, store=reopened).version, 2)

    def test_injected_sqlite_error_before_commit_rolls_back_and_requires_reopen(self):
        fx = self.fixture()
        prepared = fx.prepare("CONSUME")
        before = fixtures.logical_dump(fx.directory)

        def inject(stage, _receipt):
            if stage == "before_commit":
                raise sqlite3.OperationalError("synthetic private storage diagnostic")

        with self.assertRaises(storage.StoreError) as error:
            fx.submit(prepared, fault=inject)
        self.assertNotIn("private", str(error.exception))
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        with self.assertRaises(storage.StoreError):
            fx.store.snapshot(witness=fx.witness)
        reopened = fx.peer()
        self.assertEqual(fx.submit(prepared, store=reopened).version, 2)

    def test_real_sqlite_commit_lock_failure_rolls_back_all_staged_rows(self):
        fx = self.fixture()
        prepared = fx.prepare("CONSUME")
        before = fixtures.logical_dump(fx.directory)
        old_witness = fx.witness
        stages = []

        def observe(stage, _receipt):
            stages.append(stage)

        # A live reader allows BEGIN IMMEDIATE and the staged writes, then
        # prevents the DELETE-journal COMMIT from obtaining its exclusive lock.
        with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as reader:
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT count(*) FROM tombstones").fetchone(), (0,))
            started = time.monotonic()
            with self.assertRaises(storage.StoreError):
                fx.submit(prepared, fault=observe)
            self.assertLess(time.monotonic() - started, IPC_SECONDS)
            self.assertEqual(stages, ["before_commit"])
            reader.rollback()
        self.assertEqual(fx.witness, old_witness)
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        self.assertEqual(self.count(fx, "tombstones"), 0)
        reopened = fx.peer()
        self.assertEqual(fx.submit(prepared, store=reopened).version, 2)
        self.assertEqual(self.count(fx, "tombstones"), 1)

    def test_injected_postcommit_error_never_implies_rollback_or_second_effect(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        prepared = fx.prepare("ALLOCATION_INTENT")
        old_witness = fx.witness
        committed_receipts = []

        def inject(stage, receipt):
            if stage == "after_commit_before_ack":
                committed_receipts.append(receipt)
                raise sqlite3.OperationalError("synthetic acknowledgement failure")

        with self.assertRaises(storage.StoreError):
            fx.submit(prepared, fault=inject)
        self.assertEqual(len(committed_receipts), 1)
        reopened = fx.peer(RESTART_SESSION)
        with self.assertRaises(storage.StoreError):
            reopened.snapshot(witness=old_witness)
        self.nominate_commit(fx, prepared, committed_receipts[0])
        before = fixtures.logical_dump(fx.directory)
        self.assertTrue(fx.submit(prepared, store=reopened).historical)
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        self.assertEqual(self.count(fx, "effects"), 1)
        self.assertTrue(fx.head(store=reopened)["allocation_intent"])

    def assert_corrupt_store_unusable(self, fixture, prepared):
        """Neither a restart nor a historical receipt bypasses full replay."""
        before = fixtures.logical_dump(fixture.directory)
        reopened = fixture.peer(RESTART_SESSION)
        actions = (
            lambda: fixture.store.snapshot(witness=fixture.witness),
            lambda: reopened.snapshot(witness=fixture.witness),
            lambda: reopened.read(fixtures.RUN, expected=fixtures.EXPECTED,
                                  witness=fixture.witness),
            lambda: fixture.submit(prepared, store=reopened),
            lambda: fixture.submit(fixture.last, store=reopened),
        )
        for action in actions:
            with self.assertRaises(storage.StoreError):
                action()
            self.assertEqual(fixtures.logical_dump(fixture.directory), before)

    def terminal_fixture(self):
        fx = self.fixture()
        fx.complete_pass()
        fx.apply("INCIDENT", {"kind": "CONTRADICTION"})
        return fx

    def test_deleting_any_replayed_table_never_reconstructs_authority_silently(self):
        for table in ("meta", "runs", "journal", "reservations", "tombstones",
                      "effects", "results", "incidents", "sources"):
            with self.subTest(table=table):
                fx = self.terminal_fixture()
                prepared = fx.prepare("INCIDENT", {"kind": "DISPOSITION"})
                with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as db:
                    db.execute('DELETE FROM "' + table + '"')
                self.assert_corrupt_store_unusable(fx, prepared)

    def test_altered_auxiliary_records_fail_full_replay_even_when_json_is_canonical(self):
        cases = (
            ("runs", "state", "consumed", False),
            ("runs", "state", "invalidated", False),
            ("runs", "state", "version", 4294967295),
            ("runs", "state", "ordinary", 0),
            ("runs", "state", "reserved", 4294967295),
            ("reservations", "body", "binding", "1" * 64),
            ("tombstones", "body", "request_id", "1" * 32),
            ("effects", "body", "status", "INTENT"),
            ("results", "body", "outcome", "SYNTHETIC_FAILED_DISPOSED"),
            ("incidents", "body", "kind", "DISPOSITION"),
            ("meta", "body", "revision", 4294967295),
            ("meta", "body", "digest", "1" * 64),
        )
        for table, column, field, value in cases:
            with self.subTest(table=table, field=field):
                fx = self.terminal_fixture()
                prepared = fx.prepare("INCIDENT", {"kind": "DISPOSITION"})
                with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as db:
                    rowid, raw = db.execute(
                        'SELECT rowid,"' + column + '" FROM "' + table + '" LIMIT 1').fetchone()
                    record = json.loads(raw)
                    self.assertNotEqual(record[field], value)
                    record[field] = value
                    db.execute('UPDATE "' + table + '" SET "' + column + '"=? WHERE rowid=?',
                               (fixtures.canonical(record), rowid))
                self.assert_corrupt_store_unusable(fx, prepared)

    def test_journal_gaps_altered_indexes_and_noncanonical_bodies_are_rejected(self):
        alterations = (
            ("revision", 72), ("seq", 36), ("request_id", "1" * 32),
            ("source_id", "2" * 32), ("source_epoch", "3" * 32),
            ("source_sequence", 4294967295), ("evidence_id", "4" * 32),
            ("record", b"{}"), ("record", b" \t{}"),
            ("record", b'{"schema":1,"schema":1}'), ("digest", "1" * 64),
        )
        for field, value in alterations:
            with self.subTest(field=field, value_type=type(value).__name__):
                fx = self.terminal_fixture()
                prepared = fx.prepare("INCIDENT", {"kind": "DISPOSITION"})
                with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as db:
                    revision = db.execute("SELECT MAX(revision) FROM journal").fetchone()[0]
                    db.execute('UPDATE journal SET "' + field + '"=? WHERE revision=?',
                               (value, revision))
                self.assert_corrupt_store_unusable(fx, prepared)

    def test_source_progress_and_immutable_d5a_projection_cannot_be_repaired_by_retry(self):
        statements = (
            ("UPDATE sources SET sequence=1", ()),
            ("UPDATE runs SET grant_id=?", ("1" * 32,)),
            ("UPDATE runs SET owner_approval_id=?", ("2" * 32,)),
            ("UPDATE runs SET instance_id=?", ("3" * 32,)),
            ("UPDATE runs SET envelope=?", (fixtures.canonical({}),)),
        )
        for statement, values in statements:
            with self.subTest(statement=statement):
                fx = self.terminal_fixture()
                prepared = fx.prepare("INCIDENT", {"kind": "DISPOSITION"})
                with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as db:
                    db.execute(statement, values)
                self.assert_corrupt_store_unusable(fx, prepared)

    def test_reordered_or_missing_projected_phase_events_forbid_all_terminal_readback(self):
        for mutation in ("missing", "reordered", "extra", "failure_erased"):
            with self.subTest(mutation=mutation):
                fx = self.fixture()
                fx.to_phase("GATED")
                fx.fail_to_disposal()
                fx.apply("CLEANUP", {"kind": "DISPOSITION"})
                fx.apply("FINALIZE", facts=("CURRENT_AUTHORITY",))
                prepared = fx.prepare("INCIDENT", {"kind": "DISPOSITION"})
                with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as db:
                    raw = db.execute("SELECT state FROM runs").fetchone()[0]
                    state = json.loads(raw)
                    events = state["events"]
                    if mutation == "missing":
                        del events[0]
                    elif mutation == "reordered":
                        events[0], events[1] = events[1], events[0]
                    elif mutation == "extra":
                        state["events"] = events + [events[-1]] * 10
                    else:
                        for event in events:
                            event["outcome"] = "NORMAL"
                        state["failed"] = False
                        state["final"] = "SYNTHETIC_PASS_PATH"
                    db.execute("UPDATE runs SET state=?", (fixtures.canonical(state),))
                self.assert_corrupt_store_unusable(fx, prepared)

    def test_unexpected_schema_cannot_install_storage_triggers_or_shadow_indexes(self):
        statements = (
            "CREATE TABLE hidden_reset (value INTEGER)",
            "CREATE INDEX hidden_lookup ON journal(request_id)",
            "CREATE TRIGGER hidden_effect AFTER INSERT ON journal BEGIN DELETE FROM effects; END",
        )
        for statement in statements:
            with self.subTest(schema_kind=statement.split()[1]):
                fx = self.fixture()
                prepared = fx.prepare("CONSUME")
                with sqlite3.connect(str(fx.directory / "authority.sqlite3")) as db:
                    db.execute(statement)
                before = fixtures.logical_dump(fx.directory)
                with self.assertRaises(storage.StoreError):
                    fx.store.snapshot(witness=fx.witness)
                with self.assertRaises(storage.StoreError):
                    fx.submit(prepared)
                with self.assertRaises(storage.StoreError):
                    fx.peer()
                self.assertEqual(fixtures.logical_dump(fx.directory), before)

    def test_restored_valid_prefix_cannot_override_newer_external_continuity(self):
        fx = self.fixture()
        path = fx.directory / "authority.sqlite3"
        prefix = path.read_bytes()
        earlier = fx.witness
        fx.apply("CONSUME")
        fx.apply("ALLOCATION_INTENT")
        latest = fx.witness
        prepared = fx.prepare("LATCH", {"reason": "CANCELLED", "allocation": "SUSPECTED"})
        fx.store.close()
        inode = path.stat().st_ino
        with path.open("r+b") as output:
            output.write(prefix)
            output.truncate()
        self.assertEqual(path.stat().st_ino, inode)
        reopened = fx.peer(RESTART_SESSION)
        before = fixtures.logical_dump(fx.directory)
        for witness in (latest, replace(earlier, available=False)):
            with self.subTest(witness_revision=witness.revision):
                with self.assertRaises(storage.StoreError):
                    reopened.snapshot(witness=witness)
                self.assert_rejected_unchanged(
                    fx, lambda: fx.submit(prepared, store=reopened, witness=witness))
        self.assertEqual(fixtures.logical_dump(fx.directory), before)
        self.assertEqual(self.count(fx, "tombstones"), 0)
        # The old bytes are internally plausible; only the separately retained
        # latest witness justifies detecting this in-place restored prefix.

    def test_copied_fixture_file_has_no_authority_in_a_different_directory(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        prepared = fx.prepare("ALLOCATION_INTENT")
        with tempfile.TemporaryDirectory(prefix="governance-d5d-copy-") as temporary:
            copied = Path(temporary) / "authority.sqlite3"
            shutil.copyfile(fx.directory / "authority.sqlite3", copied)
            copied.chmod(0o600)
            with storage.LabStore.open(Path(temporary), session_id=RESTART_SESSION) as clone:
                with self.assertRaises(storage.StoreError):
                    clone.snapshot(witness=fx.witness)
                raw, expected, evidence = prepared
                before = fixtures.logical_dump(temporary)
                with self.assertRaises(storage.StoreError):
                    clone.apply(raw, expected=expected, evidence=evidence, witness=fx.witness)
                self.assertEqual(fixtures.logical_dump(temporary), before)
        self.assertTrue(fx.head()["consumed"])

    def test_empty_or_replaced_store_is_never_an_implicit_reset(self):
        fx = self.fixture()
        fx.apply("CONSUME")
        with tempfile.TemporaryDirectory(prefix="governance-d5d-empty-") as temporary:
            directory = Path(temporary)
            with self.assertRaises(storage.StoreError):
                storage.LabStore.open(directory, session_id=RESTART_SESSION)
            self.assertEqual(list(directory.iterdir()), [])
            with storage.LabStore.create(directory, store_id=fixtures.STORE_ID,
                                         epoch=fixtures.EPOCH,
                                         session_id=RESTART_SESSION) as replacement:
                self.assertNotEqual(replacement.initial_witness, fx.witness)
                with self.assertRaises(storage.StoreError):
                    replacement.snapshot(witness=fx.witness)
        before = fixtures.logical_dump(fx.directory)
        with self.assertRaises(storage.StoreError):
            storage.LabStore.create(fx.directory, store_id=fixtures.STORE_ID,
                                    epoch=fixtures.EPOCH, session_id=fixtures.SESSION)
        self.assertEqual(fixtures.logical_dump(fx.directory), before)

    def test_unknown_continuity_never_uses_valid_hashes_as_replacement_authority(self):
        fx = self.terminal_fixture()
        reopened = fx.peer(RESTART_SESSION)
        unavailable = replace(fx.witness, available=False)
        with self.assertRaises(storage.StoreError):
            reopened.snapshot(witness=unavailable)
        with self.assertRaises(storage.StoreError):
            reopened.initial_witness
        raw, expected, evidence = fx.last
        self.assert_rejected_unchanged(
            fx, lambda: reopened.apply(raw, expected=expected, evidence=evidence,
                                       witness=unavailable))

    def test_fixture_paths_must_be_private_regular_nonaliased_files(self):
        fx = self.fixture()
        with tempfile.TemporaryDirectory(prefix="governance-d5d-paths-") as temporary:
            root = Path(temporary)
            linked_directory = root / "directory-alias"
            linked_directory.symlink_to(fx.directory, target_is_directory=True)
            with self.assertRaises(storage.StoreError):
                storage.LabStore.open(linked_directory, session_id=fixtures.SESSION)
            for kind in ("symlink", "hardlink"):
                directory = root / kind
                directory.mkdir(mode=0o700)
                path = directory / "authority.sqlite3"
                if kind == "symlink":
                    path.symlink_to(fx.directory / "authority.sqlite3")
                else:
                    os.link(fx.directory / "authority.sqlite3", path)
                with self.assertRaises(storage.StoreError):
                    storage.LabStore.open(directory, session_id=fixtures.SESSION)
                path.unlink()
            public = root / "public"
            public.mkdir(mode=0o755)
            public.chmod(0o755)
            with self.assertRaises(storage.StoreError):
                storage.LabStore.create(public, store_id=fixtures.STORE_ID,
                                        epoch=fixtures.EPOCH, session_id=fixtures.SESSION)


if __name__ == "__main__":
    unittest.main()
