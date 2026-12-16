"""Dormant SQLite persistence lab; synthetic disposable fixtures only.

No CLI, network, provider, process launch, scanner integration or real
authorization. A test supervisor independently nominates all authority,
continuity, session, source, time and evidence facts. Hashes and local file
identity checks are not authenticated anti-rollback or fencing mechanisms.
"""

from dataclasses import replace
import os
from pathlib import Path
import sqlite3
import stat
import sys

from security_cgroup_store_model import (
    Evidence, Receipt, StoreError, Witness, ZERO_DIGEST,
    MAX_BYTES, MAX_COUNTER, MAX_RUNS, ORDINARY_LIMIT, RESERVED_LIMIT,
    canonical, check_nomination, counter, decode, empty_model, encode_request,
    envelope_bytes, envelope_digest, evidence_from_record, evidence_record,
    fingerprint, phase_operation, reduce_record, reference, require,
    validate_request, validate_witness,
)


BUSY_TIMEOUT_MS = 250
MAX_PAGES = 512
MAX_JOURNAL = MAX_RUNS * (ORDINARY_LIMIT + RESERVED_LIMIT)
DATABASE_NAME = "authority.sqlite3"

# STRICT typing, uniqueness and FKs complement the independent full replay.
# No triggers, user functions, extensions, generic UPDATE or administrative API.
SCHEMA = {
    "meta": """CREATE TABLE meta (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        body BLOB NOT NULL CHECK(length(body)<=4096)) STRICT""",
    "runs": """CREATE TABLE runs (
        run_id TEXT PRIMARY KEY, grant_id TEXT NOT NULL UNIQUE,
        owner_approval_id TEXT NOT NULL UNIQUE, instance_id TEXT UNIQUE,
        envelope BLOB NOT NULL CHECK(length(envelope)<=4096),
        state BLOB NOT NULL CHECK(length(state)<=4096)) STRICT""",
    "journal": """CREATE TABLE journal (
        revision INTEGER PRIMARY KEY CHECK(revision BETWEEN 1 AND 72),
        run_id TEXT NOT NULL REFERENCES runs(run_id),
        seq INTEGER NOT NULL CHECK(seq BETWEEN 1 AND 36),
        request_id TEXT NOT NULL UNIQUE, source_id TEXT NOT NULL,
        source_epoch TEXT NOT NULL, source_sequence INTEGER NOT NULL,
        evidence_id TEXT NOT NULL, record BLOB NOT NULL CHECK(length(record)<=4096),
        digest TEXT NOT NULL, UNIQUE(run_id,seq),
        UNIQUE(source_id,source_epoch,source_sequence),
        UNIQUE(source_id,source_epoch,evidence_id)) STRICT""",
    "reservations": """CREATE TABLE reservations (
        run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
        grant_id TEXT NOT NULL UNIQUE, owner_approval_id TEXT NOT NULL UNIQUE,
        body BLOB NOT NULL CHECK(length(body)<=4096)) STRICT""",
    "tombstones": """CREATE TABLE tombstones (
        run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
        grant_id TEXT NOT NULL UNIQUE, owner_approval_id TEXT NOT NULL UNIQUE,
        body BLOB NOT NULL CHECK(length(body)<=4096)) STRICT""",
    "effects": """CREATE TABLE effects (
        run_id TEXT NOT NULL REFERENCES runs(run_id), slot TEXT NOT NULL,
        operation_id TEXT NOT NULL UNIQUE, body BLOB NOT NULL CHECK(length(body)<=4096),
        PRIMARY KEY(run_id,slot)) STRICT""",
    "results": """CREATE TABLE results (
        run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
        body BLOB NOT NULL CHECK(length(body)<=4096)) STRICT""",
    "incidents": """CREATE TABLE incidents (
        run_id TEXT NOT NULL REFERENCES runs(run_id), version INTEGER NOT NULL,
        body BLOB NOT NULL CHECK(length(body)<=4096), PRIMARY KEY(run_id,version)) STRICT""",
    "sources": """CREATE TABLE sources (
        source_id TEXT NOT NULL, source_epoch TEXT NOT NULL,
        sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 4294967295),
        PRIMARY KEY(source_id,source_epoch)) STRICT""",
}
META_KEYS = frozenset(("schema", "store_id", "epoch", "location", "revision", "digest"))


def _location(path):
    info = path.stat()
    raw = os.fsencode(str(path.resolve())) + b"\x00" + f"{info.st_dev}:{info.st_ino}".encode("ascii")
    return fingerprint("d5d-fixture-file-v1", raw)


def _fixture_path(directory, *, creating):
    require(type(directory) is str or type(directory) is type(Path()), "FIXTURE_PATH")
    try:
        directory = Path(directory)
        require(directory.is_absolute(), "FIXTURE_PATH")
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and info.st_mode & 0o077 == 0, "FIXTURE_PATH")
        path = directory / DATABASE_NAME
        if creating:
            require(not any(directory.iterdir()), "FIXTURE_NOT_EMPTY")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags, 0o600)
            os.close(descriptor)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
                and info.st_size <= MAX_PAGES * 4096, "FIXTURE_PATH")
        return path
    except (OSError, ValueError, TypeError):
        raise StoreError("FIXTURE_PATH") from None


def _normalized_sql(sql):
    return " ".join(sql.split())


def _schema_check(connection):
    actual = {}
    for kind, name, table, sql in connection.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name"):
        if sql is None:
            require(kind == "index" and table in SCHEMA
                    and name.startswith("sqlite_autoindex_" + table + "_"), "SCHEMA_MISMATCH")
        else:
            require(kind == "table" and name in SCHEMA, "SCHEMA_MISMATCH")
            actual[name] = _normalized_sql(sql)
    require(actual == {name: _normalized_sql(sql) for name, sql in SCHEMA.items()},
            "SCHEMA_MISMATCH")


def _configure(connection, *, creating):
    require(sqlite3.sqlite_version_info >= (3, 37, 0), "ENGINE_UNSUPPORTED")
    if creating:
        connection.execute("PRAGMA page_size=4096")
        require(connection.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                "CONFIGURATION_MISMATCH")
    # max_page_count is connection state, unlike the stored page size.
    require(connection.execute("PRAGMA max_page_count=512").fetchone() == (512,),
            "CONFIGURATION_MISMATCH")
    settings = {
        "synchronous": 2, "foreign_keys": 1, "trusted_schema": 0,
        "busy_timeout": BUSY_TIMEOUT_MS, "mmap_size": 0, "temp_store": 2,
        "cache_size": -1024,
    }
    for key, value in settings.items():
        connection.execute(f"PRAGMA {key}={value}")
        require(connection.execute(f"PRAGMA {key}").fetchone() == (value,),
                "CONFIGURATION_MISMATCH")
    _configuration_check(connection)
    # Application rows are far below these limits. No unbounded target SQL.
    for key, value in ((sqlite3.SQLITE_LIMIT_LENGTH, 16384),
                       (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 8192),
                       (sqlite3.SQLITE_LIMIT_COLUMN, 32),
                       (sqlite3.SQLITE_LIMIT_ATTACHED, 0),
                       (sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 64)):
        connection.setlimit(key, value)


def _configuration_check(connection):
    expected = {
        "journal_mode": "delete", "synchronous": 2, "foreign_keys": 1,
        "trusted_schema": 0, "busy_timeout": BUSY_TIMEOUT_MS, "page_size": 4096,
        "max_page_count": MAX_PAGES, "mmap_size": 0, "temp_store": 2,
        "cache_size": -1024,
    }
    require(all(connection.execute(f"PRAGMA {key}").fetchone() == (value,)
                for key, value in expected.items()), "CONFIGURATION_MISMATCH")


def _rows(model):
    """Expected relational projection, derived only from the journal."""
    rows = {name: {} for name in SCHEMA if name not in ("meta", "journal")}
    for run_id, run in model["runs"].items():
        state = run["state"]
        rows["runs"][run_id] = (run_id, state["grant_id"], state["owner_approval_id"],
                                 state["instance_id"] or None, run["envelope"], canonical(state))
    for name in ("reservations", "tombstones"):
        for key, body in model[name].items():
            rows[name][key] = (body["run_id"], body["grant_id"], body["owner_approval_id"], canonical(body))
    for key, body in model["effects"].items():
        rows["effects"][key] = (body["run_id"], body["slot"], body["operation_id"], canonical(body))
    for key, body in model["results"].items():
        rows["results"][key] = (body["run_id"], canonical(body))
    for body in model["incidents"]:
        key = (body["run_id"], body["version"])
        rows["incidents"][key] = (*key, canonical(body))
    for key, sequence in model["sources"].items():
        rows["sources"][key] = (*key, sequence)
    return rows


class LabStore:
    """A fixture connection, never a service or an operational authority."""

    @classmethod
    def create(cls, directory, *, store_id, epoch, session_id):
        require(reference(store_id) and reference(epoch) and reference(session_id), "INVALID_IDENTITY")
        path = _fixture_path(directory, creating=True)
        store = cls._connect(path, session_id, creating=True)
        try:
            location = _location(path)
            model = empty_model(store_id, epoch, location)
            meta = {"schema": 1, "store_id": store_id, "epoch": epoch,
                    "location": location, "revision": 0, "digest": model["digest"]}
            store._connection.execute("BEGIN IMMEDIATE")
            for sql in SCHEMA.values():
                store._connection.execute(sql)
            store._connection.execute("INSERT INTO meta VALUES (1,?)", (canonical(meta),))
            store._connection.execute("COMMIT")
            store._initial_witness = Witness(store_id, epoch, 0, model["digest"])
            store.snapshot(witness=store._initial_witness)
            return store
        except (sqlite3.Error, OSError):
            store.close()
            raise StoreError("STORAGE_FAILURE") from None
        except BaseException:
            store.close()
            raise

    @classmethod
    def open(cls, directory, *, session_id):
        require(reference(session_id), "INVALID_IDENTITY")
        path = _fixture_path(directory, creating=False)
        return cls._connect(path, session_id, creating=False)

    @classmethod
    def _connect(cls, path, session_id, *, creating):
        connection = None
        try:
            connection = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                         isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000)
            _configure(connection, creating=creating)
            if not creating:
                _schema_check(connection)
            obj = object.__new__(cls)
            obj._connection, obj.path, obj.session_id = connection, path, session_id
            obj._initial_witness, obj._poisoned = None, False
            return obj
        except (sqlite3.Error, OSError):
            if connection is not None:
                connection.close()
            raise StoreError("STORAGE_FAILURE") from None
        except BaseException:
            if connection is not None:
                connection.close()
            raise

    @property
    def initial_witness(self):
        require(self._initial_witness is not None, "NO_GENESIS_AUTHORITY")
        return self._initial_witness

    @property
    def runtime_info(self):
        self._usable()
        keys = ("journal_mode", "synchronous", "foreign_keys", "trusted_schema",
                "busy_timeout", "page_size", "max_page_count", "mmap_size", "temp_store",
                "cache_size")
        try:
            return {"python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
                    "pragmas": {key: self._connection.execute(f"PRAGMA {key}").fetchone()[0]
                                for key in keys}}
        except sqlite3.Error:
            raise StoreError("STORAGE_FAILURE") from None

    def _usable(self):
        require(self._connection is not None and not self._poisoned, "CONNECTION_UNAVAILABLE")

    def close(self):
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self):
        self._usable()
        return self

    def __exit__(self, *_):
        self.close()

    def _replay(self, witness):
        validate_witness(witness)
        connection = self._connection
        _configuration_check(connection)
        _schema_check(connection)
        require(connection.execute("PRAGMA quick_check").fetchall() == [("ok",)], "CORRUPT_STORE")
        require(not connection.execute("PRAGMA foreign_key_check").fetchall(), "CORRUPT_STORE")
        meta_rows = connection.execute("SELECT singleton,body FROM meta LIMIT 2").fetchall()
        require(len(meta_rows) == 1 and meta_rows[0][0] == 1, "CORRUPT_STORE")
        meta_raw = meta_rows[0][1]
        meta = decode(meta_raw)
        require(type(meta) is dict and set(meta) == META_KEYS
                and type(meta["schema"]) is int and meta["schema"] == 1
                and reference(meta["store_id"]) and reference(meta["epoch"])
                and reference(meta["location"], 64) and counter(meta["revision"], zero=True)
                and reference(meta["digest"], 64), "CORRUPT_STORE")
        require(meta["location"] == _location(self.path), "CONTINUITY_MISMATCH")
        require(meta["store_id"] == witness.store_id and meta["epoch"] == witness.epoch,
                "CONTINUITY_MISMATCH")
        model = empty_model(meta["store_id"], meta["epoch"], meta["location"])
        count = connection.execute("SELECT count(*) FROM journal").fetchone()[0]
        require(count <= MAX_JOURNAL and count == meta["revision"], "CORRUPT_STORE")
        require(not connection.execute(
            "SELECT 1 FROM journal WHERE typeof(record)!='blob' OR length(record)>4096 LIMIT 1").fetchone(),
            "CORRUPT_STORE")
        journal = connection.execute(
            "SELECT revision,run_id,seq,request_id,source_id,source_epoch,source_sequence,"
            "evidence_id,record,digest FROM journal ORDER BY revision LIMIT 73").fetchall()
        for revision, row in enumerate(journal, 1):
            raw, digest = row[8], row[9]
            require(row[0] == revision and reference(digest, 64)
                    and fingerprint("d5d-journal-v1", raw) == digest, "CORRUPT_HISTORY")
            record = decode(raw)
            require(type(record) is dict and set(record) == {
                "schema", "revision", "session_id", "previous_store", "request", "evidence"}, "CORRUPT_HISTORY")
            require(type(record["schema"]) is int and record["schema"] == 1
                    and type(record["revision"]) is int and record["revision"] == revision
                    and record["previous_store"] == model["digest"], "CORRUPT_HISTORY")
            request = validate_request(canonical(record["request"]))
            evidence = evidence_from_record(record["evidence"])
            next_digest = fingerprint("d5d-position-v1", (model["digest"] + digest).encode("ascii"))
            next_witness = Witness(meta["store_id"], meta["epoch"], revision, next_digest)
            receipt = reduce_record(model, request, evidence, record["session_id"],
                                    digest=digest, witness=next_witness)
            expected_row = (revision, request["run_id"], receipt.version, request["request_id"],
                            evidence.source_id, evidence.source_epoch, evidence.source_sequence,
                            evidence.evidence_id, raw, digest)
            require(row == expected_row, "CORRUPT_HISTORY")
            model["revision"], model["digest"] = revision, next_digest
            model["journal"].append({"revision": revision, "run_id": request["run_id"],
                                     "seq": receipt.version, "record": record, "digest": digest})
        require(model["revision"] == meta["revision"] and model["digest"] == meta["digest"],
                "CORRUPT_HEAD")
        require(witness.revision == model["revision"] and witness.digest == model["digest"],
                "CONTINUITY_MISMATCH")
        for name, expected in _rows(model).items():
            actual = connection.execute(f"SELECT * FROM {name} LIMIT 73").fetchall()
            require(len(actual) == len(expected)
                    and sorted(actual) == sorted(expected.values()), "CORRUPT_PROJECTION")
        return model, meta, meta_raw

    def _rollback(self):
        if self._connection is not None and self._connection.in_transaction:
            try:
                self._connection.execute("ROLLBACK")
            except sqlite3.Error:
                self._poisoned = True

    def snapshot(self, *, witness):
        self._usable()
        validate_witness(witness)
        try:
            self._connection.execute("BEGIN")
            model, _, _ = self._replay(witness)
            result = {
                "revision": model["revision"], "digest": model["digest"],
                "runs": {key: {"envelope": value["envelope"].decode("ascii"),
                               "state": value["state"]} for key, value in model["runs"].items()},
                "journal": model["journal"],
                "reservations": list(model["reservations"].values()),
                "tombstones": list(model["tombstones"].values()),
                "effects": list(model["effects"].values()),
                "results": list(model["results"].values()), "incidents": model["incidents"],
                "sources": [{"source_id": key[0], "source_epoch": key[1], "sequence": sequence}
                            for key, sequence in sorted(model["sources"].items())],
            }
            self._connection.execute("COMMIT")
            return result
        except (sqlite3.Error, OSError):
            self._rollback()
            raise StoreError("STORAGE_FAILURE") from None
        except BaseException:
            self._rollback()
            raise

    def read(self, run_id, *, expected, witness):
        require(reference(run_id), "INVALID_IDENTITY")
        expected_raw = envelope_bytes(expected)
        require(expected.run_id == run_id, "ENVELOPE_MISMATCH")
        snapshot = self.snapshot(witness=witness)
        require(run_id in snapshot["runs"], "UNKNOWN_RUN")
        run = snapshot["runs"][run_id]
        require(run["envelope"].encode("ascii") == expected_raw, "ENVELOPE_MISMATCH")
        return run["state"]

    def _persist(self, before, after):
        connection = self._connection
        for name in ("runs", "reservations", "tombstones", "effects", "results", "incidents", "sources"):
            old, new = before[name], after[name]
            require(set(old) <= set(new), "PROJECTION_REGRESSION")
            for key, row in new.items():
                if key not in old:
                    placeholders = ",".join("?" for _ in row)
                    connection.execute(f"INSERT INTO {name} VALUES ({placeholders})", row)
                elif row != old[key]:
                    if name == "runs":
                        previous = old[key]
                        require(row[:3] == previous[:3] and row[4] == previous[4], "IMMUTABLE_RECORD")
                        count = connection.execute(
                            "UPDATE runs SET instance_id=?,state=? WHERE run_id=? AND state=?",
                            (row[3], row[5], row[0], previous[5])).rowcount
                    elif name == "effects":
                        previous = old[key]
                        require(row[:3] == previous[:3], "IMMUTABLE_RECORD")
                        count = connection.execute(
                            "UPDATE effects SET body=? WHERE run_id=? AND slot=? AND body=?",
                            (row[3], row[0], row[1], previous[3])).rowcount
                    elif name == "sources":
                        previous = old[key]
                        require(row[:2] == previous[:2] and row[2] == previous[2] + 1, "SOURCE_SEQUENCE")
                        count = connection.execute(
                            "UPDATE sources SET sequence=? WHERE source_id=? AND source_epoch=? AND sequence=?",
                            (row[2], row[0], row[1], previous[2])).rowcount
                    else:
                        raise StoreError("IMMUTABLE_RECORD")
                    require(count == 1, "COMPARE_AND_SET")

    def apply(self, raw, *, expected, evidence, witness, fault=None):
        self._usable()
        request = validate_request(raw)
        expected_raw = check_nomination(request, evidence, expected)
        proof_raw = canonical(evidence_record(evidence))
        validate_witness(witness)
        require(fault is None or callable(fault), "INVALID_HOOK")
        committed = False
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            model, meta, meta_raw = self._replay(witness)
            stored = model["runs"].get(expected.run_id)
            if stored is not None:
                require(stored["envelope"] == expected_raw, "ENVELOPE_MISMATCH")
            previous = model["requests"].get(request["request_id"])
            if previous is not None:
                require(previous[0] == raw and previous[1] == proof_raw, "REQUEST_CONFLICT")
                self._connection.execute("COMMIT")
                return replace(previous[2], historical=True)
            require(model["revision"] < min(MAX_COUNTER, MAX_JOURNAL), "JOURNAL_LIMIT")
            before = _rows(model)
            revision = model["revision"] + 1
            record = canonical({"schema": 1, "revision": revision, "session_id": self.session_id,
                                "previous_store": model["digest"], "request": request,
                                "evidence": evidence_record(evidence)})
            digest = fingerprint("d5d-journal-v1", record)
            next_digest = fingerprint("d5d-position-v1", (model["digest"] + digest).encode("ascii"))
            next_witness = Witness(meta["store_id"], meta["epoch"], revision, next_digest)
            receipt = reduce_record(model, request, evidence, self.session_id,
                                    digest=digest, witness=next_witness)
            self._persist(before, _rows(model))
            self._connection.execute("INSERT INTO journal VALUES (?,?,?,?,?,?,?,?,?,?)", (
                revision, request["run_id"], receipt.version, request["request_id"], evidence.source_id,
                evidence.source_epoch, evidence.source_sequence, evidence.evidence_id, record, digest))
            next_meta = canonical({**meta, "revision": revision, "digest": next_digest})
            count = self._connection.execute("UPDATE meta SET body=? WHERE singleton=1 AND body=?",
                                             (next_meta, meta_raw)).rowcount
            require(count == 1, "COMPARE_AND_SET")
            if fault is not None:
                fault("before_commit", receipt)
            self._connection.execute("COMMIT")
            committed = True
            if fault is not None:
                fault("after_commit_before_ack", receipt)
            return receipt
        except (sqlite3.Error, OSError):
            self._rollback()
            # A caller cannot infer rollback from an error at/after COMMIT.
            # Reopen under independently established continuity and reconcile.
            self._poisoned = True
            raise StoreError("STORAGE_FAILURE") from None
        except BaseException:
            self._rollback()
            if committed:
                self._poisoned = True
            raise
