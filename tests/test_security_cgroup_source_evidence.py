"""Literal independent fixture nominations and real ephemeral Ed25519 signatures."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_cgroup_envelope import ArtifactDigests, ExpectedEnvelope, RoleReservation
from security_cgroup_source_evidence import EvidenceError, ExpectedEvent, SourceKey, verify_source_evidence


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(domain, raw):
    return hashlib.sha256(domain + b"\0" + raw).hexdigest()


class SourceEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="d5f-keys-")
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        print("D5f synthetic runtime Python:", sys.version.split()[0], flush=True)
        cls.openssl("version", stdout=None)
        cls.keys = {}
        for name in ("runtime", "safety", "disposition", "owner", "reviewer"):
            cls.openssl("genpkey", "-algorithm", "ED25519", "-out", name + ".pem")
            cls.openssl("pkey", "-in", name + ".pem", "-pubout", "-outform", "DER",
                        "-out", name + ".der")
            cls.keys[name] = (cls.root / (name + ".der")).read_bytes()

    @classmethod
    def openssl(cls, *args, stdout=subprocess.DEVNULL):
        subprocess.run(["/usr/bin/openssl", *args], cwd=cls.root,
                       env={"PATH": "/usr/bin:/bin", "LANG": "C", "OPENSSL_CONF": "/dev/null"},
                       stdin=subprocess.DEVNULL, stdout=stdout,
                       stderr=subprocess.DEVNULL, timeout=5, check=True)

    def setUp(self):
        artifacts = dict(zip(("supervisor", "image", "manager", "bootstrap", "controller",
                              "worker", "boot_policy", "run_policy"), (c * 64 for c in "12345678")))
        self.expected = ExpectedEnvelope("1" * 32, "2" * 32, "3" * 32, "4" * 32,
                                         ArtifactDigests(**artifacts),
                                         RoleReservation(1001, 1002), RoleReservation(1003, 1004))
        self.envelope = encode({"schema": 1, "kind": "envelope", "purpose": "synthetic-two-role-denial",
                                "run_id": "1" * 32, "grant_id": "2" * 32, "review_id": "3" * 32,
                                "owner_approval_id": "4" * 32, "artifacts": artifacts,
                                "roles": {"controller": {"uid": 1001, "gid": 1002},
                                          "worker": {"uid": 1003, "gid": 1004}}})
        self.nominate("runtime", "ADVANCE", "RESOURCES_BOUND", {"successor": "RESOURCES_BOUND"},
                      ["RESOURCES"])

    def sign(self, record, name=None, domain=b"repository-governance:d5f:evidence:v1\0"):
        name = self.name if name is None else name
        (self.root / "message").write_bytes(domain + record)
        self.openssl("pkeyutl", "-sign", "-rawin", "-inkey", name + ".pem",
                     "-in", "message", "-out", "signature")
        return (self.root / "signature").read_bytes()

    def nominate(self, name, operation, detail, data, facts, *, allocation="", instance="f" * 32):
        self.name = name
        source_id, actor, role = {
            "runtime": ("a" * 32, "9" * 32, "RUNTIME_OBSERVER"),
            "safety": ("b" * 32, "a" * 32, "SAFETY_OBSERVER"),
            "disposition": ("c" * 32, "b" * 32, "DISPOSITION_OBSERVER"),
        }[name]
        self.source = SourceKey(source_id, "d" * 32, actor, role, self.keys[name], 50, 90, False)
        self.observation = b"synthetic observation bytes"
        obs = digest(b"d5f-observation-v1", self.observation)
        owner_key = hashlib.sha256(self.keys["owner"]).hexdigest()
        reviewer_key = hashlib.sha256(self.keys["reviewer"]).hexdigest()
        self.event = ExpectedEvent("7" * 32, "8" * 32, "5" * 32, "6" * 32,
                                   owner_key, reviewer_key, source_id, "d" * 32, 7,
                                   "e" * 32, "f" * 32, 6, "a" * 64, instance,
                                   operation, detail, allocation, 61, obs)
        self.request_fields = {"schema": 1, "request_id": "f" * 32, "run_id": "1" * 32,
                               "grant_id": "2" * 32, "operation": operation, "version": 6,
                               "previous": "a" * 64, "source_id": source_id, "source_epoch": "d" * 32,
                               "source_sequence": 7, "evidence_id": "e" * 32, "data": data}
        self.request = encode(self.request_fields)
        self.fields = {**self.request_fields, "kind": "synthetic-source-evidence",
                       "authority": "7" * 32, "authority_epoch": "8" * 32,
                       "owner_actor": "5" * 32, "reviewer_actor": "6" * 32,
                       "owner_key_sha256": owner_key, "reviewer_key_sha256": reviewer_key,
                       "source_actor": actor, "source_role": role,
                       "source_key_sha256": hashlib.sha256(self.keys[name]).hexdigest(),
                       "envelope_sha256": digest(b"d5d-envelope-v1", self.envelope),
                       "request_sha256": digest(b"d5f-request-v1", self.request),
                       "instance_id": instance, "facts": facts, "observed_tick": 61,
                       "observation_sha256": obs}
        self.record = encode(self.fields)
        self.signature = self.sign(self.record)

    def verify(self, **changes):
        args = dict(envelope=self.envelope, request=self.request, observation=self.observation,
                    record=self.record, signature=self.signature, expected=self.expected,
                    event=self.event, source=self.source, now=70)
        return verify_source_evidence(**{**args, **changes})

    def rejected(self, code, **changes):
        with self.assertRaisesRegex(EvidenceError, "^" + code + "$"):
            self.verify(**changes)

    def test_exact_match_repeat_and_key_interval(self):
        self.assertIsNone(self.verify(now=61))
        self.assertIsNone(self.verify(now=89))
        self.assertIsNone(self.verify())
        self.assertIsNone(self.verify())  # intentionally no replay or state check

    def test_all_supported_observation_groups(self):
        for successor, facts in (("RESOURCES_BOUND", ["RESOURCES"]), ("GATED", ["GATES", "IDENTITIES"]),
                                 ("PLACED", ["PLACEMENT", "READINESS"]), ("CLEANUP", ["PROBE_COMPLETE"])):
            with self.subTest(successor=successor):
                self.nominate("runtime", "ADVANCE", successor, {"successor": successor}, facts)
                self.assertIsNone(self.verify())
        for reason in ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN", "RESTART", "CONTRADICTION"):
            with self.subTest(reason=reason):
                self.nominate("safety", "LATCH", reason, {"reason": reason, "allocation": "KNOWN"},
                              [reason], allocation="KNOWN")
                self.assertIsNone(self.verify())
        for name, op, kind, facts, instance in (
                ("runtime", "CLEANUP", "NORMAL", ["NORMAL_CLEANUP", "REAP"], "f" * 32),
                ("disposition", "CLEANUP", "DISPOSITION", ["DISPOSITION", "NO_RESOURCES"], "f" * 32),
                ("disposition", "CLEANUP", "NO_ATTEMPT", ["NO_ALLOCATION"], ""),
                ("safety", "INCIDENT", "CONTRADICTION", ["CONTRADICTION"], "f" * 32),
                ("disposition", "INCIDENT", "DISPOSITION", ["DISPOSITION", "NO_RESOURCES"], "")):
            with self.subTest(operation=op, kind=kind):
                self.nominate(name, op, kind, {"kind": kind}, facts, instance=instance)
                self.assertIsNone(self.verify())

    def test_unbound_negative_observations_without_positive_approvals(self):
        # No ApprovalContext, approval interval, or eligible-positive fact is supplied.
        for allocation in ("NONE", "SUSPECTED", "KNOWN"):
            self.nominate("safety", "LATCH", "CANCELLED", {"reason": "CANCELLED", "allocation": allocation},
                          ["CANCELLED"], allocation=allocation, instance="")
            self.assertIsNone(self.verify(now=89))
        self.nominate("disposition", "CLEANUP", "DISPOSITION", {"kind": "DISPOSITION"},
                      ["DISPOSITION", "NO_RESOURCES"], instance="")
        self.assertIsNone(self.verify(now=89))

    def test_signed_changes_to_every_record_member(self):
        for field, value in self.fields.items():
            with self.subTest(field=field):
                changed = True if type(value) is int else [] if type(value) is list else {} if type(value) is dict else "different"
                raw = encode({**self.fields, field: changed})
                self.rejected("EVIDENCE_MISMATCH", record=raw, signature=self.sign(raw))

    def test_signed_self_consistent_wrong_requests(self):
        alternatives = {"schema": 2, "request_id": "9" * 32, "run_id": "9" * 32,
                        "grant_id": "9" * 32, "operation": "CLEANUP", "version": 7,
                        "previous": "b" * 64, "source_id": "9" * 32, "source_epoch": "9" * 32,
                        "source_sequence": 8, "evidence_id": "9" * 32, "data": {"successor": "PLACED"}}
        self.assertEqual(set(alternatives), set(self.request_fields))
        for field, changed in alternatives.items():
            with self.subTest(field=field):
                changes = {field: changed}
                if field == "operation":
                    changes["data"] = {"kind": "NORMAL"}
                request = encode({**self.request_fields, **changes})
                record = encode({**self.fields, **changes, "request_sha256": digest(b"d5f-request-v1", request)})
                self.rejected("REQUEST_MISMATCH", request=request, record=record, signature=self.sign(record))

    def test_noncanonical_open_or_missing_record(self):
        variants = (self.record + b"\n", b'{"schema":1,' + self.record[1:],
                    encode({**self.fields, "extra": 1}),
                    encode({k: v for k, v in self.fields.items() if k != "schema"}),
                    encode({**self.fields, "facts": ["RESOURCES", "RESOURCES"]}))
        for raw in variants:
            self.rejected("EVIDENCE_MISMATCH", record=raw, signature=self.sign(raw))
        self.rejected("REQUEST_MISMATCH", request=self.request + b"\n")

    def test_wrong_signature_key_and_domain(self):
        self.rejected("SIGNATURE_REJECTED", signature=bytes([self.signature[0] ^ 1]) + self.signature[1:])
        self.rejected("SIGNATURE_REJECTED", signature=bytes(64))
        for name in ("owner", "reviewer", "safety", "disposition"):
            self.rejected("SIGNATURE_REJECTED", signature=self.sign(self.record, name))
        for domain in (b"", b"repository-governance:d5e:approval:v1\0"):
            self.rejected("SIGNATURE_REJECTED", signature=self.sign(self.record, domain=domain))

    def test_independent_expectation_substitution(self):
        for event in (replace(self.event, authority="9" * 32), replace(self.event, authority_epoch="9" * 32),
                      replace(self.event, instance_id="9" * 32), replace(self.event, observed_tick=62),
                      replace(self.event, owner_actor="9" * 32, reviewer_actor="5" * 32)):
            # The last variant collides with the source actor and is malformed.
            code = "INVALID_NOMINATION" if event.owner_actor == self.source.actor else "EVIDENCE_MISMATCH"
            self.rejected(code, event=event)
        self.rejected("EVIDENCE_MISMATCH", source=replace(self.source, actor="c" * 32))
        self.rejected("EVIDENCE_MISMATCH", source=replace(self.source, public_der=self.keys["safety"]))
        self.rejected("REQUEST_MISMATCH", event=replace(self.event, source_sequence=8))
        self.rejected("REQUEST_MISMATCH", event=replace(self.event, previous="b" * 64))
        other_observation = self.observation + b"!"
        raw = encode({**self.fields, "observation_sha256": digest(b"d5f-observation-v1", other_observation)})
        self.rejected("OBSERVATION_MISMATCH", observation=other_observation, record=raw, signature=self.sign(raw))
        self.rejected("OBSERVATION_MISMATCH", event=replace(self.event, observation_sha256="b" * 64))

    def test_envelope_mismatch(self):
        self.rejected("ENVELOPE_MISMATCH", envelope=self.envelope + b"\n")
        for expected in (replace(self.expected, run_id="9" * 32), replace(self.expected, grant_id="9" * 32),
                         replace(self.expected, review_id="9" * 32), replace(self.expected, owner_approval_id="9" * 32),
                         replace(self.expected, artifacts=replace(self.expected.artifacts, image="9" * 64)),
                         replace(self.expected, worker=RoleReservation(1005, 1006)), object()):
            self.rejected("ENVELOPE_MISMATCH", expected=expected)

    def test_closed_source_scope(self):
        # Even genuine signatures under a nominated but wrong source role cannot
        # supply an observation group reserved to another role.
        for name, role in (("safety", "SAFETY_OBSERVER"), ("disposition", "DISPOSITION_OBSERVER")):
            source = replace(self.source, role=role, public_der=self.keys[name])
            raw = encode({**self.fields, "source_role": role,
                          "source_key_sha256": hashlib.sha256(self.keys[name]).hexdigest()})
            self.rejected("SOURCE_SCOPE_MISMATCH", source=source, record=raw, signature=self.sign(raw, name))
        with patch("security_cgroup_source_evidence.subprocess.run") as call:
            for source in (replace(self.source, role="SAFETY_OBSERVER"), replace(self.source, role="DISPOSITION_OBSERVER"),
                           replace(self.source, source_id="e" * 32), replace(self.source, source_epoch="e" * 32)):
                self.rejected("SOURCE_SCOPE_MISMATCH", source=source)
            for event in (replace(self.event, operation="CONSUME"), replace(self.event, operation="FINALIZE"),
                          replace(self.event, detail="PROBE_RELEASED"), replace(self.event, instance_id=""),
                          replace(self.event, allocation="KNOWN"), replace(self.event, operation="CLEANUP", detail="CLOSURE"),
                          replace(self.event, operation="CLEANUP", detail="NO_ATTEMPT"),
                          replace(self.event, operation="LATCH", detail="CANCELLED", allocation="NONE")):
                self.rejected("INVALID_NOMINATION", event=event)
            call.assert_not_called()

    def test_actor_and_key_separation(self):
        with patch("security_cgroup_source_evidence.subprocess.run") as call:
            for source in (replace(self.source, actor=self.event.owner_actor), replace(self.source, actor=self.event.reviewer_actor),
                           replace(self.source, public_der=self.keys["owner"]), replace(self.source, public_der=self.keys["reviewer"])):
                self.rejected("INVALID_NOMINATION", source=source)
            self.rejected("INVALID_NOMINATION", event=replace(self.event, reviewer_actor=self.event.owner_actor))
            self.rejected("INVALID_NOMINATION", event=replace(self.event, reviewer_key_sha256=self.event.owner_key_sha256))
            call.assert_not_called()

    def test_time_revocation_key_and_counter_bounds(self):
        with patch("security_cgroup_source_evidence.subprocess.run") as call:
            for now in (60, 90, 91, -1, True, 70.0, 1 << 32):
                self.rejected("INVALID_NOMINATION", now=now)
            for source in (replace(self.source, valid_from=62), replace(self.source, valid_until=70),
                           replace(self.source, valid_from=True), replace(self.source, revoked=True),
                           replace(self.source, revoked=0), replace(self.source, public_der=b"\0" * 44),
                           replace(self.source, public_der=self.source.public_der + b"\0")):
                self.rejected("INVALID_NOMINATION", source=source)
            for field in ("version", "source_sequence"):
                for invalid in (0, -1, True, 1 << 32):
                    self.rejected("INVALID_NOMINATION", event=replace(self.event, **{field: invalid}))
            call.assert_not_called()

    def test_missing_slots_and_uninitialized_nominations(self):
        fields = (("event", self.event, ("authority", "authority_epoch", "owner_actor", "reviewer_actor",
                   "owner_key_sha256", "reviewer_key_sha256", "source_id", "source_epoch", "source_sequence",
                   "evidence_id", "request_id", "version", "previous", "instance_id", "operation", "detail",
                   "allocation", "observed_tick", "observation_sha256")),
                  ("source", self.source, ("source_id", "source_epoch", "actor", "role", "public_der",
                   "valid_from", "valid_until", "revoked")))
        with patch("security_cgroup_source_evidence.subprocess.run") as call:
            for name, value, slots in fields:
                for field in slots:
                    with self.subTest(name=name, field=field):
                        malformed = replace(value)
                        object.__delattr__(malformed, field)
                        self.rejected("INVALID_NOMINATION", **{name: malformed})
                self.rejected("INVALID_NOMINATION", **{name: object.__new__(type(value))})
            call.assert_not_called()

    def test_foreign_objects_not_coerced(self):
        class Trap:
            def __getattribute__(self, _):
                raise AssertionError("foreign attribute access")

            def __eq__(self, _):
                raise AssertionError("foreign equality")

            def __hash__(self):
                raise AssertionError("foreign hashing")

        with patch("security_cgroup_source_evidence.subprocess.run") as call:
            for name, value in (("event", Trap()), ("source", Trap()), ("event", None), ("source", {})):
                self.rejected("INVALID_NOMINATION", **{name: value})
            for field in ("authority", "previous", "instance_id", "operation", "detail", "allocation", "version"):
                self.rejected("INVALID_NOMINATION", event=replace(self.event, **{field: Trap()}))
            for field in ("actor", "role", "public_der", "valid_from", "revoked"):
                self.rejected("INVALID_NOMINATION", source=replace(self.source, **{field: Trap()}))
            call.assert_not_called()

    def test_input_bounds_before_verifier(self):
        with patch("security_cgroup_source_evidence.subprocess.run") as call:
            for field in ("envelope", "request", "observation", "record"):
                for invalid in (b"", b"x" * 4097, "text", bytearray(b"x")):
                    self.rejected("INVALID_INPUT", **{field: invalid})
            for invalid in (b"x" * 63, b"x" * 65, bytearray(64), "x" * 64):
                self.rejected("INVALID_INPUT", signature=invalid)
            call.assert_not_called()

    def test_verifier_error_and_timeout(self):
        for failure in (FileNotFoundError("private path"), subprocess.TimeoutExpired("private command", 5)):
            with patch("security_cgroup_source_evidence.subprocess.run", side_effect=failure):
                self.rejected("VERIFIER_UNAVAILABLE")

    def test_actual_process_boundary_and_cleanup(self):
        original = subprocess.run
        calls = []

        def inspect(args, **kwargs):
            path = Path(kwargs["cwd"])
            self.assertEqual(args, ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-provider", "default",
                                    "-pubin", "-keyform", "DER", "-inkey", "public.der", "-in", "message",
                                    "-sigfile", "signature"])
            self.assertEqual(kwargs["env"], {"PATH": "/usr/bin:/bin", "LANG": "C", "OPENSSL_CONF": "/dev/null"})
            self.assertEqual(kwargs["timeout"], 5)
            self.assertFalse(kwargs["check"])
            self.assertEqual([kwargs[k] for k in ("stdin", "stdout", "stderr")], [subprocess.DEVNULL] * 3)
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            self.assertEqual(sorted(p.name for p in path.iterdir()), ["message", "public.der", "signature"])
            self.assertEqual((path / "public.der").read_bytes(), self.source.public_der)
            self.assertEqual((path / "signature").read_bytes(), self.signature)
            self.assertEqual((path / "message").read_bytes(), b"repository-governance:d5f:evidence:v1\0" + self.record)
            calls.append(path)
            return original(args, **kwargs)

        with patch("security_cgroup_source_evidence.subprocess.run", side_effect=inspect):
            self.assertIsNone(self.verify())
        self.assertEqual(len(calls), 1)
        self.assertFalse(calls[0].exists())


if __name__ == "__main__":
    unittest.main()
