"""Independent literal fixture decisions and actual ephemeral Ed25519 signatures."""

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
from security_cgroup_approval import ApprovalContext, ApprovalError, TrustedKey, verify_approval_pair
from security_cgroup_envelope import ArtifactDigests, ExpectedEnvelope, RoleReservation


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class ApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="d5e-keys-")
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        print("D5e synthetic runtime Python:", sys.version.split()[0], flush=True)
        cls.openssl("version", stdout=None)
        cls.keys = {}
        for role in ("owner", "reviewer", "other"):
            cls.openssl("genpkey", "-algorithm", "ED25519", "-out", role + ".pem")
            cls.openssl("pkey", "-in", role + ".pem", "-pubout", "-outform", "DER",
                        "-out", role + ".der")
            cls.keys[role] = (cls.root / (role + ".der")).read_bytes()

    @classmethod
    def openssl(cls, *args, stdout=subprocess.DEVNULL):
        subprocess.run(["/usr/bin/openssl", *args], cwd=cls.root,
                       env={"PATH": "/usr/bin:/bin", "LANG": "C", "OPENSSL_CONF": "/dev/null"},
                       stdin=subprocess.DEVNULL, stdout=stdout,
                       stderr=subprocess.DEVNULL, timeout=5, check=True)

    def setUp(self):
        self.artifacts = dict(zip(("supervisor", "image", "manager", "bootstrap", "controller",
                                  "worker", "boot_policy", "run_policy"),
                                 (c * 64 for c in "12345678")))
        self.expected = ExpectedEnvelope("1" * 32, "2" * 32, "3" * 32, "4" * 32,
                                         ArtifactDigests(**self.artifacts),
                                         RoleReservation(1001, 1002), RoleReservation(1003, 1004))
        self.envelope = encode({"schema": 1, "kind": "envelope", "purpose": "synthetic-two-role-denial",
                                "run_id": "1" * 32, "grant_id": "2" * 32, "review_id": "3" * 32,
                                "owner_approval_id": "4" * 32, "artifacts": self.artifacts,
                                "roles": {"controller": {"uid": 1001, "gid": 1002},
                                          "worker": {"uid": 1003, "gid": 1004}}})
        self.owner = TrustedKey("5" * 32, "OWNER", self.keys["owner"], 10, 40, False)
        self.reviewer = TrustedKey("6" * 32, "REVIEWER", self.keys["reviewer"], 10, 40, False)
        self.context = ApprovalContext("7" * 32, "8" * 32, self.owner, self.reviewer, 20, 30, 25)
        common = {"schema": 1, "kind": "synthetic-approval", "decision": "APPROVE",
                  "authority": "7" * 32, "epoch": "8" * 32, "run_id": "1" * 32, "grant_id": "2" * 32,
                  "envelope_sha256": hashlib.sha256(b"d5d-envelope-v1\0" + self.envelope).hexdigest(),
                  "run_policy": "8" * 64, "not_before": 20, "expires": 30}
        self.owner_fields = {**common, "role": "OWNER", "actor": "5" * 32, "decision_id": "4" * 32,
                             "key_sha256": hashlib.sha256(self.keys["owner"]).hexdigest()}
        self.reviewer_fields = {**common, "role": "REVIEWER", "actor": "6" * 32, "decision_id": "3" * 32,
                                "key_sha256": hashlib.sha256(self.keys["reviewer"]).hexdigest()}
        self.owner_raw, self.reviewer_raw = encode(self.owner_fields), encode(self.reviewer_fields)
        self.owner_sig = self.sign(self.owner_raw, "owner")
        self.reviewer_sig = self.sign(self.reviewer_raw, "reviewer")

    def sign(self, raw, role, domain=b"repository-governance:d5e:approval:v1\0"):
        (self.root / "message").write_bytes(domain + raw)
        self.openssl("pkeyutl", "-sign", "-rawin", "-inkey", role + ".pem",
                     "-in", "message", "-out", "signature")
        return (self.root / "signature").read_bytes()

    def verify(self, **changes):
        args = dict(envelope=self.envelope, owner_record=self.owner_raw, owner_signature=self.owner_sig,
                    reviewer_record=self.reviewer_raw, reviewer_signature=self.reviewer_sig,
                    expected=self.expected, context=self.context)
        return verify_approval_pair(**{**args, **changes})

    def rejected(self, code, **changes):
        with self.assertRaisesRegex(ApprovalError, "^" + code + "$"):
            self.verify(**changes)

    def test_exact_pair_and_repeat(self):
        self.assertIsNone(self.verify())
        self.assertIsNone(self.verify())  # equality/signatures only, not a ledger
        self.assertIsNone(self.verify(context=replace(self.context, now=20)))
        self.assertIsNone(self.verify(context=replace(self.context, now=29)))

    def test_signature_role_swap_and_wrong_key(self):
        self.rejected("SIGNATURE_REJECTED", owner_signature=self.reviewer_sig)
        self.rejected("SIGNATURE_REJECTED", reviewer_signature=self.owner_sig)
        self.rejected("SIGNATURE_REJECTED", owner_signature=self.sign(self.owner_raw, "other"))
        self.rejected("SIGNATURE_REJECTED", reviewer_signature=self.sign(self.reviewer_raw, "other"))

    def test_signature_tamper_and_wrong_domain(self):
        for name, sig in (("owner_signature", self.owner_sig), ("reviewer_signature", self.reviewer_sig)):
            self.rejected("SIGNATURE_REJECTED", **{name: bytes([sig[0] ^ 1]) + sig[1:]})
        self.rejected("SIGNATURE_REJECTED", owner_signature=self.sign(self.owner_raw, "owner", b""))
        self.rejected("SIGNATURE_REJECTED", reviewer_signature=self.sign(self.reviewer_raw, "reviewer", b"other\0"))

    def test_signed_wrong_decision_fields_for_each_role(self):
        variants = {"decision": "REJECT", "role": "OTHER", "actor": "9" * 32, "key_sha256": "0" * 64,
                    "authority": "9" * 32, "epoch": "9" * 32, "run_id": "9" * 32, "grant_id": "9" * 32,
                    "decision_id": "9" * 32, "envelope_sha256": "9" * 64, "run_policy": "9" * 64,
                    "not_before": 19, "expires": 31, "schema": True, "kind": "different"}
        for role, fields in (("owner", self.owner_fields), ("reviewer", self.reviewer_fields)):
            for name, value in variants.items():
                with self.subTest(role=role, field=name):
                    raw = encode({**fields, name: value})
                    self.rejected("DECISION_MISMATCH", **{role + "_record": raw, role + "_signature": self.sign(raw, role)})

    def test_signed_noncanonical_or_open_record(self):
        for role, raw, fields in (("owner", self.owner_raw, self.owner_fields),
                                  ("reviewer", self.reviewer_raw, self.reviewer_fields)):
            for changed in (raw + b"\n", b'{"schema":1,' + raw[1:], encode({**fields, "extra": 1}),
                            encode({k: v for k, v in fields.items() if k != "schema"})):
                self.rejected("DECISION_MISMATCH", **{role + "_record": changed, role + "_signature": self.sign(changed, role)})

    def test_independent_envelope_mismatch(self):
        self.rejected("ENVELOPE_MISMATCH", expected=replace(self.expected, grant_id="9" * 32))
        self.rejected("ENVELOPE_MISMATCH", expected=replace(self.expected, artifacts=replace(self.expected.artifacts, image="9" * 64)))
        self.rejected("ENVELOPE_MISMATCH", envelope=self.envelope + b"\n")
        self.rejected("ENVELOPE_MISMATCH", expected=replace(self.expected, worker=RoleReservation(1005, 1006)))

    def test_distinct_actors_and_distinct_keys(self):
        self.rejected("INVALID_TRUST_CONTEXT", context=replace(self.context, reviewer=replace(self.reviewer, actor=self.owner.actor)))
        self.rejected("INVALID_TRUST_CONTEXT", context=replace(self.context, reviewer=replace(self.reviewer, public_der=self.owner.public_der)))
        self.rejected("INVALID_TRUST_CONTEXT", context=replace(self.context, owner=replace(self.owner, role="REVIEWER")))
        self.rejected("DECISION_MISMATCH", context=replace(self.context, owner=replace(self.owner, public_der=self.keys["other"])))

    def test_trust_time_revocation_and_bounds(self):
        for now in (19, 30, 31, True, -1, 1 << 32, 25.0):
            self.rejected("INVALID_TRUST_CONTEXT", context=replace(self.context, now=now))
        for role, key in (("owner", self.owner), ("reviewer", self.reviewer)):
            for changed in (replace(key, revoked=True), replace(key, revoked=0), replace(key, valid_from=21),
                            replace(key, valid_until=29), replace(key, valid_from=True),
                            replace(key, public_der=b"\0" * 44), replace(key, public_der=key.public_der + b"\0")):
                self.rejected("INVALID_TRUST_CONTEXT", context=replace(self.context, **{role: changed}))
        for field in ("authority", "epoch"):
            self.rejected("DECISION_MISMATCH", context=replace(self.context, **{field: "a" * 32}))
            self.rejected("INVALID_TRUST_CONTEXT", context=replace(self.context, **{field: "0" * 32}))

    def test_missing_context_slots_before_verifier(self):
        with patch("security_cgroup_approval.subprocess.run") as call:
            for field in ("authority", "epoch", "owner", "reviewer",
                          "not_before", "expires", "now"):
                with self.subTest(field=field):
                    context = replace(self.context)
                    object.__delattr__(context, field)
                    self.rejected("INVALID_TRUST_CONTEXT", context=context)
            call.assert_not_called()

    def test_missing_key_slots_before_verifier(self):
        with patch("security_cgroup_approval.subprocess.run") as call:
            for role, key in (("owner", self.owner), ("reviewer", self.reviewer)):
                for field in ("actor", "role", "public_der", "valid_from",
                              "valid_until", "revoked"):
                    with self.subTest(role=role, field=field):
                        incomplete = replace(key)
                        object.__delattr__(incomplete, field)
                        self.rejected("INVALID_TRUST_CONTEXT", context=replace(
                            self.context, **{role: incomplete}))
            call.assert_not_called()

    def test_uninitialized_trust_nominations_before_verifier(self):
        with patch("security_cgroup_approval.subprocess.run") as call:
            with self.subTest(role="context"):
                self.rejected("INVALID_TRUST_CONTEXT", context=object.__new__(ApprovalContext))
            for role in ("owner", "reviewer"):
                with self.subTest(role=role):
                    self.rejected("INVALID_TRUST_CONTEXT", context=replace(
                        self.context, **{role: object.__new__(TrustedKey)}))
            call.assert_not_called()

    def test_bounded_types_before_verifier(self):
        with patch("security_cgroup_approval.subprocess.run") as call:
            for field in ("envelope", "owner_record", "reviewer_record"):
                for invalid in (b"", b"x" * 4097, "text", bytearray(b"x")):
                    self.rejected("INVALID_APPROVAL", **{field: invalid})
            for field in ("owner_signature", "reviewer_signature"):
                for invalid in (b"x" * 63, b"x" * 65, bytearray(64), "x" * 64):
                    self.rejected("INVALID_APPROVAL", **{field: invalid})
            call.assert_not_called()

    def test_verifier_unavailable_and_timeout_fail_closed(self):
        for failure in (FileNotFoundError("private path"), subprocess.TimeoutExpired("private command", 5)):
            with patch("security_cgroup_approval.subprocess.run", side_effect=failure):
                self.rejected("VERIFIER_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
