"""Synthetic, offline equality fixtures. No actual grants or role allocation."""

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_envelope as model


ARTIFACTS = model.ArtifactDigests(*[char * 64 for char in "12345678"])
CONTROLLER = model.RoleReservation(2001, 3001)
WORKER = model.RoleReservation(2002, 3002)
EXPECTED = model.ExpectedEnvelope("a" * 32, "b" * 32, "c" * 32, "d" * 32,
                                  ARTIFACTS, CONTROLLER, WORKER)
INSTANCE = "e" * 32

# Independent fixture grammar, not serialized from the expected dataclass.
ENVELOPE = {
    "schema": 1, "purpose": "synthetic-two-role-denial", "kind": "envelope",
    "run_id": "a" * 32, "grant_id": "b" * 32, "review_id": "c" * 32,
    "owner_approval_id": "d" * 32,
    "artifacts": {"supervisor": "1" * 64, "image": "2" * 64, "manager": "3" * 64,
                  "bootstrap": "4" * 64, "controller": "5" * 64, "worker": "6" * 64,
                  "boot_policy": "7" * 64, "run_policy": "8" * 64},
    "roles": {"controller": {"uid": 2001, "gid": 3001},
              "worker": {"uid": 2002, "gid": 3002}},
}
BINDING = {**ENVELOPE, "kind": "instance-binding", "instance_id": INSTANCE}
DEFAULT = object()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def objects(value, path=()):
    yield path, value
    for key, child in value.items():
        if isinstance(child, dict):
            yield from objects(child, path + (key,))


def at(value, path):
    for key in path:
        value = value[key]
    return value


class EnvelopeTest(unittest.TestCase):
    def verify(self, envelope=DEFAULT, binding=DEFAULT, expected=EXPECTED, instance=INSTANCE):
        return model.verify_evidence_binding(encode(ENVELOPE) if envelope is DEFAULT else envelope,
                                             encode(BINDING) if binding is DEFAULT else binding,
                                             expected=expected, expected_instance_id=instance)

    def reject(self, raw, target):
        with self.assertRaises(model.EnvelopeError):
            if target == "envelope":
                model.verify_envelope(raw, expected=EXPECTED)
            else:
                self.verify(binding=raw)
        if target == "envelope":
            with self.assertRaises(model.EnvelopeError):
                self.verify(envelope=raw)

    def test_exact_canonical_envelope_and_instance_binding(self):
        self.assertIsNone(model.verify_envelope(encode(ENVELOPE), expected=EXPECTED))
        self.assertIsNone(self.verify())

    def test_all_fields_required_at_every_object_level(self):
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            for path, obj in objects(fixture):
                for field in obj:
                    altered = deepcopy(fixture)
                    del at(altered, path)[field]
                    with self.subTest(target=target, path=path, field=field):
                        self.reject(encode(altered), target)

    def test_extra_fields_rejected_at_every_object_level(self):
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            for path, _ in objects(fixture):
                altered = deepcopy(fixture)
                at(altered, path)["unexpected"] = False
                with self.subTest(target=target, path=path):
                    self.reject(encode(altered), target)

    def test_duplicate_fields_even_when_values_match(self):
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            original = encode(fixture)
            for path, obj in objects(fixture):
                # For each object, duplicate a scalar or object-valued member.
                part = encode(obj)
                for key, value in obj.items():
                    field = encode(key) + b":" + encode(value) + b","
                    duplicate = b"{" + field + part[1:]
                    altered = original.replace(part, duplicate, 1)
                    self.assertNotEqual(altered, original)
                    with self.subTest(target=target, path=path, key=key):
                        self.reject(altered, target)

    def test_all_scalar_bindings_reject_valid_but_different_values(self):
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            for path, obj in objects(fixture):
                for field, value in obj.items():
                    if isinstance(value, dict):
                        continue
                    changed = value + 1 if type(value) is int else (
                        "f" * len(value) if field not in ("kind", "purpose") else "other")
                    altered = deepcopy(fixture)
                    at(altered, path)[field] = changed
                    with self.subTest(target=target, path=path, field=field):
                        self.reject(encode(altered), target)

    def test_every_value_rejects_wrong_types(self):
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            for path, obj in objects(fixture):
                for field, value in obj.items():
                    for bad in (None, True, False, [], {}, 1.0, "1", 1):
                        if type(bad) is type(value):
                            continue
                        altered = deepcopy(fixture)
                        at(altered, path)[field] = bad
                        with self.subTest(target=target, path=path, field=field, bad=type(bad)):
                            self.reject(encode(altered), target)

    def test_noncanonical_representations_and_trailing_data(self):
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            raw = encode(fixture)
            variants = (b" " + raw, raw + b"\n", raw + raw, raw[:-1],
                        json.dumps(fixture).encode("ascii"),
                        json.dumps(fixture, separators=(",", ":")).encode("ascii"), raw.replace(b'"schema":1', b'"schema":1e0'),
                        raw.replace(b'"schema"', b'"\\u0073chema"'), b"\xef\xbb\xbf" + raw,
                        raw.replace(b'"schema":1', b'"schema":NaN'), b"{" * 2048 + b"}" * 2048)
            for variant in variants:
                with self.subTest(target=target):
                    self.reject(variant, target)

    def test_raw_input_types_and_size_bound(self):
        class BytesSubclass(bytes):
            pass
        for target, fixture in (("envelope", ENVELOPE), ("binding", BINDING)):
            raw = encode(fixture)
            self.assertLess(len(raw), model.MAX_RECORD_BYTES)
            for bad in (None, b"", b"\xff", b"\x00", bytearray(raw), memoryview(raw), raw.decode("ascii"),
                        BytesSubclass(raw), {}, 42, b" " * (model.MAX_RECORD_BYTES + 1)):
                with self.subTest(target=target, bad=type(bad)):
                    self.reject(bad, target)

    def test_kind_and_instance_boundary(self):
        self.reject(encode(BINDING), "envelope")
        self.reject(encode(ENVELOPE), "binding")
        self.reject(encode({**ENVELOPE, "instance_id": INSTANCE}), "envelope")
        with self.assertRaises(model.EnvelopeError):
            self.verify(instance="f" * 32)

    def test_invalid_expected_object_shapes(self):
        class Derived(model.ExpectedEnvelope):
            pass
        for bad in (None, {}, ENVELOPE, object.__new__(model.ExpectedEnvelope),
                    Derived(**vars(EXPECTED)), replace(EXPECTED, artifacts={}),
                    replace(EXPECTED, artifacts=object.__new__(model.ArtifactDigests)),
                    replace(EXPECTED, controller={}), replace(EXPECTED, worker=(2002, 3002))):
            with self.subTest(bad=type(bad)), self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                model.verify_envelope(encode(ENVELOPE), expected=bad)

    def test_every_expected_reference_has_exact_nonzero_lowercase_hex(self):
        invalid = (None, True, 123, b"a" * 32, "a" * 31, "a" * 33,
                   "A" * 32, "g" * 32, "0" * 32, "a" * 31 + "\n")
        for field in ("run_id", "grant_id", "review_id", "owner_approval_id"):
            for bad in invalid:
                with self.subTest(field=field), self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                    self.verify(expected=replace(EXPECTED, **{field: bad}))
        for bad in invalid:
            with self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                self.verify(instance=bad)

    def test_expected_reference_collisions(self):
        fields = ("run_id", "grant_id", "review_id", "owner_approval_id")
        for index, field in enumerate(fields):
            for other in fields[index + 1:]:
                with self.subTest(field=field, other=other), self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                    self.verify(expected=replace(EXPECTED, **{field: getattr(EXPECTED, other)}))

    def test_every_expected_artifact_digest_has_exact_grammar(self):
        for field in ENVELOPE["artifacts"]:
            for bad in (None, True, 64, b"a" * 64, "a" * 63, "a" * 65, "A" * 64,
                        "g" * 64, "0" * 64, "a" * 63 + "\n"):
                with self.subTest(field=field), self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                    self.verify(expected=replace(EXPECTED, artifacts=replace(ARTIFACTS, **{field: bad})))

    def test_role_reservations_reject_invalid_values_and_same_domain_collision(self):
        for role in ("controller", "worker"):
            for field in ("uid", "gid"):
                for bad in (0, -1, 4294967295, True, False, 2001.0, "2001", None):
                    changed = replace(getattr(EXPECTED, role), **{field: bad})
                    with self.subTest(role=role, field=field), self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                        self.verify(expected=replace(EXPECTED, **{role: changed}))
        for field in ("uid", "gid"):
            changed = replace(WORKER, **{field: getattr(CONTROLLER, field)})
            with self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                self.verify(expected=replace(EXPECTED, worker=changed))

    def test_even_matching_invalid_expectations_are_rejected(self):
        cases = (
            (replace(EXPECTED, grant_id=EXPECTED.run_id), {**ENVELOPE, "grant_id": EXPECTED.run_id}),
            (replace(EXPECTED, review_id="0" * 32), {**ENVELOPE, "review_id": "0" * 32}),
            (replace(EXPECTED, artifacts=replace(ARTIFACTS, image="0" * 64)),
             {**ENVELOPE, "artifacts": {**ENVELOPE["artifacts"], "image": "0" * 64}}),
            (replace(EXPECTED, controller=replace(CONTROLLER, uid=0)),
             {**ENVELOPE, "roles": {**ENVELOPE["roles"], "controller": {"uid": 0, "gid": 3001}}}),
            (replace(EXPECTED, worker=replace(WORKER, gid=CONTROLLER.gid)),
             {**ENVELOPE, "roles": {**ENVELOPE["roles"], "worker": {"uid": 2002, "gid": 3001}}}),
        )
        for expected, record in cases:
            with self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                model.verify_envelope(encode(record), expected=expected)
            with self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
                self.verify(envelope=encode(record), binding=encode({**record, "kind": "instance-binding",
                            "instance_id": INSTANCE}), expected=expected)
        with self.assertRaisesRegex(model.EnvelopeError, "^Invalid synthetic expectation$"):
            self.verify(binding=encode({**BINDING, "instance_id": "0" * 32}), instance="0" * 32)

    def test_uid_gid_domains_separate_and_bounds_inclusive(self):
        controller = model.RoleReservation(1, 4294967294)
        worker = model.RoleReservation(4294967294, 1)
        expected = replace(EXPECTED, controller=controller, worker=worker)
        roles = {"controller": {"uid": 1, "gid": 4294967294},
                 "worker": {"uid": 4294967294, "gid": 1}}
        self.assertIsNone(self.verify(envelope=encode({**ENVELOPE, "roles": roles}),
                                     binding=encode({**BINDING, "roles": roles}), expected=expected))

    def test_binding_does_not_authorize_replay_or_trust_record_claims(self):
        # Equality is stateless by design; later grant consumption is separate.
        for _ in range(2):
            self.assertIsNone(self.verify())
        substituted = replace(EXPECTED, run_id="f" * 32)
        with self.assertRaises(model.EnvelopeError):
            self.verify(expected=substituted)
        with self.assertRaises(model.EnvelopeError):
            self.verify(envelope=encode({**ENVELOPE, "run_id": "f" * 32}), expected=substituted)

    def test_fixed_diagnostics_do_not_echo_candidate_or_expected_values(self):
        for action in (lambda: self.verify(binding=b"private-marker"),
                       lambda: self.verify(expected=replace(EXPECTED, run_id="private-marker")),
                       lambda: self.verify(binding=bytearray(b"private-marker"))):
            with self.assertRaises(model.EnvelopeError) as failure:
                action()
            self.assertIn(str(failure.exception), {"Synthetic record differs",
                          "Invalid synthetic expectation", "Invalid synthetic record size or type"})
            self.assertNotIn("private-marker", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
