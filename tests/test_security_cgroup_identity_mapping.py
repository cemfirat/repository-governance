"""Pure mapping fixtures for the initial-namespace-only synthetic lab."""

from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_cgroup_identity import CAP_FIELDS, Identity, IdentityError, MAX_ID
import security_cgroup_identity_mapping as mapping


FULL = b"         0          0 4294967295\n"
MAPS = mapping.NamespaceMaps(FULL, FULL)
CONTROLLER = Identity(101, 2001, 3001)
WORKER = Identity(102, 2002, 3002)


def snapshot(role):
    pid, uid, gid = (str(value).encode("ascii") for value in (role.pid, role.uid, role.gid))
    rows = {b"Pid": pid, b"Tgid": pid, b"Uid": b" ".join([uid] * 4),
            b"Gid": b" ".join([gid] * 4), b"Groups": b"", b"Threads": b"1",
            b"TracerPid": b"0", b"NoNewPrivs": b"1",
            **{key: b"0000000000000000" for key in CAP_FIELDS}}
    return b"".join(key + b":\t" + value + b"\n" for key, value in rows.items())


class IdentityMappingTest(unittest.TestCase):
    def verify(self, controller=CONTROLLER, worker=WORKER, **changes):
        values = dict(controller_status=snapshot(controller), worker_status=snapshot(worker),
                      controller=controller, worker=worker, manager_maps=MAPS,
                      controller_maps=MAPS, worker_maps=MAPS,
                      overflow_uid=b"65534\n", overflow_gid=b"65534\n")
        values.update(changes)
        return mapping.verify_mapped_identity_pair(**values)

    def test_exact_full_maps_and_distinct_mapped_roles(self):
        self.assertIsNone(self.verify())
        variant = mapping.NamespaceMaps(b"0\t0 4294967295\n", b"0 0 4294967295\t\n")
        self.assertIsNone(self.verify(manager_maps=variant, worker_maps=variant))
        self.assertIsNone(self.verify(worker=Identity(102, MAX_ID, MAX_ID)))

    def test_every_map_must_be_present_and_correctly_typed(self):
        for role in ("manager_maps", "controller_maps", "worker_maps"):
            for invalid in (None, (FULL, FULL), {"uid_map": FULL, "gid_map": FULL}):
                with self.subTest(role=role), self.assertRaises(IdentityError):
                    self.verify(**{role: invalid})
            for field in ("uid_map", "gid_map"):
                for invalid in (None, FULL.decode(), bytearray(FULL), b""):
                    with self.subTest(role=role, field=field), self.assertRaises(IdentityError):
                        self.verify(**{role: replace(MAPS, **{field: invalid})})

    def test_every_map_rejects_partial_shifted_and_multiple_ranges(self):
        bad = (b"0 0 1\n", b"0 100000 65536\n", b"1 1 4294967294\n",
               b"0 4294967295 1\n", b"0 0 4294967296\n", b"0 0 0\n",
               b"0 0 4294967294\n", b"0 0 1000\n1000 1000 4294966295\n", FULL + FULL)
        for role in ("manager_maps", "controller_maps", "worker_maps"):
            for field in ("uid_map", "gid_map"):
                for invalid in bad:
                    with self.subTest(role=role, field=field, invalid=invalid), self.assertRaises(IdentityError):
                        self.verify(**{role: replace(MAPS, **{field: invalid})})

    def test_map_requires_complete_canonical_single_line(self):
        bad = (FULL[:-1], FULL + b"\n", FULL + b"secret-marker\n", b"00 0 4294967295\n",
               b"0 +0 4294967295\n", b"0 0 04294967295\n", b"0\v0 4294967295\n",
               b"0 0 4294967295\r\n", b"0 0 4294967295\x00\n", b"0 0 4294967295\xff\n")
        for invalid in bad:
            with self.assertRaises(IdentityError) as failure:
                self.verify(worker_maps=replace(MAPS, uid_map=invalid))
            self.assertNotIn("secret-marker", str(failure.exception))
        exact = b" " * (mapping.MAX_MAP_BYTES - len(FULL)) + FULL
        self.assertIsNone(self.verify(worker_maps=replace(MAPS, uid_map=exact)))
        with self.assertRaises(IdentityError):
            self.verify(worker_maps=replace(MAPS, uid_map=b" " + exact))

    def test_overflow_inputs_required_canonical_and_bounded(self):
        bad = (None, 65534, True, b"", b"65534", b"-1\n", b"+1\n", b"01\n", b" 1\n",
               b"1 \n", b"1\n\n", b"65536\n", b"4294967295\n", b"1\r\n", b"1\x00\n",
               b"secret-marker\n", bytearray(b"65534\n"))
        for field in ("overflow_uid", "overflow_gid"):
            for invalid in bad:
                with self.subTest(field=field), self.assertRaises(IdentityError) as failure:
                    self.verify(**{field: invalid})
                self.assertNotIn("secret-marker", str(failure.exception))
        self.assertIsNone(self.verify(overflow_uid=b"0\n", overflow_gid=b"65535\n"))

    def test_each_role_excludes_actual_uid_and_gid_overflow(self):
        for role in (CONTROLLER, WORKER):
            for field, value in (("overflow_uid", role.uid), ("overflow_gid", role.gid)):
                with self.subTest(role=role, field=field), self.assertRaises(IdentityError):
                    self.verify(**{field: str(value).encode() + b"\n"})
        self.assertIsNone(self.verify(overflow_uid=b"3001\n", overflow_gid=b"2002\n"))

    def test_default_and_nondefault_overflow_ids_are_not_assumed(self):
        for role in (Identity(102, 65534, 3002), Identity(102, 2002, 65534)):
            with self.assertRaises(IdentityError):
                self.verify(worker=role)
            self.assertIsNone(self.verify(worker=role, overflow_uid=b"65535\n", overflow_gid=b"65535\n"))
        with self.assertRaises(IdentityError):
            self.verify(worker=Identity(102, 65535, 3002), overflow_uid=b"65535\n")

    def test_d1_role_and_status_requirements_remain_mandatory(self):
        for role in (Identity(101, 2002, 3002), Identity(102, 2001, 3002), Identity(102, 2002, 3001),
                     Identity(102, 0, 3002), Identity(102, 2002, 0), Identity(102, MAX_ID + 1, 3002),
                     Identity(102, 2002, MAX_ID + 1), Identity(True, 2002, 3002)):
            with self.subTest(role=role), self.assertRaises(IdentityError):
                self.verify(worker=role)
        bad = snapshot(WORKER)
        for raw in (snapshot(CONTROLLER), bad.replace(b"Groups:\t\n", b"Groups:\t0\n"),
                    bad.replace(b"NoNewPrivs:\t1\n", b"NoNewPrivs:\t0\n"),
                    bad.replace(b"CapEff:\t0000000000000000\n", b"CapEff:\t0000000000000001\n"),
                    bad[:-1]):
            with self.assertRaises(IdentityError):
                self.verify(worker_status=raw)


if __name__ == "__main__":
    unittest.main()
