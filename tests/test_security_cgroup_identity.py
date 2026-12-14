"""Offline synthetic privilege evidence only; no real privilege changes."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_identity as identity


CONTROLLER = identity.Identity(101, 2001, 3001)
WORKER = identity.Identity(102, 2002, 3002)


def snapshot(role):
    pid, uid, gid = (str(value).encode("ascii") for value in
                     (role.pid, role.uid, role.gid))
    fields = {
        b"Name": b"fixed-probe", b"Pid": pid, b"Tgid": pid,
        b"Uid": b"\t".join([uid] * 4), b"Gid": b"\t".join([gid] * 4),
        b"Groups": b" ", b"Threads": b"1", b"TracerPid": b"0",
        b"NoNewPrivs": b"1", b"Future_field": b"unrelated value",
        **{key: b"0000000000000000" for key in identity.CAP_FIELDS},
    }
    return b"".join(key + b":\t" + value + b"\n" for key, value in fields.items())


class IdentityTest(unittest.TestCase):
    def setUp(self):
        self.controller = snapshot(CONTROLLER)
        self.worker = snapshot(WORKER)

    def verify(self, controller=None, worker=None, roles=(CONTROLLER, WORKER)):
        return identity.verify_identity_pair(
            self.controller if controller is None else controller,
            self.worker if worker is None else worker, *roles)

    def test_exact_distinct_roles_and_unrelated_fields(self):
        self.assertIsNone(self.verify())
        reversed_rows = b"\n".join(reversed(self.worker.rstrip(b"\n").split(b"\n"))) + b"\n"
        self.assertIsNone(self.verify(worker=reversed_rows))
        self.assertIsNone(self.verify(worker=self.worker.replace(b"fixed-probe", b"\xff")))

    def test_expected_roles_are_bounded_nonroot_distinct_and_exact_ints(self):
        cases = (identity.Identity(101, 2002, 3002), identity.Identity(102, 2001, 3002),
                 identity.Identity(102, 2002, 3001), identity.Identity(0, 2002, 3002),
                 identity.Identity(102, 0, 3002), identity.Identity(102, 2002, 0),
                 identity.Identity(True, 2002, 3002), identity.Identity(102, 2002.0, 3002),
                 identity.Identity(1 << 31, 2002, 3002),
                 identity.Identity(102, (1 << 32) - 1, 3002), (102, 2002, 3002))
        for role in cases:
            with self.subTest(role=role), self.assertRaises(identity.IdentityError):
                self.verify(roles=(CONTROLLER, role))
        with self.assertRaises(identity.IdentityError):
            self.verify(roles=(identity.Identity(101, 0, 3001), WORKER))

    def test_each_required_field_missing_or_duplicated_fails_on_either_side(self):
        for raw, side in ((self.controller, "controller"), (self.worker, "worker")):
            for key in identity.FIELDS:
                row = next(line for line in raw.splitlines(keepends=True) if line.startswith(key + b":"))
                for invalid in (raw.replace(row, b"", 1), raw + row):
                    with self.subTest(side=side, key=key), self.assertRaises(identity.IdentityError):
                        self.verify(**{side: invalid})

    def test_swapped_snapshots_and_mismatched_pid_tgid(self):
        for invalid in (self.controller, self.worker.replace(b"Pid:\t102\n", b"Pid:\t103\n"),
                        self.worker.replace(b"Tgid:\t102\n", b"Tgid:\t103\n"),
                        self.worker.replace(b"Pid:\t102\n", b"Pid:\t0102\n")):
            with self.subTest(invalid=invalid), self.assertRaises(identity.IdentityError):
                self.verify(worker=invalid)

    def test_all_four_credential_slots_and_supplementary_groups(self):
        for field, value in ((b"Uid", b"2002"), (b"Gid", b"3002")):
            original = field + b":\t" + b"\t".join([value] * 4) + b"\n"
            for index in range(4):
                values = [value] * 4
                values[index] = b"0"
                invalid = field + b":\t" + b"\t".join(values) + b"\n"
                with self.subTest(field=field, index=index), self.assertRaises(identity.IdentityError):
                    self.verify(worker=self.worker.replace(original, invalid))
        for groups in (b"0", b"3001", b"3002", b"3002 3002", b"42"):
            with self.subTest(groups=groups), self.assertRaises(identity.IdentityError):
                self.verify(worker=self.worker.replace(b"Groups:\t \n", b"Groups:\t" + groups + b"\n"))

    def test_every_capability_set_nnp_and_process_shape(self):
        changes = [(key, b"0000000000000000", b"0000000000000001")
                   for key in identity.CAP_FIELDS]
        changes += [(b"NoNewPrivs", b"1", b"0"), (b"Threads", b"1", b"2"),
                    (b"TracerPid", b"0", b"101"), (b"CapEff", b"0000000000000000", b"0")]
        for raw, side in ((self.controller, "controller"), (self.worker, "worker")):
            for key, old, new in changes:
                invalid = raw.replace(key + b":\t" + old + b"\n", key + b":\t" + new + b"\n")
                with self.subTest(side=side, key=key), self.assertRaises(identity.IdentityError):
                    self.verify(**{side: invalid})

    def test_malformed_oversized_and_redacted_errors(self):
        bad = (b"", b"x" * (identity.MAX_STATUS + 1), self.worker.decode("ascii"),
               bytearray(self.worker), self.worker[:-1], self.worker + b"\n",
               self.worker + b"no separator\n", self.worker + b" Uid:\t2002\n",
               self.worker.replace(b"Pid:\t102\n", b"Pid:\t102\x0b\n"),
               self.worker.replace(b"Pid:\t102\n", b"Pid:\t102\r\n"),
               self.worker.replace(b"Pid:\t102\n", b"Pid:\t102\x00\n"),
               self.worker.replace(b"Pid:\t102\n", b"Pid:\tsecret-marker\n"))
        for invalid in bad:
            with self.assertRaises(identity.IdentityError) as failure:
                self.verify(worker=invalid)
            self.assertNotIn("secret-marker", str(failure.exception))
        extra = b"Padding:\t" + b"x" * (identity.MAX_STATUS - len(self.worker) - 10) + b"\n"
        self.assertEqual(len(self.worker + extra), identity.MAX_STATUS)
        self.assertIsNone(self.verify(worker=self.worker + extra))


if __name__ == "__main__":
    unittest.main()
