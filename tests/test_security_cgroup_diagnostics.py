"""Redacted diagnostic regression tests; never write real cgroup controls."""

from contextlib import contextmanager, redirect_stdout
import errno
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_leaf as cgroup
import security_cgroup_kernel_probe as probe


class CgroupDiagnosticTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.expected = cgroup.controls(probe.TEST_LIMITS)
        self.private = "PRIVATE-DO-NOT-LOG"

    def assertDiagnostic(self, error, operation, control="none", cause="policy", number=None):
        self.assertEqual(cgroup.diagnostic_record(error), (operation, control, cause, number))
        expected = f" [operation={operation} control={control} cause={cause}"
        if number is not None:
            expected += f" errno={number}"
        self.assertEqual(cgroup.diagnostic_suffix(error), expected + "]")
        self.assertNotIn(self.private, cgroup.diagnostic_suffix(error))
        self.assertNotIn(str(self.root), cgroup.diagnostic_suffix(error))

    def test_only_fixed_operations_controls_causes_and_errno_numbers_are_rendered(self):
        for original, cause, number in (
            (PermissionError(errno.EACCES, self.private, str(self.root)), "os", errno.EACCES),
            (OSError(999999, self.private), "os", None),
            (OSError(True, self.private), "os", None),
            (cgroup.CgroupError(self.private), "policy", None),
            (UnicodeDecodeError("ascii", b"\xff", 0, 1, self.private), "encoding", None),
            (ValueError(self.private), "unexpected", None),
        ):
            with self.subTest(cause=cause, number=number):
                inner = cgroup.redacted_failure("Fixed inner error", original, "write-limit", "memory.max")
                outer = cgroup.redacted_failure("Fixed outer error", inner, "limits")
                self.assertEqual(str(outer), "Fixed outer error")
                self.assertDiagnostic(outer, "write-limit", "memory.max", cause, number)
        for record in ((self.private, "memory.max", "os", errno.EACCES),
                       ("read-limit", self.private, "os", errno.EACCES),
                       ("read-limit", "memory.max", self.private, None),
                       ("read-limit", "memory.max", "os", 999999),
                       ("read-limit", "memory.max", "os", True),
                       ("read-limit", "memory.max", "policy", errno.EACCES),
                       ["read-limit", "memory.max", "os", errno.EACCES]):
            error = cgroup.CgroupError(self.private, diagnostic=record)
            self.assertEqual(cgroup.diagnostic_suffix(error), "")
            safe = cgroup.redacted_failure("Fixed error", error, self.private, self.private)
            self.assertDiagnostic(safe, "unspecified")
        self.assertEqual(cgroup.diagnostic_suffix(ValueError(self.private)), "")

    def test_each_of_eight_write_failures_preserves_control_and_removes_leaf(self):
        for failing in self.expected:
            writes = []
            def write(group, name, value):
                self.assertEqual(value, self.expected[name])
                writes.append(name)
                if name == failing:
                    raise PermissionError(errno.EACCES, self.private, str(group / name))
            with self.subTest(control=failing), patch.object(cgroup, "check_parent"), \
                    patch.object(cgroup, "require_empty"), \
                    patch.object(cgroup, "write_control", side_effect=write), \
                    patch.object(cgroup, "verify_leaf") as verify:
                with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup leaf preparation failed$") as failure:
                    with cgroup.prepared_leaf(self.root, probe.TEST_LIMITS):
                        self.fail("failed write must never yield")
                self.assertDiagnostic(failure.exception, "write-limit", failing, "os", errno.EACCES)
                self.assertEqual(writes, list(self.expected)[:list(self.expected).index(failing) + 1])
                verify.assert_not_called()
                self.assertEqual(list(self.root.iterdir()), [])

    def test_each_of_eight_read_failures_and_mismatches_is_distinguished(self):
        for failing in self.expected:
            for mode in ("read", "compare"):
                reads = []
                def read(group, name):
                    reads.append(name)
                    if name == failing:
                        if mode == "read":
                            raise FileNotFoundError(errno.ENOENT, self.private, str(group / name))
                        return self.private
                    return self.expected[name]
                with self.subTest(control=failing, mode=mode), \
                        patch.object(cgroup, "read_control", side_effect=read), \
                        patch.object(cgroup, "require_empty") as empty:
                    with self.assertRaises(cgroup.CgroupError) as failure:
                        cgroup.verify_leaf(self.root, self.expected)
                    if mode == "read":
                        self.assertDiagnostic(failure.exception, "read-limit", failing, "os", errno.ENOENT)
                    else:
                        self.assertDiagnostic(failure.exception, "compare-limit", failing)
                    self.assertEqual(reads, list(self.expected)[:list(self.expected).index(failing) + 1])
                    empty.assert_not_called()

    def test_counter_and_kill_interface_failures_are_distinguished(self):
        good = dict(self.expected, **{
            "memory.events": "max 0\noom 0\noom_kill 0", "pids.events": "max 0",
            "pids.current": "0", "cpu.stat": "usage_usec 0",
            "memory.current": "0", "memory.peak": "0",
        })
        for name, value, operation in (
            ("memory.events", "max 1\noom 0\noom_kill 0", "check-memory-events"),
            ("pids.events", "max 1", "check-pid-events"),
            ("pids.current", "1", "check-pid-current"),
            ("cpu.stat", "other 0", "check-cpu-stat"),
            ("memory.current", self.private, "check-memory-current"),
            ("memory.peak", self.private, "check-memory-peak"),
        ):
            values = dict(good, **{name: value})
            with self.subTest(control=name), patch.object(cgroup, "require_empty"), \
                    patch.object(cgroup, "read_control", side_effect=lambda _, key: values[key]), \
                    patch.object(cgroup.os, "open") as opened:
                with self.assertRaises(cgroup.CgroupError) as failure:
                    cgroup.verify_leaf(self.root, self.expected)
                self.assertDiagnostic(failure.exception, operation, name)
                opened.assert_not_called()
        with patch.object(cgroup, "require_empty"), \
                patch.object(cgroup, "read_control", side_effect=lambda _, key: good[key]), \
                patch.object(cgroup.os, "open", side_effect=PermissionError(errno.EACCES, self.private)):
            with self.assertRaises(cgroup.CgroupError) as failure:
                cgroup.verify_leaf(self.root, self.expected)
            self.assertDiagnostic(failure.exception, "open-kill", "cgroup.kill", "os", errno.EACCES)

    def test_empty_and_cleanup_failures_remain_fail_closed(self):
        good = {"cgroup.type": "domain", "cgroup.events": "populated 0\nfrozen 0", "cgroup.procs": ""}
        for name, value, operation in (("cgroup.type", "threaded", "check-domain"),
                                       ("cgroup.events", "populated 1\nfrozen 0", "check-events"),
                                       ("cgroup.procs", "42", "check-membership")):
            values = dict(good, **{name: value})
            with patch.object(cgroup, "read_control", side_effect=lambda _, key: values[key]):
                with self.assertRaises(cgroup.CgroupError) as failure:
                    cgroup.require_empty(self.root)
                self.assertDiagnostic(failure.exception, operation, name)
        child = self.root / "foreign"
        child.mkdir()
        with patch.object(cgroup, "read_control", side_effect=lambda _, key: good[key]):
            with self.assertRaises(cgroup.CgroupError) as failure:
                cgroup.require_empty(self.root)
            self.assertDiagnostic(failure.exception, "check-descendants")
        child.rmdir()
        with patch.object(cgroup, "check_parent"), patch.object(cgroup, "require_empty"), \
                patch.object(cgroup, "write_control"), patch.object(cgroup, "verify_leaf"):
            with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup leaf cleanup failed$") as failure:
                with cgroup.prepared_leaf(self.root, probe.TEST_LIMITS) as leaf:
                    leaf.chmod(0o755)
            self.assertDiagnostic(failure.exception, "cleanup-identity")
            self.assertTrue(leaf.exists())
            leaf.rmdir()
            with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup leaf cleanup failed$") as failure:
                with patch.object(Path, "rmdir", side_effect=OSError(errno.EBUSY, self.private)):
                    with cgroup.prepared_leaf(self.root, probe.TEST_LIMITS) as leaf:
                        pass
            self.assertDiagnostic(failure.exception, "remove-leaf", cause="os", number=errno.EBUSY)
            self.assertTrue(leaf.exists())
            leaf.rmdir()

    def test_probe_preserves_nested_diagnostic_and_does_not_report_success(self):
        parent = self.root / "governance-delegated-ci000001"
        @contextmanager
        def prepare(path, limits):
            self.assertEqual((path, limits), (parent, probe.TEST_LIMITS))
            with cgroup.diagnostic_step("write-limit", "cpu.max.burst"):
                raise PermissionError(errno.EPERM, self.private, str(path))
            yield  # pragma: no cover; failed step cannot yield
        with patch.object(probe, "PARENT", parent), patch.object(probe, "check_service"), \
                patch.object(probe, "enable_children"), patch.object(probe, "require_empty"), \
                patch.object(probe, "prepared_leaf", prepare), redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup kernel probe failed: empty leaf preparation and exact readback$") as failure:
                probe.run_probe()
            self.assertDiagnostic(failure.exception, "write-limit", "cpu.max.burst", "os", errno.EPERM)
            self.assertEqual(output.getvalue(), "")
            self.assertFalse(parent.exists())


if __name__ == "__main__":
    unittest.main()
