"""Synthetic kernel-interface simulation with ordinary files only."""

from contextlib import contextmanager, ExitStack, redirect_stdout
import errno
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_migration_probe as probe
from security_cgroup_leaf import diagnostic_record, diagnostic_suffix


@unittest.skipUnless(sys.platform == "linux", "Linux migration probe policy")
class MigrationProbeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.unit = self.root / "unit"
        self.controller = self.unit / "controller"
        self.parent = self.unit / "governance-delegated-ci000001"
        self.leaf = self.parent / "leaf-abc123xy"
        self.pid = os.getpid() + 100000
        self.private = "PRIVATE-DO-NOT-LOG"
        self.self_pid = str(os.getpid())
        for path in (self.unit, self.controller, self.parent, self.leaf):
            path.mkdir(mode=0o700)
            (path / "cgroup.procs").write_text("")
        self.values = dict(probe.controls(probe.TEST_LIMITS), **{
            "cgroup.type": "domain", "cgroup.events": "populated 0\nfrozen 0",
            "memory.events": "max 0\noom 0\noom_kill 0", "pids.events": "max 0",
            "pids.current": "0", "cpu.stat": "usage_usec 0\ncore_sched.force_idle_usec 0",
            "memory.current": "0", "memory.peak": "0", "cgroup.kill": "",
        })
        for key, value in self.values.items():
            self.set_value(self.leaf, key, value)
        self.parent_id = probe.private_directory(self.parent)
        self.leaf_id = probe.private_directory(self.leaf)
        self.member = "/unit/controller"
        self.set_value(self.controller, "cgroup.procs", self.self_pid + "\n" + str(self.pid))
        self.real_write = probe.write_control
        self.real_verify = probe.verify_leaf

    def set_value(self, group, name, value):
        (group / name).write_text(value, encoding="ascii")

    @contextmanager
    def fake_scope(self):
        with ExitStack() as stack:
            for name, value in (("ROOT", self.root), ("UNIT", self.unit),
                                ("CONTROLLER", self.controller), ("PARENT", self.parent)):
                stack.enter_context(patch.object(probe, name, value))
            stack.enter_context(patch.object(probe, "check_process"))
            stack.enter_context(patch.object(probe, "membership", side_effect=self.membership))
            yield

    def membership(self, pid):
        self.assertEqual(pid, self.pid)
        return self.member

    def fake_write(self, group, name, value):
        # Real write to ordinary file, then simulate kernel membership update.
        self.assertEqual((group, name, value), (self.leaf, "cgroup.procs", str(self.pid)))
        self.real_write(group, name, value)
        self.member = "/unit/governance-delegated-ci000001/leaf-abc123xy"
        self.set_value(self.controller, "cgroup.procs", self.self_pid)
        self.set_value(self.leaf, "cgroup.events", "populated 1\nfrozen 0")
        self.set_value(self.leaf, "pids.current", "1")

    def simulate_exit(self):
        self.set_value(self.leaf, "cgroup.procs", "")
        self.set_value(self.leaf, "cgroup.events", "populated 0\nfrozen 0")
        self.set_value(self.leaf, "pids.current", "0")

    def assertDiagnostic(self, error, operation, control="none", cause="policy", number=None):
        self.assertEqual(diagnostic_record(error), (operation, control, cause, number))
        self.assertNotIn(self.private, str(error) + diagnostic_suffix(error))
        self.assertNotIn(str(self.root), str(error) + diagnostic_suffix(error))

    def test_real_outside_service_preflight_refuses_before_enablement(self):
        # This test runs outside the special transient service in ordinary CI.
        with patch.object(probe, "enable_children") as enable:
            with self.assertRaisesRegex(probe.CgroupError, "delegated service preflight$"):
                probe.run_migration_probe()
            enable.assert_not_called()

    def test_single_fixed_pid_written_only_after_scope_and_empty_readbacks(self):
        with self.fake_scope(), patch.object(probe, "write_control", side_effect=self.fake_write) as write, \
                patch.object(probe, "verify_leaf", wraps=self.real_verify) as verify:
            self.assertIs(probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id), True)
            verify.assert_called_once_with(self.leaf, probe.controls(probe.TEST_LIMITS))
            write.assert_called_once_with(self.leaf, "cgroup.procs", str(self.pid))
        self.assertEqual((self.leaf / "cgroup.procs").read_text().strip(), str(self.pid))
        self.assertEqual((self.controller / "cgroup.procs").read_text(), self.self_pid)
        self.assertEqual((self.leaf / "cgroup.kill").read_bytes(), b"")

    def test_preflight_invalid_identity_pid_source_or_empty_state_never_writes(self):
        with self.fake_scope(), patch.object(probe, "write_control") as write:
            for pid, leaf, parent_id, leaf_id in ((0, self.leaf, self.parent_id, self.leaf_id),
                    (True, self.leaf, self.parent_id, self.leaf_id),
                    (os.getpid(), self.leaf, self.parent_id, self.leaf_id),
                    (self.pid, self.controller, self.parent_id, self.leaf_id),
                    (self.pid, self.leaf, (0, 0), self.leaf_id),
                    (self.pid, self.leaf, self.parent_id, (0, 0))):
                with self.subTest(pid=pid, leaf=leaf, parent_id=parent_id, leaf_id=leaf_id), \
                        self.assertRaises(probe.CgroupError):
                    probe.place_child(pid, leaf, parent_id, leaf_id)
            for group, name, value in ((self.controller, "cgroup.procs", self.self_pid),
                    (self.controller, "cgroup.procs", self.self_pid + "\n" + str(self.pid) + "\n" + str(self.pid)),
                    (self.unit, "cgroup.procs", "99"), (self.parent, "cgroup.procs", "99"),
                    (self.leaf, "cgroup.procs", "99"), (self.leaf, "cgroup.events", "populated 1\nfrozen 0"),
                    (self.leaf, "memory.max", "max")):
                path = group / name
                old = path.read_bytes()
                try:
                    self.set_value(group, name, value)
                    with self.subTest(group=group, name=name), self.assertRaises(probe.CgroupError):
                        probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id)
                finally:
                    path.write_bytes(old)
            self.member = "/wrong"
            with self.assertRaises(probe.CgroupError):
                probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id)
            write.assert_not_called()

    def test_preflight_rejects_unexpected_group_and_nonprivate_leaf(self):
        with self.fake_scope(), patch.object(probe, "write_control") as write:
            for group in (self.unit, self.parent, self.controller, self.leaf):
                other = group / "unexpected"
                other.mkdir()
                try:
                    with self.subTest(group=group), self.assertRaises(probe.CgroupError):
                        probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id)
                finally:
                    other.rmdir()
            self.leaf.chmod(0o755)
            with self.assertRaises(probe.CgroupError):
                probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id)
            write.assert_not_called()

    def test_write_and_destination_evidence_failures_are_distinguished(self):
        def denied(*_):
            raise PermissionError(errno.EACCES, self.private, str(self.leaf))
        with self.fake_scope(), patch.object(probe, "write_control", side_effect=denied):
            with self.assertRaises(probe.CgroupError) as failure:
                probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id)
            self.assertDiagnostic(failure.exception, "migration-write", "cgroup.procs", "os", errno.EACCES)
        cases = (("membership", "cgroup.procs"), ("controller", "cgroup.procs"),
                 ("foreign", "cgroup.procs"), ("events", "cgroup.events"),
                 ("frozen", "cgroup.events"), ("domain", "cgroup.events"), ("tasks", "pids.current"))
        for scenario, control in cases:
            def write(group, name, value):
                self.fake_write(group, name, value)
                if scenario == "membership":
                    self.member = "/wrong"
                elif scenario == "controller":
                    self.set_value(self.controller, "cgroup.procs", self.self_pid + "\n99")
                elif scenario == "foreign":
                    self.set_value(self.leaf, "cgroup.procs", str(self.pid) + "\n99")
                elif scenario == "events":
                    self.set_value(self.leaf, "cgroup.events", "populated 0\nfrozen 0")
                elif scenario == "frozen":
                    self.set_value(self.leaf, "cgroup.events", "populated 1\nfrozen 1")
                elif scenario == "domain":
                    self.set_value(self.leaf, "cgroup.type", "threaded")
                else:
                    self.set_value(self.leaf, "pids.current", "2")
            with self.subTest(scenario=scenario), self.fake_scope(), \
                    patch.object(probe, "write_control", side_effect=write) as written:
                with self.assertRaises(probe.CgroupError) as failure:
                    probe.place_child(self.pid, self.leaf, self.parent_id, self.leaf_id)
                self.assertDiagnostic(failure.exception, "migration-readback", control)
                written.assert_called_once_with(self.leaf, "cgroup.procs", str(self.pid))
            self.member = "/unit/controller"
            self.set_value(self.controller, "cgroup.procs", self.self_pid + "\n" + str(self.pid))
            for key, value in self.values.items():
                self.set_value(self.leaf, key, value)
            self.set_value(self.leaf, "cgroup.procs", "")

    def test_migration_requires_confirmed_callback_and_verified_empty_post_reap(self):
        for scenario in ("good", "missing_callback", "duplicate_callback", "populated", "changed_limit"):
            self.member = "/unit/controller"
            self.set_value(self.controller, "cgroup.procs", self.self_pid)
            self.set_value(self.leaf, "memory.max", self.values["memory.max"])
            self.simulate_exit()
            def handoff(expected, place):
                self.assertEqual(expected, "/unit/governance-delegated-ci000001/leaf-abc123xy")
                if scenario == "missing_callback":
                    return
                self.set_value(self.controller, "cgroup.procs", self.self_pid + "\n" + str(self.pid))
                self.assertIs(place(self.pid), True)
                if scenario == "duplicate_callback":
                    self.assertIs(place(self.pid), False)
                if scenario != "populated":
                    self.simulate_exit()
                if scenario == "changed_limit":
                    self.set_value(self.leaf, "memory.max", "max")
            with self.subTest(scenario=scenario), self.fake_scope(), \
                    patch.object(probe, "write_control", side_effect=self.fake_write) as write, \
                    patch.object(probe, "run_synthetic_handoff", side_effect=handoff):
                if scenario == "good":
                    probe.migrate_and_verify(self.leaf, self.parent_id)
                else:
                    with self.assertRaises(probe.CgroupError):
                        probe.migrate_and_verify(self.leaf, self.parent_id)
                if scenario == "missing_callback":
                    write.assert_not_called()
                else:
                    write.assert_called_once_with(self.leaf, "cgroup.procs", str(self.pid))

    def test_callback_diagnostic_preserved_but_does_not_mask_cleanup_failure(self):
        for cleanup_failure in (False, True):
            self.set_value(self.controller, "cgroup.procs", self.self_pid)
            def handoff(_, place):
                self.set_value(self.controller, "cgroup.procs", self.self_pid + "\n" + str(self.pid))
                self.assertIs(place(self.pid), False)
                raise probe.HandoffError("Synthetic child cleanup failed" if cleanup_failure
                                         else "Synthetic placement not confirmed")
            with self.subTest(cleanup_failure=cleanup_failure), self.fake_scope(), \
                    patch.object(probe, "write_control", side_effect=PermissionError(errno.EACCES, self.private)), \
                    patch.object(probe, "run_synthetic_handoff", side_effect=handoff):
                with self.assertRaises(probe.CgroupError) as failure:
                    probe.migrate_and_verify(self.leaf, self.parent_id)
                if cleanup_failure:
                    self.assertDiagnostic(failure.exception, "migration-handoff", cause="unexpected")
                else:
                    self.assertDiagnostic(failure.exception, "migration-write", "cgroup.procs", "os", errno.EACCES)

    def test_lifecycle_and_combined_probe_fail_closed(self):
        for scenario in ("good", "initial", "enable", "migrate", "retained_leaf", "changed_parent", "final"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                unit = root / "unit"
                unit.mkdir()
                parent = unit / "governance-delegated-ci000001"
                leaf = parent / "leaf-abc123xy"
                order = []
                def check():
                    order.append("service")
                    self.assertFalse(parent.exists())
                    if scenario == "initial" or (scenario == "final" and order.count("service") == 2):
                        raise OSError(self.private)
                def enable(path):
                    order.append("enable")
                    if scenario == "enable":
                        raise OSError(self.private)
                def empty(path):
                    self.assertEqual(path, parent)
                    if list(path.iterdir()):
                        raise probe.CgroupError(self.private)
                @contextmanager
                def prepare(path, limits):
                    self.assertEqual((path, limits), (parent, probe.TEST_LIMITS))
                    order.append("prepare")
                    leaf.mkdir(mode=0o700)
                    try:
                        yield leaf
                    finally:
                        if scenario != "retained_leaf":
                            leaf.rmdir()
                        if scenario == "changed_parent":
                            parent.chmod(0o755)
                def migrate(path, identity):
                    self.assertEqual((path, identity), (leaf, probe.private_directory(parent)))
                    order.append("migrate")
                    if scenario == "migrate":
                        raise OSError(self.private)
                with ExitStack() as stack:
                    for key, val in (("UNIT", unit), ("PARENT", parent)):
                        stack.enter_context(patch.object(probe, key, val))
                    for key, fn in (("check_service", check), ("enable_children", enable),
                                    ("require_empty", empty), ("prepared_leaf", prepare),
                                    ("migrate_and_verify", migrate)):
                        stack.enter_context(patch.object(probe, key, side_effect=fn))
                    output = stack.enter_context(redirect_stdout(io.StringIO()))
                    if scenario == "good":
                        probe.run_migration_probe()
                        self.assertEqual(order, ["service", "enable", "enable", "prepare", "migrate", "service"])
                        self.assertIn("pre-release membership and post-reap cleanup verified", output.getvalue())
                    else:
                        with self.assertRaises(probe.CgroupError) as error:
                            probe.run_migration_probe()
                        self.assertNotIn(self.private, str(error.exception))
                        self.assertEqual(output.getvalue(), "")
                    self.assertEqual(parent.exists(), scenario in ("retained_leaf", "changed_parent"))
        first = Mock(side_effect=probe.CgroupError(self.private))
        second = Mock()
        with patch.object(probe, "run_probe", first), patch.object(probe, "run_migration_probe", second):
            with self.assertRaises(probe.CgroupError):
                probe.run_combined_probe()
            second.assert_not_called()
        order = []
        with patch.object(probe, "run_probe", side_effect=lambda: order.append("empty")), \
                patch.object(probe, "run_migration_probe", side_effect=lambda: order.append("migration")):
            probe.run_combined_probe()
        self.assertEqual(order, ["empty", "migration"])


if __name__ == "__main__":
    unittest.main()
