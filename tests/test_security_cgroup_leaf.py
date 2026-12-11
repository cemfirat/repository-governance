from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_leaf as cgroup


class CgroupLeafTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.parent = self.root / "governance-delegated-fixture123"
        self.parent.mkdir(mode=0o700)
        self.limits = cgroup.Limits(128 * 1024**2, 32, 50000, 100000)
        self.expected = {"memory.max": "134217728", "memory.swap.max": "0", "memory.oom.group": "1",
                         "pids.max": "32", "cpu.max": "50000 100000", "cpu.max.burst": "0",
                         "cgroup.max.depth": "0", "cgroup.max.descendants": "0"}
        self.mount = "25 20 0:25 / /sys/fs/cgroup rw,nosuid,nodev - cgroup2 cgroup rw\n"

    def test_exact_finite_limits_and_invalid_inputs(self):
        self.assertEqual(cgroup.controls(self.limits), self.expected)
        for limits in (None, cgroup.Limits(True, 32, 50000, 100000),
                       cgroup.Limits(0, 32, 50000, 100000), cgroup.Limits(1, 32, 50000, 100000),
                       cgroup.Limits(4096, 2**31, 50000, 100000),
                       cgroup.Limits(4096, 32, 999, 100000), cgroup.Limits(4096, 32, 50000, 1000001)):
            with self.subTest(limits=limits), self.assertRaises(cgroup.CgroupError):
                cgroup.controls(limits)

    def test_mount_evidence_rejects_readonly_wrong_type_and_nested_mount(self):
        parent = cgroup.ROOT / self.parent.name
        cgroup.check_mount(parent, self.mount)
        for value in ("", "malformed", self.mount.replace("rw,nosuid", "ro,nosuid"),
                      self.mount.replace("cgroup2", "tmpfs"), self.mount.replace("cgroup rw", "cgroup ro"),
                      self.mount * 2, self.mount + f"26 25 0:26 / {parent} rw - tmpfs tmpfs rw\n",
                      self.mount + f"26 25 0:26 / {parent}/leaf rw - tmpfs tmpfs rw\n"):
            with self.subTest(value=value), self.assertRaises(cgroup.CgroupError):
                cgroup.check_mount(parent, value)
        self.assertEqual(cgroup.mount_path(r"/a\040b\134c"), "/a b\\c")

    def test_counter_validation(self):
        self.assertEqual(cgroup.counters("usage_usec 10\nother 0", {"usage_usec"}),
                         {"usage_usec": 10, "other": 0})
        for raw in ("", "other 0", "usage_usec -1", "usage_usec 01", "usage_usec max",
                    "usage_usec 18446744073709551616", "usage_usec 1\nusage_usec 2", "usage_usec 1 extra"):
            with self.subTest(raw=raw), self.assertRaises(cgroup.CgroupError):
                cgroup.counters(raw, {"usage_usec"})

    def test_regular_control_reads_and_red_flags(self):
        path = self.parent / "counter"
        path.write_text("1\n")
        self.assertEqual(cgroup.read_control(self.parent, "counter"), "1")
        path.write_bytes(b"x" * (cgroup.MAX_CONTROL + 1))
        with self.assertRaises(cgroup.CgroupError):
            cgroup.read_control(self.parent, "counter")
        path.unlink()
        path.symlink_to(self.root / "missing")
        with self.assertRaises(OSError):
            cgroup.read_control(self.parent, "counter")
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(cgroup.CgroupError):
            cgroup.read_control(self.parent, "counter")

    def test_write_control_no_path_traversal_and_short_write(self):
        path = self.parent / "cpu.max"
        path.write_text("10000 100000\n")
        cgroup.write_control(self.parent, "cpu.max", "50000 100000")
        self.assertEqual(path.read_text(), "50000 100000\n")
        with patch.object(cgroup.os, "write", return_value=1):
            with self.assertRaisesRegex(cgroup.CgroupError, "Incomplete cgroup control write"):
                cgroup.write_control(self.parent, "cpu.max", "50000 100000")
        for name in ("../cpu.max", "/cpu.max", "", "..", "leaf/cpu.max"):
            with self.subTest(name=name):
                with self.assertRaises(cgroup.CgroupError):
                    cgroup.read_control(self.parent, name)
                with self.assertRaises(cgroup.CgroupError):
                    cgroup.write_control(self.parent, name, "1")
        path.unlink()
        path.symlink_to(self.root / "missing")
        with self.assertRaises(OSError):
            cgroup.write_control(self.parent, "cpu.max", "1")

    def test_parent_preflight_uses_exclusive_empty_delegation(self):
        # Synthetic mount evidence and euid/ownership boundary; real ordinary
        # directory checks and control reads. Not actual delegated cgroupfs.
        values = {"cgroup.type": "domain", "cgroup.procs": "", "cgroup.events": "populated 0\nfrozen 0",
                  "cgroup.subtree_control": "cpu memory pids"}
        for name, value in values.items():
            (self.parent / name).write_text(value)
        mount = self.mount.replace("/sys/fs/cgroup", str(self.root))
        with patch.object(cgroup, "ROOT", self.root), \
                patch.object(cgroup.os, "geteuid", return_value=1000), \
                patch.object(cgroup, "private_directory") as owner, \
                patch("builtins.open", mock_open(read_data=mount)):
            cgroup.check_parent(self.parent)
            owner.assert_called_once_with(self.parent)
            for name, value in (("cgroup.subtree_control", "cpu memory"),
                                ("cgroup.procs", "42"), ("cgroup.type", "threaded"),
                                ("cgroup.events", "populated 1\nfrozen 0")):
                with self.subTest(name=name):
                    (self.parent / name).write_text(value)
                    with self.assertRaises(cgroup.CgroupError):
                        cgroup.check_parent(self.parent)
                    (self.parent / name).write_text(values[name])
            for parent in (self.root, self.root / "unrelated", Path("relative")):
                with self.subTest(parent=parent), self.assertRaises(cgroup.CgroupError):
                    cgroup.check_parent(parent)
            link = self.root / "governance-delegated-symlink123"
            link.symlink_to(self.parent, target_is_directory=True)
            with self.assertRaises(cgroup.CgroupError):
                cgroup.check_parent(link)
            with patch.object(cgroup.os, "geteuid", return_value=0):
                with self.assertRaisesRegex(cgroup.CgroupError, "Non-root Linux cgroup controller required"):
                    cgroup.check_parent(self.parent)

    def test_empty_and_private_directory_contract(self):
        files = {"cgroup.type": "domain", "cgroup.procs": "", "cgroup.events": "populated 0\nfrozen 0"}
        for name, value in files.items():
            (self.parent / name).write_text(value)
        cgroup.private_directory(self.parent)
        cgroup.require_empty(self.parent)
        for name, value in (("cgroup.type", "threaded"), ("cgroup.procs", "123"),
                            ("cgroup.events", "populated 1\nfrozen 0"),
                            ("cgroup.events", "populated 0\nfrozen 1")):
            with self.subTest(name=name, value=value):
                (self.parent / name).write_text(value)
                with self.assertRaises(cgroup.CgroupError):
                    cgroup.require_empty(self.parent)
                (self.parent / name).write_text(files[name])
        child = self.parent / "other"
        child.mkdir()
        with self.assertRaises(cgroup.CgroupError):
            cgroup.require_empty(self.parent)
        child.rmdir()
        self.parent.chmod(0o755)
        with self.assertRaises(cgroup.CgroupError):
            cgroup.private_directory(self.parent)

    def test_real_preflight_refuses_non_cgroup_without_mkdir(self):
        with patch.object(cgroup.tempfile, "mkdtemp", side_effect=AssertionError("must not create")) as create:
            with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup leaf preparation failed$"):
                with cgroup.prepared_leaf(self.parent, self.limits):
                    self.fail("must not yield")
            create.assert_not_called()
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_provisioning_order_readback_and_cleanup_simulated_kernel(self):
        # Ordinary directory, explicit simulation of kernel control files.
        # No claim of actual cgroup enforcement. Never modify real cgroups.
        for mode in ("good", "write-error", "readback-error", "memory-event", "pid-event",
                     "missing-counter", "missing-kill", "body-error", "populated", "identity-loss"):
            with self.subTest(mode=mode):
                group = self.parent / ("leaf-" + mode)
                writes, reads = [], []
                values = {"cgroup.type": "domain", "cgroup.procs": "", "cgroup.events": "populated 0\nfrozen 0",
                          "memory.events": "max 0\noom 0\noom_kill 0", "pids.events": "max 0",
                          "pids.current": "0", "cpu.stat": "usage_usec 0", "memory.current": "0", "memory.peak": "0"}
                if mode == "memory-event":
                    values["memory.events"] = "max 1\noom 0\noom_kill 0"
                if mode == "pid-event":
                    values["pids.events"] = "max 1"
                if mode == "missing-counter":
                    values["cpu.stat"] = "other 0"
                def create(*, prefix, dir):
                    self.assertEqual((prefix, dir), ("leaf-", self.parent))
                    group.mkdir(mode=0o700)
                    return str(group)
                def read(path, name):
                    self.assertEqual(path, group)
                    reads.append(name)
                    return values[name]
                def write(path, name, value):
                    self.assertEqual(path, group)
                    writes.append((name, value))
                    if mode == "write-error" and name == "cpu.max":
                        raise OSError("private data")
                    values[name] = "max" if mode == "readback-error" and name == "memory.max" else value
                def opened(path, flags):
                    self.assertEqual(path, group / "cgroup.kill")
                    if mode == "missing-kill":
                        raise FileNotFoundError("private data")
                    return original_open(self.root / "kill-interface", flags)
                (self.root / "kill-interface").touch()
                original_open = os.open
                # Keep actual directory identity/mode, stat and rmdir behavior.
                with patch.object(cgroup, "check_parent") as parent_check, \
                        patch.object(cgroup.tempfile, "mkdtemp", side_effect=create), \
                        patch.object(cgroup, "read_control", side_effect=read), \
                        patch.object(cgroup, "write_control", side_effect=write), \
                        patch.object(cgroup.os, "open", side_effect=opened):
                    def run():
                        with cgroup.prepared_leaf(self.parent, self.limits) as leaf:
                            self.assertEqual(leaf, group)
                            self.assertEqual(writes, list(self.expected.items()))
                            self.assertTrue(set(self.expected) <= set(reads))
                            if mode == "body-error":
                                raise ValueError("caller failure")
                            if mode == "populated":
                                values["cgroup.events"] = "populated 1\nfrozen 0"
                            if mode == "identity-loss":
                                group.rename(group.with_name(group.name + "-original"))
                                group.mkdir(mode=0o700)
                    if mode in ("write-error", "readback-error", "memory-event", "pid-event",
                                "missing-counter", "missing-kill"):
                        with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup leaf preparation failed$"):
                            run()
                    elif mode == "body-error":
                        with self.assertRaisesRegex(ValueError, "caller failure"):
                            run()
                    elif mode in ("populated", "identity-loss"):
                        with self.assertRaisesRegex(cgroup.CgroupError, "^Cgroup leaf cleanup failed$"):
                            run()
                    else:
                        run()
                    parent_check.assert_called_once_with(self.parent)
                self.assertEqual(group.exists(), mode in ("populated", "identity-loss"))
                if group.exists():
                    group.rmdir()
                if mode == "identity-loss":
                    group.with_name(group.name + "-original").rmdir()


if __name__ == "__main__":
    unittest.main()
