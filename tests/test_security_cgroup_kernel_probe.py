"""Offline guard and lifecycle tests; never prepare an actual cgroup here."""

from contextlib import contextmanager, ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_kernel_probe as probe


@unittest.skipUnless(sys.platform == "linux", "Linux kernel probe policy")
class KernelProbeTest(unittest.TestCase):
    def test_exact_process_membership_and_privilege_evidence(self):
        member = "0::/" + probe.CONTROLLER.relative_to(probe.ROOT).as_posix() + "\n"
        status = ("NoNewPrivs:\t1\n" + "".join(
            f"{name}:\t0000000000000000\n"
            for name in ("CapEff", "CapPrm", "CapAmb", "CapBnd")))
        with patch.object(probe.os, "getuid", return_value=1000), \
                patch.object(probe.os, "geteuid", return_value=1000):
            for membership, privileges in (
                (member, status), ("0::/\n", status), (member + member, status),
                (member, status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
                (member, status.replace("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001")),
                (member, status.replace("CapAmb:", "Other:")), (member, status + status),
            ):
                with self.subTest(membership=membership, privileges=privileges), \
                        patch.object(probe, "proc_text", side_effect=lambda name, _: {
                            "cgroup": membership, "status": privileges}[name]):
                    if (membership, privileges) == (member, status):
                        probe.check_process()
                    else:
                        with self.assertRaises(probe.CgroupError):
                            probe.check_process()
        for uid, euid in ((0, 0), (1000, 0), (0, 1000), (1000, 1001)):
            with patch.object(probe.os, "getuid", return_value=uid), \
                    patch.object(probe.os, "geteuid", return_value=euid), \
                    patch.object(probe, "proc_text") as read:
                with self.assertRaises(probe.CgroupError):
                    probe.check_process()
                read.assert_not_called()

    def test_actual_non_service_preflight_cannot_prepare(self):
        membership = probe.proc_text("cgroup", 65536).splitlines()
        self.assertNotEqual(membership, ["0::/" + probe.CONTROLLER.relative_to(probe.ROOT).as_posix()])
        with patch.object(probe, "enable_children") as enable:
            with self.assertRaisesRegex(probe.CgroupError, "delegated service preflight$"):
                probe.run_probe()
            enable.assert_not_called()

    def test_service_preflight_with_simulated_mount_and_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            unit = root / "unit"
            unit.mkdir(mode=0o700)
            controller = unit / "controller"
            controller.mkdir(mode=0o700)
            for group in (unit, controller):
                (group / "cgroup.events").write_text("populated 1\nfrozen 0\n")
                (group / "cgroup.type").write_text("domain\n")
                (group / "cgroup.procs").write_text(str(os.getpid()) + "\n" if group == controller else "")
            (unit / "cgroup.controllers").write_text("cpu memory pids\n")
            with ExitStack() as stack:
                for name, value in (("ROOT", root), ("UNIT", unit), ("CONTROLLER", controller)):
                    stack.enter_context(patch.object(probe, name, value))
                stack.enter_context(patch.object(probe, "check_process"))
                stack.enter_context(patch.object(probe, "check_mount"))
                stack.enter_context(patch.object(probe, "proc_text", return_value="simulated"))
                xattr = stack.enter_context(patch.object(probe.os, "getxattr", return_value=b"1"))
                probe.check_service()
                for path, invalid in ((unit / "cgroup.procs", "99\n"),
                                      (controller / "cgroup.procs", "99\n"),
                                      (unit / "cgroup.events", "populated 1\nfrozen 1\n"),
                                      (controller / "cgroup.type", "threaded\n"),
                                      (unit / "cgroup.controllers", "cpu memory\n")):
                    original = path.read_bytes()
                    path.write_text(invalid)
                    try:
                        with self.assertRaises(probe.CgroupError):
                            probe.check_service()
                    finally:
                        path.write_bytes(original)
                xattr.return_value = b"0"
                with self.assertRaises(probe.CgroupError):
                    probe.check_service()
                xattr.return_value = b"1"
                other = unit / "unexpected"
                other.mkdir()
                with self.assertRaises(probe.CgroupError):
                    probe.check_service()
                other.rmdir()
                unit.chmod(0o770)
                with self.assertRaises(probe.CgroupError):
                    probe.check_service()

    def test_controller_enablement_requires_availability_and_readback(self):
        for available, readback in (("cpu memory pids io", "cpu memory pids"),
                                    ("cpu memory", "cpu memory pids"),
                                    ("cpu memory pids", "cpu pids")):
            with patch.object(probe, "read_control", side_effect=[available, readback]), \
                    patch.object(probe, "write_control") as write:
                if available == "cpu memory pids io":
                    probe.enable_children(probe.UNIT)
                else:
                    with self.assertRaises(probe.CgroupError):
                        probe.enable_children(probe.UNIT)
                if available == "cpu memory":
                    write.assert_not_called()
                else:
                    write.assert_called_once_with(probe.UNIT, "cgroup.subtree_control", "+cpu +memory +pids")

    def test_preparation_order_and_fail_closed_cleanup(self):
        for scenario in ("good", "preflight", "service_enable", "parent_enable",
                         "leaf_failure", "readback_failure", "retained_leaf", "replaced_identity", "final_preflight"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                unit = Path(tmp).resolve()
                parent = unit / "governance-delegated-ci000001"
                leaf = parent / "leaf-test"
                calls = []

                def service():
                    calls.append("preflight")
                    self.assertFalse(parent.exists())
                    if scenario == "preflight" or (scenario == "final_preflight" and calls.count("preflight") == 2):
                        raise OSError("private data")

                def enable(path):
                    label = "service_enable" if path == unit else "parent_enable"
                    self.assertIn(path, (unit, parent))
                    calls.append(label)
                    if scenario == label:
                        raise OSError("private data")

                def empty(path):
                    self.assertEqual(path, parent)
                    if any(path.iterdir()):
                        raise probe.CgroupError("private data")

                @contextmanager
                def prepare(path, limits):
                    self.assertEqual((path, limits), (parent, probe.TEST_LIMITS))
                    calls.append("leaf")
                    if scenario == "leaf_failure":
                        raise OSError("private data")
                    leaf.mkdir(mode=0o700)
                    try:
                        yield leaf
                    finally:
                        if scenario != "retained_leaf":
                            leaf.rmdir()
                        if scenario == "replaced_identity":
                            parent.chmod(0o755)

                def verify(path, values):
                    self.assertEqual(path, leaf)
                    self.assertEqual(values, probe.controls(probe.TEST_LIMITS))
                    calls.append("readback")
                    if scenario == "readback_failure":
                        raise OSError("private data")

                with ExitStack() as stack:
                    for name, value in (("UNIT", unit), ("PARENT", parent)):
                        stack.enter_context(patch.object(probe, name, value))
                    for name, fn in (("check_service", service), ("enable_children", enable),
                                     ("require_empty", empty), ("prepared_leaf", prepare), ("verify_leaf", verify)):
                        stack.enter_context(patch.object(probe, name, side_effect=fn))
                    output = stack.enter_context(redirect_stdout(io.StringIO()))
                    if scenario == "good":
                        probe.run_probe()
                        self.assertEqual(calls, ["preflight", "service_enable", "parent_enable", "leaf", "readback", "preflight"])
                        self.assertIn("eight exact limit readbacks and cleanup verified", output.getvalue())
                    else:
                        with self.assertRaises(probe.CgroupError) as error:
                            probe.run_probe()
                        self.assertNotIn("private data", str(error.exception))
                        self.assertNotIn(str(unit), str(error.exception))
                        self.assertEqual(output.getvalue(), "")
                    self.assertEqual(parent.exists(), scenario in ("retained_leaf", "replaced_identity"))
                    if scenario == "preflight":
                        self.assertEqual(calls, ["preflight"])
                    if scenario == "service_enable":
                        self.assertEqual(calls, ["preflight", "service_enable"])


if __name__ == "__main__":
    unittest.main()
