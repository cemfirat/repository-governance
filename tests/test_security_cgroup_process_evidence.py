"""Real same-UID direct-child reads and bounded negative synthetic tests."""

import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from contextlib import contextmanager
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_process_evidence as evidence
from security_cgroup_identity import IdentityError, MAX_PID, MAX_STATUS, status_fields


@contextmanager
def fixed_child():
    child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                              "import os; os.write(1, b'R'); os.read(0, 1)"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, close_fds=True)
    try:
        ready, _, _ = select.select([child.stdout], [], [], 5)
        if not ready or os.read(child.stdout.fileno(), 1) != b"R":
            raise AssertionError("Fixed child readiness failed")
        yield child
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
        finally:
            child.stdout.close()


def await_exit_without_reap(child):
    fd = os.pidfd_open(child.pid)
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        if not poller.poll(5000):
            raise AssertionError("Fixed child exit not observed")
    finally:
        os.close(fd)
    return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)


class ProcessEvidenceTest(unittest.TestCase):
    def test_real_live_child_snapshot_and_wait_ownership(self):
        with fixed_child() as child:
            for _ in range(2):
                raw = evidence.read_owned_child_status(child.pid)
                fields = status_fields(raw)
                self.assertEqual(fields[b"Pid"], [str(child.pid).encode()])
                self.assertEqual(fields[b"Tgid"], fields[b"Pid"])
                self.assertEqual(fields[b"Uid"], [str(os.getuid()).encode()] * 4)
                self.assertEqual(fields[b"Gid"], [str(os.getgid()).encode()] * 4)
                self.assertIsNone(os.waitid(os.P_PID, child.pid,
                                             os.WEXITED | os.WNOHANG | os.WNOWAIT))

    def test_invalid_self_and_nonchild_never_read_status(self):
        with patch.object(evidence, "_read_status") as read:
            for pid in (None, True, 0, -1, MAX_PID + 1, 1.0, "1", os.getpid(), os.getppid()):
                with self.subTest(pid=pid), self.assertRaises(IdentityError):
                    evidence.read_owned_child_status(pid)
            read.assert_not_called()

    def test_exited_unreaped_child_rejected_without_consuming_status(self):
        with fixed_child() as child:
            child.stdin.close()
            before = await_exit_without_reap(child)
            self.assertIsNotNone(before)
            with self.assertRaises(IdentityError):
                evidence.read_owned_child_status(child.pid)
            after = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            self.assertEqual(after, before)
            self.assertEqual(child.wait(timeout=5), 0)
            with self.assertRaises(IdentityError):
                evidence.read_owned_child_status(child.pid)

    def test_exit_during_read_is_rejected_without_reaping(self):
        original = evidence._read_status
        with fixed_child() as child:
            def read_then_exit(*args):
                raw = original(*args)
                child.stdin.close()
                self.assertIsNotNone(await_exit_without_reap(child))
                return raw
            with patch.object(evidence, "_read_status", side_effect=read_then_exit):
                with self.assertRaises(IdentityError):
                    evidence.read_owned_child_status(child.pid)
            self.assertIsNotNone(os.waitid(os.P_PID, child.pid,
                                           os.WEXITED | os.WNOHANG | os.WNOWAIT))

    def test_complete_read_boundary_and_short_chunks(self):
        with tempfile.TemporaryFile() as handle:
            handle.write(b"x" * MAX_STATUS)
            handle.seek(0)
            self.assertEqual(evidence._read_to_eof(handle.fileno()), b"x" * MAX_STATUS)
            handle.seek(0, os.SEEK_END)
            handle.write(b"x")
            handle.seek(0)
            with self.assertRaises(IdentityError):
                evidence._read_to_eof(handle.fileno())
        with patch.object(evidence.os, "read", side_effect=[b"a", b"b", b""]) as read:
            self.assertEqual(evidence._read_to_eof(123), b"ab")
            self.assertEqual(read.call_count, 3)

    def test_parent_and_leader_evidence_must_match_exactly(self):
        with fixed_child() as child:
            raw = evidence.read_owned_child_status(child.pid)
            parent = next(line for line in raw.split(b"\n") if line.startswith(b"PPid:"))
            pid = next(line for line in raw.split(b"\n") if line.startswith(b"Pid:"))
            for index, invalid in enumerate((raw.replace(parent + b"\n", b""), raw + parent + b"\n",
                                             raw.replace(parent, b"PPid:\t0"),
                                             raw.replace(parent, b"PPid:\t0" + str(os.getpid()).encode()),
                                             raw.replace(pid, b"Pid:\t0"))):
                with self.subTest(case=index), self.assertRaises(IdentityError):
                    evidence._check_parent(invalid, child.pid, os.getpid())

    def test_namespace_mismatch_before_read_and_after_read(self):
        with fixed_child() as child:
            mismatch = IdentityError("Synthetic child namespace differs")
            with patch.object(evidence, "_same_namespace_pair", side_effect=mismatch), \
                    patch.object(evidence, "_read_status") as read:
                with self.assertRaises(IdentityError):
                    evidence.read_owned_child_status(child.pid)
                read.assert_not_called()
            with patch.object(evidence, "_same_namespace_pair", side_effect=[None, mismatch]) as check:
                with self.assertRaises(IdentityError):
                    evidence.read_owned_child_status(child.pid)
                self.assertEqual(check.call_count, 2)

    def test_namespace_device_and_inode_checks(self):
        same = SimpleNamespace(st_dev=1, st_ino=2)
        for changed in (SimpleNamespace(st_dev=3, st_ino=2),
                        SimpleNamespace(st_dev=1, st_ino=3)):
            for rows in ([same, changed], [same, same, same, changed]):
                with patch.object(evidence.os, "stat", side_effect=rows), self.assertRaises(IdentityError):
                    evidence._same_namespace_pair(10, 11)
        with patch.object(evidence.os, "stat", side_effect=[same] * 4) as info:
            evidence._same_namespace_pair(10, 11)
            self.assertEqual([(c.args[0], c.kwargs["dir_fd"]) for c in info.call_args_list],
                             [("ns/pid", 10), ("ns/pid", 11), ("ns/user", 10), ("ns/user", 11)])

    def test_procfs_pid_view_mismatch_before_status_read(self):
        with fixed_child() as child:
            with patch.object(evidence.os, "readlink", return_value="0"), \
                    patch.object(evidence, "_read_status") as read:
                with self.assertRaises(IdentityError):
                    evidence.read_owned_child_status(child.pid)
                read.assert_not_called()

    def test_status_open_rejects_symlink_and_wrong_device(self):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path)
            (directory / "regular").write_bytes(b"fixed")
            (directory / "status").symlink_to("regular")
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(OSError):
                    evidence._read_status(fd, os.fstat(fd).st_dev)
                (directory / "status").unlink()
                (directory / "status").write_bytes(b"fixed")
                self.assertEqual(evidence._read_status(fd, os.fstat(fd).st_dev), b"fixed")
                with self.assertRaises(IdentityError):
                    evidence._read_status(fd, os.fstat(fd).st_dev + 1)
            finally:
                os.close(fd)

    def test_missing_interfaces_errors_redacted_and_descriptors_closed(self):
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            with patch.object(evidence, "_read_status", side_effect=OSError("secret-marker")):
                with self.assertRaises(IdentityError) as failure:
                    evidence.read_owned_child_status(child.pid)
                self.assertNotIn("secret-marker", str(failure.exception))
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)
            with patch.object(evidence.os, "pidfd_open", side_effect=OSError("unavailable")):
                with self.assertRaises(IdentityError):
                    evidence.read_owned_child_status(child.pid)
            self.assertTrue(evidence.read_owned_child_status(child.pid))

    def test_reject_nonexclusive_wait_policy_before_open(self):
        with fixed_child() as child:
            for target, value in (("threading.active_count", 2),
                                  ("signal.getsignal", signal.SIG_IGN)):
                with patch.object(evidence.os, "pidfd_open") as opening, \
                        patch.object(evidence.threading if target.startswith("threading") else evidence.signal,
                                     target.split(".")[1], return_value=value):
                    with self.assertRaises(IdentityError):
                        evidence.read_owned_child_status(child.pid)
                    opening.assert_not_called()


if __name__ == "__main__":
    unittest.main()
