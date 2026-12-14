"""Scoped observations of owned synthetic direct children; no role changes."""

import copy
import errno
import os
import signal
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_process_evidence as evidence
from security_cgroup_identity import IdentityError, status_fields
from test_security_cgroup_process_evidence import fixed_child, await_exit_without_reap


def deadline():
    return time.monotonic_ns() + 10_000_000_000


class ChildContextTest(unittest.TestCase):
    def test_one_private_pidfd_reused_and_closed(self):
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            opened = []
            real_open = os.pidfd_open

            def capture(*args):
                fd = real_open(*args)
                opened.append(fd)
                return fd

            with patch.object(evidence.os, "pidfd_open", side_effect=capture), \
                    patch.object(evidence.os, "waitid", wraps=os.waitid) as wait:
                with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                    self.assertIsNone(lease.assert_live())
                    for _ in range(2):
                        fields = status_fields(lease.snapshot())
                        self.assertEqual(fields[b"Pid"], [str(child.pid).encode()])
                    self.assertEqual(len(opened), 1)
                    self.assertFalse(os.get_inheritable(opened[0]))
                    self.assertEqual(len(os.listdir("/proc/self/fd")), before + 1)
                    self.assertEqual(wait.call_count, 6)
                    self.assertTrue(all(call.args == (os.P_PIDFD, opened[0],
                                                       os.WEXITED | os.WNOHANG | os.WNOWAIT)
                                        for call in wait.call_args_list))
            with self.assertRaises(OSError) as exc:
                os.fstat(opened[0])
            self.assertEqual(exc.exception.errno, errno.EBADF)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)
            self.assertIsNone(os.waitid(os.P_PID, child.pid,
                                         os.WEXITED | os.WNOHANG | os.WNOWAIT))

    def test_aliases_unusable_after_normal_exit(self):
        with fixed_child() as child:
            with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                alias = copy.copy(lease)
                saved = lease.snapshot
                self.assertTrue(alias.snapshot())
            with patch.object(evidence, "_live_child") as live, \
                    patch.object(evidence, "_read_bound_status") as read:
                for operation in (lease.assert_live, alias.assert_live, saved, alias.snapshot):
                    with self.assertRaises(IdentityError):
                        operation()
                live.assert_not_called()
                read.assert_not_called()

    def test_invalid_or_expired_deadline_rejected_before_pidfd_open(self):
        with fixed_child() as child:
            with patch.object(evidence.time, "monotonic_ns", return_value=100), \
                    patch.object(evidence.os, "pidfd_open") as opening:
                for value in (None, True, 0, -1, 100, 99, 101.0, "101"):
                    with self.subTest(value=value), self.assertRaises(IdentityError):
                        with evidence.owned_child_evidence(child.pid, deadline_ns=value):
                            self.fail("Invalid context yielded")
                opening.assert_not_called()

    def test_deadline_expires_before_observation_and_poison_is_sticky(self):
        with fixed_child() as child:
            with patch.object(evidence.time, "monotonic_ns", return_value=100) as clock:
                with evidence.owned_child_evidence(child.pid, deadline_ns=101) as lease:
                    clock.return_value = 101
                    with patch.object(evidence, "_read_bound_status") as read:
                        with self.assertRaises(IdentityError):
                            lease.snapshot()
                        clock.return_value = 100
                        with self.assertRaises(IdentityError):
                            lease.snapshot()
                        read.assert_not_called()

    def test_deadline_expiry_during_read_rejects_result(self):
        with fixed_child() as child:
            original = evidence._read_bound_status
            with patch.object(evidence.time, "monotonic_ns", return_value=100) as clock:
                with evidence.owned_child_evidence(child.pid, deadline_ns=101) as lease:
                    def late(*args):
                        raw = original(*args)
                        clock.return_value = 101
                        return raw
                    with patch.object(evidence, "_read_bound_status", side_effect=late) as read:
                        with self.assertRaises(IdentityError):
                            lease.snapshot()
                        clock.return_value = 100
                        with self.assertRaises(IdentityError):
                            lease.snapshot()
                        read.assert_called_once()

    def test_deadline_expiry_at_acquisition_closes_pidfd(self):
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            real_open = os.pidfd_open
            with patch.object(evidence.time, "monotonic_ns", return_value=100) as clock:
                def late_open(*args):
                    fd = real_open(*args)
                    clock.return_value = 101
                    return fd
                with patch.object(evidence.os, "pidfd_open", side_effect=late_open), \
                        patch.object(evidence, "_live_child") as live:
                    with self.assertRaises(IdentityError):
                        with evidence.owned_child_evidence(child.pid, deadline_ns=101):
                            self.fail("Expired context yielded")
                    live.assert_not_called()
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_actual_child_exit_invalidates_context_without_reaping(self):
        with fixed_child() as child:
            with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                self.assertTrue(lease.snapshot())
                child.stdin.close()
                before = await_exit_without_reap(child)
                self.assertIsNotNone(before)
                with self.assertRaises(IdentityError):
                    lease.assert_live()
                with patch.object(evidence, "_read_bound_status") as read:
                    with self.assertRaises(IdentityError):
                        lease.snapshot()
                    read.assert_not_called()
                self.assertEqual(os.waitid(os.P_PID, child.pid,
                                           os.WEXITED | os.WNOHANG | os.WNOWAIT), before)
            self.assertEqual(child.wait(timeout=5), 0)

    def test_snapshot_io_failure_redacted_poisoned_and_scoped_fds_closed(self):
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                with patch.object(evidence, "_read_status", side_effect=OSError("secret-marker")):
                    with self.assertRaises(IdentityError) as failure:
                        lease.snapshot()
                self.assertNotIn("secret-marker", str(failure.exception))
                self.assertIsNone(failure.exception.__cause__)
                self.assertEqual(len(os.listdir("/proc/self/fd")), before + 1)
                with patch.object(evidence, "_live_child") as live:
                    with self.assertRaises(IdentityError):
                        lease.assert_live()
                    live.assert_not_called()
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_owner_and_wait_policy_rechecked_each_observation(self):
        with fixed_child() as child:
            for module, name, changed in ((evidence.os, "getpid", os.getpid() + 1),
                                           (evidence.threading, "active_count", 2),
                                           (evidence.signal, "getsignal", signal.SIG_IGN)):
                with self.subTest(name=name):
                    with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                        with patch.object(evidence, "_live_child") as live:
                            with patch.object(module, name, return_value=changed):
                                with self.assertRaises(IdentityError):
                                    lease.assert_live()
                            with self.assertRaises(IdentityError):
                                lease.assert_live()
                            live.assert_not_called()

    def test_nonchild_and_missing_interface_fail_without_leak(self):
        before = len(os.listdir("/proc/self/fd"))
        with self.assertRaises(IdentityError):
            with evidence.owned_child_evidence(os.getppid(), deadline_ns=deadline()):
                self.fail("Nonchild context yielded")
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            with patch.object(evidence.os, "pidfd_open", side_effect=OSError("secret-marker")):
                with self.assertRaises(IdentityError) as failure:
                    with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()):
                        self.fail("Unavailable context yielded")
            self.assertNotIn("secret-marker", str(failure.exception))
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_context_body_exception_preserved_and_alias_invalidated(self):
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            error = OSError("caller body")
            with self.assertRaises(OSError) as failure:
                with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                    saved = lease.snapshot
                    raise error
            self.assertIs(failure.exception, error)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)
            with self.assertRaises(IdentityError):
                saved()

    def test_actual_child_exit_during_snapshot_poisoned_without_reap(self):
        with fixed_child() as child:
            original = evidence._read_status
            with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                def exit_after_read(*args):
                    raw = original(*args)
                    child.stdin.close()
                    self.assertIsNotNone(await_exit_without_reap(child))
                    return raw
                with patch.object(evidence, "_read_status", side_effect=exit_after_read) as read:
                    with self.assertRaises(IdentityError):
                        lease.snapshot()
                    with self.assertRaises(IdentityError):
                        lease.snapshot()
                    read.assert_called_once()
                self.assertIsNotNone(os.waitid(os.P_PID, child.pid,
                                               os.WEXITED | os.WNOHANG | os.WNOWAIT))
            self.assertEqual(child.wait(timeout=5), 0)

    def test_reentrant_observation_poisoned_even_if_inner_error_caught(self):
        with fixed_child() as child:
            original = evidence._read_bound_status
            with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                def nested(*args):
                    with self.assertRaises(IdentityError):
                        lease.assert_live()
                    return original(*args)
                with patch.object(evidence, "_read_bound_status", side_effect=nested) as read:
                    with self.assertRaises(IdentityError):
                        lease.snapshot()
                    with self.assertRaises(IdentityError):
                        lease.snapshot()
                    read.assert_called_once()

    def test_cleanup_error_is_redacted_and_no_retry_or_reuse(self):
        with fixed_child() as child:
            before = len(os.listdir("/proc/self/fd"))
            actual_close = os.close

            def close_then_fail(fd):
                actual_close(fd)
                raise OSError("secret-marker")

            with patch.object(evidence.os, "close", side_effect=close_then_fail) as closing:
                with self.assertRaises(IdentityError) as failure:
                    with evidence.owned_child_evidence(child.pid, deadline_ns=deadline()) as lease:
                        saved = lease.assert_live
                closing.assert_called_once()
            self.assertNotIn("secret-marker", str(failure.exception))
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)
            with self.assertRaises(IdentityError):
                saved()


if __name__ == "__main__":
    unittest.main()
