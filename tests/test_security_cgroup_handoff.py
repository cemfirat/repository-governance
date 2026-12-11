"""Real fixed children and simulated placement only; no cgroup writes."""

import os
from pathlib import Path
import signal
import select
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_handoff as handoff


@unittest.skipUnless(sys.platform == "linux", "Linux handoff protocol")
class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.expected = handoff.membership(os.getpid())
        self.processes = []
        self.real_popen = subprocess.Popen
        self.real_write = os.write
        self.private = "PRIVATE-DO-NOT-LOG"

    def launch(self, *args, **kwargs):
        child = self.real_popen(*args, **kwargs)
        self.processes.append(child)
        return child

    def assertReaped(self):
        self.assertTrue(self.processes)
        for child in self.processes:
            self.assertIsNotNone(child.returncode)
            self.assertTrue(child.stdin.closed)
            self.assertTrue(child.stdout.closed)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)

    def test_real_fixed_child_release_after_confirmed_membership(self):
        events = []
        def place(pid):
            self.assertEqual(pid, self.processes[-1].pid)
            self.assertEqual(handoff.membership(pid), self.expected)
            self.assertIsNone(handoff.status(self.processes[-1]))
            events.append("placement")
            return True
        def write(fd, data):
            self.assertEqual((events, data), (["placement"], handoff.RELEASE))
            events.append("release")
            return self.real_write(fd, data)
        with patch.object(handoff.subprocess, "Popen", side_effect=self.launch), \
                patch.object(handoff.os, "write", side_effect=write):
            handoff.run_synthetic_handoff(self.expected, place)
        self.assertEqual(events, ["placement", "release"])
        self.assertEqual(self.processes[-1].returncode, 0)
        self.assertReaped()

    def test_refused_exception_and_wrong_membership_never_release(self):
        def fail(_):
            raise handoff.HandoffError(self.private)
        for expected, callback in ((self.expected, lambda _: False),
                                   (self.expected, lambda _: 1),
                                   (self.expected, fail),
                                   ("/governance-not-actual-membership", lambda _: True)):
            with self.subTest(expected=expected), \
                    patch.object(handoff.subprocess, "Popen", side_effect=self.launch), \
                    patch.object(handoff.os, "write", wraps=self.real_write) as write:
                with self.assertRaises(handoff.HandoffError) as failure:
                    handoff.run_synthetic_handoff(expected, callback)
                self.assertNotIn(self.private, str(failure.exception))
                write.assert_not_called()
            self.assertReaped()

    def test_worker_requires_exact_release_eof_and_own_membership(self):
        script = str(Path(handoff.__file__).resolve())
        for expected, token, good in ((self.expected, b"G", True),
                                     (self.expected, b"", False),
                                     (self.expected, b"X", False),
                                     (self.expected, b"GG", False),
                                     ("/governance-not-actual-membership", b"G", False)):
            with self.subTest(token=token, expected=expected):
                result = subprocess.run([sys.executable, "-I", "-B", script, "--worker", expected],
                                        input=token, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0 if good else 125)
                self.assertEqual(result.stdout, b"RD" if good else b"R")
                self.assertEqual(result.stderr, b"")

    def test_real_worker_waits_for_eof_after_release_byte(self):
        script = str(Path(handoff.__file__).resolve())
        child = subprocess.Popen([sys.executable, "-I", "-B", script, "--worker", self.expected],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, bufsize=0)
        try:
            fd = child.stdout.fileno()
            self.assertTrue(select.select([fd], [], [], 5)[0])
            self.assertEqual(os.read(fd, 2), b"R")
            self.assertEqual(os.write(child.stdin.fileno(), b"G"), 1)
            self.assertFalse(select.select([fd], [], [], 0.1)[0])
            child.stdin.close()
            self.assertTrue(select.select([fd], [], [], 5)[0])
            self.assertEqual(os.read(fd, 2), b"D")
            self.assertEqual(child.wait(timeout=5), 0)
        finally:
            if child.returncode is None:
                child.kill()
                child.wait(timeout=5)
            child.stdin.close()
            child.stdout.close()

    def test_malformed_completion_and_nonzero_exit_are_not_success(self):
        for output, code in ((b"X", 0), (b"DD", 0), (b"D", 7)):
            program = ("import os; os.write(1,b'R'); os.read(0,2); os.read(0,1); "
                       f"os.write(1,{output!r}); os._exit({code})")
            def launch(_command, **kwargs):
                return self.launch([sys.executable, "-I", "-B", "-c", program], **kwargs)
            with self.subTest(output=output, code=code), \
                    patch.object(handoff.subprocess, "Popen", side_effect=launch):
                with self.assertRaises(handoff.HandoffError):
                    handoff.run_synthetic_handoff(self.expected, lambda _: True)
            self.assertReaped()

    def test_observed_cancellation_after_release_byte_prevents_normal_completion(self):
        def write(fd, data):
            result = self.real_write(fd, data)
            os.kill(os.getpid(), signal.SIGTERM)
            return result
        with patch.object(handoff.subprocess, "Popen", side_effect=self.launch), \
                patch.object(handoff.os, "write", side_effect=write):
            with self.assertRaisesRegex(handoff.HandoffError, "cancelled"):
                handoff.run_synthetic_handoff(self.expected, lambda _: True)
        self.assertEqual(self.processes[-1].returncode, -signal.SIGKILL)
        self.assertReaped()

    def test_status_observed_after_deadline_is_not_success(self):
        clock, real_status = time.monotonic, handoff.status
        expired = False
        def observe(process):
            nonlocal expired
            result = real_status(process)
            if result is not None:
                expired = True
            return result
        with patch.object(handoff.time, "monotonic", side_effect=lambda: clock() + (10 if expired else 0)), \
                patch.object(handoff, "status", side_effect=observe), \
                patch.object(handoff.subprocess, "Popen", side_effect=self.launch):
            with self.assertRaisesRegex(handoff.HandoffError, "timed out"):
                handoff.run_synthetic_handoff(self.expected, lambda _: True)
        self.assertTrue(expired)
        self.assertReaped()

    def test_late_callback_confirmation_never_releases(self):
        # Move the monotonic deadline past expiry only after the actual ready
        # child reaches the callback; independent of machine startup latency.
        clock = time.monotonic
        expired = False
        def place(_):
            nonlocal expired
            expired = True
            return True
        with patch.object(handoff.time, "monotonic", side_effect=lambda: clock() + (10 if expired else 0)), \
                patch.object(handoff.subprocess, "Popen", side_effect=self.launch), \
                patch.object(handoff.os, "write", wraps=self.real_write) as write:
            with self.assertRaisesRegex(handoff.HandoffError, "timed out"):
                handoff.run_synthetic_handoff(self.expected, place)
            write.assert_not_called()
        self.assertReaped()

    def test_cancellation_during_launch_and_callback_reaps_and_restores(self):
        handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        for sig in handlers:
            for stage in ("launch", "callback"):
                def launch(*args, **kwargs):
                    child = self.launch(*args, **kwargs)
                    if stage == "launch":
                        os.kill(os.getpid(), sig)
                    return child
                def place(_):
                    self.assertEqual(stage, "callback")
                    os.kill(os.getpid(), sig)
                    return True
                with self.subTest(sig=sig, stage=stage), \
                        patch.object(handoff.subprocess, "Popen", side_effect=launch), \
                        patch.object(handoff.os, "write", wraps=self.real_write) as write:
                    with self.assertRaisesRegex(handoff.HandoffError, "cancelled"):
                        handoff.run_synthetic_handoff(self.expected, place)
                    write.assert_not_called()
                self.assertReaped()
                self.assertEqual({sig: signal.getsignal(sig) for sig in handlers}, handlers)

    def test_early_exit_and_invalid_ready_never_call_placement(self):
        for program in ("pass", "import os; os.write(1,b'X')", "import os; os.write(1,b'RR')"):
            def launch(_command, **kwargs):
                return self.launch([sys.executable, "-I", "-B", "-c", program], **kwargs)
            with self.subTest(program=program), patch.object(handoff.subprocess, "Popen", side_effect=launch), \
                    patch.object(handoff.os, "write", wraps=self.real_write) as write:
                place = Mock(return_value=True)
                with self.assertRaises(handoff.HandoffError):
                    handoff.run_synthetic_handoff(self.expected, place)
                place.assert_not_called()
                write.assert_not_called()
            self.assertReaped()

    def test_invalid_contract_refuses_before_launch(self):
        with patch.object(handoff.subprocess, "Popen") as launch:
            for expected in ("", "relative", "/../bad", "/a//b", "/a/", "/a\n", "/a b", "/" + "x"*4096):
                with self.subTest(expected=expected), self.assertRaises(handoff.HandoffError):
                    handoff.run_synthetic_handoff(expected, lambda _: True)
            with self.assertRaises(handoff.HandoffError):
                handoff.run_synthetic_handoff(self.expected, None)
            old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
            try:
                with self.assertRaisesRegex(handoff.HandoffError, "waitable children"):
                    handoff.run_synthetic_handoff(self.expected, lambda _: True)
            finally:
                signal.signal(signal.SIGCHLD, old)
            previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
            try:
                with self.assertRaisesRegex(handoff.HandoffError, "unblocked signals"):
                    handoff.run_synthetic_handoff(self.expected, lambda _: True)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            with patch.object(handoff.threading, "current_thread", return_value=object()):
                with self.assertRaisesRegex(handoff.HandoffError, "exclusive main thread"):
                    handoff.run_synthetic_handoff(self.expected, lambda _: True)
            launch.assert_not_called()

    def test_ownership_loss_never_signals_a_recycled_pid(self):
        child = type("LostChild", (), {"pid": 999999})()
        with patch.object(handoff.os, "waitid", side_effect=ChildProcessError), \
                patch.object(handoff.os, "kill") as kill:
            with self.assertRaisesRegex(handoff.HandoffError, "ownership lost"):
                handoff.reap(child)
            kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
