import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_bounded_process as boundary
from security_bounded_process import ExecutionError, Limits, run_bounded


@unittest.skipUnless(sys.platform == "linux", "Linux execution boundary")
class BoundedProcessTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.executable = Path(sys.executable).resolve()
        self.limits = Limits(10, 3, 768 * 1024**2, 64 * 1024)

    def run_code(self, code, limits=None, args=()):
        run_bounded(self.executable, ["-I", "-c", code, *args], self.work, limits or self.limits)

    def test_isolated_environment_descriptors_and_hard_limits(self):
        marker = self.work / "marker"
        inherited = self.work / "inherited"
        with inherited.open("w") as handle:
            os.set_inheritable(handle.fileno(), True)
            with patch.dict(os.environ, {"GOVERNANCE_PRIVATE_VALUE": "PRIVATE_TEST_VALUE"}):
                self.run_code('''import os, resource, sys
from pathlib import Path
work = Path.cwd()
assert dict(os.environ) == {"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
assert os.read(0, 1) == b""
for path in Path("/proc/self/fd").iterdir():
    try:
        assert os.readlink(path) != sys.argv[1]
    except FileNotFoundError:
        pass
for kind, cap in ((resource.RLIMIT_CPU, 3), (resource.RLIMIT_AS, 768*1024**2), (resource.RLIMIT_FSIZE, 64*1024)):
    soft, hard = resource.getrlimit(kind)
    assert 0 < soft == hard <= cap
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
print("PRIVATE_TEST_VALUE")
print("PRIVATE_TEST_VALUE", file=sys.stderr)
Path("marker").write_text("ok")
''', args=(str(inherited),))
        self.assertEqual(marker.read_text(), "ok")
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)

    def test_inherited_stricter_limit_not_raised(self):
        original = resource.getrlimit(resource.RLIMIT_FSIZE)
        cap = min([32768] + [v for v in original if v != resource.RLIM_INFINITY])
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (cap, original[1]))
            self.run_code('import resource, sys; assert resource.getrlimit(resource.RLIMIT_FSIZE) == (int(sys.argv[1]),)*2',
                          args=(str(cap),))
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, original)

    def test_invalid_inputs_and_private_directory(self):
        for limits in (Limits(True, 3, 100, 100), Limits(0, 3, 100, 100),
                       Limits(1, -1, 100, 100), Limits(1, 1, 2**63, 100)):
            with self.subTest(limits=limits), self.assertRaisesRegex(ExecutionError, "Invalid bounded execution limits"):
                self.run_code("pass", limits)
        for args in ("not a list", [None], ["bad\0arg"]):
            with self.subTest(args=args), self.assertRaisesRegex(ExecutionError, "Invalid bounded execution arguments"):
                run_bounded(self.executable, args, self.work, self.limits)
        self.work.chmod(0o755)
        try:
            with self.assertRaises(ExecutionError):
                self.run_code("raise AssertionError('must not execute')")
        finally:
            self.work.chmod(0o700)
        symlink = self.work / "linked"
        symlink.symlink_to(self.executable)
        with self.assertRaises(ExecutionError):
            run_bounded(symlink, [], self.work, self.limits)
        with self.assertRaises(ExecutionError):
            run_bounded(Path("relative"), [], self.work, self.limits)

    def test_nonzero_and_worker_exec_failure_are_redacted(self):
        with self.assertRaisesRegex(ExecutionError, "^Bounded process failed$"):
            self.run_code('raise RuntimeError("PRIVATE_TEST_VALUE")')
        with tempfile.TemporaryDirectory() as external:
            invalid = Path(external).resolve() / "invalid"
            invalid.write_bytes(b"not an executable format")
            invalid.chmod(0o700)
            with self.assertRaisesRegex(ExecutionError, "^Bounded process failed$"):
                run_bounded(invalid, [], self.work, self.limits)

    def test_real_file_size_limit(self):
        with self.assertRaisesRegex(ExecutionError, "^Bounded process failed$"):
            self.run_code('''import os
with open("report", "wb", buffering=0) as f:
    while True:
        os.write(f.fileno(), b"a" * 8192)
''')
        self.assertEqual((self.work / "report").stat().st_size, self.limits.file_bytes)

    def test_real_address_space_limit(self):
        with self.assertRaisesRegex(ExecutionError, "^Bounded process failed$"):
            self.run_code('from pathlib import Path; import mmap; Path("started").touch(); data = mmap.mmap(-1, 1024**3); Path("unexpected").touch()')
        self.assertTrue((self.work / "started").is_file())
        self.assertFalse((self.work / "unexpected").exists())

    def test_real_cpu_limit(self):
        with self.assertRaisesRegex(ExecutionError, "^Bounded process failed$"):
            self.run_code('from pathlib import Path; Path("started").touch()\nwhile True: pass',
                          Limits(10, 1, self.limits.address_space_bytes, self.limits.file_bytes))
        self.assertTrue((self.work / "started").is_file())

    def test_wall_timeout_reaps_direct_child(self):
        with self.assertRaisesRegex(ExecutionError, "^Bounded process timed out$"):
            self.run_code('import os, time; from pathlib import Path; Path("pid").write_text(str(os.getpid())); time.sleep(30)',
                          Limits(2, 3, self.limits.address_space_bytes, self.limits.file_bytes))
        pid = int((self.work / "pid").read_text())
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)

    def test_same_group_child_signalled_even_on_success(self):
        self.run_code('''import os, time
from pathlib import Path
pid = os.fork()
if pid == 0:
    time.sleep(30)
    os._exit(0)
Path("child").write_text(str(pid))
''')
        pid = int((self.work / "child").read_text())
        # A terminated orphan can remain a zombie until the host reaps it.
        for _ in range(100):
            try:
                state = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0]
            except FileNotFoundError:
                break
            if state == "Z":
                break
            time.sleep(0.02)
        else:
            self.fail("same-group child still alive")


    def record_process(self, process):
        # Fail-safe test cleanup: never signal an already reaped PID.
        def cleanup():
            try:
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                return
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        self.addCleanup(cleanup)
        return process

    def assert_reaped(self, process):
        self.assertIsNotNone(process.returncode)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def test_cancellation_before_launch_does_not_start_child(self):
        real_check_paths = boundary.check_paths
        previous = signal.getsignal(signal.SIGINT)

        def check_paths(*args):
            real_check_paths(*args)
            os.kill(os.getpid(), signal.SIGINT)

        with patch.object(boundary, "check_paths", side_effect=check_paths), \
                patch.object(boundary.subprocess, "Popen", side_effect=AssertionError("must not launch")) as launch:
            with self.assertRaisesRegex(ExecutionError, "^Bounded process cancelled$"):
                self.run_code("pass")
        launch.assert_not_called()
        self.assertEqual(signal.getsignal(signal.SIGINT), previous)

    def test_cancellation_inside_real_launch_handoff(self):
        real_popen = subprocess.Popen
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig):
                launched = []
                previous = signal.getsignal(sig)

                def launch(*args, **kwargs):
                    process = self.record_process(real_popen(*args, **kwargs))
                    launched.append(process)
                    # The child exists, but run_bounded does not yet have its
                    # Popen return value. Deliver a real parent signal.
                    os.kill(os.getpid(), sig)
                    return process

                with patch.object(boundary.subprocess, "Popen", side_effect=launch):
                    with self.assertRaisesRegex(ExecutionError, "^Bounded process cancelled$"):
                        self.run_code("import time; time.sleep(30)")
                self.assertEqual(len(launched), 1)
                self.assert_reaped(launched[0])
                self.assertEqual(signal.getsignal(sig), previous)

    def test_keyboardinterrupt_immediately_after_launch_assignment(self):
        launched = []
        previous_trace = sys.gettrace()

        def trace(frame, event, _arg):
            if frame.f_code is run_bounded.__code__:
                process = frame.f_locals.get("process")
                if event == "line" and process is not None and not launched:
                    launched.append(self.record_process(process))
                    # Reproduce the review's first-line-after-assignment fault.
                    raise KeyboardInterrupt
            return trace

        try:
            sys.settrace(trace)
            with self.assertRaises(KeyboardInterrupt):
                self.run_code("import time; time.sleep(30)")
        finally:
            sys.settrace(previous_trace)
        self.assertEqual(len(launched), 1)
        self.assert_reaped(launched[0])

    def test_cancellation_during_real_poll(self):
        real_popen, real_waitid = subprocess.Popen, os.waitid
        launched, injected = [], []

        def launch(*args, **kwargs):
            process = self.record_process(real_popen(*args, **kwargs))
            launched.append(process)
            return process

        def poll(*args):
            result = real_waitid(*args)
            if not injected:
                injected.append(True)
                self.assertIsNone(result)
                os.kill(os.getpid(), signal.SIGINT)
            return result

        previous = signal.getsignal(signal.SIGINT)
        with patch.object(boundary.subprocess, "Popen", side_effect=launch), \
                patch.object(boundary.os, "waitid", side_effect=poll):
            with self.assertRaisesRegex(ExecutionError, "^Bounded process cancelled$"):
                self.run_code("import time; time.sleep(30)")
        self.assertEqual(injected, [True])
        self.assert_reaped(launched[0])
        self.assertEqual(signal.getsignal(signal.SIGINT), previous)

    def test_cancellation_during_group_cleanup_repeated_signals(self):
        real_popen, real_killpg = subprocess.Popen, os.killpg
        launched, injected = [], []

        def launch(*args, **kwargs):
            process = self.record_process(real_popen(*args, **kwargs))
            launched.append(process)
            return process

        def kill_group(pid, sig):
            injected.append(pid)
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGTERM)
            return real_killpg(pid, sig)

        previous = tuple(signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM))
        with patch.object(boundary.subprocess, "Popen", side_effect=launch), \
                patch.object(boundary.os, "killpg", side_effect=kill_group):
            with self.assertRaisesRegex(ExecutionError, "^Bounded process cancelled$"):
                self.run_code("pass")
        self.assertEqual(injected, [launched[0].pid])
        self.assert_reaped(launched[0])
        self.assertEqual(tuple(signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)), previous)

    def test_late_zero_exit_rejected_after_delayed_real_status(self):
        real_popen, real_waitid = subprocess.Popen, os.waitid
        launched, observed = [], []

        def launch(*args, **kwargs):
            process = self.record_process(real_popen(*args, **kwargs))
            launched.append(process)
            return process

        def delayed_status(idtype, pid, options):
            if not observed:
                # Simulate delayed observation without mocking the clock or
                # inventing a status: wait for the real child's late zero exit.
                status = real_waitid(idtype, pid, os.WEXITED | os.WNOWAIT)
                observed.append(status)
                return status
            return real_waitid(idtype, pid, options)

        with patch.object(boundary.subprocess, "Popen", side_effect=launch), \
                patch.object(boundary.os, "waitid", side_effect=delayed_status):
            with self.assertRaisesRegex(ExecutionError, "^Bounded process timed out$"):
                self.run_code('import time; from pathlib import Path; time.sleep(1.2); Path("late").touch()',
                              Limits(1, 3, self.limits.address_space_bytes, self.limits.file_bytes))
        self.assertTrue((self.work / "late").is_file())
        self.assertEqual(len(observed), 1)
        self.assertEqual((observed[0].si_code, observed[0].si_status), (os.CLD_EXITED, 0))
        self.assert_reaped(launched[0])

    def test_ownership_loss_during_poll_never_signals_reaped_pid(self):
        real_popen, real_waitid = subprocess.Popen, os.waitid
        launched, reaped = [], []

        def launch(*args, **kwargs):
            process = self.record_process(real_popen(*args, **kwargs))
            launched.append(process)
            return process

        def competing_reap(idtype, pid, options):
            if not reaped:
                status = real_waitid(idtype, pid, os.WEXITED)
                reaped.append(status)
                launched[0].returncode = status.si_status
            return real_waitid(idtype, pid, options)

        with patch.object(boundary.subprocess, "Popen", side_effect=launch), \
                patch.object(boundary.os, "waitid", side_effect=competing_reap), \
                patch.object(boundary.os, "killpg", side_effect=AssertionError("unsafe group signal")) as group:
            with self.assertRaisesRegex(ExecutionError, "^Bounded process ownership lost$"):
                self.run_code("pass")
        group.assert_not_called()
        self.assertEqual(len(reaped), 1)
        self.assert_reaped(launched[0])

    def test_ownership_loss_before_first_poll_never_signals_reaped_pid(self):
        real_popen = subprocess.Popen
        real_kill = os.kill
        launched = []

        def launch(*args, **kwargs):
            process = self.record_process(real_popen(*args, **kwargs))
            launched.append(process)
            self.assertEqual(process.wait(timeout=5), 0)
            real_kill(os.getpid(), signal.SIGTERM)
            return process

        with patch.object(boundary.subprocess, "Popen", side_effect=launch), \
                patch.object(boundary.os, "killpg", side_effect=AssertionError("unsafe group signal")) as group:
            with self.assertRaisesRegex(ExecutionError, "^Bounded process ownership lost$"):
                self.run_code("pass")
        group.assert_not_called()
        self.assert_reaped(launched[0])

    def test_invalid_signal_and_thread_lifecycle_rejected_before_launch(self):
        errors = []

        def other_thread():
            try:
                self.run_code("pass")
            except ExecutionError as exc:
                errors.append(str(exc))

        with patch.object(boundary.subprocess, "Popen", side_effect=AssertionError("must not launch")) as launch:
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, ["Bounded execution requires the main thread"])
            previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
            try:
                with self.assertRaisesRegex(ExecutionError, "requires waitable children"):
                    self.run_code("pass")
            finally:
                signal.signal(signal.SIGCHLD, previous)
            old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
            try:
                with self.assertRaisesRegex(ExecutionError, "requires restorable unblocked cancellation signals"):
                    self.run_code("pass")
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
