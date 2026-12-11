"""Dormant Linux execution boundary for trusted governance executables.

Not a sandbox for target code. The caller must supply a trusted, immutable
executable/launcher, private exclusively owned work directory, controlled
arguments, and exclusive control of the waitable child and signal lifecycle.
The caller must use the main thread, with no SIGCHLD auto-reap/SA_NOCLDWAIT,
competing reaper or concurrent signal-policy change. Never run target code.
Executable/interpreter/import chain and privileges must be trusted and must
not permit raising the hard limits.
Limits are per process/per file, not a cgroup, disk quota or descendant-tree
budget. Detached descendants, ancestor path races, total disk use and report
provenance require separate controls. No production scanner wiring here.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import resource
import signal
import stat
import subprocess
import sys
import threading
import time


class ExecutionError(RuntimeError):
    pass


@dataclass(frozen=True)
class Limits:
    wall_seconds: int
    cpu_seconds: int
    address_space_bytes: int
    file_bytes: int


def require(condition, message):
    if not condition:
        raise ExecutionError(message)


def check_limits(limits):
    require(type(limits) is Limits and all(type(value) is int and 0 < value < 2**63
            for value in (limits.wall_seconds, limits.cpu_seconds,
                          limits.address_space_bytes, limits.file_bytes)),
            "Invalid bounded execution limits")


def check_paths(executable, work):
    require(isinstance(work, Path) and work.is_absolute() and work == work.resolve(strict=True),
            "Invalid bounded execution directory")
    info = work.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Bounded execution directory is not private")
    require(isinstance(executable, Path) and executable.is_absolute()
            and executable == executable.resolve(strict=True) and executable.is_file()
            and os.access(executable, os.X_OK) and work not in executable.parents,
            "Invalid trusted executable")


def lower_limit(kind, value):
    # Never increase an inherited soft or hard limit.
    current = resource.getrlimit(kind)
    effective = min([value] + [n for n in current if n != resource.RLIM_INFINITY])
    resource.setrlimit(kind, (effective, effective))


def worker(args):
    # This isolated interpreter is trusted code, not a target script. Set hard
    # limits before exec so they survive exec and ordinary descendant creation.
    cpu, address_space, file_bytes = map(int, args[:3])
    lower_limit(resource.RLIMIT_CPU, cpu)
    lower_limit(resource.RLIMIT_AS, address_space)
    lower_limit(resource.RLIMIT_FSIZE, file_bytes)
    lower_limit(resource.RLIMIT_CORE, 0)
    os.umask(0o077)
    executable = args[3]
    os.execve(executable, args[3:], dict(os.environ))


def finish(process):
    # The leader has NOT been reaped. Keep its PID reserved until the group
    # signal, including when a successful leader leaves a same-group child.
    # Confirm ownership even when cancellation preceded the first poll.
    try:
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        raise ExecutionError("Bounded process ownership lost") from None
    except OSError:
        raise ExecutionError("Bounded process cleanup ownership check failed") from None
    failed = False
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        failed = True
        try:
            os.kill(process.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        result = process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        raise ExecutionError("Bounded process cleanup failed") from None
    require(not failed, "Bounded process group cleanup failed")
    return result


def run_bounded(executable, arguments, work, limits):
    """Return only for a zero exit observed before the wall deadline.

    No output is captured or printed. SIGINT/SIGTERM to the parent are
    temporarily latched, never raised inside Popen/handoff/poll/reap. They
    fail closed with ExecutionError after cleanup; previous handlers are
    restored. This main-thread-only contract requires exclusive signal policy
    and waitable children (no competing reaper or native auto-reap setting).
    It does not cover SIGKILL, arbitrary asynchronous Python exceptions
    during process creation, or an uninterruptible OS operation. The separate
    five-second reap allowance is not extra execution time. Signaling the
    original group is not proof of quiescence of every descendant. A future
    report consumer must enforce its own trusted scanner/output contract.
    """
    require(sys.platform == "linux", "Bounded execution requires Linux")
    check_limits(limits)
    require(isinstance(arguments, (list, tuple)) and all(type(arg) is str and "\0" not in arg
            for arg in arguments), "Invalid bounded execution arguments")
    require(threading.current_thread() is threading.main_thread(),
            "Bounded execution requires the main thread")
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "Bounded execution requires waitable children")
    cancel_signals = (signal.SIGINT, signal.SIGTERM)
    handlers = {sig: signal.getsignal(sig) for sig in cancel_signals}
    require(all(handler is not None for handler in handlers.values())
            and not set(cancel_signals) & signal.pthread_sigmask(signal.SIG_BLOCK, []),
            "Bounded execution requires restorable unblocked cancellation signals")

    cancelled = False
    process = None
    owned = True

    def latch_cancel(_signum, _frame):
        nonlocal cancelled
        cancelled = True

    # Establish cleanup before any launch; the non-raising handlers cover the
    # Popen return/assignment gap and remain installed through group cleanup.
    try:
        for sig in cancel_signals:
            signal.signal(sig, latch_cancel)
        require(not cancelled, "Bounded process cancelled")
        try:
            check_paths(executable, work)
            command = [str(Path(sys.executable).resolve(strict=True)), "-I", str(Path(__file__).resolve()),
                       "--worker", str(limits.cpu_seconds), str(limits.address_space_bytes),
                       str(limits.file_bytes), str(executable), *arguments]
            env = {"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work),
                   "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
            require(not cancelled, "Bounded process cancelled")
            deadline = time.monotonic() + limits.wall_seconds
            process = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       close_fds=True, start_new_session=True)
        except (OSError, ValueError, RuntimeError):
            raise ExecutionError("Bounded process cancelled" if cancelled
                                 else "Bounded process could not start") from None
        while True:
            require(not cancelled, "Bounded process cancelled")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Bounded process timed out")
            try:
                status = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                # An external reaper violates our contract. Do not signal a
                # potentially recycled PID/process group after losing ownership.
                owned = False
                raise ExecutionError("Bounded process ownership lost") from None
            except OSError:
                raise ExecutionError("Bounded process wait failed") from None
            # A status observed after the deadline is not timely evidence,
            # even if waitid was entered before the deadline.
            require(not cancelled, "Bounded process cancelled")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Bounded process timed out")
            if status is not None and status.si_pid == process.pid:
                break
            time.sleep(min(remaining, 0.02))
    finally:
        try:
            if process is not None and owned:
                result = finish(process)
        finally:
            # Child cleanup has finished or failed closed. Restore both even
            # if an original handler interrupts restoration of the first.
            try:
                signal.signal(signal.SIGINT, handlers[signal.SIGINT])
            finally:
                signal.signal(signal.SIGTERM, handlers[signal.SIGTERM])
    require(not cancelled, "Bounded process cancelled")
    require(status.si_code == os.CLD_EXITED and status.si_status == 0 and result == 0,
            "Bounded process failed")


if __name__ == "__main__":
    try:
        if len(sys.argv) < 6 or sys.argv[1] != "--worker" or sys.platform != "linux":
            raise ExecutionError("Invalid bounded execution worker")
        worker(sys.argv[2:])
    except BaseException:
        # Never echo command arguments, output paths, or exception details.
        os._exit(125)
