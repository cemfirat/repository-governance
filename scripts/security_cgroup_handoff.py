"""Dormant fixed-child handoff probe; never launch a target or scanner here.

Only trusted synthetic work, not a sandbox or general process launcher. A
trusted controller callback is responsible for a future cgroup placement;
this module never writes cgroup controls. The child starts in the caller's
cgroup, waits for one release byte and EOF, checks its own membership, then
emits one fixed completion byte. The controller checks membership before and
after the callback. Same-group use tests the protocol only, not migration.

Caller owns the interpreter/source/procfs and exclusive signal/child lifecycle;
no competing reaper, native auto-reap or concurrent signal-policy change.
Callback must be trusted, bounded and must not reap, fork or signal the child
or change signal policy. No asynchronous-exception guarantee inside Popen,
SIGKILL guarantee, worker privilege isolation or descendant-tree containment.
"""

import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import threading
import time


class HandoffError(RuntimeError):
    pass


WALL_SECONDS = 5
REAP_SECONDS = 5
MAX_MEMBERSHIP = 8192
READY, RELEASE, DONE = b"R", b"G", b"D"


def require(condition, message):
    if not condition:
        raise HandoffError(message)


def membership_path(value):
    require(type(value) is str and 0 < len(value) <= 4096 and value.startswith("/"),
            "Invalid synthetic membership path")
    if value != "/":
        require(all(part not in (".", "..") and re.fullmatch(r"[A-Za-z0-9._-]+", part)
                    for part in value[1:].split("/")), "Invalid synthetic membership path")
    return value


def membership(pid):
    require(type(pid) is int and pid > 0, "Invalid synthetic process identity")
    with (Path("/proc") / str(pid) / "cgroup").open("rb") as handle:
        raw = handle.read(MAX_MEMBERSHIP + 1)
    require(len(raw) <= MAX_MEMBERSHIP and raw.startswith(b"0::/")
            and raw.endswith(b"\n") and raw.count(b"\n") == 1,
            "Invalid synthetic membership evidence")
    return membership_path(raw[3:-1].decode("ascii"))


def status(process):
    try:
        result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        raise HandoffError("Synthetic child ownership lost") from None
    except OSError:
        raise HandoffError("Synthetic child status unavailable") from None
    require(result is None or result.si_pid == process.pid, "Invalid synthetic child status")
    return result


def reap(process):
    # The direct fixed child never forks. Confirm waitable ownership before
    # signaling its PID; a competing reaper is outside the caller contract.
    status(process)
    failed = False
    try:
        os.kill(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        failed = True
    try:
        result = process.wait(timeout=REAP_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        raise HandoffError("Synthetic child cleanup failed") from None
    require(not failed, "Synthetic child signal failed")
    return result


def receive(fd, expected, remaining):
    # Read at most two bytes. Unexpected extra bytes, early EOF and timeout
    # all fail; no output content becomes diagnostic text.
    while True:
        ready, _, _ = select.select([fd], [], [], min(0.02, remaining()))
        if ready:
            try:
                value = os.read(fd, 2)
            except BlockingIOError:
                continue
            remaining()
            require(value == expected, "Invalid synthetic child protocol")
            return


def worker(expected):
    membership_path(expected)
    require(os.write(1, READY) == 1, "Synthetic child readiness failed")
    require(os.read(0, 2) == RELEASE and os.read(0, 1) == b"",
            "Synthetic child release failed")
    require(membership(os.getpid()) == expected, "Synthetic child membership differs")
    # This fixed byte is the entire synthetic workload. No arbitrary exec,
    # command, file operation or child creation follows release.
    require(os.write(1, DONE) == 1, "Synthetic child completion failed")


def run_synthetic_handoff(expected, place):
    """Return only for timely ready/place/release/completion/zero exit/reap.

    This is a fixed protocol probe, not proof of actual placement. A future
    caller must require a distinct verified destination and real migration.
    The fixed callback receives only the owned child PID, and must return
    exactly True after checking placement. Deadline checked before/after
    callback, not an interruptible timeout for a trusted blocking callback.
    SIGINT/SIGTERM are latched until cleanup and original handlers restored.
    Cancellation and the release byte/EOF are not an atomic transaction; any
    observed cancellation fails the overall probe. No arbitrary workload.
    """
    require(sys.platform == "linux", "Synthetic handoff requires Linux")
    membership_path(expected)
    require(callable(place), "Invalid synthetic placement callback")
    require(threading.current_thread() is threading.main_thread()
            and threading.active_count() == 1, "Synthetic handoff requires exclusive main thread")
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "Synthetic handoff requires waitable children")
    signals = (signal.SIGINT, signal.SIGTERM)
    handlers = {sig: signal.getsignal(sig) for sig in signals}
    require(all(handler is not None for handler in handlers.values())
            and not set(signals) & signal.pthread_sigmask(signal.SIG_BLOCK, []),
            "Synthetic handoff requires restorable unblocked signals")
    process = None
    cancelled = False
    result = observed = None
    deadline = None

    def latch(_signum, _frame):
        nonlocal cancelled
        cancelled = True

    def remaining():
        require(not cancelled, "Synthetic handoff cancelled")
        left = deadline - time.monotonic()
        require(left > 0, "Synthetic handoff timed out")
        return left

    try:
        for sig in signals:
            signal.signal(sig, latch)
        deadline = time.monotonic() + WALL_SECONDS
        remaining()
        initial = membership(os.getpid())
        command = [str(Path(sys.executable).resolve(strict=True)), "-I", "-B",
                   str(Path(__file__).resolve(strict=True)), "--worker", expected]
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        remaining()
        process = subprocess.Popen(command, cwd="/", env=env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   bufsize=0, close_fds=True, start_new_session=True)
        source, sink = process.stdout.fileno(), process.stdin.fileno()
        os.set_blocking(source, False)
        os.set_blocking(sink, False)
        receive(source, READY, remaining)
        require(status(process) is None and membership(process.pid) == initial,
                "Synthetic child initial membership differs")
        remaining()
        try:
            confirmed = place(process.pid)
        except Exception:
            raise HandoffError("Synthetic placement callback failed") from None
        require(confirmed is True, "Synthetic placement not confirmed")
        remaining()
        require(status(process) is None and membership(process.pid) == expected,
                "Synthetic child placement differs")
        remaining()
        require(os.write(sink, RELEASE) == 1, "Synthetic child release failed")
        remaining()
        process.stdin.close()
        receive(source, DONE, remaining)
        receive(source, b"", remaining)
        while True:
            remaining()
            observed = status(process)
            remaining()
            if observed is not None:
                break
            time.sleep(min(0.02, remaining()))
    except HandoffError:
        raise
    except Exception:
        raise HandoffError("Synthetic handoff failed") from None
    finally:
        try:
            if process is not None:
                try:
                    result = reap(process)
                finally:
                    try:
                        try:
                            process.stdin.close()
                        finally:
                            process.stdout.close()
                    except OSError:
                        raise HandoffError("Synthetic child pipe cleanup failed") from None
        finally:
            try:
                signal.signal(signal.SIGINT, handlers[signal.SIGINT])
            finally:
                signal.signal(signal.SIGTERM, handlers[signal.SIGTERM])
    require(not cancelled, "Synthetic handoff cancelled")
    require(observed.si_code == os.CLD_EXITED and observed.si_status == 0 and result == 0,
            "Synthetic child failed")


if __name__ == "__main__":
    try:
        require(sys.platform == "linux" and len(sys.argv) == 3 and sys.argv[1] == "--worker",
                "Invalid synthetic worker invocation")
        worker(sys.argv[2])
    except BaseException:
        os._exit(125)
