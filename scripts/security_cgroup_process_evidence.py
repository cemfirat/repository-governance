"""Dormant, read-only snapshot of an exclusively owned live direct child.

Linux only. The trusted caller created the nominated fixed synthetic child,
retains exclusive wait/reap ownership, uses default SIGCHLD without native
auto-reap, and keeps the child at a stable trusted readiness gate. Caller
must control and independently verify the procfs mount and common namespaces;
no concurrent namespace, mount, signal-policy or identity changes. No PID
from a target or worker, arbitrary path, launch, signal, reap or cgroup IO.
A snapshot is not a lasting process handle or permission to release work.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os
import re
import select
import signal
import stat
import sys
import threading
import time
from typing import Callable

from security_cgroup_identity import (
    IdentityError, MAX_PID, MAX_STATUS, require, status_fields,
)


def _live_child(pidfd):
    # WNOWAIT preserves the caller's ownership; a non-child is rejected by
    # the kernel. Any ready/error event, even without wait status, fails.
    require(os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
            "Synthetic child no longer live")
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLERR | select.POLLHUP)
    require(not poller.poll(0), "Synthetic child no longer live")


def _same_namespace_pair(parent_fd, child_fd):
    for name in ("ns/pid", "ns/user"):
        parent = os.stat(name, dir_fd=parent_fd)
        child = os.stat(name, dir_fd=child_fd)
        require((parent.st_dev, parent.st_ino) == (child.st_dev, child.st_ino),
                "Synthetic child namespace differs")


def _read_to_eof(fd):
    result = bytearray()
    while True:
        chunk = os.read(fd, min(4096, MAX_STATUS + 1 - len(result)))
        if not chunk:
            return bytes(result)
        result.extend(chunk)
        require(len(result) <= MAX_STATUS, "Oversized synthetic status evidence")


def _read_status(child_fd, device):
    fd = os.open("status", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=child_fd)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_dev == device,
                "Synthetic status file differs")
        return _read_to_eof(fd)
    finally:
        os.close(fd)


def _check_parent(raw, pid, parent_pid):
    fields = status_fields(raw)
    expected = str(pid).encode("ascii")
    require(fields[b"Pid"] == fields[b"Tgid"] == [expected],
            "Synthetic child identity differs")
    rows = [line.partition(b":")[2] for line in raw.split(b"\n")
            if line.startswith(b"PPid:")]
    require(len(rows) == 1 and re.fullmatch(rb"[0-9 \t]+", rows[0])
            and rows[0].split() == [str(parent_pid).encode("ascii")],
            "Synthetic child parent differs")


def _check_wait_policy():
    require(threading.current_thread() is threading.main_thread()
            and threading.active_count() == 1 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "Synthetic child requires exclusive wait ownership")


def _check_request(pid):
    require(sys.platform == "linux", "Synthetic process evidence requires Linux")
    require(type(pid) is int and 0 < pid <= MAX_PID and pid != os.getpid(),
            "Invalid synthetic child identity")
    _check_wait_policy()


def _read_bound_status(pidfd, pid, parent_pid):
    _live_child(pidfd)
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        root = os.open("/proc", flags)
        stack.callback(os.close, root)
        require(os.readlink("self", dir_fd=root) == str(parent_pid),
                "Synthetic procfs PID view differs")
        device = os.fstat(root).st_dev
        parent = os.open(str(parent_pid), flags, dir_fd=root)
        stack.callback(os.close, parent)
        child = os.open(str(pid), flags, dir_fd=root)
        stack.callback(os.close, child)
        require(os.fstat(parent).st_dev == os.fstat(child).st_dev == device,
                "Synthetic procfs directory differs")
        _same_namespace_pair(parent, child)
        raw = _read_status(child, device)
        _check_parent(raw, pid, parent_pid)
        _same_namespace_pair(parent, child)
    _live_child(pidfd)
    return raw


@dataclass(frozen=True)
class _ChildEvidence:
    # Copies and aliases share the same closure and invalidation state.
    snapshot: Callable[[], bytes]
    assert_live: Callable[[], None]


@contextmanager
def owned_child_evidence(pid, *, deadline_ns):
    """Keep one private pidfd for a scoped live-child observation window.

    All D2a caller premises apply throughout the context. No fork, exec,
    descriptor manipulation, competing reaper, reentrant use or change of identity or
    signal policy is allowed. Only the trusted owner may use the callbacks.
    The caller nominates a finite absolute monotonic_ns deadline; checks
    before/after acquisition and each observation reject late evidence.
    They cannot interrupt kernel I/O or bound context-body execution. The
    owner must enforce the actual outer deadline and cleanup independently.
    No public FD, signal, reap, launch, or authority to release work.
    Any failed observation permanently invalidates the context; aliases
    cannot be used after failure or exit. A normal exit just closes the FD,
    not an attestation of liveness, quiescence, or successful work.
    """
    _check_request(pid)
    require(type(deadline_ns) is int and deadline_ns > 0,
            "Invalid synthetic observation deadline")
    parent_pid = os.getpid()
    require(time.monotonic_ns() < deadline_ns, "Synthetic observation deadline expired")
    try:
        pidfd = os.pidfd_open(pid, 0)
    except (OSError, AttributeError, NotImplementedError, ValueError):
        raise IdentityError("Synthetic process evidence unavailable") from None
    usable = True
    observing = False

    def check_context():
        require(os.getpid() == parent_pid, "Synthetic observation owner differs")
        _check_wait_policy()
        require(time.monotonic_ns() < deadline_ns, "Synthetic observation deadline expired")

    def observe(operation):
        nonlocal usable, observing
        require(usable, "Synthetic observation context unavailable")
        if observing:
            usable = False
            raise IdentityError("Synthetic observation already active")
        observing = True
        completed = False
        try:
            check_context()
            result = operation()
            check_context()
            require(usable, "Synthetic observation context unavailable")
            completed = True
            return result
        except (OSError, AttributeError, NotImplementedError, ValueError):
            raise IdentityError("Synthetic process evidence unavailable") from None
        finally:
            observing = False
            if not completed:
                usable = False

    def snapshot():
        return observe(lambda: _read_bound_status(pidfd, pid, parent_pid))

    def assert_live():
        observe(lambda: _live_child(pidfd))

    try:
        assert_live()
        yield _ChildEvidence(snapshot, assert_live)
    finally:
        usable = False
        try:
            os.close(pidfd)
        except OSError:
            raise IdentityError("Synthetic process evidence cleanup failed") from None


def read_owned_child_status(pid):
    """Return a bounded complete status snapshot, not an authorization.

    A pidfd plus non-reaping waitid checks establishes a live waitable child
    before and after the anchored procfs read. The live interval, exclusive
    reaping contract and trusted same-PID-namespace procfs bind the numeric
    directory to that child; a stopped child may still be live. This is not
    an atomic snapshot, stable credentials after return or a wall deadline.
    The future manager must separately retain lifecycle ownership and check
    actual role credentials, mappings, readiness, membership and permissions
    before release. Raw status is internal evidence, never a log or artifact.
    Missing interfaces or evidence fail; no fallback.
    """
    _check_request(pid)
    parent_pid = os.getpid()
    try:
        with ExitStack() as stack:
            pidfd = os.pidfd_open(pid, 0)
            stack.callback(os.close, pidfd)
            return _read_bound_status(pidfd, pid, parent_pid)
    except IdentityError:
        raise
    except (OSError, AttributeError, NotImplementedError, ValueError):
        raise IdentityError("Synthetic process evidence unavailable") from None
