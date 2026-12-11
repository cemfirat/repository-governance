"""Dormant cgroup-v2 empty-leaf provisioning for trusted governance control.

An administrator must provision an exclusive, empty, non-root delegated
parent with cpu/memory/pids enabled for children. This module never modifies
parent controls, mounts, permissions, membership or other cgroups. No scanner
launch, process migration or kill is implemented here. The separately reviewed
central disposable-VM probe may move only its own fixed gated synthetic child
into the prepared leaf, verify membership before release and reap it before
exit. A later controller must prevent worker access to cgroup controls and
escape, attach before executing work, enforce lifetime/cumulative CPU, kill/reap
the subtree and prove it is empty. Disk/output/decoder bounds remain separate.
No production cap values.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


ROOT = Path("/sys/fs/cgroup")
CONTROLLERS = {"cpu", "memory", "pids"}
PARENT_NAME = re.compile(r"governance-delegated-[a-z0-9]{8,40}\Z")
MAX_CONTROL = 65536


# Diagnostics are fixed labels and selected Linux errno numbers only. Never
# include exception text, paths, PIDs, file contents or requested/actual limits.
DIAGNOSTIC_OPERATIONS = frozenset({
    "unspecified", "limits", "parent-preflight", "mkdir-leaf", "leaf-identity",
    "check-domain", "check-events", "check-membership", "check-descendants",
    "write-limit", "read-limit", "compare-limit", "check-memory-events",
    "check-pid-events", "check-pid-current", "check-cpu-stat", "check-memory-current",
    "check-memory-peak", "open-kill", "check-kill", "close-kill",
    "cleanup-identity", "remove-leaf", "probe-leaf-shape", "probe-leaf-absence",
    "migration-preflight", "migration-write", "migration-readback",
    "migration-handoff", "migration-post-reap",
})
DIAGNOSTIC_CONTROLS = frozenset({
    "none", "memory.max", "memory.swap.max", "memory.oom.group", "pids.max",
    "cpu.max", "cpu.max.burst", "cgroup.max.depth", "cgroup.max.descendants",
    "cgroup.type", "cgroup.events", "cgroup.procs", "memory.events", "pids.events",
    "pids.current", "cpu.stat", "memory.current", "memory.peak", "cgroup.kill",
})
DIAGNOSTIC_ERRNOS = frozenset(getattr(errno, name) for name in (
    "EPERM", "ENOENT", "EINTR", "EIO", "ENXIO", "EBADF", "EAGAIN", "ENOMEM",
    "EACCES", "EBUSY", "EEXIST", "EXDEV", "ENODEV", "ENOTDIR", "EISDIR",
    "EINVAL", "EMFILE", "ENOSPC", "EROFS", "ERANGE", "ENAMETOOLONG", "ENOSYS",
    "ENOTEMPTY", "ELOOP", "EOPNOTSUPP", "ETIMEDOUT", "EDQUOT",
) if hasattr(errno, name))


class CgroupError(RuntimeError):
    def __init__(self, message, *, diagnostic=None):
        super().__init__(message)
        self.diagnostic = diagnostic


def diagnostic_record(error):
    record = error.diagnostic if type(error) is CgroupError else None
    if type(record) is not tuple or len(record) != 4:
        return None
    operation, control, cause, number = record
    if (type(operation) is not str or operation not in DIAGNOSTIC_OPERATIONS
            or type(control) is not str or control not in DIAGNOSTIC_CONTROLS
            or type(cause) is not str or cause not in {"policy", "os", "encoding", "unexpected"}
            or (number is not None and (cause != "os" or type(number) is not int
                                        or number not in DIAGNOSTIC_ERRNOS))):
        return None
    return record


def redacted_failure(message, error, operation="unspecified", control="none"):
    record = diagnostic_record(error)
    if record is None:
        if type(operation) is not str or operation not in DIAGNOSTIC_OPERATIONS:
            operation = "unspecified"
        if type(control) is not str or control not in DIAGNOSTIC_CONTROLS:
            control = "none"
        number = None
        if isinstance(error, OSError):
            cause = "os"
            if type(error.errno) is int and error.errno in DIAGNOSTIC_ERRNOS:
                number = error.errno
        elif isinstance(error, CgroupError):
            cause = "policy"
        elif isinstance(error, UnicodeError):
            cause = "encoding"
        else:
            cause = "unexpected"
        record = (operation, control, cause, number)
    return CgroupError(message, diagnostic=record)


def diagnostic_suffix(error):
    record = diagnostic_record(error)
    if record is None:
        return ""
    operation, control, cause, number = record
    return (f" [operation={operation} control={control} cause={cause}"
            + (f" errno={number}" if number is not None else "") + "]")


@contextmanager
def diagnostic_step(operation, control="none"):
    try:
        yield
    except Exception as exc:
        raise redacted_failure("Cgroup operation failed", exc, operation, control) from None


@dataclass(frozen=True)
class Limits:
    memory_bytes: int
    tasks: int
    cpu_quota_us: int
    cpu_period_us: int


def require(condition, message):
    if not condition:
        raise CgroupError(message)


def controls(limits):
    require(type(limits) is Limits and all(type(n) is int and 0 < n < 2**63
            for n in (limits.memory_bytes, limits.tasks, limits.cpu_quota_us,
                      limits.cpu_period_us)), "Invalid cgroup limits")
    require(limits.memory_bytes % os.sysconf("SC_PAGE_SIZE") == 0
            and limits.tasks <= 2**31 - 1
            and 1000 <= limits.cpu_period_us <= 1000000
            and 1000 <= limits.cpu_quota_us <= 1000000000, "Unsupported cgroup limits")
    # cpu.max is a bandwidth cap, NOT a total CPU-time cap. Disable burst.
    return {"memory.max": str(limits.memory_bytes), "memory.swap.max": "0",
            "memory.oom.group": "1", "pids.max": str(limits.tasks),
            "cpu.max": f"{limits.cpu_quota_us} {limits.cpu_period_us}", "cpu.max.burst": "0",
            "cgroup.max.depth": "0", "cgroup.max.descendants": "0"}


def mount_path(value):
    # mountinfo encodes space, tab, newline and backslash using octal escapes.
    return re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), value)


def check_mount(parent, mountinfo):
    entries = []
    for line in mountinfo.splitlines():
        left, separator, right = line.partition(" - ")
        require(bool(separator), "Invalid cgroup mount evidence")
        fields, extra = left.split(), right.split()
        require(len(fields) >= 6 and len(extra) == 3, "Invalid cgroup mount evidence")
        entries.append((Path(mount_path(fields[4])), fields[5].split(","), extra[0], extra[2].split(",")))
    root = [e for e in entries if e[0] == ROOT]
    require(len(root) == 1 and root[0][2] == "cgroup2" and "rw" in root[0][1]
            and "ro" not in root[0][1] and "rw" in root[0][3] and "ro" not in root[0][3],
            "Writable cgroup v2 mount unavailable")
    require(not any(ROOT in path.parents and (path == parent or path in parent.parents
                    or parent in path.parents) for path, *_ in entries), "Nested cgroup mount unsupported")


def read_control(group, name):
    require(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9._]*", name),
            "Invalid cgroup control name")
    fd = os.open(group / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_dev == group.stat().st_dev,
                "Invalid cgroup control file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(MAX_CONTROL + 1)
        require(len(raw) <= MAX_CONTROL, "Oversized cgroup control evidence")
        return raw.decode("ascii").strip()
    finally:
        os.close(fd)


def write_control(group, name, value):
    require(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9._]*", name),
            "Invalid cgroup control name")
    fd = os.open(group / name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_dev == group.stat().st_dev,
                "Invalid cgroup control file")
        raw = (value + "\n").encode("ascii")
        require(os.write(fd, raw) == len(raw), "Incomplete cgroup control write")
    finally:
        os.close(fd)


def counter(value):
    require(re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", value), "Invalid cgroup counter")
    number = int(value)
    require(number < 2**64, "Invalid cgroup counter")
    return number


def counters(raw, required, *, cpu_stat=False):
    result = {}
    for line in raw.splitlines():
        parts = line.split()
        # Linux CONFIG_SCHED_CORE can add this optional cpu.stat field.
        # Do not extend the key grammar for other controls or arbitrary dots.
        require(len(parts) == 2 and (re.fullmatch(r"[a-zA-Z0-9_]+", parts[0])
                or (cpu_stat is True and parts[0] == "core_sched.force_idle_usec"))
                and parts[0] not in result, "Invalid cgroup counters")
        result[parts[0]] = counter(parts[1])
    require(required <= result.keys(), "Missing cgroup counters")
    return result


def require_empty(group):
    with diagnostic_step("check-domain", "cgroup.type"):
        require(read_control(group, "cgroup.type") == "domain", "Invalid cgroup domain")
    with diagnostic_step("check-events", "cgroup.events"):
        events = counters(read_control(group, "cgroup.events"), {"populated", "frozen"})
        require(events["populated"] == events["frozen"] == 0, "Cgroup is not empty and unfrozen")
    with diagnostic_step("check-membership", "cgroup.procs"):
        require(not read_control(group, "cgroup.procs"), "Cgroup is not empty and unfrozen")
    with diagnostic_step("check-descendants"):
        require(not any(stat.S_ISDIR(path.lstat().st_mode) for path in group.iterdir()),
                "Cgroup is not empty and unfrozen")


def private_directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Cgroup directory is not private")
    return info.st_dev, info.st_ino


def check_parent(parent):
    require(sys.platform == "linux" and os.geteuid() != 0, "Non-root Linux cgroup controller required")
    require(isinstance(parent, Path) and parent.is_absolute() and ROOT in parent.parents
            and PARENT_NAME.fullmatch(parent.name) and parent == parent.resolve(strict=True),
            "Invalid delegated cgroup parent")
    with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
        evidence = handle.read(1024 * 1024 + 1)
    require(len(evidence) <= 1024 * 1024, "Oversized cgroup mount evidence")
    check_mount(parent, evidence)
    require(parent.stat().st_dev == ROOT.stat().st_dev and not (os.statvfs(parent).f_flag & os.ST_RDONLY),
            "Writable cgroup v2 mount unavailable")
    private_directory(parent)
    require_empty(parent)
    require(CONTROLLERS <= set(read_control(parent, "cgroup.subtree_control").split()),
            "Required cgroup controllers not delegated")


def verify_leaf(group, expected):
    for name, value in expected.items():
        with diagnostic_step("read-limit", name):
            actual = read_control(group, name)
        with diagnostic_step("compare-limit", name):
            require(actual == value, "Cgroup limit readback differs")
    require_empty(group)
    with diagnostic_step("check-memory-events", "memory.events"):
        memory = counters(read_control(group, "memory.events"), {"max", "oom", "oom_kill"})
    with diagnostic_step("check-pid-events", "pids.events"):
        tasks = counters(read_control(group, "pids.events"), {"max"})
    with diagnostic_step("check-memory-events", "memory.events"):
        require(not any(memory.values()), "Unexpected cgroup resource events")
    with diagnostic_step("check-pid-events", "pids.events"):
        require(not any(tasks.values()), "Unexpected cgroup resource events")
    with diagnostic_step("check-pid-current", "pids.current"):
        require(counter(read_control(group, "pids.current")) == 0, "Unexpected cgroup resource events")
    with diagnostic_step("check-cpu-stat", "cpu.stat"):
        counters(read_control(group, "cpu.stat"), {"usage_usec"}, cpu_stat=True)
    with diagnostic_step("check-memory-current", "memory.current"):
        counter(read_control(group, "memory.current"))
    with diagnostic_step("check-memory-peak", "memory.peak"):
        counter(read_control(group, "memory.peak"))
    # Kernel must expose the future tree-cleanup interface. No kill here.
    with diagnostic_step("open-kill", "cgroup.kill"):
        fd = os.open(group / "cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with diagnostic_step("check-kill", "cgroup.kill"):
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_dev == group.stat().st_dev,
                    "Invalid cgroup cleanup interface")
    finally:
        with diagnostic_step("close-kill", "cgroup.kill"):
            os.close(fd)


@contextmanager
def prepared_leaf(parent, limits):
    """Prepare/read back an empty leaf and remove it on exit if still empty.

    This is a provisioning helper, not a process-containment runner.
    Caller guarantees exclusive control of nominated parent and ancestors;
    nobody may change controls or replace paths. Only the separately reviewed
    fixed synthetic child in the dedicated disposable CI service may be moved
    in by its trusted controller, verified before release and reaped before
    leaving the context. No arbitrary workload or target-derived paths.
    No host setup is attempted. Unsupported environment or missing kernel
    interface fails shut. Abrupt termination or uncertain cleanup may leave a
    leaf for administrator inspection; never remove a populated group.
    """
    leaf, identity = None, None
    try:
        try:
            with diagnostic_step("limits"):
                expected = controls(limits)
            with diagnostic_step("parent-preflight"):
                check_parent(parent)
            with diagnostic_step("mkdir-leaf"):
                leaf = Path(tempfile.mkdtemp(prefix="leaf-", dir=parent))
            with diagnostic_step("leaf-identity"):
                identity = private_directory(leaf)
            require_empty(leaf)
            for name, value in expected.items():
                with diagnostic_step("write-limit", name):
                    write_control(leaf, name, value)
            verify_leaf(leaf, expected)
        except Exception as exc:
            raise redacted_failure("Cgroup leaf preparation failed", exc) from None
        yield leaf
    finally:
        if leaf is not None:
            try:
                with diagnostic_step("cleanup-identity"):
                    require(identity is not None and private_directory(leaf) == identity,
                            "Cgroup leaf identity changed")
                require_empty(leaf)
                with diagnostic_step("remove-leaf"):
                    leaf.rmdir()
            except Exception as exc:
                # Never kill, migrate, recursively delete or remove a replaced
                # or populated group. An administrator must inspect failure.
                raise redacted_failure("Cgroup leaf cleanup failed", exc) from None
