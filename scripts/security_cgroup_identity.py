"""Dormant, offline evidence checker for a fixed synthetic two-role probe.

No procfs reads, process launches, privilege transitions or cgroup writes.
The caller must supply bounded, genuine kernel snapshots of owned live
single-threaded processes in a common trusted PID/user namespace, using
identities allocated independently of the worker. A successful comparison
is not proof of process ownership, liveness, containment or access denial.
"""

from dataclasses import dataclass
import re


MAX_STATUS = 65536
MAX_PID = (1 << 31) - 1
MAX_ID = (1 << 32) - 2
CAP_FIELDS = (b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb")
FIELDS = frozenset((b"Pid", b"Tgid", b"Uid", b"Gid", b"Groups", b"Threads",
                    b"TracerPid", b"NoNewPrivs", *CAP_FIELDS))


class IdentityError(RuntimeError):
    pass


@dataclass(frozen=True)
class Identity:
    pid: int
    uid: int
    gid: int


def require(condition, message):
    if not condition:
        raise IdentityError(message)


def check_identity(identity):
    require(type(identity) is Identity, "Invalid synthetic identity")
    for value, maximum in ((identity.pid, MAX_PID), (identity.uid, MAX_ID),
                           (identity.gid, MAX_ID)):
        require(type(value) is int and 0 < value <= maximum,
                "Invalid synthetic identity")


def status_fields(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_STATUS
            and raw.endswith(b"\n") and b"\x00" not in raw and b"\r" not in raw,
            "Invalid synthetic status evidence")
    result = {}
    for line in raw[:-1].split(b"\n"):
        key, separator, value = line.partition(b":")
        require(separator and re.fullmatch(rb"[A-Za-z][A-Za-z0-9_]*", key),
                "Invalid synthetic status field")
        if key in FIELDS:
            require(key not in result and re.fullmatch(rb"[0-9a-f \t]*", value),
                    "Invalid synthetic identity field")
            result[key] = value.split()
    require(result.keys() == FIELDS, "Incomplete synthetic identity evidence")
    return result


def check_snapshot(raw, identity):
    fields = status_fields(raw)
    pid, uid, gid = (str(value).encode("ascii") for value in
                     (identity.pid, identity.uid, identity.gid))
    require(fields[b"Pid"] == fields[b"Tgid"] == [pid],
            "Synthetic process identity differs")
    require(fields[b"Uid"] == [uid] * 4 and fields[b"Gid"] == [gid] * 4,
            "Synthetic credentials differ")
    require(fields[b"Groups"] == [], "Synthetic supplementary groups present")
    require(fields[b"Threads"] == [b"1"] and fields[b"TracerPid"] == [b"0"],
            "Synthetic process shape differs")
    require(fields[b"NoNewPrivs"] == [b"1"] and all(
        fields[key] == [b"0000000000000000"] for key in CAP_FIELDS),
        "Synthetic privileges not restricted")


def verify_identity_pair(controller_status, worker_status, controller, worker):
    """Require exact distinct non-root roles and restricted status snapshots.

    This is only the evidence contract for a future fixed synthetic probe.
    No PID is trusted from the status itself; expected identities come from
    the trusted caller. No reads, writes, signaling or launch are performed.
    """
    check_identity(controller)
    check_identity(worker)
    require(controller.pid != worker.pid and controller.uid != worker.uid
            and controller.gid != worker.gid, "Synthetic roles not distinct")
    check_snapshot(controller_status, controller)
    check_snapshot(worker_status, worker)
