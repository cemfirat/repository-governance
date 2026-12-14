"""Offline initial-namespace mapping predicate for the first two-role lab.

The trusted caller independently establishes the common initial user
namespace, obtains complete kernel map and overflow snapshots to EOF, and
allocates exclusive roles. No acquisition, namespace attestation, account
management, privileged operation or authority to release work here.
"""

from dataclasses import dataclass
import re

from security_cgroup_identity import require, verify_identity_pair


MAX_MAP_BYTES = 128
MAX_OVERFLOW = 65535


@dataclass(frozen=True)
class NamespaceMaps:
    uid_map: bytes
    gid_map: bytes


def _check_full_map(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_MAP_BYTES
            and re.fullmatch(rb"[ \t]*0[ \t]+0[ \t]+4294967295[ \t]*\n", raw),
            "Unsupported synthetic identity mapping")


def _check_maps(maps):
    require(type(maps) is NamespaceMaps, "Invalid synthetic identity mapping")
    _check_full_map(maps.uid_map)
    _check_full_map(maps.gid_map)


def _overflow(raw):
    require(type(raw) is bytes and 2 <= len(raw) <= 6
            and re.fullmatch(rb"(?:0|[1-9][0-9]{0,4})\n", raw),
            "Invalid synthetic overflow evidence")
    value = int(raw[:-1])
    require(value <= MAX_OVERFLOW, "Invalid synthetic overflow evidence")
    return value


def verify_mapped_identity_pair(controller_status, worker_status, controller, worker,
                                *, manager_maps, controller_maps, worker_maps,
                                overflow_uid, overflow_gid):
    """Require D1 plus the restricted full identity map and overflow exclusion.

    This is deliberately not a generic uid_map/gid_map parser. The first
    synthetic lab supports a common independently authenticated initial user
    namespace only. A matching byte pattern cannot prove namespace identity
    or provenance. The trusted manager must read all files itself, including
    the current kernel overflow sysctls, and ensure the evidence is stable,
    correctly bound and complete. Never use worker-supplied values, defaults
    for missing sysctls, or a guessed account. No real process changes.
    """
    verify_identity_pair(controller_status, worker_status, controller, worker)
    for maps in (manager_maps, controller_maps, worker_maps):
        _check_maps(maps)
    uid, gid = _overflow(overflow_uid), _overflow(overflow_gid)
    require(all(role.uid != uid and role.gid != gid for role in (controller, worker)),
            "Synthetic role collides with overflow identity")
