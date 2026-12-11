"""Central disposable VM only: explicit delegated empty-leaf kernel probe.

The reviewed CI job starts a dedicated transient systemd service as non-root
with Delegate=cpu memory pids and DelegateSubgroup=controller. Only this fixed
service's subtree is prepared here. No target code, scanner, mounts, arbitrary
paths, task migration, kill or production resource policy. No fallback.
"""

import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from security_cgroup_leaf import (
    ROOT, CONTROLLERS, CgroupError, Limits, check_mount, controls, counters,
    prepared_leaf, private_directory, read_control, require, require_empty,
    verify_leaf, write_control, diagnostic_step, diagnostic_suffix, redacted_failure,
)

UNIT = ROOT / "system.slice/governance-cgroup-leaf-probe.service"
CONTROLLER = UNIT / "controller"
PARENT = UNIT / "governance-delegated-ci000001"
TEST_LIMITS = Limits(128 * 1024 * 1024, 32, 50000, 100000)
ENABLE = "+cpu +memory +pids"


def proc_text(name, maximum):
    with (Path("/proc/self") / name).open("rb") as handle:
        raw = handle.read(maximum + 1)
    require(len(raw) <= maximum, "Oversized kernel probe evidence")
    return raw.decode("ascii")


def check_process():
    require(sys.platform == "linux" and os.getuid() == os.geteuid() != 0,
            "Non-root Linux kernel probe required")
    require(proc_text("cgroup", 65536).splitlines() == [
        "0::/" + CONTROLLER.relative_to(ROOT).as_posix()],
        "Kernel probe service membership differs")
    fields = {}
    for line in proc_text("status", 65536).splitlines():
        key, separator, value = line.partition(":")
        if separator and key in {"NoNewPrivs", "CapEff", "CapPrm", "CapAmb", "CapBnd"}:
            require(key not in fields, "Duplicate kernel probe privilege evidence")
            fields[key] = value.strip()
    require(fields.get("NoNewPrivs") == "1" and all(
        fields.get(key) == "0000000000000000"
        for key in ("CapEff", "CapPrm", "CapAmb", "CapBnd")),
        "Kernel probe privileges not restricted")


def directories(group):
    result = set()
    for path in group.iterdir():
        mode = path.lstat().st_mode
        require(stat.S_ISDIR(mode) or stat.S_ISREG(mode), "Unexpected kernel probe entry")
        if stat.S_ISDIR(mode):
            result.add(path)
    return result


def check_service():
    check_process()
    check_mount(UNIT, proc_text("mountinfo", 1024 * 1024))
    require(not (os.statvfs(UNIT).f_flag & os.ST_RDONLY), "Read-only kernel probe hierarchy")
    for group in (UNIT, CONTROLLER):
        info = group.lstat()
        require(stat.S_ISDIR(info.st_mode) and group == group.resolve(strict=True)
                and info.st_dev == ROOT.stat().st_dev, "Invalid kernel probe service path")
    info = UNIT.stat()
    require(info.st_uid == os.geteuid() and not (stat.S_IMODE(info.st_mode) & 0o022)
            and os.getxattr(UNIT, "user.delegate", follow_symlinks=False) == b"1",
            "Explicit private systemd delegation required")
    for group in (UNIT, CONTROLLER):
        events = counters(read_control(group, "cgroup.events"), {"populated", "frozen"})
        require(read_control(group, "cgroup.type") == "domain"
                and events["populated"] == 1 and events["frozen"] == 0,
                "Invalid kernel probe service domain")
    require(not read_control(UNIT, "cgroup.procs") and directories(UNIT) == {CONTROLLER}
            and read_control(CONTROLLER, "cgroup.procs") == str(os.getpid())
            and not directories(CONTROLLER), "Kernel probe service is not exclusive")
    require(CONTROLLERS <= set(read_control(UNIT, "cgroup.controllers").split()),
            "Kernel probe controllers unavailable")


def enable_children(group):
    require(CONTROLLERS <= set(read_control(group, "cgroup.controllers").split()),
            "Kernel probe controllers unavailable")
    write_control(group, "cgroup.subtree_control", ENABLE)
    require(CONTROLLERS <= set(read_control(group, "cgroup.subtree_control").split()),
            "Kernel probe controller readback differs")


def run_probe():
    stage = "delegated service preflight"
    created = False
    identity = None
    try:
        try:
            check_service()
            stage = "explicit service controller enablement"
            enable_children(UNIT)
            stage = "fresh delegated parent preparation"
            PARENT.mkdir(mode=0o700)
            created = True
            identity = private_directory(PARENT)
            require_empty(PARENT)
            enable_children(PARENT)
            stage = "empty leaf preparation and exact readback"
            with prepared_leaf(PARENT, TEST_LIMITS) as leaf:
                with diagnostic_step("probe-leaf-shape"):
                    require(directories(PARENT) == {leaf}, "Unexpected kernel probe leaf")
                verify_leaf(leaf, controls(TEST_LIMITS))
            stage = "empty leaf cleanup verification"
            with diagnostic_step("probe-leaf-absence"):
                require(not os.path.lexists(leaf), "Kernel probe leaf remains")
            require_empty(PARENT)
        except Exception as exc:
            raise redacted_failure("Cgroup kernel probe failed: " + stage, exc) from None
    finally:
        if created:
            try:
                require(identity is not None and private_directory(PARENT) == identity,
                        "Kernel probe parent identity changed")
                require_empty(PARENT)
                PARENT.rmdir()
                require(not os.path.lexists(PARENT), "Kernel probe parent remains")
            except Exception as exc:
                raise redacted_failure("Cgroup kernel probe failed: delegated parent cleanup", exc) from None
    try:
        check_service()
    except Exception as exc:
        raise redacted_failure("Cgroup kernel probe failed: final service verification", exc) from None
    print("Cgroup kernel empty-leaf provisioning, eight exact limit readbacks and cleanup verified", flush=True)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 1, "Kernel probe takes no arguments")
        os.umask(0o077)
        run_probe()
    except CgroupError as exc:
        raise SystemExit(str(exc) + diagnostic_suffix(exc)) from None
    except Exception:
        raise SystemExit("Cgroup kernel probe failed") from None
