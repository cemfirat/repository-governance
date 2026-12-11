"""Central disposable VM only: migrate one trusted, gated synthetic child.

Reuse the reviewed transient service and empty-leaf checks. No target code,
scanner, arbitrary PID/path, worker privilege isolation or resource pressure.
The child starts outside the leaf; bootstrap and pre-migration resource charges
are not contained by the leaf. The fixed completion byte is its only work.
The controller and child share a UID: this is not a hostile-worker sandbox.
"""

import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from security_cgroup_handoff import HandoffError, membership, run_synthetic_handoff
from security_cgroup_kernel_probe import (
    ROOT, UNIT, CONTROLLER, PARENT, TEST_LIMITS, check_process, check_service,
    directories, enable_children, run_probe,
)
from security_cgroup_leaf import (
    CgroupError, controls, counter, counters, diagnostic_step, diagnostic_suffix,
    prepared_leaf, private_directory, read_control, redacted_failure, require,
    require_empty, verify_leaf, write_control,
)


def member_path(group):
    return "/" + group.relative_to(ROOT).as_posix()


def check_scope(leaf, parent_identity, leaf_identity):
    # Only the fresh leaf returned by prepared_leaf in this fixed service.
    # Exclusive manager/namespace/subtree ownership remains a prerequisite.
    check_process()
    require(PARENT.parent == UNIT and CONTROLLER.parent == UNIT and PARENT != CONTROLLER
            and leaf.parent == PARENT and re.fullmatch(r"leaf-[a-z0-9_]{8}", leaf.name),
            "Invalid synthetic migration scope")
    for group in (UNIT, CONTROLLER, PARENT, leaf):
        info = group.lstat()
        require(stat.S_ISDIR(info.st_mode) and group == group.resolve(strict=True)
                and info.st_dev == ROOT.stat().st_dev, "Invalid synthetic migration path")
    require(private_directory(PARENT) == parent_identity
            and private_directory(leaf) == leaf_identity, "Synthetic migration identity changed")
    require(directories(UNIT) == {CONTROLLER, PARENT} and directories(PARENT) == {leaf}
            and not directories(CONTROLLER) and not directories(leaf)
            and not read_control(UNIT, "cgroup.procs") and not read_control(PARENT, "cgroup.procs"),
            "Unexpected synthetic migration subtree")


def controller_tasks(*pids):
    require(sorted(read_control(CONTROLLER, "cgroup.procs").splitlines())
            == sorted(str(pid) for pid in pids), "Synthetic controller tasks differ")


def place_child(pid, leaf, parent_identity, leaf_identity):
    # This function is called ONLY by the fixed handoff protocol after its
    # waitable child sends readiness, before any release byte is sent.
    # Do not expose it as a migration interface for caller-supplied PIDs.
    with diagnostic_step("migration-preflight"):
        require(type(pid) is int and pid > 0 and pid != os.getpid(),
                "Invalid synthetic child identity")
        check_scope(leaf, parent_identity, leaf_identity)
        controller_tasks(os.getpid(), pid)
        require(membership(pid) == member_path(CONTROLLER), "Synthetic child source differs")
        verify_leaf(leaf, controls(TEST_LIMITS))
    with diagnostic_step("migration-write", "cgroup.procs"):
        write_control(leaf, "cgroup.procs", str(pid))
    with diagnostic_step("migration-readback", "cgroup.procs"):
        check_scope(leaf, parent_identity, leaf_identity)
        controller_tasks(os.getpid())
        require(membership(pid) == member_path(leaf)
                and read_control(leaf, "cgroup.procs") == str(pid), "Synthetic child destination differs")
    with diagnostic_step("migration-readback", "cgroup.events"):
        events = counters(read_control(leaf, "cgroup.events"), {"populated", "frozen"})
        require(read_control(leaf, "cgroup.type") == "domain"
                and events["populated"] == 1 and events["frozen"] == 0,
                "Synthetic destination domain differs")
    with diagnostic_step("migration-readback", "pids.current"):
        require(counter(read_control(leaf, "pids.current")) == 1, "Synthetic destination task count differs")
    return True


def migrate_and_verify(leaf, parent_identity):
    leaf_identity = private_directory(leaf)
    with diagnostic_step("migration-preflight"):
        check_scope(leaf, parent_identity, leaf_identity)
        controller_tasks(os.getpid())
        verify_leaf(leaf, controls(TEST_LIMITS))
    failure = None
    attempted = placed = False

    def place(pid):
        nonlocal failure, attempted, placed
        try:
            require(not attempted, "Synthetic placement already attempted")
            attempted = True
            placed = place_child(pid, leaf, parent_identity, leaf_identity) is True
            return placed
        except Exception as exc:
            # Keep only allowlisted metadata; the handoff itself deliberately
            # redacts callback errors. Do not mask a later cleanup failure.
            failure = redacted_failure("Synthetic migration placement failed", exc, "migration-preflight")
            return False

    try:
        run_synthetic_handoff(member_path(leaf), place)
    except HandoffError as exc:
        if failure is not None and str(exc) == "Synthetic placement not confirmed":
            raise failure from None
        raise redacted_failure("Synthetic migration handoff failed", exc, "migration-handoff") from None
    # Handoff returned only after timely D/EOF, zero exit and direct reaping.
    # Check that membership and all eight limits are intact after the child.
    with diagnostic_step("migration-post-reap"):
        require(placed and failure is None, "Synthetic placement evidence missing")
        check_scope(leaf, parent_identity, leaf_identity)
        controller_tasks(os.getpid())
        verify_leaf(leaf, controls(TEST_LIMITS))


def run_migration_probe():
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
            stage = "fixed gated-child migration"
            with prepared_leaf(PARENT, TEST_LIMITS) as leaf:
                migrate_and_verify(leaf, identity)
            stage = "migration leaf cleanup verification"
            require(not os.path.lexists(leaf), "Synthetic migration leaf remains")
            require_empty(PARENT)
        except Exception as exc:
            raise redacted_failure("Cgroup migration probe failed: " + stage, exc) from None
    finally:
        if created:
            try:
                require(identity is not None and private_directory(PARENT) == identity,
                        "Synthetic migration parent identity changed")
                require_empty(PARENT)
                PARENT.rmdir()
                require(not os.path.lexists(PARENT), "Synthetic migration parent remains")
            except Exception as exc:
                raise redacted_failure("Cgroup migration probe failed: delegated parent cleanup", exc) from None
    try:
        check_service()
    except Exception as exc:
        raise redacted_failure("Cgroup migration probe failed: final service verification", exc) from None
    print("Cgroup kernel gated-child migration, pre-release membership and post-reap cleanup verified", flush=True)


def run_combined_probe():
    # Preserve the original real empty-leaf proof and marker first, then
    # use a new leaf in the same dedicated transient service.
    run_probe()
    run_migration_probe()


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 1, "Kernel migration probe takes no arguments")
        os.umask(0o077)
        run_combined_probe()
    except CgroupError as exc:
        raise SystemExit(str(exc) + diagnostic_suffix(exc)) from None
    except Exception:
        raise SystemExit("Cgroup migration probe failed") from None
