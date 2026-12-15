"""Independent table and negative fixtures for the dormant lifecycle model."""

from collections import Counter, deque
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_lifecycle as model


RUN = "a" * 32
GRANT = "b" * 32
# Literal D4 reference table, not derived from the implementation.
ROWS = (
    ("PLAN", "AUTHORIZED", "REJECTED"),
    ("AUTHORIZED", "BOOT_VERIFIED", "CLEANUP"),
    ("BOOT_VERIFIED", "RESOURCES_BOUND", "CLEANUP"),
    ("RESOURCES_BOUND", "GATED", "CLEANUP"),
    ("GATED", "PLACED", "CLEANUP"),
    ("PLACED", "PROBE_RELEASED", "CLEANUP"),
    ("PROBE_RELEASED", "CLEANUP", "CLEANUP"),
    ("CLEANUP", "DISPOSAL_PENDING", "DISPOSAL_PENDING"),
    ("DISPOSAL_PENDING", "DISPOSED", "DISPOSAL_UNCONFIRMED"),
)
TABLE = {phase: (normal, failure) for phase, normal, failure in ROWS}
TERMINALS = ("REJECTED", "DISPOSED", "DISPOSAL_UNCONFIRMED")
STATES = tuple(TABLE) + TERMINALS
LABELS = ("NORMAL", "FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER",
          "RELEASE_UNCERTAIN")
ALLOC = ("NONE", "SUSPECTED", "KNOWN")
FAIL = ("FAILURE", "CANCELLED", "EXPIRED")
OUTER = tuple(TABLE)[1:-1]


def event(phase, successor, outcome="NORMAL", allocation="KNOWN"):
    return model.Event(1, RUN, GRANT, phase, successor, outcome, allocation)


def expected_result(path):
    terminal = path[-1].successor
    if terminal == "REJECTED":
        return "SYNTHETIC_REJECTED"
    if terminal == "DISPOSAL_UNCONFIRMED":
        return "SYNTHETIC_DISPOSAL_UNCONFIRMED"
    if any(item.outcome != "NORMAL" for item in path):
        return "SYNTHETIC_FAILED_DISPOSED"
    return "SYNTHETIC_PASS_PATH"


def finish_normally(phase, allocation):
    result = []
    while phase in TABLE:
        if phase == "AUTHORIZED":
            allocation = "KNOWN"
        target = TABLE[phase][0]
        result.append(event(phase, target, allocation=allocation))
        phase = target
    return tuple(result)


HAPPY = finish_normally("PLAN", "NONE")


def d4_paths(phase="PLAN", allocation="NONE", prefix=()):
    if phase in TERMINALS:
        yield prefix
        return
    normal, failure = TABLE[phase]
    edges = [("NORMAL", normal), ("FAILURE", failure)]
    if phase in OUTER:
        edges.append(("TAKEOVER", "DISPOSAL_PENDING"))
    for label, target in edges:
        seen = allocation
        if phase == "AUTHORIZED":
            seen = "KNOWN" if label == "NORMAL" else "SUSPECTED"
        yield from d4_paths(target, seen, prefix + (event(phase, target, label, seen),))


def reference_edges(phase, prior):
    """Explicit labelled relation, including conservative D5b refinements."""
    if phase in TERMINALS:
        return set()
    result = set()
    for seen in ALLOC[ALLOC.index(prior):]:
        normal, failure = TABLE[phase]
        if (phase, seen) not in (("PLAN", "SUSPECTED"), ("PLAN", "KNOWN"),
                                  ("AUTHORIZED", "NONE"), ("AUTHORIZED", "SUSPECTED")):
            result.add((normal, "NORMAL", seen))
        failure_target = "DISPOSAL_PENDING" if phase == "PLAN" and seen != "NONE" else failure
        result.update((failure_target, label, seen) for label in FAIL)
        if phase == "DISPOSAL_PENDING":
            result.update(("DISPOSED", label, seen) for label in FAIL)
        if phase in ("PLAN", *OUTER) and seen != "NONE":
            result.add(("DISPOSAL_PENDING", "TAKEOVER", seen))
        if phase == "PLACED":
            result.add(("CLEANUP", "RELEASE_UNCERTAIN", seen))
    return result


def representative_prefixes():
    # Reachability comes only from the independent reference relation.
    todo = deque([("PLAN", "NONE", False, ())])
    visited = set()
    while todo:
        phase, allocation, failed, prefix = todo.popleft()
        key = phase, allocation, failed
        if key in visited:
            continue
        visited.add(key)
        yield phase, allocation, failed, prefix
        for target, label, seen in sorted(reference_edges(phase, allocation)):
            todo.append((target, seen, failed or label != "NORMAL",
                         prefix + (event(phase, target, label, seen),)))


class LifecycleTest(unittest.TestCase):
    def classify(self, path=HAPPY, **kwargs):
        expected = dict(expected_run_id=RUN, expected_grant_id=GRANT)
        expected.update(kwargs)
        return model.classify_transcript(path, **expected)

    def invalid(self, path, **kwargs):
        with self.assertRaisesRegex(model.LifecycleError,
                                    "^Invalid synthetic lifecycle transcript$"):
            self.classify(path, **kwargs)

    def test_exact_normal_path(self):
        self.assertEqual(len(HAPPY), 9)
        self.assertEqual(self.classify(), "SYNTHETIC_PASS_PATH")

    def test_all_55_original_labelled_paths(self):
        counts = Counter()
        paths = list(d4_paths())
        self.assertEqual(len(paths), 55)
        self.assertEqual(len(set(paths)), 55)
        for path in paths:
            with self.subTest(path=path):
                result = self.classify(path)
                self.assertEqual(result, expected_result(path))
                counts[result] += 1
        self.assertEqual(counts, {"SYNTHETIC_PASS_PATH": 1,
                                  "SYNTHETIC_FAILED_DISPOSED": 26,
                                  "SYNTHETIC_DISPOSAL_UNCONFIRMED": 27,
                                  "SYNTHETIC_REJECTED": 1})

    def test_all_refined_terminal_paths(self):
        def paths(phase="PLAN", prior="NONE", prefix=()):
            if phase in TERMINALS:
                yield prefix
                return
            for target, label, seen in sorted(reference_edges(phase, prior)):
                yield from paths(target, seen, prefix + (event(phase, target, label, seen),))

        counts = Counter()
        for path in paths():
            self.assertLessEqual(len(path), 9)
            result = self.classify(path)
            self.assertEqual(result, expected_result(path))
            counts[result] += 1
        self.assertEqual(counts, {"SYNTHETIC_PASS_PATH": 1,
                                  "SYNTHETIC_FAILED_DISPOSED": 983,
                                  "SYNTHETIC_DISPOSAL_UNCONFIRMED": 738,
                                  "SYNTHETIC_REJECTED": 3})

    def test_complete_label_target_allocation_relation(self):
        accepted = rejected = states = 0
        for phase, prior, failed, prefix in representative_prefixes():
            if phase in TERMINALS:
                continue
            states += 1
            allowed = reference_edges(phase, prior)
            for target in STATES:
                for label in LABELS:
                    for seen in ALLOC:
                        step = event(phase, target, label, seen)
                        path = prefix + (step,)
                        self.assertLessEqual(len(path), 9)
                        with self.subTest(state=(phase, prior, failed), edge=step):
                            if (target, label, seen) in allowed:
                                path += finish_normally(target, seen)
                                self.assertLessEqual(len(path), 9)
                                self.assertEqual(self.classify(path), expected_result(path))
                                accepted += 1
                            else:
                                # Incomplete is NOT enough: the edge itself must fail.
                                self.invalid(path)
                                rejected += 1
        self.assertEqual(accepted + rejected, states * 12 * 6 * 3)
        self.assertEqual((states, accepted, rejected), (15, 133, 3107))

    def test_every_proper_normal_prefix_is_incomplete(self):
        for length in range(1, len(HAPPY)):
            with self.subTest(length=length), self.assertRaisesRegex(
                    model.LifecycleError, "^Incomplete synthetic lifecycle transcript$"):
                self.classify(HAPPY[:length])

    def test_missing_duplicate_reordered_and_wrong_source_events(self):
        for index in range(len(HAPPY)):
            with self.subTest(index=index), self.assertRaises(model.LifecycleError):
                self.classify(HAPPY[:index] + HAPPY[index + 1:])
            for wrong in STATES:
                if wrong != HAPPY[index].phase:
                    self.invalid(HAPPY[:index] + (replace(HAPPY[index], phase=wrong),))
            if index < len(HAPPY) - 1:
                self.invalid(HAPPY[:index] + (HAPPY[index + 1], HAPPY[index]))
                self.invalid(HAPPY[:index] + (HAPPY[index], HAPPY[index]))

    def test_cancellation_expiry_and_failure_before_release(self):
        for index in range(6):
            phase = HAPPY[index].phase
            for label in FAIL:
                seen = "NONE" if index == 0 else "KNOWN"
                target = "REJECTED" if index == 0 else "CLEANUP"
                path = HAPPY[:index] + (event(phase, target, label, seen),)
                path += finish_normally(target, seen)
                self.assertEqual(self.classify(path), expected_result(path))
                if index:
                    self.assertEqual(self.classify(path), "SYNTHETIC_FAILED_DISPOSED")
                    self.invalid(HAPPY[:index] + (event(phase, HAPPY[index].successor,
                                                        label, seen),))

    def test_unexpected_plan_allocation_requires_reconciliation(self):
        for seen in ("SUSPECTED", "KNOWN"):
            for label in (*FAIL, "TAKEOVER"):
                path = (event("PLAN", "DISPOSAL_PENDING", label, seen),)
                self.assertEqual(self.classify(path + finish_normally("DISPOSAL_PENDING", seen)),
                                 "SYNTHETIC_FAILED_DISPOSED")
                self.invalid((event("PLAN", "REJECTED", label, seen),))
            self.invalid((event("PLAN", "AUTHORIZED", allocation=seen),))
        self.invalid((event("PLAN", "DISPOSAL_PENDING", "TAKEOVER", "NONE"),))

    def test_ambiguous_partial_and_absent_allocation_after_authorization(self):
        for seen in ALLOC:
            prefix = HAPPY[:1] + (event("AUTHORIZED", "CLEANUP", "FAILURE", seen),)
            self.assertEqual(self.classify(prefix + finish_normally("CLEANUP", seen)),
                             "SYNTHETIC_FAILED_DISPOSED")
            unknown = prefix + (event("CLEANUP", "DISPOSAL_PENDING", "NORMAL", seen),
                                event("DISPOSAL_PENDING", "DISPOSAL_UNCONFIRMED", "FAILURE", seen))
            self.assertEqual(self.classify(unknown), "SYNTHETIC_DISPOSAL_UNCONFIRMED")
            self.invalid(HAPPY[:1] + (event("AUTHORIZED", "REJECTED", "FAILURE", seen),))
            if seen != "KNOWN":
                self.invalid(HAPPY[:1] + (event("AUTHORIZED", "BOOT_VERIFIED", allocation=seen),))

    def test_cumulative_allocation_knowledge_cannot_be_downgraded(self):
        for index in range(2, 9):
            for seen in ("NONE", "SUSPECTED"):
                self.invalid(HAPPY[:index] + (replace(HAPPY[index], allocation=seen),))
        prefix = HAPPY[:1] + (event("AUTHORIZED", "CLEANUP", "FAILURE", "SUSPECTED"),)
        self.invalid(prefix + (event("CLEANUP", "DISPOSAL_PENDING", allocation="NONE"),))
        self.assertEqual(self.classify(prefix + finish_normally("CLEANUP", "KNOWN")),
                         "SYNTHETIC_FAILED_DISPOSED")

    def test_uncertain_release_cannot_be_retried_or_pass(self):
        prefix = HAPPY[:5] + (event("PLACED", "CLEANUP", "RELEASE_UNCERTAIN"),)
        self.assertEqual(self.classify(prefix + finish_normally("CLEANUP", "KNOWN")),
                         "SYNTHETIC_FAILED_DISPOSED")
        self.invalid(prefix + (HAPPY[5],))
        self.invalid(prefix + (event("CLEANUP", "PROBE_RELEASED"),))
        self.invalid(HAPPY[:5] + (event("PLACED", "PROBE_RELEASED", "RELEASE_UNCERTAIN"),))

    def test_takeover_from_every_allocated_phase_is_failure(self):
        for index in range(1, 8):
            path = HAPPY[:index] + (event(HAPPY[index].phase, "DISPOSAL_PENDING", "TAKEOVER"),)
            self.assertEqual(self.classify(path + finish_normally("DISPOSAL_PENDING", "KNOWN")),
                             "SYNTHETIC_FAILED_DISPOSED")

    def test_cleanup_failure_remains_failure_after_confirmed_disposal(self):
        for label in FAIL:
            path = HAPPY[:7] + (event("CLEANUP", "DISPOSAL_PENDING", label), HAPPY[-1])
            self.assertEqual(self.classify(path), "SYNTHETIC_FAILED_DISPOSED")

    def test_late_failure_during_disposal_with_or_without_confirmation(self):
        for label in FAIL:
            self.assertEqual(self.classify(HAPPY[:-1] + (event("DISPOSAL_PENDING", "DISPOSED", label),)),
                             "SYNTHETIC_FAILED_DISPOSED")
            self.assertEqual(self.classify(HAPPY[:-1] + (event("DISPOSAL_PENDING", "DISPOSAL_UNCONFIRMED", label),)),
                             "SYNTHETIC_DISPOSAL_UNCONFIRMED")
        self.invalid(HAPPY[:-1] + (event("DISPOSAL_PENDING", "DISPOSAL_UNCONFIRMED"),))

    def test_all_terminal_states_forbid_follow_up_even_late_disposal(self):
        paths = ((event("PLAN", "REJECTED", "FAILURE", "NONE"),),
                 (event("PLAN", "DISPOSAL_PENDING", "FAILURE", "SUSPECTED"),
                  event("DISPOSAL_PENDING", "DISPOSED", allocation="SUSPECTED")),
                 (event("PLAN", "DISPOSAL_PENDING", "FAILURE", "SUSPECTED"),
                  event("DISPOSAL_PENDING", "DISPOSAL_UNCONFIRMED", "FAILURE", "SUSPECTED")))
        for path in paths:
            self.assertEqual(self.classify(path), expected_result(path))
            for target in STATES:
                for label in LABELS:
                    self.invalid(path + (event(path[-1].successor, target, label),))
            self.invalid(path + (HAPPY[-1],))

    def test_wrong_run_or_grant_at_every_position(self):
        for index in range(9):
            for field in ("run_id", "grant_id"):
                step = replace(HAPPY[index], **{field: "c" * 32})
                self.invalid(HAPPY[:index] + (step,) + HAPPY[index + 1:])

    def test_expected_references_are_valid_distinct_and_exact_type(self):
        bad = (None, True, 1, b"a" * 32, "", "0" * 32, "A" * 32,
               "a" * 31, "a" * 33, "a" * 31 + "\n", "private-marker")
        for field in ("expected_run_id", "expected_grant_id"):
            for value in bad:
                with self.assertRaisesRegex(model.LifecycleError,
                                            "^Invalid synthetic lifecycle expectation$"):
                    self.classify(**{field: value})
        with self.assertRaisesRegex(model.LifecycleError, "^Invalid synthetic lifecycle expectation$"):
            self.classify(expected_grant_id=RUN)

    def test_malformed_records_and_foreign_objects_fail_closed(self):
        class Trap:
            def __eq__(self, other):
                raise AssertionError("foreign equality")

            def __hash__(self):
                raise AssertionError("foreign hash")

            def __len__(self):
                raise AssertionError("foreign len")

        class ForeignString(str):
            def __eq__(self, other):
                raise AssertionError("foreign string equality")

        for field in ("schema", "run_id", "grant_id", "phase", "successor", "outcome", "allocation"):
            for value in (None, True, b"NORMAL", [], {}, Trap(), ForeignString("NORMAL"), "private-marker" * 100):
                self.invalid((replace(HAPPY[0], **{field: value}),))
        for invalid in (None, {}, (), Trap(), object.__new__(model.Event)):
            self.invalid((invalid,))
        for field in ("schema", "run_id", "grant_id", "phase", "successor", "outcome", "allocation"):
            broken = replace(HAPPY[0])
            object.__delattr__(broken, field)
            self.invalid((broken,))
        self.invalid((replace(HAPPY[0], schema=2),))
        self.invalid((replace(HAPPY[0], outcome="PASS"),))

    def test_exact_tuple_and_maximum_length(self):
        class ForeignTuple(tuple):
            def __len__(self):
                raise AssertionError("foreign tuple len")

        for invalid in (None, [], list(HAPPY), iter(HAPPY), ForeignTuple(HAPPY), (), HAPPY + (HAPPY[-1],)):
            self.invalid(invalid)

    def test_fixed_diagnostics_and_stateless_repeatability(self):
        for _ in range(2):
            self.assertEqual(self.classify(), "SYNTHETIC_PASS_PATH")
        changed = tuple(replace(item, run_id="c" * 32, grant_id="d" * 32) for item in HAPPY)
        self.assertEqual(self.classify(changed, expected_run_id="c" * 32, expected_grant_id="d" * 32),
                         "SYNTHETIC_PASS_PATH")
        self.invalid(changed)


if __name__ == "__main__":
    unittest.main()
