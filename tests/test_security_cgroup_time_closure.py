"""Literal independent synthetic clock, registry and source-window fixtures."""

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_cgroup_time_closure import (Anchor, Cut, Event, Registry, Scope, Source, TrustError,
                                          Window, classify_late_negative, verify_closure)


def digest(label, value):
    return hashlib.sha256(label.encode("ascii") + b"\0" + json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


class TimeClosureTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope("1" * 32, "2" * 32, "3" * 32, "4" * 32, "5" * 64,
                           9, "6" * 64, "7" * 32, 60, 85)
        self.scope_hash = digest("d5g-scope-v1", asdict(self.scope))
        self.sources = tuple(Source(c * 32, "8" * 32, actor * 32, role, key * 64, 50, 120, False)
                             for c, actor, role, key in (
                                 ("a", "b", "DISPOSITION_OBSERVER", "c"),
                                 ("d", "e", "RUNTIME_OBSERVER", "f"),
                                 ("1", "2", "SAFETY_OBSERVER", "3")))
        self.registry = Registry(self.scope_hash, 4, 7, 76, self.sources)
        self.events = (self.event(0, 1, "9", 78, 79), self.event(1, 1, "a", 68, 69),
                       self.event(1, 2, "b", 70, 71))
        self.cut = self.make_cut(self.registry, (self.events[:1], self.events[1:], ()))
        self.anchor = self.make_anchor(self.registry, self.cut)

    def event(self, index, sequence, identity, lower, upper, kind="OBSERVATION"):
        s = self.sources[index]
        return Event(self.scope_hash, s.source_id, s.source_epoch, s.key_sha256, sequence,
                     identity * 32, lower, upper, kind, "4" * 64)

    def make_cut(self, registry, portions, *, lower=80, upper=81, sequence=8):
        windows = tuple(Window(s.source_id, s.source_epoch, len(events), digest("d5g-window-v1", {
            "scope_sha256": self.scope_hash, "source_id": s.source_id,
            "source_epoch": s.source_epoch, "events": [asdict(e) for e in events]}))
            for s, events in zip(registry.sources, portions))
        return Cut(self.scope_hash, registry.revision, digest("d5g-registry-v1", asdict(registry)), sequence,
                   lower, upper, windows)

    def make_anchor(self, registry, cut, *, lower=82, upper=83, sequence=9):
        return Anchor(self.scope, sequence, lower, upper, registry.revision,
                      digest("d5g-registry-v1", asdict(registry)), digest("d5g-cut-v1", asdict(cut)))

    def verify(self, **changes):
        args = dict(anchor=self.anchor, registry=self.registry, cut=self.cut, events=self.events)
        return verify_closure(**{**args, **changes})

    def rejected(self, code, **changes):
        with self.assertRaisesRegex(TrustError, "^" + code + "$"):
            self.verify(**changes)

    def nominated(self, registry=None, cut=None, events=None, **clock):
        registry = self.registry if registry is None else registry
        cut = self.cut if cut is None else cut
        events = self.events if events is None else events
        return dict(anchor=self.make_anchor(registry, cut, **clock), registry=registry, cut=cut, events=events)

    def late(self, event, *, registry=None, cut=None, lower=98, upper=99, sequence=12, expected=None):
        registry = replace(self.registry, revision=5, clock_sequence=11, observed_tick=96) if registry is None else registry
        cut = self.cut if cut is None else cut
        anchor = self.make_anchor(registry, cut, lower=lower, upper=upper, sequence=sequence)
        expected = digest("d5g-late-v1", asdict(event)) if expected is None else expected
        return classify_late_negative(anchor, registry, cut, event, expected_event_sha256=expected)

    def late_rejected(self, code, event, **changes):
        with self.assertRaisesRegex(TrustError, "^" + code + "$"):
            self.late(event, **changes)

    def test_exact_closure_repeat_no_token(self):
        self.assertIsNone(self.verify())
        self.assertIsNone(self.verify())
        self.assertIsNone(self.verify(**self.nominated(lower=81, upper=82)))
        self.assertIsNone(self.verify(**self.nominated(lower=80, upper=81, sequence=8)))
        self.assertIsNone(self.verify(**self.nominated(lower=83, upper=84)))

    def test_empty_and_maximal_explicit_windows(self):
        empty = self.make_cut(self.registry, ((), (), ()))
        self.assertIsNone(self.verify(**self.nominated(cut=empty, events=())))
        portions = tuple(tuple(replace(self.event(i, n, "a", 68, 68), evidence_id=f"{i*8+n:032x}")
                               for n in range(1, 9)) for i in range(3))
        cut = self.make_cut(self.registry, portions)
        self.assertIsNone(self.verify(**self.nominated(cut=cut, events=sum(portions, ()))))
        self.rejected("INVALID_NOMINATION", events=sum(portions, ()) + (self.events[0],))

    def test_stale_and_substituted_registry(self):
        for field, value in (("revision", 3), ("scope_sha256", "a" * 64), ("observed_tick", 75)):
            with self.subTest(field=field):
                self.rejected("REGISTRY_MISMATCH", registry=replace(self.registry, **{field: value}))
        registry = replace(self.registry, observed_tick=74)
        cut = replace(self.cut, registry_sha256=digest("d5g-registry-v1", asdict(registry)))
        self.rejected("STALE_REGISTRY", **self.nominated(registry, cut))
        registry = replace(self.registry, observed_tick=75)
        cut = replace(self.cut, registry_sha256=digest("d5g-registry-v1", asdict(registry)))
        self.assertIsNone(self.verify(**self.nominated(registry, cut)))
        self.rejected("REGISTRY_MISMATCH", **self.nominated(replace(self.registry, revision=5)))

    def test_clock_sequence_interval_and_registry_order(self):
        for clock in (dict(lower=80, upper=82), dict(sequence=7), dict(sequence=8),
                      dict(lower=79, upper=80), dict(lower=82, upper=85), dict(lower=83, upper=82),
                      dict(lower=True), dict(sequence=True), dict(sequence=0)):
            with self.subTest(clock=clock):
                code = "TIME_ORDER" if clock in (dict(lower=80, upper=82), dict(sequence=7),
                                                dict(sequence=8), dict(lower=79, upper=80)) else "INVALID_NOMINATION"
                self.rejected(code, **self.nominated(**clock))
        for tick, seq in ((83, 7), (76, 10), (76, 9), (76, 8), (81, 7)):
            registry = replace(self.registry, observed_tick=tick, clock_sequence=seq)
            cut = replace(self.cut, registry_sha256=digest("d5g-registry-v1", asdict(registry)))
            self.rejected("TIME_ORDER", **self.nominated(registry, cut))
        registry = replace(self.registry, observed_tick=80, clock_sequence=8)
        cut = replace(self.cut, registry_sha256=digest("d5g-registry-v1", asdict(registry)))
        self.assertIsNone(self.verify(**self.nominated(registry, cut)))

    def test_deadline_and_cut_freshness(self):
        registry = replace(self.registry, observed_tick=80)
        cut = self.make_cut(registry, (self.events[:1], self.events[1:], ()), lower=84, upper=84)
        self.assertIsNone(self.verify(**self.nominated(registry, cut, lower=85, upper=86)))
        cut = replace(cut, upper=85)
        self.rejected("DEADLINE", **self.nominated(registry, cut, lower=85, upper=86))
        self.rejected("STALE_CUT", **self.nominated(registry, self.make_cut(registry, (self.events[:1], self.events[1:], ())),
                                                   lower=84, upper=85))
        cut = replace(self.cut, lower=58, upper=59)
        self.rejected("DEADLINE", **self.nominated(cut=cut))

    def test_cut_binding_and_missing_windows(self):
        for cut in (replace(self.cut, scope_sha256="9" * 64), replace(self.cut, registry_revision=5),
                    replace(self.cut, lower=79),
                    replace(self.cut, windows=self.cut.windows[::-1])):
            self.rejected("CUT_MISMATCH", cut=cut)
        for windows in ((), self.cut.windows[:-1], list(self.cut.windows),
                        (self.cut.windows[0], self.cut.windows[0], self.cut.windows[2])):
            self.rejected("INVALID_NOMINATION", **self.nominated(cut=replace(self.cut, windows=windows)))
        self.rejected("SOURCE_MISMATCH", **self.nominated(cut=replace(self.cut, windows=self.cut.windows[::-1])))
        self.rejected("CUT_MISMATCH", anchor=replace(self.anchor, cut_sha256="b" * 64))

    def test_missing_repeated_reordered_and_substituted_events(self):
        for events in (self.events[:-1], self.events + (self.events[-1],),
                       (self.events[0], self.events[2], self.events[1]),
                       (self.events[0], self.events[1], self.events[1])):
            self.rejected("WINDOW_MISMATCH", events=events)
        for field, value in (("evidence_sha256", "9" * 64), ("evidence_id", "c" * 32), ("lower", 77)):
            event = replace(self.events[0], **{field: value})
            self.rejected("WINDOW_MISMATCH", events=(event, *self.events[1:]))
        for field, value in (("source_id", "9" * 32), ("source_epoch", "9" * 32),
                             ("key_sha256", "9" * 64), ("scope_sha256", "9" * 64)):
            event = replace(self.events[0], **{field: value})
            self.rejected("SOURCE_MISMATCH", events=(event, *self.events[1:]))
        # Even a newly nominated commitment may not hide a gap or duplicate identity.
        for event in (replace(self.events[2], sequence=3), replace(self.events[2], evidence_id=self.events[0].evidence_id)):
            events = (*self.events[:2], event)
            cut = self.make_cut(self.registry, (events[:1], events[1:], ()))
            self.rejected("WINDOW_MISMATCH", **self.nominated(cut=cut, events=events))

    def test_source_time_order_and_negative_fact(self):
        for event in (replace(self.events[2], lower=68, upper=70), replace(self.events[2], lower=80, upper=81),
                      replace(self.events[1], lower=59, upper=60)):
            events = (self.events[0], event, self.events[2]) if event.sequence == 1 else (*self.events[:2], event)
            cut = self.make_cut(self.registry, (events[:1], events[1:], ()))
            self.rejected("TIME_ORDER", **self.nominated(cut=cut, events=events))
        for kind in ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN", "RESTART", "CONTRADICTION"):
            event = self.event(2, 1, "c", 75, 76, kind)
            cut = self.make_cut(self.registry, (self.events[:1], self.events[1:], (event,)))
            self.rejected("NEGATIVE_FACT", **self.nominated(cut=cut, events=(*self.events, event)))
        event = replace(self.events[0], kind="FAILURE")
        cut = self.make_cut(self.registry, ((event,), self.events[1:], ()))
        self.rejected("SOURCE_MISMATCH", **self.nominated(cut=cut, events=(event, *self.events[1:])))

    def test_source_eligibility_and_distinctness(self):
        for source in (replace(self.sources[0], revoked=True), replace(self.sources[0], valid_from=79),
                       replace(self.sources[0], valid_until=83), replace(self.sources[0], valid_from=81)):
            registry = replace(self.registry, sources=(source, *self.sources[1:]))
            cut = self.make_cut(registry, (self.events[:1], self.events[1:], ()))
            self.rejected("KEY_INELIGIBLE", **self.nominated(registry, cut))
        registry = replace(self.registry, sources=(*self.sources[:2], replace(self.sources[2], revoked=True)))
        cut = self.make_cut(registry, (self.events[:1], self.events[1:], ()))
        self.rejected("KEY_INELIGIBLE", **self.nominated(registry, cut))
        for field in ("source_id", "actor", "key_sha256"):
            source = replace(self.sources[0], **{field: getattr(self.sources[1], field)})
            registry = replace(self.registry, sources=(source, *self.sources[1:]))
            self.rejected("INVALID_NOMINATION", **self.nominated(registry))
        self.rejected("INVALID_NOMINATION", **self.nominated(replace(self.registry, sources=self.sources[::-1])))

    def test_late_negative_order_matrix_after_experiment_expiry(self):
        for kind in ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN", "RESTART", "CONTRADICTION"):
            for lower, upper, order in ((78, 79, "pre"), (80, 80, "pre"), (80, 81, "ambiguous"),
                                       (81, 82, "ambiguous"), (82, 83, "post")):
                with self.subTest(kind=kind, lower=lower, upper=upper):
                    expected = ("WITHDRAW_RELIANCE" if kind == "CONTRADICTION" or order == "pre" else
                                "AFTER_CUT_CANCEL_NO_REOPEN" if kind == "CANCELLED" and order == "post" else
                                "BLOCK_RELIANCE")
                    self.assertEqual(self.late(self.event(2, 1, "c", lower, upper, kind)), expected)

    def test_late_independent_of_unrelated_revocation_and_closure_age(self):
        registry = replace(self.registry, revision=5, clock_sequence=11, observed_tick=96,
                           sources=(replace(self.sources[0], revoked=True), replace(self.sources[1], valid_until=90), self.sources[2]))
        event = self.event(2, 1, "c", 75, 76, "FAILURE")
        self.assertEqual(self.late(event, registry=registry), "WITHDRAW_RELIANCE")
        registry = replace(registry, sources=(*registry.sources[:2], replace(self.sources[2], revoked=True)))
        self.late_rejected("KEY_INELIGIBLE", event, registry=registry)
        self.late_rejected("STALE_REGISTRY", event, registry=replace(registry, observed_tick=90))
        self.late_rejected("EVENT_MISMATCH", event, expected="a" * 64)
        self.late_rejected("SOURCE_MISMATCH", self.event(0, 1, "c", 75, 76, "FAILURE"))
        self.late_rejected("SOURCE_MISMATCH", replace(event, kind="OBSERVATION"))
        self.late_rejected("TIME_ORDER", replace(event, lower=98, upper=99))

    def test_late_after_cut_sequence_contradiction_and_rotation(self):
        prior = self.event(2, 1, "c", 75, 76)
        cut = self.make_cut(self.registry, (self.events[:1], self.events[1:], (prior,)))
        event = replace(prior, lower=82, upper=83, kind="CANCELLED")
        self.assertEqual(self.late(event, cut=cut), "BLOCK_RELIANCE")
        self.assertEqual(self.late(replace(event, sequence=2), cut=cut), "AFTER_CUT_CANCEL_NO_REOPEN")
        fresh_source = replace(self.sources[2], source_epoch="9" * 32, key_sha256="9" * 64)
        registry = replace(self.registry, revision=5, clock_sequence=11, observed_tick=96,
                           sources=(*self.sources[:2], fresh_source))
        self.assertEqual(self.late(replace(event, source_epoch=fresh_source.source_epoch,
                                           key_sha256=fresh_source.key_sha256), registry=registry, cut=cut),
                         "AFTER_CUT_CANCEL_NO_REOPEN")

    def test_missing_slots_and_uninitialized_exact_types(self):
        roots = (("anchor", self.anchor), ("registry", self.registry), ("cut", self.cut))
        with patch("security_cgroup_time_closure._digest", side_effect=AssertionError("digest on invalid scope")) as unused:
            # Replace only for malformed anchor/scope: they must fail before any digest.
            for obj in (self.anchor.scope,):
                for field in obj.__slots__:
                    malformed = replace(obj)
                    object.__delattr__(malformed, field)
                    self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, scope=malformed))
                self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, scope=object.__new__(type(obj))))
            unused.assert_not_called()
        for name, obj in roots:
            for field in obj.__slots__:
                malformed = replace(obj)
                object.__delattr__(malformed, field)
                self.rejected("INVALID_NOMINATION", **{name: malformed})
            self.rejected("INVALID_NOMINATION", **{name: object.__new__(type(obj))})
        for obj, change in ((self.sources[0], lambda o: dict(registry=replace(self.registry, sources=(o, *self.sources[1:])))),
                            (self.cut.windows[0], lambda o: dict(cut=replace(self.cut, windows=(o, *self.cut.windows[1:])))),
                            (self.events[0], lambda o: dict(events=(o, *self.events[1:])))):
            for field in obj.__slots__:
                malformed = replace(obj)
                object.__delattr__(malformed, field)
                self.rejected("INVALID_NOMINATION", **change(malformed))
            self.rejected("INVALID_NOMINATION", **change(object.__new__(type(obj))))

    def test_foreign_types_not_coerced(self):
        class Trap:
            def __getattribute__(self, _):
                raise AssertionError("foreign attribute access")
            def __eq__(self, _):
                raise AssertionError("foreign equality")
            def __hash__(self):
                raise AssertionError("foreign hashing")
            def __iter__(self):
                raise AssertionError("foreign iteration")
        for name in ("anchor", "registry", "cut", "events"):
            self.rejected("INVALID_NOMINATION", **{name: Trap()})
        for field in self.scope.__slots__:
            self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, scope=replace(self.scope, **{field: Trap()})))
        for field in self.anchor.__slots__:
            self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, **{field: Trap()}))
        for field in self.registry.__slots__:
            self.rejected("INVALID_NOMINATION", registry=replace(self.registry, **{field: Trap()}))
        for field in self.cut.__slots__:
            self.rejected("INVALID_NOMINATION", cut=replace(self.cut, **{field: Trap()}))
        for field in self.sources[0].__slots__:
            self.rejected("INVALID_NOMINATION", registry=replace(self.registry, sources=(replace(self.sources[0], **{field: Trap()}), *self.sources[1:])))
        for field in self.cut.windows[0].__slots__:
            self.rejected("INVALID_NOMINATION", cut=replace(self.cut, windows=(replace(self.cut.windows[0], **{field: Trap()}), *self.cut.windows[1:])))
        for field in self.events[0].__slots__:
            self.rejected("INVALID_NOMINATION", events=(replace(self.events[0], **{field: Trap()}), *self.events[1:]))

    def test_exact_scope_and_source_registry_binding(self):
        for field in ("authority", "authority_epoch", "run_id", "grant_id", "clock_epoch",
                      "envelope_sha256", "head_sha256", "head_version", "not_before", "expires"):
            value = getattr(self.scope, field)
            changed = "9" * len(value) if type(value) is str else value + 1
            self.rejected("REGISTRY_MISMATCH", anchor=replace(self.anchor, scope=replace(self.scope, **{field: changed})))
        for field, value in (("source_id", "9" * 32), ("source_epoch", "9" * 32), ("actor", "9" * 32),
                             ("key_sha256", "9" * 64), ("valid_from", 51), ("valid_until", 119), ("revoked", True)):
            source = replace(self.sources[0], **{field: value})
            self.rejected("REGISTRY_MISMATCH", registry=replace(self.registry, sources=(source, *self.sources[1:])))
        for field, value in (("source_id", "9" * 32), ("source_epoch", "9" * 32),
                             ("last_sequence", 0), ("transcript_sha256", "9" * 64)):
            window = replace(self.cut.windows[0], **{field: value})
            self.rejected("CUT_MISMATCH", cut=replace(self.cut, windows=(window, *self.cut.windows[1:])))

    def test_late_exact_event_binding_and_cut_substitution(self):
        event = self.event(2, 1, "c", 75, 76, "CANCELLED")
        registry = replace(self.registry, revision=5, clock_sequence=11, observed_tick=96)
        anchor = self.make_anchor(registry, self.cut, lower=98, upper=99, sequence=12)
        expected = digest("d5g-late-v1", asdict(event))
        self.assertEqual(classify_late_negative(anchor, registry, self.cut, event, expected_event_sha256=expected),
                         "WITHDRAW_RELIANCE")
        for field, value in (("source_id", "9" * 32), ("source_epoch", "9" * 32), ("key_sha256", "9" * 64),
                             ("sequence", 2), ("evidence_id", "d" * 32), ("lower", 74), ("upper", 77),
                             ("kind", "FAILURE"), ("evidence_sha256", "9" * 64)):
            self.late_rejected("EVENT_MISMATCH", replace(event, **{field: value}), expected=expected)
        for invalid in (None, b"a" * 64, "0" * 64, "A" * 64, "a" * 4097, True):
            with self.assertRaisesRegex(TrustError, "^INVALID_NOMINATION$"):
                classify_late_negative(anchor, registry, self.cut, event, expected_event_sha256=invalid)
        with self.assertRaisesRegex(TrustError, "^CUT_MISMATCH$"):
            classify_late_negative(anchor, registry, replace(self.cut, lower=79), event, expected_event_sha256=expected)

    def test_historical_registry_revision_not_rolled_back_or_reused(self):
        event = self.event(2, 1, "c", 75, 76, "FAILURE")
        for revision in (3, 4):
            registry = replace(self.registry, revision=revision, clock_sequence=11, observed_tick=96)
            self.late_rejected("REGISTRY_MISMATCH", event, registry=registry)
        cut = replace(self.cut, registry_revision=3)
        self.rejected("REGISTRY_MISMATCH", **self.nominated(cut=cut))
        # Equal revision is permitted only with exact original snapshot bytes, still fresh.
        self.assertEqual(self.late(event, registry=self.registry, lower=82, upper=83, sequence=9),
                         "WITHDRAW_RELIANCE")

    def test_late_registry_clock_order_against_historical_cut(self):
        # Reproduce the review's exact historic/current clock boundaries.
        self.scope = replace(self.scope, not_before=20, expires=42)
        self.scope_hash = digest("d5g-scope-v1", asdict(self.scope))
        self.sources = tuple(replace(s, valid_from=5, valid_until=100) for s in self.sources)
        historic = Registry(self.scope_hash, 12, 100, 30, self.sources)
        portions = ((self.event(0, 1, "9", 25, 26),),
                    (self.event(1, 1, "a", 26, 27),),
                    (self.event(2, 1, "b", 27, 28),))
        cut = self.make_cut(historic, portions, lower=34, upper=35, sequence=101)
        anchor = self.make_anchor(historic, cut, lower=36, upper=37, sequence=102)
        self.assertIsNone(verify_closure(anchor, historic, cut, sum(portions, ())))

        # All samples are fresh at current [40,41]; only their relation to
        # the historical [34,35] cut differs. Include both exact endpoints.
        for seq, allowed, denied in (
                (100, (33, 34), (35, 36, 37, 38, 39, 40)),
                (101, (34,), (33, 35, 36, 37, 38, 39, 40)),
                (102, (35, 36, 37, 38, 39, 40), (33, 34))):
            for kind in ("FAILURE", "CANCELLED", "EXPIRED", "TAKEOVER", "RELEASE_UNCERTAIN", "RESTART", "CONTRADICTION"):
                event = self.event(2, 2, "c", 36, 37, kind)
                expected = ("WITHDRAW_RELIANCE" if kind == "CONTRADICTION" else
                            "AFTER_CUT_CANCEL_NO_REOPEN" if kind == "CANCELLED" else "BLOCK_RELIANCE")
                for tick in allowed:
                    with self.subTest(sequence=seq, tick=tick, kind=kind):
                        registry = replace(historic, revision=13, clock_sequence=seq, observed_tick=tick)
                        self.assertEqual(self.late(event, registry=registry, cut=cut,
                                                   lower=40, upper=41, sequence=104), expected)
                for tick in denied:
                    with self.subTest(sequence=seq, tick=tick, kind=kind):
                        registry = replace(historic, revision=13, clock_sequence=seq, observed_tick=tick)
                        self.late_rejected("TIME_ORDER", event, registry=registry, cut=cut,
                                           lower=40, upper=41, sequence=104)

    def test_exact_types_and_maximum_counter(self):
        class ForeignAnchor(Anchor):
            pass
        class ForeignTuple(tuple):
            pass
        class ForeignInt(int):
            pass
        class ForeignStr(str):
            pass
        self.rejected("INVALID_NOMINATION", anchor=ForeignAnchor(**asdict(self.anchor)))
        self.rejected("INVALID_NOMINATION", events=ForeignTuple(self.events))
        self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, sequence=ForeignInt(9)))
        self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, cut_sha256=ForeignStr(self.anchor.cut_sha256)))
        registry = replace(self.registry, revision=(1 << 32) - 1, clock_sequence=(1 << 32) - 3)
        cut = self.make_cut(registry, (self.events[:1], self.events[1:], ()), sequence=(1 << 32) - 2)
        self.assertIsNone(self.verify(**self.nominated(registry, cut, sequence=(1 << 32) - 1)))

    def test_bounds_and_scalar_types(self):
        for value in (0, -1, True, 1 << 32, 9.0, "9"):
            self.rejected("INVALID_NOMINATION", anchor=replace(self.anchor, sequence=value))
            self.rejected("INVALID_NOMINATION", events=(replace(self.events[0], sequence=value), *self.events[1:]))
        for value in ("0" * 32, "A" * 32, "a" * 31, "a" * 4097, b"a" * 32):
            self.rejected("INVALID_NOMINATION", events=(replace(self.events[0], evidence_id=value), *self.events[1:]))
        for value in (9, -1, True, 1 << 32):
            window = replace(self.cut.windows[0], last_sequence=value)
            self.rejected("INVALID_NOMINATION", cut=replace(self.cut, windows=(window, *self.cut.windows[1:])))
        for events in (list(self.events), b"", None, (object(), *self.events[1:])):
            self.rejected("INVALID_NOMINATION", events=events)


if __name__ == "__main__":
    unittest.main()
