"""CPU-stat key compatibility; ordinary files, never write real cgroupfs."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_cgroup_leaf as cgroup


BASE = ("usage_usec 10\nuser_usec 7\nsystem_usec 3\nnice_usec 0\n"
        "nr_periods 0\nnr_throttled 0\nthrottled_usec 0\nnr_bursts 0\nburst_usec 0\n")
FORCE_IDLE = "core_sched.force_idle_usec"


class CgroupCpuStatTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.group = Path(temp.name).resolve()
        self.expected = cgroup.controls(cgroup.Limits(128 * 1024**2, 32, 50000, 100000))
        values = dict(self.expected, **{
            "cgroup.type": "domain", "cgroup.events": "populated 0\nfrozen 0",
            "cgroup.procs": "", "memory.events": "max 0\noom 0\noom_kill 0",
            "pids.events": "max 0", "pids.current": "0", "cpu.stat": BASE,
            "memory.current": "0", "memory.peak": "0", "cgroup.kill": "",
        })
        for name, value in values.items():
            (self.group / name).write_text(value, encoding="ascii")

    def test_real_verifier_accepts_optional_kernel_stat_in_any_row_order(self):
        # Actual verify_leaf/read_control with ordinary files. The optional key
        # is emitted by kernels built with CONFIG_SCHED_CORE, not all kernels.
        for raw in (BASE, BASE + FORCE_IDLE + " 0\n", FORCE_IDLE + " 19\n" + BASE):
            with self.subTest(raw=raw):
                (self.group / "cpu.stat").write_text(raw, encoding="ascii")
                cgroup.verify_leaf(self.group, self.expected)
                self.assertEqual((self.group / "cgroup.kill").read_bytes(), b"")

    def test_optional_stat_still_requires_unique_unsigned_counter_and_usage(self):
        for raw in (BASE + FORCE_IDLE + " -1\n", BASE + FORCE_IDLE + " 01\n",
                    BASE + FORCE_IDLE + " max\n", BASE + FORCE_IDLE + " 18446744073709551616\n",
                    BASE + FORCE_IDLE + " 1 extra\n", BASE + FORCE_IDLE + "\n",
                    BASE + FORCE_IDLE + " 0\n" + FORCE_IDLE + " 1\n",
                    BASE + "usage_usec 1\n", FORCE_IDLE + " 0\n",
                    BASE + "other.dotted_key 0\n", BASE + FORCE_IDLE + ".extra 0\n",
                    BASE + "../" + FORCE_IDLE + " 0\n"):
            with self.subTest(raw=raw):
                (self.group / "cpu.stat").write_text(raw, encoding="ascii")
                with self.assertRaises(cgroup.CgroupError) as failure:
                    cgroup.verify_leaf(self.group, self.expected)
                self.assertEqual(cgroup.diagnostic_record(failure.exception),
                                 ("check-cpu-stat", "cpu.stat", "policy", None))
                self.assertEqual((self.group / "cgroup.kill").read_bytes(), b"")

    def test_dotted_key_does_not_change_other_control_grammars(self):
        for name, operation in (("cgroup.events", "check-events"),
                                ("memory.events", "check-memory-events"),
                                ("pids.events", "check-pid-events")):
            path = self.group / name
            original = path.read_text(encoding="ascii")
            try:
                path.write_text(original + "\n" + FORCE_IDLE + " 0\n", encoding="ascii")
                with self.subTest(control=name), self.assertRaises(cgroup.CgroupError) as failure:
                    cgroup.verify_leaf(self.group, self.expected)
                self.assertEqual(cgroup.diagnostic_record(failure.exception),
                                 (operation, name, "policy", None))
            finally:
                path.write_text(original, encoding="ascii")
        with self.assertRaises(cgroup.CgroupError):
            cgroup.counters(BASE + FORCE_IDLE + " 0\n", {"usage_usec"})


if __name__ == "__main__":
    unittest.main()
