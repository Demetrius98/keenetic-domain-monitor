"""Regression tests for the CI gate, using synthetic LLVM counters."""
from pathlib import Path
import tempfile
import unittest

import coverage as gate


class CoverageTests(unittest.TestCase):
    def test_exact_threshold_and_one_uncovered_line(self):
        lines = {Path("example.rs"): {i: i < 9 for i in range(10)}}
        gate.check_thresholds(lines, {})
        lines[Path("example.rs")][8] = False
        with self.assertRaisesRegex(ValueError, "below 90%"):
            gate.check_thresholds(lines, {})

    def test_critical_miss_is_not_hidden_by_other_files(self):
        path = gate.root / "src/probe.rs"
        measured = dict.fromkeys(range(1, len(path.read_text().splitlines()) + 1), True)
        critical = {"probe.rs": ("diagnose",)}
        hits = gate.function_lines(path, "diagnose", measured)
        gate.check_thresholds({path: measured}, critical)
        measured[min(hits)] = False
        with self.assertRaisesRegex(ValueError, "diagnose uncovered"):
            gate.check_thresholds({path: measured}, critical)
        with self.assertRaisesRegex(ValueError, "Missing coverage"):
            gate.check_thresholds({}, critical)
        with self.assertRaisesRegex(ValueError, "no coverage"):
            gate.function_lines(path, "diagnose", {})
        with self.assertRaisesRegex(ValueError, "expected one function"):
            gate.function_lines(path, "missing_function", measured)

    def test_multiline_function_boundaries(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "sample.rs"
            src.write_text("impl X {\n    pub async fn check(\n        &self,\n    ) {\n"
                           "        if true {\n            run();\n        }\n    }\n}\n")
            hits = gate.function_lines(src, "check", {1: False, 6: True, 8: True, 9: False})
            self.assertEqual(hits, {6: True, 8: True})


if __name__ == "__main__":
    unittest.main()
