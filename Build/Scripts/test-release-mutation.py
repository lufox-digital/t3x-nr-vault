#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: Lufox Digital GmbH
"""Offline contracts for the split mutation run and its merged score."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("release-mutation.py")
SPEC = importlib.util.spec_from_file_location("release_mutation", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class MutationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # The reports below are written for two parts, whatever the release uses.
        parts = patch.object(MODULE, "PARTS", 2)
        parts.start()
        self.addCleanup(parts.stop)
        self.root = Path(tmp.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        for index in range(5):
            path = self.root / f"Classes/Nested{index}/File{index}.php"
            path.parent.mkdir(parents=True)
            path.write_text("<?php" + " " * index, encoding="utf-8")
        self.config(50, 50)

    def config(self, msi, covered):
        (self.root / "infection.json5").write_text(
            '{\n    // "minMsi": 1\n    "minMsi": %s,\n    "minCoveredMsi": %s\n}\n' % (msi, covered), encoding="utf-8")

    def report(self, part, skipped=0, absolute=False, file=None, **mutants):
        name = file or MODULE.split(self.root)[part - 1][0]
        name = str(self.root / name) if absolute else name
        data = {key: [{"id": f"{part}-{key}-{i}", "mutator": {
                          "originalFilePath": name, "originalStartLine": 10 + i, "mutatorName": "Plus"}}
                      for i in range(mutants.get(key, 0))] for key in MODULE.COUNTS.values()}
        stats = {count: len(data[key]) for count, key in MODULE.COUNTS.items()}
        stats["skippedCount"] = skipped
        stats["totalMutantsCount"] = sum(stats.values())
        data["stats"] = {**stats, "msi": 0, "mutationCodeCoverage": 0, "coveredCodeMsi": 0}
        self.write(part, data)
        return data

    def write(self, part, data):
        (self.reports / f"infection-{part}.json").write_text(json.dumps(data), encoding="utf-8")

    def merge(self):
        with redirect_stdout(io.StringIO()) as output:
            code = MODULE.merge(self.root, self.reports, self.root / "stage")
        return code, output.getvalue()

    def test_every_source_file_is_in_exactly_one_part(self):
        parts = MODULE.split(self.root)
        self.assertEqual(len(parts), MODULE.PARTS)
        self.assertTrue(all(parts))
        expected = [str(p.relative_to(self.root)) for p in (self.root / "Classes").rglob("*.php")]
        self.assertCountEqual(sum(parts, []), expected)

    def test_counts_and_mutants_of_all_parts_are_added_up(self):
        first = self.report(1, killed=5, escaped=2, uncovered=1, timeouted=1, ignored=2, skipped=3, absolute=True)
        second = self.report(2, killed=3, escaped=1, errored=1, syntaxErrors=1, killedByStaticAnalysis=1)
        code, _ = self.merge()
        self.assertEqual(code, 0)
        merged = json.loads((self.root / "stage/infection.json").read_text(encoding="utf-8"))
        for key in MODULE.COUNTS.values():
            self.assertEqual(merged[key], first[key] + second[key])
        self.assertEqual(merged["stats"]["totalMutantsCount"], 21)
        # 21 mutants without 2 ignored and 3 skipped; 12 detected; 1 not covered.
        self.assertEqual(merged["stats"]["msi"], 75.0)
        self.assertEqual(merged["stats"]["mutationCodeCoverage"], 93.75)
        self.assertEqual(merged["stats"]["coveredCodeMsi"], 80.0)
        summary = (self.root / "stage/infection-summary.log").read_text(encoding="utf-8")
        self.assertTrue(summary.startswith("Total: 21\n"))
        self.assertIn("Escaped: 3\n", summary)

    def test_score_matches_a_report_of_infection(self):
        # Counts and score as Infection 0.35.16 reported them for one full run.
        counts = {**dict.fromkeys((*MODULE.COUNTS, *MODULE.UNLISTED), 0), "totalMutantsCount": 15179,
                  "killedCount": 11669, "escapedCount": 3472, "errorCount": 2, "timeOutCount": 36}
        self.assertEqual(MODULE.score(counts), {"msi": 77.13, "mutationCodeCoverage": 100.0, "coveredCodeMsi": 77.13})

    def test_a_score_below_a_floor_fails_and_keeps_the_report(self):
        self.report(1, killed=9, escaped=1, uncovered=5)
        self.report(2, killed=1, escaped=4)
        for msi, covered, expected in ((50, 66, 0), (51, 66, 1), (50, 67, 1)):
            self.config(msi, covered)
            code, output = self.merge()
            self.assertEqual(code, expected, output)
            self.assertEqual("::error::" in output, bool(expected))
            self.assertTrue((self.root / "stage/infection.json").is_file())

    def test_incomplete_or_foreign_reports_are_refused(self):
        self.report(1, killed=1)
        with self.assertRaises(OSError):
            self.merge()
        self.report(2, killed=1, file=MODULE.split(self.root)[0][0])
        with self.assertRaisesRegex(ValueError, "not in this part"):
            self.merge()
        self.report(2)
        with self.assertRaisesRegex(ValueError, "no mutants"):
            self.merge()
        data = self.report(2, killed=2)
        data["killed"].pop()
        self.write(2, data)
        with self.assertRaisesRegex(ValueError, "killedCount"):
            self.merge()
        data = self.report(2, killed=2)
        data["stats"]["totalMutantsCount"] = 3
        self.write(2, data)
        with self.assertRaisesRegex(ValueError, "do not add up"):
            self.merge()

    def changed(self, **mutants):
        self.report(1, **mutants)
        with redirect_stdout(io.StringIO()) as summary, redirect_stderr(io.StringIO()) as annotation:
            code = MODULE.changed(self.root, self.reports / "infection-1.json")
        self.assertEqual(code, 0)
        return summary.getvalue(), annotation.getvalue()

    def test_changed_lines_name_their_undetected_mutants(self):
        file = MODULE.split(self.root)[0][0]
        for absolute in (False, True):
            summary, _ = self.changed(killed=6, escaped=2, uncovered=1, timeouted=1, absolute=absolute)
            self.assertIn("70.0 % (3 of 10 mutants undetected)", summary)
            self.assertEqual(summary.count("| Plus |"), 3)
            self.assertIn(f"| `{file}:11` | Plus |", summary)

    def test_changed_lines_warn_below_the_floor_only(self):
        for killed, level in ((1, "::notice::"), (0, "::warning::")):
            _, annotation = self.changed(killed=killed, escaped=1)
            self.assertTrue(annotation.startswith(level), annotation)
            self.assertIn("floor for all classes is 50 %", annotation)

    def test_changed_lines_without_mutants_have_no_score(self):
        self.assertEqual(self.changed(), ("No mutants in the changed lines that tests reach.\n", ""))
        (self.reports / "infection-1.json").unlink()
        with redirect_stdout(io.StringIO()) as summary:
            self.assertEqual(MODULE.changed(self.root, self.reports / "infection-1.json"), 0)
        self.assertEqual(summary.getvalue(), "No mutants in the changed lines that tests reach.\n")


if __name__ == "__main__":
    unittest.main()
