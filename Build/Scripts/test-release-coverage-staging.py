#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: Lufox Digital GmbH
"""Execute the workflow's coverage staging shell against producer outcomes."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-evidence.yml"


def coverage_step(name):
    """Read one literal shell step in coverage-merge without a YAML dependency."""
    lines = WORKFLOW.read_text().splitlines()
    job_start = lines.index("  coverage-merge:") + 1
    job_end = next((index for index in range(job_start, len(lines))
                    if re.fullmatch(r"  [a-z][a-z0-9-]*:", lines[index])), len(lines))
    job = lines[job_start:job_end]
    starts = [index for index, line in enumerate(job)
              if line == "      - name: " + name]
    if len(starts) != 1:
        raise ValueError("Expected exactly one named coverage-merge step: " + name)
    start = starts[0]
    end = next((index for index in range(start + 1, len(job))
                if job[index].startswith("      - ")), len(job))
    step = job[start:end]
    run = step.index("        run: |")
    bindings = {}
    if "        env:" in step[:run]:
        env = step.index("        env:")
        for line in step[env + 1:run]:
            match = re.fullmatch(r"          ([A-Z_]+): (.+)", line)
            if match is None or match[1] in bindings:
                raise ValueError("Unsupported or duplicate staging environment binding")
            bindings[match[1]] = match[2]
    shell_lines = []
    for line in step[run + 1:]:
        if not line:
            shell_lines.append("")
        elif line.startswith("          "):
            shell_lines.append(line[10:])
        elif line.lstrip().startswith("#"):
            break
        else:
            raise ValueError("Expected a literal inline shell block")
    return bindings, "\n".join(shell_lines) + "\n"


class CoverageStagingTest(unittest.TestCase):
    def run_step(self, name="Stage coverage artifacts", **outcomes):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        coverage = directory / ".Build/coverage"
        coverage.mkdir(parents=True)
        reports = {"clover.xml": "<coverage>original report</coverage>\n",
                   "coverage-text.txt": "original coverage metrics\n"}
        for report, content in reports.items():
            (coverage / report).write_text(content)
        environment = dict(os.environ)
        environment.update(PLAN="success", UNIT="success", FUNCTIONAL="success",
                           COMPLETE="true", MERGE="success", SUPPORTED="true", MISSING="")
        environment.update(outcomes)
        _, shell = coverage_step(name)
        result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", shell],
                                cwd=directory, env=environment, capture_output=True,
                                text=True, timeout=10)
        self.assertEqual({report: (coverage / report).read_text() for report in reports}, reports,
                         "Staging must preserve the original diagnostic reports")
        staged = {path.name: path.read_text() for path in (directory / "stage").glob("*")}
        return result, staged, reports

    def test_actual_staging_environment_binds_producer_and_merge_results(self):
        bindings, _ = coverage_step("Stage coverage artifacts")
        self.assertEqual(bindings, {
            "PLAN": "${{ needs.coverage-plan.result }}",
            "UNIT": "${{ needs.coverage-unit.result }}",
            "FUNCTIONAL": "${{ needs.coverage-functional.result }}",
            "COMPLETE": "${{ steps.parts.outputs.complete }}",
            "MERGE": "${{ steps.merge.outcome }}",
        })

    def check_parts(self, plan, files):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            coverage = directory / ".Build/coverage"
            coverage.mkdir(parents=True)
            for file, content in files.items():
                (coverage / file).write_text(content)
            bindings, shell = coverage_step("Check every coverage part arrived")
            self.assertEqual(bindings, {"PARTS": "${{ needs.coverage-plan.outputs.parts }}"})
            output = directory / "output"
            output.touch()
            result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", shell],
                                    cwd=directory, env=dict(os.environ, PARTS=plan, GITHUB_OUTPUT=str(output)),
                                    capture_output=True, text=True, timeout=10)
            return result.returncode, output.read_text()

    def test_merge_requires_exactly_the_planned_unit_and_functional_parts(self):
        plan = '["unit-Hook-1.cov","functional-1.cov","functional-2.cov"]'
        complete = {"unit-Hook-1.cov": "a", "functional-1.cov": "b", "functional-2.cov": "c"}
        self.assertEqual(self.check_parts(plan, complete), (0, "complete=true\n"))
        for missing in complete:
            with self.subTest(missing=missing):
                code, output = self.check_parts(plan, {k: v for k, v in complete.items() if k != missing})
                self.assertEqual(code, 1)
                self.assertIn("complete=false\nmissing=" + missing, output)
        self.assertEqual(self.check_parts(plan, dict(complete, **{"functional-2.cov": ""}))[0], 1)
        self.assertEqual(self.check_parts(plan, dict(complete, **{"unit-Extra.cov": "x"}))[0], 1)

    def test_every_coverage_job_refuses_a_commit_the_plan_did_not_split(self):
        text = WORKFLOW.read_text()
        jobs = dict(re.findall(r"(?ms)^  ([a-z][a-z0-9-]*):\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
                               text[text.index("\njobs:\n") + 7:]))
        guard = re.compile(r"      - name: Check the planned commit\n        env:\n"
                           r"          COMMIT: \${\{ needs\.coverage-plan\.outputs\.commit \}\}\n"
                           r"        run: \|\n((?:          .*\n)+)")
        with tempfile.TemporaryDirectory() as name:
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"]
            # In a Git hook, GIT_DIR and its siblings point to the calling repository.
            clean = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            subprocess.run(["git", "init", "-q", name], check=True, env=clean)
            subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "x"], cwd=name, check=True, env=clean)
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=name, check=True, env=clean,
                                  capture_output=True, text=True).stdout.strip()
            for job in ("coverage-unit", "coverage-functional", "coverage-merge"):
                steps = guard.findall(jobs[job])
                self.assertEqual(len(steps), 1, job)
                self.assertLess(jobs[job].index("Check the planned commit"), jobs[job].index("composer install"))
                for commit, expected in ((head, 0), ("0" * 40, 1), ("", 1)):
                    with self.subTest(job=job, commit=commit):
                        result = subprocess.run(["bash", "-e", "-c", steps[0]], cwd=name, check=False,
                                                env=dict(clean, COMMIT=commit), capture_output=True)
                        self.assertEqual(result.returncode, expected)

    def test_empty_or_unreadable_part_plan_never_counts_as_complete(self):
        for plan in ("[]", "", "null"):
            with self.subTest(plan=plan):
                code, output = self.check_parts(plan, {})
                self.assertNotEqual(code, 0)
                self.assertNotIn("complete=true", output)

    def test_complete_success_stages_both_original_reports(self):
        result, staged, reports = self.run_step()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(staged, reports)

    def test_failed_or_missing_producer_result_stages_nothing(self):
        for producer in ("UNIT", "FUNCTIONAL"):
            for outcome in ("failure", "cancelled", "skipped", ""):
                with self.subTest(producer=producer, outcome=outcome):
                    result, staged, _ = self.run_step(**{producer: outcome})
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(staged, {}, "Unsuccessful producer output must remain diagnostic only")

    def test_failed_or_missing_plan_or_merge_stages_nothing(self):
        for producer in ("PLAN", "MERGE"):
            for outcome in ("failure", "cancelled", "skipped", ""):
                with self.subTest(producer=producer, outcome=outcome):
                    result, staged, _ = self.run_step(**{producer: outcome})
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(staged, {})

    def test_incomplete_or_missing_part_set_stages_nothing(self):
        for complete in ("false", "", "TRUE"):
            with self.subTest(complete=complete):
                result, staged, _ = self.run_step(COMPLETE=complete)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(staged, {})

    def test_historical_unsupported_release_stages_nothing_and_stays_supported(self):
        outcomes = {"SUPPORTED": "false", "UNIT": "skipped", "FUNCTIONAL": "skipped",
                    "COMPLETE": "", "MERGE": "skipped"}
        result, staged, _ = self.run_step(**outcomes)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(staged, {})
        result, _, _ = self.run_step("Report coverage outcome", **outcomes)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_failed_producer_still_fails_the_actual_final_gate(self):
        for producer in ("UNIT", "FUNCTIONAL"):
            with self.subTest(producer=producer):
                result, _, _ = self.run_step("Report coverage outcome", **{producer: "failure"})
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
