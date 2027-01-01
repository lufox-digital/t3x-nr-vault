#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: Lufox Digital GmbH
"""Split the mutation run of a release over several jobs and merge the reports.

Every source file belongs to exactly one part. The parts report no score of
their own: `merge` adds up their counts, computes the score as Infection does
and holds it to the floors in infection.json5.
"""

import argparse
import json
from pathlib import Path
import re
import sys

PARTS = 2
SOURCE = "Classes"
COUNTS = {"killedCount": "killed", "killedByStaticAnalysisCount": "killedByStaticAnalysis",
          "notCoveredCount": "uncovered", "escapedCount": "escaped", "errorCount": "errored",
          "syntaxErrorCount": "syntaxErrors", "ignoredCount": "ignored", "timeOutCount": "timeouted"}
# Infection counts skipped mutants but lists none.
UNLISTED = ("skippedCount",)
SUMMARY = (("Killed by Test Framework", "killedCount"),
           ("Killed by Static Analysis", "killedByStaticAnalysisCount"), ("Errored", "errorCount"),
           ("Syntax Errors", "syntaxErrorCount"), ("Escaped", "escapedCount"), ("Timed Out", "timeOutCount"),
           ("Skipped", "skippedCount"), ("Ignored", "ignoredCount"), ("Not Covered", "notCoveredCount"))


def split(root):
    """Assign every source file to one part, balanced by file size."""
    files = sorted(path for path in (root / SOURCE).rglob("*.php") if path.is_file())
    if len(files) < PARTS:
        raise ValueError("Fewer source files than mutation parts in " + str(root / SOURCE))
    parts = [{"files": [], "size": 0} for _ in range(PARTS)]
    for path in sorted(files, key=lambda item: (-item.stat().st_size, str(item))):
        part = min(parts, key=lambda item: item["size"])
        part["files"].append(str(path.relative_to(root)))
        part["size"] += path.stat().st_size
    return [sorted(part["files"]) for part in parts]


def percentage(part, whole):
    # Rounded half up to two digits, as Infection's Calculator does.
    return int(10000 * part / whole + 0.5) / 100 if whole else 0


def score(counts):
    tested = counts["totalMutantsCount"] - counts["skippedCount"] - counts["ignoredCount"]
    covered = tested - counts["notCoveredCount"]
    detected = sum(counts[name] for name in ("killedCount", "killedByStaticAnalysisCount",
                                             "errorCount", "syntaxErrorCount", "timeOutCount"))
    return {"msi": percentage(detected, tested), "mutationCodeCoverage": percentage(covered, tested),
            "coveredCodeMsi": percentage(detected, covered)}


def floors(root):
    config = (root / "infection.json5").read_text(encoding="utf-8")
    found = {}
    for name in ("minMsi", "minCoveredMsi"):
        values = re.findall(r'^\s*"' + name + r'"\s*:\s*([0-9.]+)', config, re.MULTILINE)
        if len(values) != 1:
            raise ValueError("infection.json5 must set " + name + " exactly once")
        found[name] = float(values[0])
    return found


def read_part(path, files, root):
    """Read one report and refuse mutants of files another part owns."""
    report = json.loads(path.read_text(encoding="utf-8"))
    stats = report["stats"]
    for count, key in COUNTS.items():
        if stats[count] != len(report[key]):
            raise ValueError(f"{path.name}: {count} is {stats[count]}, but {len(report[key])} mutants are listed")
        for mutant in report[key]:
            name = mutant["mutator"]["originalFilePath"]
            if Path(name).is_absolute():
                name = str(Path(name).relative_to(root))
            if name not in files:
                raise ValueError(f"{path.name}: mutant of {name}, which is not in this part")
    if stats["totalMutantsCount"] != sum(stats[name] for name in (*COUNTS, *UNLISTED)):
        raise ValueError(path.name + ": the counts do not add up to the total")
    if stats["totalMutantsCount"] == 0:
        raise ValueError(path.name + ": no mutants")
    return report


def merge(root, directory, output):
    minimum = floors(root)
    merged = {"stats": dict.fromkeys(("totalMutantsCount", *COUNTS, *UNLISTED), 0),
              **{key: [] for key in COUNTS.values()}}
    for index, files in enumerate(split(root)):
        report = read_part(directory / f"infection-{index + 1}.json", set(files), root)
        for name in merged["stats"]:
            merged["stats"][name] += report["stats"][name]
        for key in COUNTS.values():
            merged[key] += report[key]
    merged["stats"].update(score(merged["stats"]))
    stats = merged["stats"]
    output.mkdir(parents=True, exist_ok=True)
    (output / "infection.json").write_text(json.dumps(merged, ensure_ascii=False), encoding="utf-8")
    lines = [f"{label}: {stats[name]}" for label, name in SUMMARY]
    (output / "infection-summary.log").write_text(
        "\n".join(["Total: " + str(stats["totalMutantsCount"]), "", *lines]) + "\n", encoding="utf-8")
    print("Mutation score: " + json.dumps(stats))
    failed = [f"{name} {stats[key]} is below {minimum[floor]}"
              for name, key, floor in (("MSI", "msi", "minMsi"), ("covered-code MSI", "coveredCodeMsi", "minCoveredMsi"))
              if stats[key] < minimum[floor]]
    for message in failed:
        print("::error::" + message)
    return 1 if failed else 0


def changed(root, path):
    """Describe the mutants in the changed lines of a pull request as Markdown."""
    # Infection succeeds without a report when no source file changed.
    report = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    if report is None or report["stats"]["totalMutantsCount"] == 0:
        print("No mutants in the changed lines that tests reach.")
        return 0
    stats = report["stats"]
    result = score(stats)["msi"]
    floor = floors(root)["minMsi"]
    undetected = report["escaped"] + report["uncovered"]
    text = (f"Mutation score of the changed lines: {result} % ({len(undetected)} of "
            f"{stats['totalMutantsCount']} mutants undetected). The floor for all classes is {floor:g} %.")
    print(text + "\n")
    if undetected:
        print("| Line | Undetected mutant |\n| --- | --- |")
    for mutant in undetected:
        source = mutant["mutator"]
        name = Path(source["originalFilePath"])
        name = name.relative_to(root) if name.is_absolute() else name
        print(f"| `{name}:{source['originalStartLine']}` | {source['mutatorName']} |")
    # An annotation is visible on the pull request. Standard output is the summary.
    print(f"::{'warning' if result < floor else 'notice'}::{text}", file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan")
    files = commands.add_parser("files")
    files.add_argument("part", type=int, choices=range(1, PARTS + 1))
    merger = commands.add_parser("merge")
    merger.add_argument("directory", type=Path)
    merger.add_argument("output", type=Path)
    lines = commands.add_parser("changed")
    lines.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            print(json.dumps(list(range(1, len(split(Path.cwd())) + 1))))
            return 0
        if args.command == "files":
            print(",".join(split(Path.cwd())[args.part - 1]))
            return 0
        if args.command == "changed":
            return changed(Path.cwd(), args.report)
        return merge(Path.cwd(), args.directory, args.output)
    except (OSError, ValueError, KeyError) as error:
        print("::error::Mutation report: " + str(error))
        return 1


if __name__ == "__main__":
    sys.exit(main())
