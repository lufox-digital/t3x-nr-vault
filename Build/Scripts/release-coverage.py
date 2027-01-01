#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: Lufox Digital GmbH
"""Schedule complete coverage parts on several jobs; retain a part per shard."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

# Scheduling hints from evidence runs 51308191032 and, for Hook and Service,
# 53190900352, in seconds, including setup; the parts of Command and Hook are
# estimates from separate runs of their test classes.
# They affect placement only. New directories are discovered and get 60 seconds.
WEIGHTS = {"Security": 548, "Http": 537, "Audit": 462,
           "Hook-1": 1100, "Hook-2": 870, "Hook-3": 800, "Hook-4": 622,
           "Hook-5": 621, "Hook-6": 690, "Hook-7": 710, "Hook-8": 660,
           "Hook-9": 640, "Hook-10": 620, "Hook-11": 620, "Service-3": 234,
           "Command-1": 250, "Command-2": 250, "Domain": 131}
# After every test Xdebug hands PHPUnit the paths of all classes the process has
# loaded, up to 4096 per method. A test therefore costs more the more classes
# ran before it, and a directory of tests for path-rich classes outgrows one
# process. These directories run as several processes, each with whole test
# classes; discover() finds the classes, so a new one is always assigned.
UNIT_PARTS = {"Command": 2, "Hook": 11, "Service": 3}
FUNCTIONAL_PARTS = 5
UNIT_WORKERS = 6
# Seconds of single test classes that dominate a part. Placement only.
CLASS_WEIGHTS = {"Tests/Unit/Command/VaultCleanupOrphansCommandTest.php": 35,
                 "Tests/Unit/Command/VaultMigrateFieldCommandTest.php": 30,
                 "Tests/Unit/Command/VaultRotateMasterKeyCommandTest.php": 25,
                 "Tests/Unit/Command/VaultAuditCommandTest.php": 10,
                 "Tests/Unit/Hook/DataHandlerHookTest.php": 1100,
                 "Tests/Unit/Hook/DataHandlerHookPublishRecordsTest.php": 870,
                 "Tests/Unit/Hook/DataHandlerHookSaveRecordsTest.php": 800,
                 "Tests/Unit/Hook/FlexFormVaultHookSharedRecordsTest.php": 610,
                 "Tests/Unit/Hook/SecretTcaHookTest.php": 600,
                 "Tests/Unit/Hook/FlexFormVaultHookSaveRecordsTest.php": 590,
                 "Tests/Unit/Hook/DataHandlerHookCommandRecordsTest.php": 570,
                 "Tests/Unit/Hook/FlexFormVaultHookVersionRecordsTest.php": 500,
                 "Tests/Unit/Hook/FlexFormVaultHookCopyRecordsTest.php": 460,
                 "Tests/Unit/Hook/DataHandlerHookWorkspaceRecordsTest.php": 430,
                 "Tests/Unit/Hook/SecretTcaHookRowsTest.php": 390,
                 "Tests/Unit/Hook/WorkspaceVersionLookupRowsTest.php": 200,
                 "Tests/Unit/Hook/WorkspaceDiscardCleanupRowsTest.php": 190,
                 "Tests/Unit/Hook/FlexFormVaultHookTest.php": 180,
                 "Tests/Unit/Hook/FlexFormWorkspaceSecretTest.php": 160,
                 "Tests/Unit/Hook/FlexFormDeletePreflightTest.php": 140,
                 "Tests/Unit/Hook/ClearedTranslationCleanupRowsTest.php": 100,
                 "Tests/Unit/Service/Doctor/Check/AuditCheckTest.php": 50,
                 "Tests/Unit/Service/SecretDetectionServiceTest.php": 25,
                 "Tests/Unit/Service/VaultServiceTest.php": 25,
                 "Tests/Functional/Task/WorkspaceVersionVaultSecretTest.php": 135,
                 "Tests/Functional/Task/WorkspaceFlexFormVaultSecretTest.php": 40,
                 "Tests/Functional/Http/StreamingSendTest.php": 35,
                 "Tests/Functional/Task/WorkspaceDeleteRefusalTest.php": 35,
                 "Tests/Functional/Hook/FlexFormDuplicationVaultSecretTest.php": 30,
                 "Tests/Functional/Service/VaultListPatternTest.php": 20,
                 "Tests/Functional/Documentation/TcaDeepLExampleTest.php": 20}
DEFAULT_CLASS_WEIGHT = {"unit": 3, "functional": 8}
CLEANUP_SECONDS = 5


def group_is_running(group):
    # A reaped PHPUnit parent says nothing about its orphaned test children.
    # Linux /proc exposes group membership and distinguishes dead zombies from
    # children that can still execute or resume after a stop.
    for directory in Path("/proc").iterdir():
        if not directory.name.isdecimal():
            continue
        try:
            fields = (directory / "stat").read_text(errors="surrogateescape").rsplit(") ", 1)[1].split()
            if int(fields[2]) == group and fields[0] not in ("Z", "X", "x"):
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue  # The process exited between enumeration and inspection.
        except (IndexError, ValueError) as error:
            raise OSError("Cannot confirm process-group membership: " + str(directory)) from error
    return False


def cleanup_group(process):
    deadline = time.monotonic() + CLEANUP_SECONDS
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # The group already exited; membership is still checked below.
    returncode = process.wait(timeout=max(0, deadline - time.monotonic()))
    while group_is_running(process.pid):
        if time.monotonic() >= deadline:
            raise OSError("Process group still has a live member after cleanup deadline")
        time.sleep(0.01)
    return returncode


def test_files(directory):
    return sorted(path for path in directory.rglob("*Test.php")
                  if path.is_file() and not path.is_symlink())


def split(root, directory, count, suite):
    """Assign every test class below a directory to exactly one of the parts."""
    if any(path.is_symlink() for path in directory.rglob("*Test.php")):
        raise ValueError("Symlinked test class in a split directory: " + str(directory))
    files = [str(path.relative_to(root)) for path in test_files(directory)]
    if not files:
        raise ValueError("No test classes to split in " + str(directory))
    parts = [{"files": [], "seconds": 0} for _ in range(min(count, len(files)))]

    def weight(name):
        return CLASS_WEIGHTS.get(name, DEFAULT_CLASS_WEIGHT[suite])

    for name in sorted(files, key=lambda item: (-weight(item), item)):
        part = min(parts, key=lambda item: (item["seconds"], len(item["files"])))
        part["files"].append(name)
        part["seconds"] += weight(name)
    if sorted(name for part in parts for name in part["files"]) != files:
        raise ValueError("Split parts differ from the test classes in " + str(directory))
    return [sorted(part["files"]) for part in parts]


def discover(root, suite="unit"):
    """Map every shard to the PHPUnit targets it runs."""
    if suite == "functional":
        parts = split(root, root / "Tests/Functional", FUNCTIONAL_PARTS, suite)
        return {str(index + 1): files for index, files in enumerate(parts)}
    unit = root / "Tests/Unit"
    shards = {}

    def add(name, targets):
        if name in shards:
            raise ValueError("Duplicate coverage shard name: " + name)
        shards[name] = targets

    for directory in sorted(unit.iterdir()):
        if directory.is_symlink():
            continue
        # split() refuses symlinked classes, so a directory of only those must reach it.
        if directory.is_dir() and (test_files(directory) or directory.name in UNIT_PARTS
                                   and any(directory.rglob("*Test.php"))):
            if not re.fullmatch(r"[A-Za-z0-9_-]+", directory.name) or directory.name == "__root":
                raise ValueError("Invalid or reserved coverage shard name: " + directory.name)
            if directory.name in UNIT_PARTS:
                for index, files in enumerate(split(root, directory, UNIT_PARTS[directory.name], suite)):
                    add(directory.name + "-" + str(index + 1), files)
            else:
                add(directory.name, ["Tests/Unit/" + directory.name])
    root_files = sorted(str(path.relative_to(root)) for path in unit.glob("*Test.php")
                        if path.is_file() and not path.is_symlink())
    if root_files:
        add("__root", root_files)
    if not shards:
        raise ValueError("No unit coverage shards found")
    return dict(sorted(shards.items()))


def plan(root):
    shards = list(discover(root))
    functional = list(discover(root, "functional"))
    groups = [{"id": index + 1, "shards": [], "seconds": 0}
              for index in range(min(UNIT_WORKERS, len(shards)))]
    for shard in sorted(shards, key=lambda name: (-WEIGHTS.get(name, 60), name)):
        group = min(groups, key=lambda item: (item["seconds"], item["id"]))
        group["shards"].append(shard)
        group["seconds"] += WEIGHTS.get(shard, 60)
    assigned = [name for group in groups for name in group["shards"]]
    if sorted(assigned) != shards or len(assigned) != len(set(assigned)):
        raise ValueError("Coverage worker assignment differs from complete shard manifest")
    for group in groups:
        group["timeout"] = len(group["shards"]) * 30 + 10
        if group["timeout"] > 360:
            raise ValueError("Coverage group exceeds GitHub's 360-minute job limit; revise the worker plan")
    # The merger requires exactly these files.
    parts = [suite + "-" + name + ".cov"
             for suite, names in (("unit", shards), ("functional", functional)) for name in names]
    return {"shards": shards, "workers": groups, "functional": functional, "parts": parts}


def worker(root, shards, phpunit, timeout=1800, suite="unit"):
    if not 0 < timeout <= 1800:
        raise ValueError("Shard timeout must be positive and at most 1800 seconds")
    if (not isinstance(shards, list) or not shards or
            any(not isinstance(name, str) for name in shards) or
            len(shards) != len(set(shards))):
        raise ValueError("Worker must select distinct known coverage shards")
    known = discover(root, suite)
    if not set(shards).issubset(known):
        raise ValueError("Worker must select distinct known coverage shards")
    config = "Build/phpunit.xml" if suite == "unit" else "Build/FunctionalTests.coverage.xml"
    output = root / ".Build/coverage"
    output.mkdir(parents=True, exist_ok=True)
    failed = []
    for index, shard in enumerate(shards):
        part = output / (suite + "-" + shard + ".cov")
        part.unlink(missing_ok=True)  # An old part cannot turn a failed invocation green.
        command = [phpunit, "-c", config, "--path-coverage",
                   "--coverage-php=" + str(part)]
        if suite == "unit" and re.fullmatch(r"Audit(-[0-9]+)?", shard):
            # Bound Xdebug instrumentation state without dropping any Audit case.
            command.append("--process-isolation")
        command += known[shard]
        print("Coverage shard: " + shard, flush=True)
        started = time.monotonic()
        returncode = None
        timed_out = False
        cleanup_confirmed = None
        launcher_error = None
        process = None
        try:
            # A separate group includes PHPUnit's per-test PHP children on every
            # exit, including a crash or a successful parent leaving a child alive.
            process = subprocess.Popen(command, cwd=root, start_new_session=True)
            try:
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired as error:
                timed_out = True
                print(str(error), file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired) as error:
            launcher_error = str(error)
            print(launcher_error, file=sys.stderr)
        finally:
            if process is not None:
                cleanup_confirmed = False
                try:
                    cleaned_returncode = cleanup_group(process)
                    if returncode is None:
                        returncode = cleaned_returncode
                    cleanup_confirmed = True
                except (OSError, subprocess.TimeoutExpired) as error:
                    launcher_error = "Process-group cleanup failed: " + str(error)
                    print(launcher_error, file=sys.stderr)
        signal_name = None
        if returncode is not None and returncode < 0:
            try:
                signal_name = signal.Signals(-returncode).name
            except ValueError:
                signal_name = "signal " + str(-returncode)
        nonempty = part.is_file() and part.stat().st_size > 0
        print("Coverage shard result: " + json.dumps({
            "shard": shard, "seconds": round(time.monotonic() - started), "returncode": returncode, "signal": signal_name,
            "timed_out": timed_out, "launcher_error": launcher_error,
            "timeout_cleanup_confirmed": cleanup_confirmed if timed_out else None,
            "process_group_cleanup_confirmed": cleanup_confirmed,
            "coverage_part_nonempty": nonempty}, sort_keys=True), flush=True)
        passed = returncode == 0 and not timed_out and launcher_error is None and cleanup_confirmed and nonempty
        if not passed:
            failed.append(shard)
        if process is not None and not cleanup_confirmed:
            print("Process-group cleanup unconfirmed; remaining coverage shards not started: " +
                  ", ".join(shards[index + 1:]), file=sys.stderr)
            break
    if failed:
        print("Failed coverage shards: " + ", ".join(failed), file=sys.stderr)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("plan", "worker"))
    parser.add_argument("--suite", choices=("unit", "functional"), default="unit")
    parser.add_argument("--shards", default="[]")
    parser.add_argument("--phpunit", default=".Build/bin/phpunit")
    parser.add_argument("--timeout-seconds", type=float, default=1800)
    args = parser.parse_args()
    try:
        if args.mode == "plan":
            print(json.dumps(plan(Path.cwd()), separators=(",", ":")))
            return 0
        return worker(Path.cwd(), json.loads(args.shards), args.phpunit, args.timeout_seconds, args.suite)
    except (ValueError, OSError) as error:
        print("Coverage: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
