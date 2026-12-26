#!/usr/bin/env python3
"""Run the deterministic offline test suite and optional Linux POSIX enforcement."""

from __future__ import annotations

import argparse
import os
import pathlib
import py_compile
import subprocess
import sys
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import ci_support


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self.skipped_ids: list[tuple[str, str]] = []
        self.passed_ids: list[str] = []

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed_ids.append(test.id())

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self.skipped_ids.append((test.id(), reason))


def compile_python() -> None:
    failures: list[str] = []
    for path in ci_support.python_files(ROOT):
        try:
            py_compile.compile(str(path), doraise=True)
        except py_compile.PyCompileError as exc:
            failures.append(f"{path.relative_to(ROOT)}: {exc.msg}")
    if failures:
        raise SystemExit("Python syntax check failed:\n" + "\n".join(failures))
    print("Python syntax check passed")


def check_shell_syntax() -> None:
    bash = ci_support.find_bash()
    scripts = sorted((ROOT / "ops").glob("*.sh"))
    if os.name == "nt" and not bash:
        print("Shell syntax check skipped: bash is unavailable")
        return
    if not bash:
        raise SystemExit("Shell syntax check failed: bash is required on Linux")
    for script in scripts:
        result = subprocess.run(
            [bash, "-n", str(script)],
            check=False,
            capture_output=True,
            text=True,
            timeout=ci_support.SUBPROCESS_TIMEOUT_S,
        )
        if result.returncode != 0:
            raise SystemExit(f"Shell syntax check failed for {script.name}: {result.stderr.strip()}")
    print("Shell syntax check passed")


def check_powershell_syntax() -> None:
    if os.name != "nt":
        print("PowerShell syntax check skipped: Windows is required")
        return
    scripts = sorted((ROOT / "ops").glob("*.ps1"))
    for script in scripts:
        command = (
            "$errors = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            "$env:PLATFORM_PS1_PATH, [ref]$null, [ref]$errors); "
            "if ($errors) { $errors | ForEach-Object { $_.ToString() }; exit 1 }"
        )
        env = os.environ.copy()
        env["PLATFORM_PS1_PATH"] = str(script)
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=ci_support.SUBPROCESS_TIMEOUT_S,
        )
        if result.returncode != 0:
            detail = (result.stdout + result.stderr).strip() or "parse failed"
            raise SystemExit(f"PowerShell syntax check failed for {script.name}: {detail}")
    print("PowerShell syntax check passed")


def enforce_posix(result: RecordingResult) -> None:
    passed = set(result.passed_ids)
    skipped = {test_id: reason for test_id, reason in result.skipped_ids}
    missing: list[str] = []
    skipped_required: list[str] = []
    for required in ci_support.REQUIRED_POSIX_TESTS:
        matches = [test_id for test_id in passed | set(skipped) if test_id.endswith(required)]
        if not matches:
            missing.append(required)
            continue
        test_id = matches[0]
        if test_id in skipped:
            skipped_required.append(f"{required}: {skipped[test_id]}")
        elif test_id not in passed:
            missing.append(required)
        else:
            print(f"POSIX required test passed: {required}")
    if missing or skipped_required:
        details = []
        if missing:
            details.append("missing or not executed: " + ", ".join(missing))
        if skipped_required:
            details.append("unexpectedly skipped: " + "; ".join(skipped_required))
        raise SystemExit("Linux POSIX enforcement failed: " + " | ".join(details))
    print("Linux POSIX enforcement passed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic offline Personal AI Platform tests")
    parser.add_argument("--require-posix", action="store_true", help="Fail if required POSIX tests skip or disappear")
    parser.add_argument("--deadline", type=float, default=ci_support.OFFLINE_SUITE_DEADLINE_S)
    args = parser.parse_args(argv)

    started = time.monotonic()

    def expire() -> None:
        time.sleep(max(args.deadline, 1))
        print(f"Offline suite exceeded deadline of {args.deadline:.0f}s", file=sys.stderr)
        os._exit(1)

    threading.Thread(target=expire, daemon=True).start()
    ci_support.install_offline_network_guard()
    os.environ["PLATFORM_OFFLINE_SUITE"] = "1"
    compile_python()
    check_shell_syntax()
    check_powershell_syntax()

    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2, resultclass=RecordingResult)
    result = runner.run(suite)
    elapsed = time.monotonic() - started
    print(
        "Offline summary: "
        f"discovered={result.testsRun} "
        f"passed={len(result.passed_ids)} "
        f"failed={len(result.failures)} "
        f"errors={len(result.errors)} "
        f"skipped={len(result.skipped_ids)} "
        f"duration_s={elapsed:.1f}"
    )
    for test_id, reason in result.skipped_ids:
        print(f"SKIP {test_id}: {reason}")
    if elapsed > args.deadline:
        print(f"Offline suite exceeded deadline of {args.deadline:.0f}s", file=sys.stderr)
        return 1
    if args.require_posix:
        if os.name == "nt":
            print("POSIX enforcement is a Linux requirement", file=sys.stderr)
            return 1
        enforce_posix(result)
    if result.failures or result.errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
