#!/usr/bin/env python3
"""Static checks for the CI entry points and workflow contract."""

from __future__ import annotations

import pathlib
import re
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import ci_support

WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
PINNED_USES = re.compile(r"uses:\s+[^@\s]+@[0-9a-f]{40}\b")
FLOATING_USES = re.compile(r"uses:\s+[^@\s]+@v\d")


class CiContractTest(unittest.TestCase):
    def test_offline_and_dependency_entry_points_exist(self) -> None:
        self.assertTrue((ROOT / "tests" / "run_offline.py").is_file())
        self.assertTrue((ROOT / "tests" / "run_dependency_checks.py").is_file())
        offline = (ROOT / "tests" / "run_offline.py").read_text(encoding="utf-8")
        dependency = (ROOT / "tests" / "run_dependency_checks.py").read_text(encoding="utf-8")
        self.assertIn("install_offline_network_guard", offline)
        self.assertIn("--require-posix", offline)
        self.assertIn("POSIX directory symlink replacement is required", (ROOT / "tests" / "test_ollama.py").read_text(encoding="utf-8"))
        self.assertIn("POSIX directory symlink replacement is required", (ROOT / "tests" / "test_platform.py").read_text(encoding="utf-8"))
        self.assertNotIn("pypi.org", offline)
        self.assertIn("https://pypi.org/simple", dependency)
        self.assertIn("DEPENDENCY_CHECK", dependency)

    def test_required_posix_tests_are_declared(self) -> None:
        self.assertEqual(len(ci_support.REQUIRED_POSIX_TESTS), 6)
        self.assertIn(
            "test_hygiene_boundary.HygieneBoundaryTest.test_symlink_outside_repository_is_rejected",
            ci_support.REQUIRED_POSIX_TESTS,
        )
        mapping = {
            "test_ollama.RecoveryTest.test_initial_rollback_preserves_models": ROOT / "tests" / "test_ollama.py",
            "test_ollama.RecoveryTest.test_previous_runtime_can_be_restored": ROOT / "tests" / "test_ollama.py",
            "test_platform.DeployAndBootstrapTest.test_failed_activation_restores_previous_selection": ROOT
            / "tests"
            / "test_platform.py",
            "test_llamacpp_lifecycle.ModelLifecycleTest.test_disappeared_model_reports_regression": ROOT
            / "tests"
            / "test_llamacpp_lifecycle.py",
            "test_llamacpp_lifecycle.ProfileMarkerIdempotenceTest.test_wrong_mode_is_corrected_on_posix": ROOT
            / "tests"
            / "test_llamacpp_lifecycle.py",
        }
        for test_id, path in mapping.items():
            method = test_id.rsplit(".", 1)[-1]
            self.assertIn(f"def {method}", path.read_text(encoding="utf-8"), test_id)

    def test_offline_suite_excludes_live_dependency_probes(self) -> None:
        platform = (ROOT / "tests" / "test_platform.py").read_text(encoding="utf-8")
        self.assertNotIn("https://pypi.org/pypi/", platform)
        self.assertNotIn("pip install --dry-run", platform)
        self.assertNotIn('"--dry-run"', platform)

    def test_workflow_is_least_privilege_and_pinned(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        loaded = yaml.safe_load(text)
        self.assertIsInstance(loaded, dict)
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("id-token", text)
        self.assertNotIn("contents: write", text)
        self.assertIn("contents: read", text)
        self.assertIn("windows-offline", text)
        self.assertIn("linux-offline", text)
        self.assertIn("dependency-integration", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("python tests/run_offline.py", text)
        self.assertIn("python tests/run_offline.py --require-posix", text)
        self.assertIn("python tests/run_dependency_checks.py", text)
        self.assertNotRegex(text, FLOATING_USES)
        uses = [line.strip() for line in text.splitlines() if line.strip().startswith("uses:")]
        self.assertGreaterEqual(len(uses), 4)
        for line in uses:
            self.assertRegex(line, PINNED_USES)
        self.assertIn("3d3c42e5aac5ba805825da76410c181273ba90b1", text)
        self.assertIn("6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", text)
        self.assertNotIn("self-hosted", text)
        self.assertNotIn("secrets.", text)


if __name__ == "__main__":
    unittest.main()
