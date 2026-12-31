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
        self.assertEqual(len(ci_support.REQUIRED_POSIX_TESTS), 14)
        self.assertIn(
            "test_verification_infra.SystemdAndIacStaticTest.test_readiness_accepts_installed_current_symlink",
            ci_support.REQUIRED_POSIX_TESTS,
        )
        self.assertIn(
            "test_verification_infra.SystemdAndIacStaticTest.test_install_reuses_valid_revision_and_rejects_mismatch",
            ci_support.REQUIRED_POSIX_TESTS,
        )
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
            "test_verification_infra.SystemdAndIacStaticTest.test_readiness_accepts_installed_current_symlink": ROOT
            / "tests"
            / "test_verification_infra.py",
            "test_verification_infra.SystemdAndIacStaticTest.test_install_reuses_valid_revision_and_rejects_mismatch": ROOT
            / "tests"
            / "test_verification_infra.py",
            "test_signer_policy.SignerPolicySemanticsTest.test_symlink_policy_is_rejected_on_posix": ROOT
            / "tests"
            / "test_signer_policy.py",
            "test_signer_policy.SignerPolicySemanticsTest.test_fixture_policy_fails_closed_without_root_control_on_posix": ROOT
            / "tests"
            / "test_signer_policy.py",
            "test_provenance.TrustRootCacheTest.test_interrupted_replacement_preserves_previous_generation": ROOT
            / "tests"
            / "test_provenance.py",
            "test_provenance.TrustRootCacheTest.test_independent_acquisition_does_not_require_replay_or_signer_policy": ROOT
            / "tests"
            / "test_provenance.py",
            "test_replay_state.ReplayStateProtectionTest.test_symlink_and_missing_state_fail_closed": ROOT
            / "tests"
            / "test_replay_state.py",
            "test_replay_state.ReplayStateProtectionTest.test_fixture_state_fails_closed_without_root_control_on_posix": ROOT
            / "tests"
            / "test_replay_state.py",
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
        self.assertNotIn("workflow_run", text)
        self.assertNotIn("contents: write", text)
        self.assertIn("contents: read", text)
        self.assertIn("windows-offline", text)
        self.assertIn("linux-offline", text)
        self.assertIn("linux-infra", text)
        self.assertIn("dependency-integration", text)
        self.assertIn("release-candidate", text)
        self.assertIn("python tests/run_infra.py", text)
        self.assertIn("qualify-verification-filesystem.yml", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_ansible_filesystem_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("qualify-verification-gh.yml", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_gh_integrity_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("qualify-verification-signer-policy.yml", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_signer_policy_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("qualify-verification-trust-roots.yml", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_trust_bootstrap_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("qualify-verification-replay-state.yml", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_replay_state_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_selector_idempotency_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_operational_replay_wrapper_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_trust_maintenance_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("native_service_lifecycle_qualification=passed", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("qualify_service_lifecycle", (ROOT / "tests" / "run_infra.py").read_text(encoding="utf-8"))
        self.assertIn("persist-credentials: false", text)
        self.assertIn("fetch-depth: 0", text)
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
        self.assertIn("1e69f48acb82d1966a394da916b4c1698aa569d6", text)
        self.assertIn("cf430e030ddbb5b0abf93d22962f4752f3646cd9", text)
        self.assertNotIn("self-hosted", text)
        self.assertNotIn("secrets.", text)
        self.assertEqual(loaded.get("permissions"), {"contents": "read"})
        jobs = loaded["jobs"]
        self.assertEqual(set(jobs), {"windows-offline", "linux-infra", "linux-offline", "dependency-integration", "release-candidate"})
        self.assertNotIn("permissions", jobs["windows-offline"])
        self.assertNotIn("permissions", jobs["linux-infra"])
        self.assertNotIn("permissions", jobs["linux-offline"])
        self.assertNotIn("permissions", jobs["dependency-integration"])
        self.assertEqual(jobs["linux-offline"].get("needs"), ["linux-infra"])
        self.assertEqual(jobs["linux-offline"].get("if"), "always()")
        self.assertNotIn("continue-on-error", text)
        linux_steps = jobs["linux-offline"].get("steps") or []
        self.assertEqual(linux_steps[0].get("name"), "Require successful native infrastructure qualification")
        self.assertIn("needs.linux-infra.result", str(linux_steps[0]))
        self.assertIn('!= "success"', str(linux_steps[0].get("run", "")))
        candidate = jobs["release-candidate"]
        self.assertEqual(
            candidate.get("needs"),
            ["windows-offline", "linux-infra", "linux-offline", "dependency-integration"],
        )
        self.assertEqual(
            candidate.get("permissions"),
            {
                "contents": "read",
                "id-token": "write",
                "attestations": "write",
                "actions": "read",
            },
        )
        self.assertIn("github.event_name == 'push'", candidate.get("if", ""))
        self.assertIn("github.ref == 'refs/heads/main'", candidate.get("if", ""))
        self.assertIn("needs.windows-offline.result == 'success'", candidate.get("if", ""))
        self.assertIn("needs.linux-infra.result == 'success'", candidate.get("if", ""))
        self.assertIn("needs.linux-offline.result == 'success'", candidate.get("if", ""))
        self.assertIn("needs.dependency-integration.result == 'success'", candidate.get("if", ""))
        self.assertIn("retention-days: 90", text)
        self.assertIn("overwrite: false", text)
        self.assertNotIn("CANDIDATE_CANCELLED: ${{ cancelled() }}", text)
        self.assertIn("!cancelled()", candidate.get("if", ""))
        self.assertIn("CANDIDATE_WORKFLOW_PATH: ${{ github.workflow_ref }}", text)
        self.assertIn("CANDIDATE_RUN_ID: ${{ github.run_id }}", text)
        self.assertIn("CANDIDATE_RUN_ATTEMPT: ${{ github.run_attempt }}", text)
        self.assertEqual(text.count("CANDIDATE_RUN_ID: ${{ github.run_id }}"), 2)
        self.assertEqual(text.count("CANDIDATE_RUN_ATTEMPT: ${{ github.run_attempt }}"), 2)
        self.assertNotIn("gh release", text)
        self.assertNotIn("packages: write", text)
        self.assertNotIn("artifact-metadata", text)

    def test_linux_infra_prerequisite_result_matrix(self) -> None:
        def linux_offline_conclusion(infra_result: str) -> str:
            if infra_result != "success":
                return "failure"
            return "success-if-offline-suite-passes"

        def candidate_blocked(infra_result: str, linux_offline_result: str) -> bool:
            return infra_result != "success" or linux_offline_result != "success"

        matrix = {
            "success": ("success-if-offline-suite-passes", False),
            "failure": ("failure", True),
            "skipped": ("failure", True),
            "cancelled": ("failure", True),
        }
        for infra_result, (offline_result, blocked) in matrix.items():
            self.assertEqual(linux_offline_conclusion(infra_result), offline_result, infra_result)
            published = "failure" if offline_result == "failure" else "success"
            self.assertEqual(candidate_blocked(infra_result, published), blocked, infra_result)
            self.assertNotEqual(offline_result, "skipped", infra_result)


if __name__ == "__main__":
    unittest.main()
