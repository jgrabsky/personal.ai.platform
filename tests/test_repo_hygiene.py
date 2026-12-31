#!/usr/bin/env python3
"""Local repository hygiene checks. These tests do not contact the server."""

from __future__ import annotations

import pathlib
import re
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import ci_support

FORBIDDEN_PATHS = [
    ROOT / "ansible" / "inventory" / "localhost.yml",
    ROOT / "ansible" / "inventory" / "hosts",
    ROOT / "config" / "expected.yml",
    ROOT / "config" / "host.json",
]
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
PRIVATE_NET_RE = re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")


class RepoHygieneTest(unittest.TestCase):
    def test_private_runtime_files_are_absent(self) -> None:
        for path in FORBIDDEN_PATHS:
            self.assertFalse(path.exists(), f"private file must stay out of Git: {path}")

    def test_tracked_text_has_no_live_identifiers(self) -> None:
        for path in ci_support.policy_text_files(ROOT):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(UUID_RE.search(text), f"UUID found in {path.relative_to(ROOT)}")
            self.assertIsNone(
                PRIVATE_NET_RE.search(text),
                f"private address found in {path.relative_to(ROOT)}",
            )

    def test_public_examples_exist(self) -> None:
        for relative in [
            "config/platform.example.yml",
            "config/expected.example.yml",
            "config/bootstrap.expected.example.json",
            "config/ubuntu-iso.json",
            "ansible/inventory/localhost.example.yml",
            "ansible/requirements.txt",
            "ansible/requirements-offline.txt",
            "SECURITY.md",
            "ansible/playbooks/validate.yml",
            "ansible/playbooks/discover-storage.yml",
            "ansible/playbooks/manage-controller.yml",
            "ansible/playbooks/rollback-controller.yml",
            "ansible/playbooks/manage-ollama.yml",
            "ansible/playbooks/validate-ollama.yml",
            "ansible/playbooks/acquire-ollama-model.yml",
            "ansible/playbooks/rollback-ollama.yml",
            "ansible/playbooks/qualify-ollama-rocm.yml",
            "ansible/playbooks/qualify-ollama-vulkan.yml",
            "ansible/playbooks/switch-ollama-profile.yml",
            "ansible/playbooks/validate-ollama-vulkan-env.yml",
            "ansible/playbooks/observe-ollama-backend.yml",
            "ansible/playbooks/enable-ollama-vulkan.yml",
            "ansible/playbooks/manage-llamacpp.yml",
            "ansible/playbooks/manage-platform.yml",
            "ansible/playbooks/stop-llamacpp-if-loaded.yml",
            "ansible/playbooks/notify-ollama-restart.yml",
            "ansible/playbooks/verify-ollama-lifecycle.yml",
            "ansible/playbooks/notify-llamacpp-restart.yml",
            "ansible/playbooks/acquire-mutation-lock.yml",
            "ansible/playbooks/release-mutation-lock.yml",
            "ansible/playbooks/record-inference-profile.yml",
            "ansible/playbooks/validate-llamacpp.yml",
            "ansible/playbooks/qualify-llamacpp-hip.yml",
            "ansible/playbooks/qualify-llamacpp-vulkan.yml",
            "ansible/playbooks/observe-llamacpp-backend.yml",
            "ansible/playbooks/enable-llamacpp.yml",
            "ansible/playbooks/switch-inference-profile.yml",
            "ansible/playbooks/rollback-llamacpp.yml",
            "config/ollama.example.yml",
            "config/llamacpp.example.yml",
            "ops/platform_ollama.py",
            "ops/platform_health.py",
            "ops/platform_gpu_ready.py",
            "ops/platform_lifecycle.py",
            "ops/platform_llamacpp.py",
            "ops/platform_lock.py",
            "ops/Invoke-PlatformDeploy.ps1",
            "ops/Invoke-PlatformOllama.ps1",
            "ops/Invoke-PlatformLlamaCpp.ps1",
            "ops/bootstrap-controller.sh",
            "ops/platform_storage.py",
            "ops/platform_deploy.py",
            "ops/platform_venv.py",
            "ops/platform_candidate.py",
            "ops/platform_authorization.py",
            "ops/platform_promotion.py",
            "ops/platform_provenance.py",
            "ops/platform_release.py",
            "ops/platform_consumer.py",
            "ops/platform_controller.py",
            "ops/platform_clock.py",
            "ops/platform_verify.py",
            "ops/platform_gh_integrity.py",
            "ops/platform_signer_policy.py",
            "ops/platform_replay_state.py",
            "ansible/playbooks/install-verification.yml",
            "ansible/playbooks/provision-verification-gh.yml",
            "ansible/playbooks/provision-verification-signer-policy.yml",
            "ansible/playbooks/acquire-verification-trust-roots.yml",
            "ansible/playbooks/bootstrap-verification-state.yml",
            "ansible/playbooks/activate-verification.yml",
            "ansible/playbooks/disable-verification.yml",
            "docs/history/install.md",
            "docs/history/reference-host.json",
            "docs/ci.md",
            "docs/authorization.md",
            "tests/run_offline.py",
            "tests/run_dependency_checks.py",
            "tests/run_infra.py",
            "tests/native_service_lifecycle.py",
            "tests/lifecycle_apply.yml",
            "tests/test_lifecycle.py",
            ".github/workflows/ci.yml",
        ]:
            self.assertTrue((ROOT / relative).is_file(), relative)

    def test_yaml_files_parse(self) -> None:
        for path in ci_support.git_listed_files(ROOT):
            if path.suffix.lower() not in {".yml", ".yaml"}:
                continue
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertIsNotNone(loaded, path.relative_to(ROOT))

    def test_ansible_config_has_no_empty_callback_list(self) -> None:
        text = (ROOT / "ansible" / "ansible.cfg").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^callbacks_enabled\s*=\s*$")

    def test_public_intent_is_hardware_independent(self) -> None:
        intent = yaml.safe_load((ROOT / "config" / "platform.example.yml").read_text(encoding="utf-8"))
        self.assertIn("/srv/platform", intent["platform_mounts"])
        self.assertNotIn("/var", intent["platform_mounts"])
        self.assertTrue(intent["platform_var_on_root"])
        for mount in intent["platform_mounts"].values():
            self.assertNotIn("min_gib", mount)

    def test_text_files_use_lf(self) -> None:
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn(".gitattributes text eol=lf", attributes)
        self.assertIn(".gitignore text eol=lf", attributes)
        for path in ci_support.policy_text_files(ROOT):
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, f"CRLF found in {path.relative_to(ROOT)}")
        gitignore = ROOT / ".gitignore"
        self.assertNotIn(b"\r\n", gitignore.read_bytes(), ".gitignore")


if __name__ == "__main__":
    unittest.main()
