#!/usr/bin/env python3
"""Behavior tests for pinned Ollama runtime and model safeguards."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))

import platform_ollama


class PinAndChecksumTest(unittest.TestCase):
    def test_public_pins_are_version_specific(self) -> None:
        pins = platform_ollama.load_pins()
        self.assertEqual(pins["ollama_version"], "0.40.26")
        self.assertEqual(pins["ollama_host"], "127.0.0.1:11434")
        urls = [item["url"] for item in pins["ollama_artifacts"]]
        self.assertTrue(all("/v0.40.26/" in url for url in urls))
        self.assertTrue(all("latest" not in url for url in urls))
        self.assertEqual(pins["ollama_model"]["tag"], "qwen4:35b-a3b-q4_K_M")
        self.assertNotIn("/mnt/models", str(pins))

    def test_floating_release_is_rejected(self) -> None:
        pins = platform_ollama.load_pins()
        pins["ollama_version"] = "latest"
        with self.assertRaises(platform_ollama.OllamaError):
            platform_ollama.validate_pins(pins)

    def test_checksum_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            artifact = {
                "name": "ollama-linux-amd64.tar.zst",
                "url": "https://github.com/ollama/ollama/releases/download/v0.40.26/ollama-linux-amd64.tar.zst",
                "sha256": "0" * 64,
            }
            path = directory / artifact["name"]
            path.write_bytes(b"not-the-approved-artifact")
            with self.assertRaises(platform_ollama.OllamaError) as raised:
                platform_ollama.ensure_artifact(artifact, directory, allow_download=False)
            self.assertIn("absent", str(raised.exception).lower())
            self.assertFalse(path.exists())

    def test_versioned_rocm_directory_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            libraries = pathlib.Path(temp) / "lib" / "ollama"
            rocm = libraries / "rocm_v7_2"
            rocm.mkdir(parents=True)
            (rocm / "libggml-hip.so").write_bytes(b"hip")
            found = platform_ollama.find_rocm_dir(libraries)
            self.assertEqual(found, rocm)

    def test_matching_checksum_skips_download(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            payload = b"approved-bytes"
            path = directory / "ollama-linux-amd64.tar.zst"
            path.write_bytes(payload)
            artifact = {
                "name": path.name,
                "url": "https://github.com/ollama/ollama/releases/download/v0.40.26/ollama-linux-amd64.tar.zst",
                "sha256": platform_ollama.sha256_file(path),
            }
            found = platform_ollama.ensure_artifact(artifact, directory, allow_download=False)
            self.assertEqual(found, path)


class RecoveryTest(unittest.TestCase):
    def fixture_pins(self, temp: pathlib.Path) -> dict:
        pins = platform_ollama.load_pins()
        runtime = temp / "runtimes"
        models = temp / "models"
        runtime.mkdir()
        models.mkdir()
        (models / "keep-me").write_text("model\n", encoding="utf-8")
        pins = dict(pins)
        pins["ollama_runtime_root"] = str(runtime)
        pins["ollama_models_dir"] = str(models)
        return pins

    def test_initial_rollback_preserves_models(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            pins = self.fixture_pins(pathlib.Path(temp))
            runtime = pathlib.Path(pins["ollama_runtime_root"])
            version = runtime / pins["ollama_version"]
            version.mkdir()
            current = runtime / "current"
            try:
                current.symlink_to(version.name, target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks are required for rollback tests")
            result = platform_ollama.restore_runtime(pins)
            self.assertIn("preserved", result)
            self.assertFalse(current.exists())
            self.assertTrue((pathlib.Path(pins["ollama_models_dir"]) / "keep-me").is_file())
            self.assertTrue(version.is_dir())

    def test_previous_runtime_can_be_restored(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            pins = self.fixture_pins(pathlib.Path(temp))
            runtime = pathlib.Path(pins["ollama_runtime_root"])
            previous = runtime / "0.40.25"
            current_version = runtime / pins["ollama_version"]
            previous.mkdir()
            current_version.mkdir()
            current = runtime / "current"
            try:
                current.symlink_to(current_version.name, target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks are required for rollback tests")
            (runtime / ".previous-version").write_text("0.40.25\n", encoding="utf-8")
            result = platform_ollama.restore_runtime(pins)
            self.assertIn("0.40.25", result)
            self.assertEqual(current.resolve(), previous.resolve())
            self.assertTrue((pathlib.Path(pins["ollama_models_dir"]) / "keep-me").is_file())

    def test_production_rejects_test_overrides(self) -> None:
        with mock.patch.dict(os.environ, {"PLATFORM_OLLAMA_ROOT": "/tmp/ollama"}):
            with self.assertRaises(platform_ollama.OllamaError):
                platform_ollama.reject_test_overrides()


class GpuFallbackTest(unittest.TestCase):
    def test_rocm_discovery_is_distinguished_from_cpu_fallback(self) -> None:
        healthy = (
            'msg="server config" env="map[OLLAMA_LLM_LIBRARY: OLLAMA_LOAD_TIMEOUT:5m0s]"\n'
            'msg="inference compute" id=0 library=ROCm compute=gfx1151 name=ROCm0\n'
        )
        failed = (
            'msg="server config" env="map[OLLAMA_LLM_LIBRARY:rocm OLLAMA_LOAD_TIMEOUT:5m0s]"\n'
            'msg="inference compute" id=cpu library=cpu compute="" name=cpu\n'
        )
        self.assertEqual(platform_ollama.classify_discovery(healthy), "rocm")
        self.assertEqual(platform_ollama.forced_llm_library(healthy), "")
        self.assertEqual(platform_ollama.classify_discovery(failed), "cpu")
        self.assertEqual(platform_ollama.forced_llm_library(failed), "rocm")

    def test_cpu_only_inference_is_rejected(self) -> None:
        self.assertEqual(platform_ollama.classify_inference(23309886421, 23309886421), "gpu")
        self.assertEqual(platform_ollama.classify_inference(23309886421, 0), "cpu")
        with self.assertRaises(platform_ollama.OllamaError):
            platform_ollama.loaded_model_memory({"models": []}, "qwen4:35b-a3b-q4_K_M")

    def test_qualification_accepts_thinking_only_generation(self) -> None:
        self.assertTrue(
            platform_ollama.qualification_generated(
                {"done": True, "response": "", "thinking": "The user wants me to reply with the", "eval_count": 8}
            )
        )
        self.assertFalse(platform_ollama.qualification_generated({"done": True, "response": "", "eval_count": 0}))

    def test_service_unit_does_not_force_rocm_library_name(self) -> None:
        unit = (ROOT / "ansible" / "roles" / "ollama_rocm" / "templates" / "ollama.service.j2").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("OLLAMA_LLM_LIBRARY", unit)
        self.assertIn("OLLAMA_LIBRARY_PATH=", unit)

    def test_ordinary_deploy_does_not_qualify_or_acquire_models(self) -> None:
        deploy = (ROOT / "ops" / "Invoke-PlatformDeploy.ps1").read_text(encoding="utf-8")
        self.assertNotIn("qualify-ollama-rocm.yml", deploy)
        self.assertNotIn("qualify-runtime", deploy)
        self.assertNotIn("acquire-ollama-model.yml", deploy)
        self.assertIn("validate-ollama.yml", deploy)

    def test_deploy_uses_interactive_become_password_and_records_applied_revision_last(self) -> None:
        deploy = (ROOT / "ops" / "Invoke-PlatformDeploy.ps1").read_text(encoding="utf-8")
        self.assertIn("ssh -t -o StrictHostKeyChecking=yes", deploy)
        self.assertIn("--become --ask-become-pass", deploy)
        self.assertNotIn("sudo -v", deploy)
        self.assertIn("Interactive TTY is required for privileged deployment.", deploy)
        self.assertLess(deploy.index("playbooks/validate-ollama.yml"), deploy.index("playbooks/manage-controller.yml"))
        self.assertIn("Applied platform revision:", deploy)
        self.assertIn("Platform deployment succeeded.", deploy)
        cfg = (ROOT / "ansible" / "ansible.cfg").read_text(encoding="utf-8")
        self.assertIn("become_ask_pass = False", cfg)
        operate = (ROOT / "docs" / "operate.md").read_text(encoding="utf-8")
        self.assertIn("--ask-become-pass", operate)
        for relative in [
            "ansible/playbooks/manage-ollama.yml",
            "ansible/playbooks/validate-ollama.yml",
            "ansible/playbooks/acquire-ollama-model.yml",
            "ansible/playbooks/rollback-ollama.yml",
            "ansible/playbooks/qualify-ollama-rocm.yml",
        ]:
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("id", text)
            self.assertIn('ollama_become_uid.stdout == "0"', text)

    def test_privileged_playbooks_override_inventory_become_false(self) -> None:
        example = (ROOT / "ansible" / "inventory" / "localhost.example.yml").read_text(encoding="utf-8")
        self.assertNotIn("ansible_become", example)
        for relative in [
            "ansible/playbooks/manage-ollama.yml",
            "ansible/playbooks/validate-ollama.yml",
            "ansible/playbooks/acquire-ollama-model.yml",
            "ansible/playbooks/rollback-ollama.yml",
            "ansible/playbooks/qualify-ollama-rocm.yml",
        ]:
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("become: true", text)
            self.assertIn("ansible_become: true", text)
        for relative in [
            "ansible/playbooks/validate.yml",
            "ansible/playbooks/manage-controller.yml",
            "ansible/playbooks/discover-storage.yml",
            "ansible/playbooks/rollback-controller.yml",
        ]:
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("become: false", text)
            self.assertNotIn("ansible_become: true", text)


if __name__ == "__main__":
    unittest.main()
