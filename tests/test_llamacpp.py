#!/usr/bin/env python3
"""Behavior tests for pinned standalone llama.cpp runtime safeguards."""

from __future__ import annotations

import io
import os
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))

import platform_llamacpp


class PinAndChecksumTest(unittest.TestCase):
    def test_public_pins_are_version_specific(self) -> None:
        pins = platform_llamacpp.load_pins()
        self.assertEqual(pins["llamacpp_version"], "b13368")
        self.assertEqual(pins["llamacpp_host"], "127.0.0.1")
        self.assertEqual(pins["llamacpp_port"], 11435)
        urls = [item["url"] for item in pins["llamacpp_artifacts"]]
        self.assertTrue(all("/b13368/" in url for url in urls))
        self.assertTrue(all("latest" not in url for url in urls))
        self.assertEqual(pins["llamacpp_default_profile"], "ollama-rocm")
        self.assertEqual(
            pins["llamacpp_profiles"],
            ["ollama-rocm", "ollama-vulkan", "llamacpp-hip", "llamacpp-vulkan"],
        )
        self.assertEqual(pins["llamacpp_rocm"]["version"], "10.0.0")
        self.assertNotIn("/mnt/models", str(pins))

    def test_floating_release_is_rejected(self) -> None:
        pins = platform_llamacpp.load_pins()
        pins["llamacpp_version"] = "latest"
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_pins(pins)

    def test_checksum_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            artifact = {
                "name": "llama-b13368-bin-ubuntu-vulkan-x64.tar.gz",
                "url": "https://github.com/ggml-org/llama.cpp/releases/download/b13368/llama-b13368-bin-ubuntu-vulkan-x64.tar.gz",
                "sha256": "0" * 64,
            }
            path = directory / artifact["name"]
            path.write_bytes(b"not-the-approved-artifact")
            with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                platform_llamacpp.ensure_artifact(artifact, directory, allow_download=False)
            self.assertIn("absent", str(raised.exception).lower())
            self.assertFalse(path.exists())

    def test_matching_checksum_skips_download(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            path = directory / "llama-b13368-bin-ubuntu-vulkan-x64.tar.gz"
            path.write_bytes(b"approved-bytes")
            artifact = {
                "name": path.name,
                "url": "https://github.com/ggml-org/llama.cpp/releases/download/b13368/llama-b13368-bin-ubuntu-vulkan-x64.tar.gz",
                "sha256": platform_llamacpp.sha256_file(path),
            }
            found = platform_llamacpp.ensure_artifact(artifact, directory, allow_download=False)
            self.assertEqual(found, path)

    def test_unsafe_archive_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            archive = pathlib.Path(temp) / "unsafe.tar.gz"
            with tarfile.open(archive, "w:gz") as handle:
                info = tarfile.TarInfo("../escape")
                payload = b"nope"
                info.size = len(payload)
                handle.addfile(info, fileobj=io.BytesIO(payload))
            with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                platform_llamacpp.assert_safe_archive(archive)
            self.assertIn("unsafe", str(raised.exception).lower())

    def test_empty_archive_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            archive = pathlib.Path(temp) / "empty.tar.gz"
            with tarfile.open(archive, "w:gz"):
                pass
            with self.assertRaises(platform_llamacpp.LlamaCppError):
                platform_llamacpp.assert_safe_archive(archive)


class ClassificationTest(unittest.TestCase):
    def test_thinking_only_response_is_not_a_usable_answer(self) -> None:
        payload = {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"content": "", "reasoning_content": "I will write the component."},
                }
            ],
            "usage": {"completion_tokens": 12, "prompt_tokens": 8},
        }
        classified = platform_llamacpp.classify_completion(payload, 256)
        self.assertTrue(classified["thinking_only"])
        self.assertFalse(classified["usable_final_answer"])
        self.assertFalse(platform_llamacpp.meaningful_cpp_output(""))

    def test_truncated_response_is_classified(self) -> None:
        payload = {
            "choices": [{"finish_reason": "length", "message": {"content": "partial"}}],
            "usage": {"completion_tokens": 16384, "prompt_tokens": 20},
        }
        classified = platform_llamacpp.classify_completion(payload, 16384)
        self.assertTrue(classified["truncated"])
        self.assertFalse(classified["usable_final_answer"])

    def test_visible_cpp_is_required_for_code_generation(self) -> None:
        visible = (
            "#include \"InventoryTransfer.h\"\n"
            "bool UInventoryTransferComponent::TransferResource(int32 Quantity) { return Quantity > 0; }\n"
        )
        self.assertTrue(platform_llamacpp.meaningful_cpp_output(visible))
        self.assertFalse(platform_llamacpp.meaningful_cpp_output("The user wants a transfer method."))

    def test_cpu_and_software_fallback_are_detected_from_maps(self) -> None:
        self.assertEqual(platform_llamacpp.classify_backend_maps("libggml-hip.so", "llamacpp-hip"), "hip")
        self.assertEqual(platform_llamacpp.classify_backend_maps("", "llamacpp-hip"), "cpu")
        self.assertEqual(
            platform_llamacpp.classify_backend_maps("libggml-hip.so", "llamacpp-vulkan"),
            "hip-fallback",
        )
        self.assertEqual(
            platform_llamacpp.classify_backend_maps("libggml-vulkan.so", "llamacpp-vulkan"),
            "vulkan",
        )

    def test_unsupported_profile_is_rejected(self) -> None:
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.require_profile_name("llamacpp-cpu")

    def test_missing_backend_library_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            self.assertIsNone(platform_llamacpp.find_backend_library(pathlib.Path(temp), "hip"))

    def test_unresolved_libraries_are_reported(self) -> None:
        missing = platform_llamacpp.unresolved_shared_libraries(
            "\tlibamdhip64.so.7 => not found\n\tlibstdc++.so.6 => /lib/x86_64-linux-gnu/libstdc++.so.6\n"
        )
        self.assertEqual(missing, ["libamdhip64.so.7"])

    def test_incompatible_rocm_version_is_rejected(self) -> None:
        pins = platform_llamacpp.load_pins()
        pins["llamacpp_rocm"]["version"] = "7.2.0"
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_pins(pins)

    def test_wrong_gpu_target_is_rejected(self) -> None:
        pins = platform_llamacpp.load_pins()
        pins["llamacpp_gpu_target"] = "gfx1100"
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_pins(pins)

    def test_production_rejects_test_overrides(self) -> None:
        with mock.patch.dict(os.environ, {"PLATFORM_LLAMACPP_ROOT": "/tmp/llamacpp"}):
            with self.assertRaises(platform_llamacpp.LlamaCppError):
                platform_llamacpp.reject_test_overrides()

    def test_model_exposure_keeps_service_group_access(self) -> None:
        helper = (ROOT / "ops" / "platform_llamacpp.py").read_text(encoding="utf-8")
        self.assertIn("os.chown(model_dir, 0, llamacpp_group_id(pins))", helper)
        self.assertNotIn("os.chown(model_dir, 0, 0)", helper)
        self.assertIn("require_acl(parent, f\"u:{pins['llamacpp_user']}:x\")", helper)
        if os.name != "nt":
            pins = platform_llamacpp.load_pins()
            group = mock.Mock(gr_gid=4242)
            with mock.patch("grp.getgrnam", return_value=group) as lookup:
                self.assertEqual(platform_llamacpp.llamacpp_group_id(pins), 4242)
            lookup.assert_called_once_with("llamacpp")

    def test_model_exposure_closes_ollama_store_listings(self) -> None:
        helper = (ROOT / "ops" / "platform_llamacpp.py").read_text(encoding="utf-8")
        self.assertIn("os.chmod(manifests, 0o750)", helper)
        self.assertIn("os.chmod(blobs, 0o750)", helper)
        self.assertIn("os.chmod(weight, 0o640)", helper)
        self.assertIn("os.chmod(entry, 0o640)", helper)
        self.assertIn('require_default_acl(blobs, "u::rw,g::r,o::---")', helper)
        self.assertIn("llama.cpp identity can read the projector blob", helper)
        self.assertIn("llama.cpp identity can read an unapproved Ollama blob", helper)
        self.assertIn("OK approved GGUF already exposed read-only", helper)
        self.assertIn("def exposure_matches", helper)
        self.assertIn('store / "manifests"', helper)
        self.assertIn("weight.parent", helper)

    def test_hip_validation_inspects_backend_library(self) -> None:
        helper = (ROOT / "ops" / "platform_llamacpp.py").read_text(encoding="utf-8")
        block = helper.split("def validate_libraries", 1)[1].split("def validate_install", 1)[0]
        self.assertIn('run(["ldd", str(binary)], env=env)', block)
        self.assertIn('run(["ldd", str(library)], env=env)', block)
        self.assertIn("any(path in hip_text for path in private)", block)
        self.assertNotIn("any(path in text for path in private)", block)


class ArchitectureAndRecoveryTest(unittest.TestCase):
    def test_service_unit_is_loopback_and_backend_specific(self) -> None:
        unit = (ROOT / "ansible" / "roles" / "llamacpp" / "templates" / "llamacpp.service.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn("--host {{ llamacpp_host }}", unit)
        self.assertIn("--port {{ llamacpp_port }}", unit)
        self.assertIn("-lv 4", unit)
        self.assertIn("Conflicts=ollama.service", unit)
        self.assertIn("LD_LIBRARY_PATH=", unit)
        self.assertNotIn("HSA_OVERRIDE_GFX_VERSION", unit)
        helper = (ROOT / "ops" / "platform_llamacpp.py").read_text(encoding="utf-8")
        self.assertIn("_SYSTEMD_INVOCATION_ID=", helper)
        self.assertNotIn('["journalctl", "-u", unit, "-b", "--no-pager", "--output=cat"]', helper)
        ollama = (ROOT / "ansible" / "roles" / "ollama_rocm" / "templates" / "ollama.service.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn("Conflicts=llamacpp.service", ollama)

    def test_ordinary_deploy_installs_runtime_without_qualifying(self) -> None:
        deploy = (ROOT / "ops" / "Invoke-PlatformDeploy.ps1").read_text(encoding="utf-8")
        self.assertIn("manage-platform.yml", deploy)
        self.assertIn("validate-llamacpp.yml", deploy)
        self.assertNotIn("qualify-llamacpp-hip.yml", deploy)
        self.assertNotIn("enable-llamacpp.yml", deploy)
        self.assertNotIn("observe-backend", deploy)
        manage = (ROOT / "ansible" / "playbooks" / "manage-llamacpp.yml").read_text(encoding="utf-8")
        self.assertIn("llamacpp_active_profile: ollama-rocm", manage)

    def test_enablement_restores_rocm_and_does_not_record_applied_revision(self) -> None:
        enable = (ROOT / "ansible" / "playbooks" / "enable-llamacpp.yml").read_text(encoding="utf-8")
        self.assertIn("always:", enable)
        self.assertIn("restore-ollama-rocm.yml", enable)
        self.assertNotIn("manage-controller.yml", enable)
        qualify_at = enable.index("Qualify the current Ollama ROCm profile")
        idle_at = enable.index("Release owned Ollama residency before switching")
        switch_at = enable.index("Activate the standalone HIP profile")
        self.assertLess(qualify_at, idle_at)
        self.assertLess(idle_at, switch_at)
        self.assertIn("prepare-owned-switch", enable)
        switch = (ROOT / "ansible" / "playbooks" / "switch-standalone.yml").read_text(encoding="utf-8")
        restore = (ROOT / "ansible" / "playbooks" / "restore-ollama-rocm.yml").read_text(encoding="utf-8")
        self.assertIn("flush_handlers", switch)
        self.assertIn("llamacpp_active_profile: \"{{ llamacpp_target_profile }}\"", switch)
        self.assertIn("flush_handlers", restore)
        self.assertIn("llamacpp_active_profile: ollama-rocm", restore)
        self.assertNotIn("Apply pending service changes before restoring Ollama", restore)
        restore_recheck_at = restore.index("Recheck runtime activity before applying pending restoration changes")
        restore_notify_at = restore.index("Queue the restored Ollama restart after the activity recheck")
        restore_flush_at = restore.index("Apply pending Ollama restoration before qualification")
        restore_start_at = restore.index("Start the Ollama service")
        self.assertLess(restore_recheck_at, restore_notify_at)
        self.assertLess(restore_notify_at, restore_flush_at)
        self.assertLess(restore_flush_at, restore_start_at)
        operator = (ROOT / "ops" / "Invoke-PlatformLlamaCpp.ps1").read_text(encoding="utf-8")
        self.assertIn("--ask-become-pass", operator)
        self.assertIn("ssh -t -o StrictHostKeyChecking=yes", operator)
        self.assertIn("ServerAliveInterval=30", operator)
        self.assertIn("ServerAliveCountMax=20", operator)
        self.assertNotIn("sudo -v", operator)

    def test_privileged_playbooks_override_inventory_become_false(self) -> None:
        for relative in [
            "ansible/playbooks/manage-llamacpp.yml",
            "ansible/playbooks/validate-llamacpp.yml",
            "ansible/playbooks/qualify-llamacpp-hip.yml",
            "ansible/playbooks/qualify-llamacpp-vulkan.yml",
            "ansible/playbooks/observe-llamacpp-backend.yml",
            "ansible/playbooks/enable-llamacpp.yml",
            "ansible/playbooks/switch-inference-profile.yml",
            "ansible/playbooks/rollback-llamacpp.yml",
        ]:
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("become: true", text)
            self.assertIn("ansible_become: true", text)
            self.assertIn("id", text)
            privilege = text.split("Confirm privilege escalation", 1)[1].split(
                "Require root for privileged llama.cpp tasks", 1
            )[0]
            self.assertIn("check_mode: false", privilege)

    def test_rollback_preserves_model_wording(self) -> None:
        helper = (ROOT / "ops" / "platform_llamacpp.py").read_text(encoding="utf-8")
        self.assertIn("Ollama models preserved", helper)
        rollback = (ROOT / "ansible" / "playbooks" / "rollback-llamacpp.yml").read_text(encoding="utf-8")
        self.assertIn("without deleting Ollama models", rollback)

    def test_concurrent_runtime_prevention_is_declared(self) -> None:
        helper = (ROOT / "ops" / "platform_llamacpp.py").read_text(encoding="utf-8")
        self.assertIn("Ollama and llama.cpp inference services are both active", helper)
        switch = (ROOT / "ansible" / "playbooks" / "switch-inference-profile.yml").read_text(encoding="utf-8")
        self.assertIn("validate-switch", switch)
        self.assertIn("previous profile was restored", switch)


if __name__ == "__main__":
    unittest.main()
