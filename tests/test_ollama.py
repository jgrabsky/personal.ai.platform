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
        self.assertEqual(pins["ollama_default_profile"], "ollama-rocm")
        self.assertEqual(pins["ollama_profiles"], ["ollama-rocm", "ollama-vulkan"])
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

    def test_bundled_vulkan_library_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            libraries = pathlib.Path(temp) / "lib" / "ollama"
            vulkan = libraries / "vulkan"
            vulkan.mkdir(parents=True)
            library = vulkan / "libggml-vulkan.so"
            library.write_bytes(b"vulkan")
            self.assertEqual(platform_ollama.find_vulkan_lib(libraries), library)
            self.assertIsNone(platform_ollama.find_vulkan_lib(pathlib.Path(temp) / "missing"))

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
            if os.name == "nt":
                self.skipTest("POSIX directory symlink replacement is required")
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

    def test_observation_accepts_thinking_channel_cpp(self) -> None:
        thinking = (
            "I will write the component.\n"
            "#pragma once\n"
            "UCLASS()\n"
            "class UInventoryTransferComponent {\n"
            "  GENERATED_BODY()\n"
            "  bool TransferResource(int32 Quantity);\n"
            "};\n"
        )
        self.assertTrue(platform_ollama.meaningful_cpp_output("", thinking))
        self.assertFalse(platform_ollama.meaningful_cpp_output("", "The user wants a transfer method."))
        self.assertFalse(platform_ollama.meaningful_cpp_output("", ""))
        self.assertTrue(
            platform_ollama.meaningful_cpp_output(
                "#include \"InventoryTransfer.h\"\nbool UInventoryTransferComponent::TransferResource(int32 Quantity) { return Quantity > 0; }\n",
                "",
            )
        )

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
        self.assertIn("ollama-vulkan", unit)
        self.assertIn("OLLAMA_IGPU_ENABLE=1", unit)
        self.assertIn("ROCR_VISIBLE_DEVICES=-1", unit)
        self.assertIn("GGML_VK_VISIBLE_DEVICES=", unit)
        self.assertIn("OLLAMA_VULKAN=0", unit)
        self.assertIn("UMask=0027", unit)

    def test_loopback_listener_wait_retries_until_bound(self) -> None:
        missing = mock.Mock(returncode=0, stdout="State Recv-Q\n")
        present = mock.Mock(returncode=0, stdout="LISTEN 127.0.0.1:11434\n")
        with mock.patch.object(platform_ollama, "run", side_effect=[missing, present]):
            with mock.patch.object(platform_ollama.time, "sleep"):
                platform_ollama.wait_for_loopback_listener(timeout_s=2)

    def test_corrupt_approved_model_is_not_pulled(self) -> None:
        pins = dict(platform_ollama.load_pins())
        pins["ollama_models_dir"] = "/srv/ai/models/ollama"
        with mock.patch.object(platform_ollama, "require_storage"):
            with mock.patch.object(platform_ollama, "fetch_registry_manifest"):
                with mock.patch.object(platform_ollama, "installed_model_matches", return_value=False):
                    with mock.patch.object(platform_ollama, "approved_model_files_present", return_value=True):
                        with mock.patch.object(platform_ollama, "pull_model") as pull:
                            with self.assertRaises(platform_ollama.OllamaError) as raised:
                                platform_ollama.acquire_model(pins, pathlib.Path("expected.yml"), False)
        pull.assert_not_called()
        self.assertIn("integrity", str(raised.exception).lower())

    def test_ordinary_deploy_rechecks_activity_before_handler_restart(self) -> None:
        role = (ROOT / "ansible" / "roles" / "ollama_rocm" / "tasks" / "lifecycle.yml").read_text(encoding="utf-8")
        self.assertLess(
            role.index("Recheck runtime activity before restarting Ollama"),
            role.index("Apply pending service changes before validation"),
        )
        self.assertLess(
            role.index("Apply pending service changes before validation"),
            role.index("Enable and start the Ollama service"),
        )
        self.assertLess(
            role.index("Enable and start the Ollama service"),
            role.index("Verify the managed Ollama invocation matches installed configuration"),
        )
        notify = (ROOT / "ansible" / "playbooks" / "notify-ollama-restart.yml").read_text(encoding="utf-8")
        self.assertIn("ollama_install.changed", notify)
        self.assertIn("ollama_profile_copy.changed", notify)
        self.assertIn("ollama_unit_install.changed", notify)
        self.assertIn("ollama_health_helper_copy.changed", notify)
        self.assertIn("ollama_gpu_ready_copy.changed", notify)
        self.assertIn("changed_when: true", notify)
        self.assertIn("restart_required", notify)
        self.assertNotIn("notify: Reload systemd and restart ollama", role)
        self.assertIn("verify-ollama-lifecycle.yml", role)

    def test_ordinary_deploy_does_not_qualify_or_acquire_models(self) -> None:
        deploy = (ROOT / "ops" / "platform_push_host.py").read_text(encoding="utf-8")
        self.assertNotIn("qualify-ollama-rocm.yml", deploy)
        self.assertNotIn("qualify-ollama-vulkan.yml", deploy)
        self.assertNotIn("enable-ollama-vulkan.yml", deploy)
        self.assertNotIn("observe-backend", deploy)
        self.assertNotIn("qualify-runtime", deploy)
        self.assertNotIn("acquire-ollama-model.yml", deploy)
        self.assertIn("validate-ollama.yml", deploy)
        self.assertIn("manage-platform.yml", deploy)
        self.assertNotIn("enable-llamacpp.yml", deploy)
        manage = (ROOT / "ansible" / "playbooks" / "manage-ollama.yml").read_text(encoding="utf-8")
        self.assertIn("ollama_active_profile: ollama-rocm", manage)

    def test_deploy_uses_interactive_become_password_and_records_applied_revision_last(self) -> None:
        deploy = (ROOT / "ops" / "platform_push_host.py").read_text(encoding="utf-8")
        client = (ROOT / "ops" / "platform_push.py").read_text(encoding="utf-8")
        self.assertIn('["ssh", "-t" if interactive else "-T", *SSH_OPTIONS', client)
        self.assertIn('"-o", "StrictHostKeyChecking=yes"', client)
        self.assertIn('["sudo", "-k", "--"', deploy)
        self.assertNotIn("sudo -v", deploy)
        self.assertIn("Interactive TTY is required for privileged deployment.", deploy)
        self.assertLess(deploy.index("host.health(source, rev)"), deploy.index("host.record(source, rev)"))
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
            "ansible/playbooks/qualify-ollama-vulkan.yml",
            "ansible/playbooks/switch-ollama-profile.yml",
            "ansible/playbooks/validate-ollama-vulkan-env.yml",
            "ansible/playbooks/observe-ollama-backend.yml",
            "ansible/playbooks/enable-ollama-vulkan.yml",
        ]:
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("id", text)
            self.assertIn('ollama_become_uid.stdout == "0"', text)
            privilege = text.split("Confirm privilege escalation", 1)[1].split("Require root for privileged Ollama tasks", 1)[0]
            self.assertIn("check_mode: false", privilege)

    def test_privileged_playbooks_override_inventory_become_false(self) -> None:
        example = (ROOT / "ansible" / "inventory" / "localhost.example.yml").read_text(encoding="utf-8")
        self.assertNotIn("ansible_become", example)
        for relative in [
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


class VulkanProfileTest(unittest.TestCase):
    def test_unsupported_profile_is_rejected(self) -> None:
        with self.assertRaises(platform_ollama.OllamaError):
            platform_ollama.require_profile_name("ollama-cpu")

    def test_vulkaninfo_distinguishes_amd_hardware_from_software(self) -> None:
        summary = """
GPU0:
	deviceType         = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
	deviceName         = AMD Radeon 8060S Graphics (RADV GFX1151)
	driverName         = radv
GPU1:
	deviceType         = PHYSICAL_DEVICE_TYPE_CPU
	deviceName         = llvmpipe (LLVM 19.1.0, 256 bits)
	driverName         = llvmpipe
"""
        devices = platform_ollama.parse_vulkaninfo_summary(summary)
        self.assertEqual(platform_ollama.classify_vulkan_device(devices[0]), "amd-hardware")
        self.assertEqual(platform_ollama.classify_vulkan_device(devices[1]), "software")
        selected = platform_ollama.select_amd_vulkan_device(devices)
        self.assertEqual(selected["index"], "0")

    def test_software_only_vulkan_is_rejected(self) -> None:
        devices = platform_ollama.parse_vulkaninfo_summary(
            "GPU0:\n\tdeviceName = llvmpipe\n\tdriverName = llvmpipe\n\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU\n"
        )
        with self.assertRaises(platform_ollama.OllamaError) as raised:
            platform_ollama.select_amd_vulkan_device(devices)
        self.assertIn("software", str(raised.exception).lower())

    def test_missing_vulkan_library_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            self.assertIsNone(platform_ollama.find_vulkan_lib(pathlib.Path(temp)))

    def test_vulkan_ldd_uses_runtime_library_path_and_reports_missing_sonames(self) -> None:
        libraries = pathlib.Path("/srv/ai/runtimes/ollama/0.40.26/lib/ollama")
        vulkan_lib = libraries / "vulkan" / "libggml-vulkan.so"
        search = platform_ollama.runtime_library_path(libraries, vulkan_lib)
        self.assertTrue(search.startswith(str(vulkan_lib.parent) + ":" + str(libraries)))
        missing = platform_ollama.unresolved_shared_libraries(
            "\tlibvulkan.so.1 => /lib/x86_64-linux-gnu/libvulkan.so.1\n"
            "\tlibggml-base.so.0 => not found\n"
            "\tlibstdc++.so.6 => /lib/x86_64-linux-gnu/libstdc++.so.6\n"
        )
        self.assertEqual(missing, ["libggml-base.so.0"])
        helper = (ROOT / "ops" / "platform_ollama.py").read_text(encoding="utf-8")
        self.assertIn("LD_LIBRARY_PATH", helper)
        self.assertIn("runtime_library_path", helper)

    def test_vulkan_discovery_is_distinguished_from_rocm_and_cpu(self) -> None:
        vulkan = 'msg="inference compute" id=0 library=Vulkan name=Vulkan0 description="AMD Radeon 8060S Graphics"\n'
        rocm = 'msg="inference compute" id=0 library=ROCm compute=gfx1151 name=ROCm0\n'
        cpu = 'msg="inference compute" id=cpu library=cpu name=cpu\n'
        mixed = vulkan + rocm
        self.assertEqual(platform_ollama.classify_discovery(vulkan), "vulkan")
        self.assertEqual(platform_ollama.classify_discovery(rocm), "rocm")
        self.assertEqual(platform_ollama.classify_discovery(cpu), "cpu")
        self.assertEqual(platform_ollama.classify_discovery(mixed), "mixed")
        self.assertTrue(platform_ollama.journal_identifies_amd_vulkan(vulkan))
        self.assertFalse(platform_ollama.journal_identifies_software_vulkan(vulkan))

    def test_silent_rocm_selection_during_vulkan_qualification_is_classified(self) -> None:
        placement = platform_ollama.classify_execution(
            "ollama-vulkan",
            'msg="inference compute" library=ROCm compute=gfx1151\n',
            100,
            100,
            "libggml-hip.so",
            {"peak_gpu_busy_percent": 90},
        )
        self.assertEqual(placement, "rocm-fallback")

    def test_cpu_fallback_during_vulkan_qualification_is_classified(self) -> None:
        placement = platform_ollama.classify_execution(
            "ollama-vulkan",
            'msg="inference compute" id=cpu library=cpu name=cpu\n',
            100,
            0,
            "",
            {"peak_gpu_busy_percent": 0},
        )
        self.assertEqual(placement, "cpu-fallback")

    def test_software_vulkan_execution_is_classified(self) -> None:
        placement = platform_ollama.classify_execution(
            "ollama-vulkan",
            'msg="inference compute" library=Vulkan description="llvmpipe"\n',
            100,
            100,
            "libggml-vulkan.so",
            {"peak_gpu_busy_percent": 40},
        )
        self.assertEqual(placement, "software-vulkan")

    def test_rocm_profile_environment_disables_vulkan(self) -> None:
        messages = platform_ollama.validate_profile_environment(
            "ollama-rocm",
            "OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_VULKAN=0 "
            "OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_NUM_PARALLEL=1",
        )
        self.assertTrue(messages)

    def test_vulkan_profile_environment_requires_explicit_device_selection(self) -> None:
        with self.assertRaises(platform_ollama.OllamaError):
            platform_ollama.validate_profile_environment(
                "ollama-vulkan",
                "OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_VULKAN=1 "
                "OLLAMA_IGPU_ENABLE=1 ROCR_VISIBLE_DEVICES=-1 "
                "OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_NUM_PARALLEL=1",
            )
        messages = platform_ollama.validate_profile_environment(
            "ollama-vulkan",
            "OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_VULKAN=1 "
            "OLLAMA_IGPU_ENABLE=1 ROCR_VISIBLE_DEVICES=-1 GGML_VK_VISIBLE_DEVICES=0 "
            "OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_NUM_PARALLEL=1",
        )
        self.assertTrue(messages)

    def test_forced_library_name_is_rejected_for_both_profiles(self) -> None:
        with self.assertRaises(platform_ollama.OllamaError):
            platform_ollama.validate_profile_environment(
                "ollama-rocm",
                "OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_VULKAN=0 "
                "OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_LLM_LIBRARY=rocm",
            )

    def test_enablement_restores_rocm_and_does_not_record_applied_revision(self) -> None:
        enable = (ROOT / "ansible" / "playbooks" / "enable-ollama-vulkan.yml").read_text(encoding="utf-8")
        self.assertIn("ollama_active_profile: ollama-rocm", enable)
        self.assertIn("always:", enable)
        self.assertNotIn("manage-controller.yml", enable)
        operator = (ROOT / "ops" / "Invoke-PlatformOllama.ps1").read_text(encoding="utf-8")
        self.assertIn("--ask-become-pass", operator)
        self.assertIn("ssh -t -o StrictHostKeyChecking=yes", operator)
        self.assertNotIn("sudo -v", operator)
        self.assertIn("Interactive TTY is required for privileged Ollama operations.", operator)

    def test_ordinary_validation_requires_the_rocm_profile(self) -> None:
        validate = (ROOT / "ansible" / "playbooks" / "validate-ollama.yml").read_text(encoding="utf-8")
        self.assertIn('ollama_active_profile.stdout | trim == "ollama-rocm"', validate)
        self.assertIn("validate-vulkan-env", validate)
        self.assertIn("changed_when: false", validate.split("Query the local API version", 1)[1].split("Require the pinned API version", 1)[0])


if __name__ == "__main__":
    unittest.main()
