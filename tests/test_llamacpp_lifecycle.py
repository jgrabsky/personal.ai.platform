#!/usr/bin/env python3
"""Behavioral regression tests for llama.cpp lifecycle corrections."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))

import platform_llamacpp
import platform_lock


VULKAN_SOFTWARE_FIRST = """
Available devices:
  Vulkan0: llvmpipe (LLVM 19.1.0, 256 bits)
  Vulkan1: AMD Radeon 8060S Graphics (RADV GFX1151)
"""
VULKAN_HARDWARE_FIRST = """
Available devices:
  Vulkan0: AMD Radeon 8060S Graphics (RADV GFX1151)
  Vulkan1: llvmpipe (LLVM 19.1.0, 256 bits)
"""
HIP_LISTING = """
Available devices:
  ROCm0: AMD Radeon 8060S Graphics (gfx1151)
"""


class ModelLifecycleTest(unittest.TestCase):
    def test_missing_model_is_not_acquired(self) -> None:
        pins = platform_llamacpp.load_pins()
        with tempfile.TemporaryDirectory() as temp:
            missing = pathlib.Path(temp) / "missing-blob"
            with mock.patch.object(platform_llamacpp, "ollama_blob_path", return_value=missing):
                with mock.patch.object(
                    platform_llamacpp,
                    "load_ollama_pins",
                    return_value={"ollama_models_dir": temp},
                ):
                    pins = dict(pins)
                    pins["llamacpp_model_link"] = str(pathlib.Path(temp) / "qwen4.gguf")
                    readiness = platform_llamacpp.model_readiness(pins)
                    self.assertEqual(readiness["state"], platform_llamacpp.MODEL_NOT_ACQUIRED)
                    self.assertEqual(platform_llamacpp.expose_model(pins), "OK model not acquired")
                    with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                        platform_llamacpp.require_model_for_inference(pins)
                    self.assertIn("not acquired", str(raised.exception).lower())

    def test_corrupt_model_is_not_treated_as_absent(self) -> None:
        pins = platform_llamacpp.load_pins()
        with tempfile.TemporaryDirectory() as temp:
            blob = pathlib.Path(temp) / "blob"
            blob.write_bytes(b"not-a-gguf")
            with mock.patch.object(platform_llamacpp, "ollama_blob_path", return_value=blob):
                pins = dict(pins)
                pins["llamacpp_model_link"] = str(pathlib.Path(temp) / "qwen4.gguf")
                readiness = platform_llamacpp.model_readiness(pins)
                self.assertEqual(readiness["state"], platform_llamacpp.MODEL_CORRUPT)
                with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                    platform_llamacpp.expose_model(pins)
                self.assertIn("integrity", str(raised.exception).lower())

    def test_disappeared_model_reports_regression(self) -> None:
        pins = platform_llamacpp.load_pins()
        with tempfile.TemporaryDirectory() as temp:
            link = pathlib.Path(temp) / "qwen4.gguf"
            target = pathlib.Path(temp) / "old-blob"
            target.write_bytes(b"x")
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("file symlinks are required for exposure regression tests")
            missing = pathlib.Path(temp) / "missing-blob"
            with mock.patch.object(platform_llamacpp, "ollama_blob_path", return_value=missing):
                pins = dict(pins)
                pins["llamacpp_model_link"] = str(link)
                readiness = platform_llamacpp.model_readiness(pins)
                self.assertEqual(readiness["state"], platform_llamacpp.MODEL_REGRESSION)
                self.assertEqual(platform_llamacpp.expose_model(pins), "OK model readiness regression")
                with self.assertRaises(platform_llamacpp.LlamaCppError):
                    platform_llamacpp.require_model_for_inference(pins)


class DeviceSelectionTest(unittest.TestCase):
    def test_software_first_selects_physical_amd_device(self) -> None:
        selected = platform_llamacpp.select_device_from_listing("vulkan", VULKAN_SOFTWARE_FIRST)
        self.assertEqual(selected, "Vulkan1")

    def test_hardware_first_selects_vulkan0(self) -> None:
        selected = platform_llamacpp.select_device_from_listing("vulkan", VULKAN_HARDWARE_FIRST)
        self.assertEqual(selected, "Vulkan0")

    def test_missing_physical_amd_device_is_rejected(self) -> None:
        listing = "Available devices:\n  Vulkan0: NVIDIA GeForce RTX 4090\n"
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.select_device_from_listing("vulkan", listing)

    def test_software_only_is_rejected(self) -> None:
        listing = "Available devices:\n  Vulkan0: llvmpipe (LLVM 19.1.0, 256 bits)\n"
        with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
            platform_llamacpp.select_device_from_listing("vulkan", listing)
        self.assertIn("software", str(raised.exception).lower())

    def test_malformed_listing_is_rejected(self) -> None:
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.select_device_from_listing("vulkan", "no devices here")

    def test_hip_selects_associated_rocm_device(self) -> None:
        self.assertEqual(platform_llamacpp.select_device_from_listing("hip", HIP_LISTING), "ROCm0")

    def test_multiple_8060s_matches_fail_closed(self) -> None:
        listing = (
            "Available devices:\n"
            "  Vulkan0: AMD Radeon 8060S Graphics (RADV GFX1151)\n"
            "  Vulkan1: AMD Radeon 8060S Graphics (RADV GFX1151)\n"
        )
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.select_device_from_listing("vulkan", listing)


class HealthAndVersionTest(unittest.TestCase):
    def test_valid_health_payload_is_accepted(self) -> None:
        payload = platform_llamacpp.validate_health_response(200, '{"status":"ok"}')
        self.assertEqual(payload["status"], "ok")

    def test_empty_object_and_unrelated_ok_are_rejected(self) -> None:
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_health_response(200, "{}")
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_health_response(200, '{"status":"error","message":"ok"}')
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_health_response(200, "")
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.validate_health_response(200, "not-json")

    def test_loading_status_is_retryable(self) -> None:
        with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
            platform_llamacpp.validate_health_response(503, '{"status":"loading model"}')
        self.assertIn("loading", str(raised.exception).lower())

    def test_nonzero_version_exit_is_rejected(self) -> None:
        probe = subprocess.CompletedProcess(["llama-server", "--version"], 1, "version: b13368", "")
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.require_runtime_version(probe, "b13368")

    def test_successful_version_pin_is_accepted(self) -> None:
        probe = subprocess.CompletedProcess(["llama-server", "--version"], 0, "version: b13368", "")
        self.assertIn("b13368", platform_llamacpp.require_runtime_version(probe, "b13368"))

    def test_wait_retries_connection_refusal_then_succeeds(self) -> None:
        pins = platform_llamacpp.load_pins()
        responses = [
            platform_llamacpp.LlamaCppError("Local llama.cpp API request failed: [Errno 111] Connection refused"),
            (503, '{"status":"loading model"}'),
            (200, '{"status":"ok"}'),
        ]

        def fake_request(*_args, **_kwargs):
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="active"):
            with mock.patch.object(platform_llamacpp, "api_request", side_effect=fake_request):
                with mock.patch.object(platform_llamacpp.time, "sleep"):
                    payload = platform_llamacpp.wait_until_ready(pins, timeout_s=5)
        self.assertEqual(payload["status"], "ok")

    def test_wait_times_out_when_runtime_never_becomes_ready(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="active"):
            with mock.patch.object(
                platform_llamacpp,
                "api_request",
                side_effect=platform_llamacpp.LlamaCppError(
                    "Local llama.cpp API request failed: [Errno 111] Connection refused"
                ),
            ):
                with mock.patch.object(platform_llamacpp, "service_identity", return_value={"pid": "9", "invocation_id": "abc"}):
                    with mock.patch.object(platform_llamacpp.time, "sleep"):
                        with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                            platform_llamacpp.wait_until_ready(pins, timeout_s=0.2)
        self.assertIn("deadline", str(raised.exception).lower())

    def test_mismatched_and_malformed_version_are_rejected(self) -> None:
        mismatch = subprocess.CompletedProcess(["llama-server", "--version"], 0, "version: b00000", "")
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.require_runtime_version(mismatch, "b13368")
        malformed = subprocess.CompletedProcess(["llama-server", "--version"], 0, "", "")
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.require_runtime_version(malformed, "b13368")

    def test_wait_fails_when_service_terminates(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="inactive"):
            with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                platform_llamacpp.wait_until_ready(pins, timeout_s=1)
        self.assertIn("terminated", str(raised.exception).lower())


class GpuEvidenceTest(unittest.TestCase):
    def test_full_partial_zero_and_invalid_offload(self) -> None:
        self.assertEqual(platform_llamacpp.classify_offload("offloaded 42/42 layers")["placement"], "full")
        self.assertEqual(platform_llamacpp.classify_offload("offloaded 12/48 layers")["placement"], "partial")
        self.assertEqual(platform_llamacpp.classify_offload("offloaded 0/48 layers")["placement"], "zero")
        self.assertEqual(platform_llamacpp.classify_offload("no layers here")["placement"], "unverified")
        with self.assertRaises(platform_llamacpp.LlamaCppError):
            platform_llamacpp.classify_offload("offloaded 50/48 layers")

    def test_stale_hip_evidence_does_not_override_current_counts(self) -> None:
        journal = "offloaded 42/42 layers\nlater start\noffloaded 0/48 layers\n"
        classified = platform_llamacpp.classify_offload(journal)
        self.assertEqual(classified["placement"], "zero")

    def test_cpu_operation_warning_is_reported_separately(self) -> None:
        journal = (
            "offloaded 42/42 layers\n"
            "layer 3 is assigned to device ROCm0 but Flash Attention over K/V rows is assigned to device CPU\n"
        )
        warnings = platform_llamacpp.cpu_operation_warnings(journal)
        self.assertEqual(len(warnings), 1)
        self.assertEqual(platform_llamacpp.classify_offload(journal)["placement"], "full")

    def test_software_renderer_enumeration_is_not_execution(self) -> None:
        journal = "available: Vulkan0 llvmpipe\nusing device Vulkan1 AMD Radeon 8060S\noffloaded 42/42 layers\n"
        disposition = platform_llamacpp.software_renderer_disposition(journal, "Vulkan1", VULKAN_SOFTWARE_FIRST)
        self.assertEqual(disposition, "enumerated")

    def test_software_renderer_selection_is_detected(self) -> None:
        journal = "using device Vulkan0 llvmpipe\n"
        disposition = platform_llamacpp.software_renderer_disposition(journal, "Vulkan0")
        self.assertEqual(disposition, "selected")


class ActivityProtectionTest(unittest.TestCase):
    def test_ollama_probe_failure_is_unknown(self) -> None:
        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="active"):
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=platform_llamacpp.urllib.error.URLError("down"),
            ):
                activity = platform_llamacpp.ollama_activity()
        self.assertEqual(activity["state"], platform_llamacpp.ACTIVITY_UNKNOWN)

    def test_ollama_resident_model_is_not_called_active_generation(self) -> None:
        payload = json.dumps({"models": [{"name": "qwen4"}]}).encode("utf-8")
        response = mock.MagicMock()
        response.status = 200
        response.read.return_value = payload
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="active"):
            with mock.patch("urllib.request.urlopen", return_value=response):
                activity = platform_llamacpp.ollama_activity()
        self.assertEqual(activity["state"], platform_llamacpp.ACTIVITY_RESIDENT)
        self.assertIn("does not distinguish", activity["limitation"])

    def test_llamacpp_processing_slot_is_active(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="active"):
            with mock.patch.object(platform_llamacpp, "api_json", return_value=[{"is_processing": True}]):
                activity = platform_llamacpp.llamacpp_activity(pins)
        self.assertEqual(activity["state"], platform_llamacpp.ACTIVITY_ACTIVE)

    def test_llamacpp_malformed_slots_are_unknown(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "service_run_state", return_value="active"):
            with mock.patch.object(platform_llamacpp, "api_json", return_value={"slots": []}):
                activity = platform_llamacpp.llamacpp_activity(pins)
        self.assertEqual(activity["state"], platform_llamacpp.ACTIVITY_UNKNOWN)

    def test_failed_service_probe_is_not_treated_as_inactive(self) -> None:
        failed = subprocess.CompletedProcess(["systemctl", "is-active", "ollama"], 1, "", "Failed to connect to bus")
        with mock.patch.object(platform_llamacpp, "run", return_value=failed):
            with self.assertRaises(platform_llamacpp.LlamaCppError):
                platform_llamacpp.ollama_activity()
            with self.assertRaises(platform_llamacpp.LlamaCppError):
                platform_llamacpp.llamacpp_activity(platform_llamacpp.load_pins())

    def test_empty_service_probe_is_not_treated_as_inactive(self) -> None:
        empty = subprocess.CompletedProcess(["systemctl", "is-active", "ollama"], 3, "", "")
        with mock.patch.object(platform_llamacpp, "run", return_value=empty):
            with self.assertRaises(platform_llamacpp.LlamaCppError):
                platform_llamacpp.service_run_state("ollama")

    def test_missing_unit_is_inactive(self) -> None:
        missing = subprocess.CompletedProcess(["systemctl", "is-active", "llamacpp"], 4, "unknown\n", "")
        with mock.patch.object(platform_llamacpp, "run", return_value=missing):
            activity = platform_llamacpp.llamacpp_activity(platform_llamacpp.load_pins())
        self.assertEqual(activity["state"], platform_llamacpp.ACTIVITY_INACTIVE)

    def test_activating_service_is_unknown_not_inactive(self) -> None:
        activating = subprocess.CompletedProcess(["systemctl", "is-active", "ollama"], 3, "activating\n", "")
        with mock.patch.object(platform_llamacpp, "run", return_value=activating):
            activity = platform_llamacpp.ollama_activity()
        self.assertEqual(activity["state"], platform_llamacpp.ACTIVITY_UNKNOWN)

    def test_switch_refuses_resident_ollama(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "concurrent_runtimes", return_value=False):
            with mock.patch.object(
                platform_llamacpp,
                "ollama_activity",
                return_value={
                    "runtime": "ollama",
                    "state": "resident",
                    "detail": "Ollama has a resident model",
                    "limitation": "cannot distinguish generation",
                },
            ):
                with mock.patch.object(
                    platform_llamacpp,
                    "llamacpp_activity",
                    return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
                ):
                    with mock.patch.object(platform_llamacpp, "read_active_profile", return_value="ollama-rocm"):
                        with mock.patch.object(platform_llamacpp, "require_model_for_inference", return_value={}):
                            with self.assertRaises(platform_llamacpp.LlamaCppError) as raised:
                                platform_llamacpp.validate_profile_switch(pins, "llamacpp-hip")
        self.assertIn("resident", str(raised.exception).lower())

    def test_switch_refuses_active_llamacpp(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "concurrent_runtimes", return_value=False):
            with mock.patch.object(
                platform_llamacpp,
                "ollama_activity",
                return_value={"runtime": "ollama", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch.object(
                    platform_llamacpp,
                    "llamacpp_activity",
                    return_value={
                        "runtime": "llamacpp",
                        "state": "active",
                        "detail": "llama.cpp is processing an inference request",
                        "limitation": "",
                    },
                ):
                    with mock.patch.object(platform_llamacpp, "read_active_profile", return_value="llamacpp-hip"):
                        with self.assertRaises(platform_llamacpp.LlamaCppError):
                            platform_llamacpp.validate_profile_switch(pins, "ollama-rocm")


class ExposureIdempotenceTest(unittest.TestCase):
    def test_matching_exposure_returns_ok_without_rewrite(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "model_readiness",
            return_value={"state": platform_llamacpp.MODEL_ACQUIRED, "detail": "ok"},
        ):
            with mock.patch.object(platform_llamacpp, "ollama_blob_path", return_value=pathlib.Path("/tmp/weight")):
                with mock.patch.object(
                    platform_llamacpp,
                    "load_ollama_pins",
                    return_value={"ollama_models_dir": "/tmp/ollama"},
                ):
                    with mock.patch.object(pathlib.Path, "mkdir"):
                        with mock.patch.object(platform_llamacpp, "exposure_matches", return_value=True):
                            result = platform_llamacpp.expose_model(pins)
        self.assertEqual(result, "OK approved GGUF already exposed read-only")


class MutationLockTest(unittest.TestCase):
    def test_pid_alive_reports_the_current_process(self) -> None:
        self.assertTrue(platform_lock.pid_alive(os.getpid()))
        self.assertFalse(platform_lock.pid_alive(0))
        self.assertFalse(platform_lock.pid_alive(-1))

    @unittest.skipUnless(os.name == "nt", "Windows console interrupt collision")
    def test_windows_pid_alive_does_not_send_console_interrupt(self) -> None:
        with mock.patch.object(platform_lock.os, "kill") as killed:
            self.assertTrue(platform_lock.pid_alive(os.getpid()))
            killed.assert_not_called()
        completed = subprocess.run(
            [sys.executable, "-c", "print('ok')"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn("ok", completed.stdout)

    def test_second_process_observes_contention(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lock_dir = pathlib.Path(temp)
            first = platform_lock.acquire_lock(token="one", timeout_s=1, lock_dir=lock_dir, owner_pid=os.getpid())
            self.assertEqual(first["token"], "one")
            with self.assertRaises(platform_lock.LockError):
                platform_lock.acquire_lock(token="two", timeout_s=0.2, lock_dir=lock_dir, owner_pid=os.getpid() + 1)
            platform_lock.release_lock(token="one", lock_dir=lock_dir, owner_pid=os.getpid())
            second = platform_lock.acquire_lock(token="two", timeout_s=1, lock_dir=lock_dir, owner_pid=os.getpid())
            self.assertEqual(second["token"], "two")
            platform_lock.release_lock(token="two", lock_dir=lock_dir, owner_pid=os.getpid())

    def test_same_token_from_another_owner_is_contention(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lock_dir = pathlib.Path(temp)
            platform_lock.acquire_lock(token="shared", timeout_s=1, lock_dir=lock_dir, owner_pid=os.getpid())
            with self.assertRaises(platform_lock.LockError):
                platform_lock.acquire_lock(
                    token="shared",
                    timeout_s=0.2,
                    lock_dir=lock_dir,
                    owner_pid=os.getpid() + 99,
                )
            nested = platform_lock.release_lock(token="inner", lock_dir=lock_dir, owner_pid=os.getpid())
            self.assertIn("nested", nested)
            platform_lock.release_lock(token="shared", lock_dir=lock_dir, owner_pid=os.getpid())

    def test_incomplete_lock_is_not_stolen(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lock_dir = pathlib.Path(temp)
            lock_dir.mkdir(parents=True, exist_ok=True)
            (lock_dir / "mutation.lock").write_text("", encoding="utf-8")
            with self.assertRaises(platform_lock.LockError):
                platform_lock.acquire_lock(
                    token="late",
                    timeout_s=0.2,
                    lock_dir=lock_dir,
                    owner_pid=os.getpid(),
                )

    def test_concurrent_acquirers_serialize(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lock_dir = pathlib.Path(temp)
            results: list[str] = []

            def worker(token: str) -> None:
                try:
                    platform_lock.acquire_lock(token=token, timeout_s=0.2, lock_dir=lock_dir, owner_pid=os.getpid() + hash(token) % 1000 + 10)
                    results.append(f"{token}-acquired")
                    time.sleep(0.3)
                    platform_lock.release_lock(token=token, lock_dir=lock_dir, owner_pid=os.getpid() + hash(token) % 1000 + 10)
                except platform_lock.LockError:
                    results.append(f"{token}-blocked")

            threads = [threading.Thread(target=worker, args=(f"t{i}",)) for i in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertTrue(any(item.endswith("-acquired") for item in results))
            self.assertTrue(any(item.endswith("-blocked") for item in results) or results.count("t0-acquired") + results.count("t1-acquired") == 2)

    def test_owner_pid_is_the_outermost_ansible_playbook(self) -> None:
        commands = {
            50: "sudo python platform_lock.py acquire",
            40: "ansible-playbook worker for one task",
            10: "/usr/bin/python /srv/platform/controller/venv/bin/ansible-playbook manage-platform.yml",
            1: "bash /tmp/platform-deploy.sh",
        }
        parents = {50: 40, 40: 10, 10: 1, 1: 0}
        with mock.patch.object(platform_lock.os, "getppid", return_value=50):
            with mock.patch.object(platform_lock, "process_command", side_effect=lambda pid: commands.get(pid, "")):
                with mock.patch.object(platform_lock, "parent_pid", side_effect=lambda pid: parents.get(pid, 0)):
                    self.assertEqual(platform_lock.current_owner_pid(), 10)


class JournalBindingTest(unittest.TestCase):
    def test_owned_switch_releases_resident_ollama_after_qualification(self) -> None:
        pins = platform_llamacpp.load_pins()
        states = [
            {"runtime": "ollama", "state": "resident", "detail": "Ollama has a resident model", "limitation": "x"},
            {"runtime": "ollama", "state": "idle", "detail": "Ollama is active with no resident model", "limitation": ""},
            {"runtime": "ollama", "state": "idle", "detail": "Ollama is active with no resident model", "limitation": ""},
        ]

        def fake_ollama():
            return states.pop(0)

        with mock.patch.object(platform_llamacpp, "ollama_activity", side_effect=fake_ollama):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch.object(platform_llamacpp, "concurrent_runtimes", return_value=False):
                    with mock.patch.object(platform_llamacpp, "read_active_profile", return_value="ollama-rocm"):
                        with mock.patch.object(platform_llamacpp, "require_model_for_inference", return_value={}):
                            with mock.patch("platform_ollama.load_pins", return_value={"ollama_model": {"tag": "qwen4"}}):
                                with mock.patch("platform_ollama.unload_model") as unload:
                                    messages = platform_llamacpp.prepare_owned_switch(pins, "llamacpp-hip")
        unload.assert_called_once()
        self.assertTrue(any("Released the resident Ollama model" in item for item in messages))

    def test_release_owned_residency_unloads_before_restore(self) -> None:
        pins = platform_llamacpp.load_pins()
        states = [
            {"runtime": "ollama", "state": "resident", "detail": "Ollama has a resident model", "limitation": "x"},
            {"runtime": "ollama", "state": "idle", "detail": "Ollama is active with no resident model", "limitation": ""},
        ]

        def fake_ollama():
            return states.pop(0)

        with mock.patch.object(platform_llamacpp, "ollama_activity", side_effect=fake_ollama):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch("platform_ollama.load_pins", return_value={"ollama_model": {"tag": "qwen4"}}):
                    with mock.patch("platform_ollama.unload_model") as unload:
                        messages = platform_llamacpp.release_owned_residency(pins)
        unload.assert_called_once()
        self.assertTrue(any("Released the resident Ollama model" in item for item in messages))

    def test_unknown_ollama_activity_does_not_block_owned_restore(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={
                "runtime": "ollama",
                "state": "unknown",
                "detail": "Ollama /api/ps probe failed",
                "limitation": "Ollama activity is unknown",
            },
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch.object(platform_llamacpp, "ollama_unknown_allows_restore", return_value=True):
                    with mock.patch("platform_ollama.unload_model") as unload:
                        messages = platform_llamacpp.release_owned_residency(pins)
        unload.assert_not_called()
        self.assertTrue(any("failed startup" in item for item in messages))

    def test_unknown_activity_after_owned_unload_still_allows_restore(self) -> None:
        pins = platform_llamacpp.load_pins()
        states = [
            {"runtime": "ollama", "state": "resident", "detail": "Ollama has a resident model", "limitation": "x"},
            {
                "runtime": "ollama",
                "state": "unknown",
                "detail": "Ollama /api/ps probe failed",
                "limitation": "Ollama activity is unknown",
            },
        ]

        def fake_ollama():
            return states.pop(0)

        with mock.patch.object(platform_llamacpp, "ollama_activity", side_effect=fake_ollama):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch("platform_ollama.load_pins", return_value={"ollama_model": {"tag": "qwen4"}}):
                    with mock.patch.object(platform_llamacpp, "ollama_unknown_allows_restore", return_value=True):
                        with mock.patch("platform_ollama.unload_model") as unload:
                            messages = platform_llamacpp.release_owned_residency(pins)
        unload.assert_called_once()
        self.assertTrue(any("unknown after release" in item for item in messages))

    def test_owned_restore_waits_for_active_llamacpp_before_release(self) -> None:
        pins = platform_llamacpp.load_pins()
        llamacpp_states = [
            {"runtime": "llamacpp", "state": "active", "detail": "llama.cpp is processing an inference request", "limitation": ""},
            {"runtime": "llamacpp", "state": "idle", "detail": "llama.cpp is active and idle", "limitation": ""},
            {"runtime": "llamacpp", "state": "idle", "detail": "llama.cpp is active and idle", "limitation": ""},
        ]

        def fake_llamacpp(_pins):
            return llamacpp_states.pop(0) if llamacpp_states else {
                "runtime": "llamacpp",
                "state": "idle",
                "detail": "llama.cpp is active and idle",
                "limitation": "",
            }

        with mock.patch.object(platform_llamacpp, "llamacpp_activity", side_effect=fake_llamacpp):
            with mock.patch.object(
                platform_llamacpp,
                "ollama_activity",
                return_value={"runtime": "ollama", "state": "inactive", "detail": "", "limitation": ""},
            ):
                messages = platform_llamacpp.release_owned_residency(pins)
        self.assertTrue(any("llama.cpp activity: idle" in item for item in messages))

    def test_unload_probe_failure_does_not_block_owned_restore(self) -> None:
        pins = platform_llamacpp.load_pins()
        import platform_ollama

        states = [
            {"runtime": "ollama", "state": "resident", "detail": "Ollama has a resident model", "limitation": "x"},
            {
                "runtime": "ollama",
                "state": "unknown",
                "detail": "Ollama /api/ps probe failed",
                "limitation": "Ollama activity is unknown",
            },
        ]

        def fake_ollama():
            return states.pop(0)

        with mock.patch.object(platform_llamacpp, "ollama_activity", side_effect=fake_ollama):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch("platform_ollama.load_pins", return_value={"ollama_model": {"tag": "qwen4"}}):
                    with mock.patch.object(platform_llamacpp, "ollama_unknown_allows_restore", return_value=True):
                        with mock.patch(
                            "platform_ollama.unload_model",
                            side_effect=platform_ollama.OllamaError("Local Ollama API request failed"),
                        ):
                            messages = platform_llamacpp.release_owned_residency(pins)
        self.assertTrue(any("unknown after release" in item for item in messages))

    def test_restore_allows_unready_standalone_startup(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={"runtime": "ollama", "state": "inactive", "detail": "Ollama service is inactive", "limitation": ""},
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={
                    "runtime": "llamacpp",
                    "state": "unknown",
                    "detail": "llama.cpp /slots probe failed",
                    "limitation": "llama.cpp activity is unknown",
                },
            ):
                with mock.patch.object(platform_llamacpp, "llamacpp_unknown_allows_restore", return_value=True):
                    messages = platform_llamacpp.validate_restore(pins)
        self.assertTrue(any("failed startup" in item for item in messages))

    def test_restore_refuses_unknown_activity_while_llamacpp_is_healthy(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={"runtime": "ollama", "state": "inactive", "detail": "Ollama service is inactive", "limitation": ""},
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={
                    "runtime": "llamacpp",
                    "state": "unknown",
                    "detail": "llama.cpp /slots probe failed",
                    "limitation": "llama.cpp activity is unknown",
                },
            ):
                with mock.patch.object(platform_llamacpp, "llamacpp_unknown_allows_restore", return_value=False):
                    with self.assertRaises(platform_llamacpp.LlamaCppError):
                        platform_llamacpp.validate_restore(pins)

    def test_wait_idle_allows_unready_standalone_startup(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={"runtime": "ollama", "state": "inactive", "detail": "", "limitation": ""},
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={
                    "runtime": "llamacpp",
                    "state": "unknown",
                    "detail": "llama.cpp /slots probe failed",
                    "limitation": "",
                },
            ):
                with mock.patch.object(platform_llamacpp, "llamacpp_unknown_allows_restore", return_value=True):
                    messages = platform_llamacpp.wait_until_idle(pins, timeout_s=1)
        self.assertTrue(any("idle enough" in item for item in messages))

    def test_restore_refuses_resident_ollama(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={
                "runtime": "ollama",
                "state": "resident",
                "detail": "Ollama has a resident model",
                "limitation": "cannot distinguish generation",
            },
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with self.assertRaises(platform_llamacpp.LlamaCppError):
                    platform_llamacpp.validate_restore(pins)

    def test_wait_idle_does_not_treat_resident_ollama_as_idle(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={
                "runtime": "ollama",
                "state": "resident",
                "detail": "Ollama has a resident model",
                "limitation": "cannot distinguish generation",
            },
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with self.assertRaises(platform_llamacpp.LlamaCppError):
                    platform_llamacpp.wait_until_idle(pins, timeout_s=0.2)

    def test_restore_allows_unknown_ollama_startup(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(
            platform_llamacpp,
            "ollama_activity",
            return_value={
                "runtime": "ollama",
                "state": "unknown",
                "detail": "Ollama /api/ps returned HTTP 500",
                "limitation": "Ollama activity is unknown",
            },
        ):
            with mock.patch.object(
                platform_llamacpp,
                "llamacpp_activity",
                return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
            ):
                with mock.patch.object(platform_llamacpp, "ollama_unknown_allows_restore", return_value=True):
                    messages = platform_llamacpp.validate_restore(pins)
        self.assertTrue(any("failed startup" in item for item in messages))

    def test_ordinary_deploy_refuses_resident_ollama(self) -> None:
        pins = platform_llamacpp.load_pins()
        with mock.patch.object(platform_llamacpp, "concurrent_runtimes", return_value=False):
            with mock.patch.object(
                platform_llamacpp,
                "ollama_activity",
                return_value={
                    "runtime": "ollama",
                    "state": "resident",
                    "detail": "Ollama has a resident model",
                    "limitation": "cannot distinguish generation",
                },
            ):
                with mock.patch.object(
                    platform_llamacpp,
                    "llamacpp_activity",
                    return_value={"runtime": "llamacpp", "state": "inactive", "detail": "", "limitation": ""},
                ):
                    with mock.patch.object(platform_llamacpp, "read_active_profile", return_value="ollama-rocm"):
                        with self.assertRaises(platform_llamacpp.LlamaCppError):
                            platform_llamacpp.validate_profile_switch(pins, "ollama-rocm")

    def test_qualification_journal_is_scoped_to_invocation(self) -> None:
        identity = {"pid": "42", "invocation_id": "inv-current"}
        completed = subprocess.CompletedProcess(["journalctl"], 0, "offloaded 42/42 layers\n", "")
        with mock.patch.object(platform_llamacpp, "run", return_value=completed) as runner:
            journal = platform_llamacpp.service_journal("llamacpp", identity)
        self.assertIn("42/42", journal)
        argv = runner.call_args[0][0]
        self.assertIn("_SYSTEMD_INVOCATION_ID=inv-current", argv)
        self.assertNotIn("-b", argv)

    def test_empty_invocation_journal_is_rejected(self) -> None:
        identity = {"pid": "42", "invocation_id": "inv-current"}
        completed = subprocess.CompletedProcess(["journalctl"], 0, "", "")
        with mock.patch.object(platform_llamacpp, "run", return_value=completed):
            with self.assertRaises(platform_llamacpp.LlamaCppError):
                platform_llamacpp.service_journal("llamacpp", identity)


class ExposureFilesystemTest(unittest.TestCase):
    def test_absent_model_exposure_is_consistent(self) -> None:
        pins = platform_llamacpp.load_pins()
        with tempfile.TemporaryDirectory() as temp:
            missing = pathlib.Path(temp) / "missing"
            with mock.patch.object(platform_llamacpp, "ollama_blob_path", return_value=missing):
                pins = dict(pins)
                pins["llamacpp_model_link"] = str(pathlib.Path(temp) / "qwen4.gguf")
                self.assertEqual(platform_llamacpp.expose_model(pins), "OK model not acquired")
                self.assertFalse(pathlib.Path(pins["llamacpp_model_link"]).exists())


class PlaybookContractTest(unittest.TestCase):
    def test_enablement_preconditions_are_outside_rescue(self) -> None:
        enable = (ROOT / "ansible" / "playbooks" / "enable-llamacpp.yml").read_text(encoding="utf-8")
        block_at = enable.index("Qualify standalone backends and restore Ollama ROCm")
        assert_at = enable.index("Require the starting profile to be Ollama ROCm")
        activity_at = enable.index("Validate runtime activity before standalone qualification")
        locked_activity_at = enable.index("Revalidate runtime activity after acquiring the mutation lock")
        self.assertLess(assert_at, block_at)
        self.assertLess(activity_at, block_at)
        self.assertLess(locked_activity_at, block_at)
        ollama = (ROOT / "ansible" / "playbooks" / "enable-ollama-vulkan.yml").read_text(encoding="utf-8")
        self.assertLess(
            ollama.index("Require the starting profile to be ROCm"),
            ollama.index("Run Vulkan enablement and restore the ROCm profile"),
        )
        self.assertLess(
            ollama.index("Validate runtime activity before Vulkan enablement"),
            ollama.index("Run Vulkan enablement and restore the ROCm profile"),
        )
        self.assertIn("release-owned-residency", enable)
        self.assertIn("platform_owned_model_loaded", enable)
        self.assertIn("OWNED_MODEL_LOAD_STARTED", enable)
        self.assertIn("release-owned-residency", ollama)
        self.assertIn("platform_owned_model_loaded", ollama)
        self.assertIn("OWNED_MODEL_LOAD_STARTED", ollama)
        helper = (ROOT / "ops" / "platform_ollama.py").read_text(encoding="utf-8")
        self.assertIn("OWNED_MODEL_LOAD_STARTED", helper)
        manage = (ROOT / "ansible" / "playbooks" / "manage-llamacpp.yml").read_text(encoding="utf-8")
        self.assertIn("Require the ordinary Ollama ROCm profile before standalone runtime replacement", manage)
        rollback = (ROOT / "ansible" / "playbooks" / "rollback-ollama.yml").read_text(encoding="utf-8")
        self.assertIn("Start the restored Ollama service", rollback)
        self.assertIn("Wait for the restored Ollama listener", rollback)
        self.assertIn("Require an Ollama inference profile before runtime rollback", rollback)
        stop_block = rollback.split("Stop the inference service before runtime rollback", 1)[1].split(
            "Restore the previous runtime", 1
        )[0]
        self.assertNotIn("failed_when: false", stop_block)
        self.assertIn("wait-listener", rollback)
        restore = (ROOT / "ansible" / "playbooks" / "restore-inference-profile.yml").read_text(encoding="utf-8")
        self.assertNotIn("Apply pending service changes before restoring the previous profile", restore)
        self.assertLess(
            restore.index("Restore an Ollama profile"),
            restore.index("Apply pending restoration service changes"),
        )
        self.assertLess(
            restore.index("Recheck runtime activity before applying pending restoration changes"),
            restore.index("Queue the restored Ollama restart after the activity recheck"),
        )
        llamacpp_rollback = (ROOT / "ansible" / "playbooks" / "rollback-llamacpp.yml").read_text(encoding="utf-8")
        llamacpp_stop = llamacpp_rollback.split("Stop the standalone runtime before rollback", 1)[1].split(
            "Restore the Ollama ROCm profile", 1
        )[0]
        self.assertNotIn("failed_when: false", llamacpp_stop)
        self.assertLess(
            ollama.index("Release owned Ollama residency before restoring the default ROCm profile"),
            ollama.index("Restore the default ROCm profile"),
        )

    def test_ollama_switch_records_inference_profile(self) -> None:
        switch = (ROOT / "ansible" / "playbooks" / "switch-ollama-profile.yml").read_text(encoding="utf-8")
        self.assertIn("record-inference-profile.yml", switch)
        self.assertIn("validate-switch", switch)
        self.assertIn("Stop llama.cpp before starting Ollama", switch)
        record = (ROOT / "ansible" / "playbooks" / "record-inference-profile.yml").read_text(encoding="utf-8")
        self.assertIn("record-profile", record)
        self.assertIn("llamacpp_profile_record.stdout is match('^CHANGED ')", record)
        self.assertNotIn("'CHANGED' in llamacpp_profile_record.stdout", record)
        self.assertNotIn("changed_when: false", record)

    def test_refused_activity_recheck_does_not_mark_transition_started(self) -> None:
        for relative in (
            "ansible/playbooks/switch-inference-profile.yml",
            "ansible/playbooks/switch-ollama-profile.yml",
        ):
            text = (ROOT / relative).read_text(encoding="utf-8")
            block = text.split("Activate the requested", 1)[1].split("rescue:", 1)[0]
            self.assertLess(
                block.index("Recheck runtime activity after acquiring the mutation lock"),
                block.index("Mark that the profile transition has started"),
            )
            if relative.endswith("switch-inference-profile.yml"):
                self.assertLess(
                    block.index("Recheck runtime activity before switching standalone backends"),
                    block.index("Mark that the profile transition has started"),
                )
            flush_name = (
                "Apply pending inference service changes"
                if relative.endswith("switch-inference-profile.yml")
                else "Apply pending service changes before validation"
            )
            recheck_name = (
                "Recheck runtime activity before applying pending inference service changes"
                if relative.endswith("switch-inference-profile.yml")
                else "Recheck runtime activity before applying pending Ollama service changes"
            )
            start_name = (
                "Start the Ollama service"
                if relative.endswith("switch-inference-profile.yml")
                else "Enable and start the Ollama service"
            )
            notify_name = (
                "Queue the Ollama restart after the activity recheck"
            )
            self.assertLess(block.index(recheck_name), block.index(notify_name))
            self.assertLess(block.index(notify_name), block.index(flush_name))
            self.assertLess(block.index(flush_name), block.index(start_name))
            if relative.endswith("switch-inference-profile.yml"):
                self.assertLess(
                    block.index("Recheck runtime activity before applying pending standalone service changes"),
                    block.index(flush_name),
                )
                self.assertLess(
                    block.index(flush_name),
                    block.index("Start the standalone llama.cpp service"),
                )
                self.assertLess(
                    block.index("Start the standalone llama.cpp service"),
                    block.index("Wait for standalone llama.cpp readiness"),
                )

    def test_check_mode_discovers_real_rocm_paths(self) -> None:
        manage = (ROOT / "ansible" / "roles" / "llamacpp" / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("Use placeholder ROCm library directories in check mode", manage)
        self.assertIn("Record discovered private ROCm library directories", manage)
        deploy = (ROOT / "ops" / "Invoke-PlatformDeploy.ps1").read_text(encoding="utf-8")
        self.assertIn("manage-platform.yml", deploy)
        lock = (ROOT / "ansible" / "playbooks" / "acquire-mutation-lock.yml").read_text(encoding="utf-8")
        self.assertIn("when: not ansible_check_mode", lock)

    def test_ordinary_deploy_records_profile_only_when_marker_changes(self) -> None:
        manage = (ROOT / "ansible" / "playbooks" / "manage-platform.yml").read_text(encoding="utf-8")
        role = (ROOT / "ansible" / "roles" / "llamacpp" / "tasks" / "main.yml").read_text(encoding="utf-8")
        record = (ROOT / "ansible" / "playbooks" / "record-inference-profile.yml").read_text(encoding="utf-8")
        self.assertIn("record-inference-profile.yml", manage)
        self.assertIn("record-inference-profile.yml", role)
        self.assertIn("llamacpp_profile_record.stdout is match('^CHANGED ')", record)
        self.assertFalse("UNCHANGED ollama-rocm".startswith("CHANGED "))
        self.assertTrue("CHANGED ollama-rocm".startswith("CHANGED "))
        validate = (ROOT / "ansible" / "playbooks" / "validate-ollama.yml").read_text(encoding="utf-8")
        self.assertIn("changed_when: false", validate.split("Query the local API version", 1)[1].split("Require the pinned API version", 1)[0])


class ProfileMarkerIdempotenceTest(unittest.TestCase):
    def test_matching_marker_is_preserved_without_rewrite(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "inference-profile"
            first = platform_llamacpp.record_active_profile("ollama-rocm", path)
            self.assertEqual(first, "CHANGED ollama-rocm")
            before = path.read_bytes()
            mtime = path.stat().st_mtime_ns
            inode = path.stat().st_ino
            second = platform_llamacpp.record_active_profile("ollama-rocm", path)
            self.assertEqual(second, "UNCHANGED ollama-rocm")
            self.assertFalse(second.startswith("CHANGED "))
            self.assertTrue(first.startswith("CHANGED "))
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(path.stat().st_mtime_ns, mtime)
            self.assertEqual(path.stat().st_ino, inode)
            self.assertEqual(platform_llamacpp.read_active_profile(path), "ollama-rocm")

    def test_incorrect_marker_is_corrected_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "inference-profile"
            path.write_text("llamacpp-hip\n", encoding="utf-8")
            result = platform_llamacpp.record_active_profile("ollama-rocm", path)
            self.assertEqual(result, "CHANGED ollama-rocm")
            self.assertEqual(path.read_text(encoding="utf-8"), "ollama-rocm\n")
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_missing_trailing_newline_is_corrected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "inference-profile"
            path.write_text("ollama-rocm", encoding="utf-8")
            result = platform_llamacpp.record_active_profile("ollama-rocm", path)
            self.assertEqual(result, "CHANGED ollama-rocm")
            self.assertEqual(path.read_text(encoding="utf-8"), "ollama-rocm\n")

    def test_wrong_mode_is_corrected_on_posix(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX marker mode is required")
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "inference-profile"
            platform_llamacpp.record_active_profile("ollama-rocm", path)
            os.chmod(path, 0o600)
            result = platform_llamacpp.record_active_profile("ollama-rocm", path)
            self.assertEqual(result, "CHANGED ollama-rocm")
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(path.read_text(encoding="utf-8"), "ollama-rocm\n")


if __name__ == "__main__":
    unittest.main()
