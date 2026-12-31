#!/usr/bin/env python3
"""Offline GPU readiness, discovery evidence and operational health tests."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_health as health
import platform_push_host as host


ROCM = 'msg="inference compute" id=0 library=ROCm compute=gfx1151 name=ROCm0\n'
CPU = 'msg="inference compute" id=cpu library=cpu name=cpu\n'
VULKAN = 'msg="inference compute" id=0 library=Vulkan name=Vulkan0 description="AMD Radeon Graphics"\n'
AUX_CPU = ROCM + 'library=cpu msg="auxiliary buffer"\n'


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        hook = getattr(self, "hook", None)
        if hook:
            hook(self.now)


def write(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def add_kfd_cpu(root: pathlib.Path) -> None:
    node = root / "sys/class/kfd/kfd/topology/nodes/0"
    write(node / "gpu_id", "0\n")
    write(node / "properties", "vendor_id 0\ndrm_render_minor 0\n")


def add_amd_gpu(root: pathlib.Path, *, node: str = "1", minor: int = 128, vendor: str = "0x1002",
                kfd: bool = True, render_sysfs: bool = True, render_node: bool = True) -> None:
    topology = root / f"sys/class/kfd/kfd/topology/nodes/{node}"
    write(topology / "gpu_id", "1234\n")
    write(topology / "properties", f"vendor_id 4098\ndrm_render_minor {minor}\n")
    if kfd:
        write(root / "dev/kfd", "")
    if render_sysfs:
        write(root / f"sys/class/drm/renderD{minor}/device/vendor", f"{vendor}\n")
    if render_node:
        write(root / f"dev/dri/renderD{minor}", "")


class DiscoveryClassificationTest(unittest.TestCase):
    def test_classifiers_agree_and_keep_auxiliary_cpu_activity(self) -> None:
        for journal, expected in ((ROCM, "rocm"), (CPU, "cpu"), (VULKAN, "vulkan"), (ROCM + VULKAN, "mixed"),
                                  (AUX_CPU, "rocm"), ("starting\n", "unknown")):
            self.assertEqual(health.classify_discovery(journal), expected)
            self.assertEqual(host.classify_discovery(journal), expected)

    def test_cpu_only_cannot_satisfy_rocm(self) -> None:
        with self.assertRaisesRegex(health.HealthError, "CPU-only"):
            health.require_profile_discovery("ollama-rocm", "cpu", CPU)

    def test_vulkan_profile_behavior_is_preserved(self) -> None:
        health.require_profile_discovery("ollama-vulkan", "vulkan", VULKAN)
        with self.assertRaises(health.HealthError):
            health.require_profile_discovery("ollama-vulkan", "cpu", CPU)


class DeviceReadinessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        add_kfd_cpu(self.root)

    def test_immediate_healthy_readiness(self) -> None:
        add_amd_gpu(self.root, minor=129)
        messages = health.wait_for_devices(1, root=self.root, require_access=False)
        self.assertIn("renderD129", messages[0])

    def test_kfd_can_exist_before_render_device(self) -> None:
        write(self.root / "dev/kfd", "")
        clock = FakeClock()

        def appear(now: float) -> None:
            if now >= 0.5:
                add_amd_gpu(self.root, minor=130)

        clock.hook = appear
        messages = health.wait_for_devices(
            2, root=self.root, require_access=False, monotonic=clock.monotonic, sleep=clock.sleep
        )
        self.assertIn("renderD130", messages[0])
        self.assertGreaterEqual(clock.now, 0.5)

    def test_delayed_kfd_availability(self) -> None:
        clock = FakeClock()

        def appear(now: float) -> None:
            if now >= 0.5:
                add_amd_gpu(self.root, minor=131)

        clock.hook = appear
        health.wait_for_devices(2, root=self.root, require_access=False, monotonic=clock.monotonic, sleep=clock.sleep)
        self.assertTrue((self.root / "dev/kfd").exists())

    def test_unrelated_drm_device_is_ignored(self) -> None:
        add_amd_gpu(self.root, minor=132)
        write(self.root / "sys/class/drm/renderD200/device/vendor", "0x10de\n")
        write(self.root / "dev/dri/renderD200", "")
        devices = health.identify_amd_compute_devices(self.root)
        self.assertEqual([device["render_name"] for device in devices], ["renderD132"])
        self.assertEqual(
            [device["render_name"] for device in host.identify_amd_compute_devices(self.root)],
            ["renderD132"],
        )

    def test_multiple_candidates_require_matching_association(self) -> None:
        add_amd_gpu(self.root, node="1", minor=128)
        add_amd_gpu(self.root, node="2", minor=136, render_node=False)
        _kfd, _renders, missing = health.device_paths(self.root)
        self.assertTrue(any("renderD136" in item or "node 2" in item for item in missing))

    def test_missing_device_times_out(self) -> None:
        clock = FakeClock()
        with self.assertRaisesRegex(health.HealthError, "timed out"):
            health.wait_for_devices(1, root=self.root, require_access=False, monotonic=clock.monotonic, sleep=clock.sleep)
        self.assertGreaterEqual(clock.now, 1)

    def test_insufficient_access_fails_closed(self) -> None:
        add_amd_gpu(self.root, minor=128)
        with mock.patch.object(health, "check_device_access", return_value=["/dev/kfd is not accessible: Permission denied"]):
            with self.assertRaisesRegex(health.HealthError, "not accessible"):
                health.wait_for_devices(1, root=self.root, require_access=True)

    def test_hardcoded_render_name_is_absent(self) -> None:
        unit = (ROOT / "ansible/roles/ollama_rocm/templates/ollama.service.j2").read_text(encoding="utf-8")
        role = (ROOT / "ansible/roles/ollama_rocm/tasks/main.yml").read_text(encoding="utf-8")
        validate = (ROOT / "ansible/playbooks/validate-ollama.yml").read_text(encoding="utf-8")
        for text in (unit, role, validate):
            self.assertNotIn("renderD128", text)
        self.assertIn("wait-devices", unit)
        self.assertIn("wait-discovery", unit)
        self.assertIn("ExecStartPost=+/usr/bin/python3 -I -B", unit)
        self.assertIn("StartLimitBurst=3", unit)
        self.assertIn("StartLimitIntervalSec=600", unit)
        self.assertIn("TimeoutStartSec=90", unit)
        self.assertIn("TimeoutStopSec=90", unit)
        self.assertNotIn("sleep", unit)
        helper = (ROOT / "ops/platform_gpu_ready.py").read_text(encoding="utf-8")
        health = (ROOT / "ops/platform_health.py").read_text(encoding="utf-8")
        profile = (ROOT / "ansible/roles/ollama_rocm/tasks/profile.yml").read_text(encoding="utf-8")
        self.assertIn("sys.path.insert(0, str(HERE))", helper)
        self.assertIn("reject_test_overrides()", health)
        self.assertIn('mode: "0755"', profile)
        self.assertIn("owner: root", profile)


class DiscoveryWaitTest(unittest.TestCase):
    def test_successful_rocm_discovery(self) -> None:
        journal, discovery = health.wait_for_discovery("ollama-rocm", 1, journal_reader=lambda: ROCM)
        self.assertEqual(discovery, "rocm")
        self.assertIn("library=ROCm", journal)

    def test_cpu_only_after_devices_appear_fails(self) -> None:
        with self.assertRaisesRegex(health.HealthError, "CPU-only"):
            health.wait_for_discovery("ollama-rocm", 1, journal_reader=lambda: CPU)

    def test_delayed_successful_discovery(self) -> None:
        clock = FakeClock()
        state = {"journal": "starting\n"}

        def reader() -> str:
            return state["journal"]

        def appear(now: float) -> None:
            if now >= 0.5:
                state["journal"] = ROCM

        clock.hook = appear
        _journal, discovery = health.wait_for_discovery(
            "ollama-rocm", 2, monotonic=clock.monotonic, sleep=clock.sleep, journal_reader=reader
        )
        self.assertEqual(discovery, "rocm")

    def test_exhausted_discovery_timeout(self) -> None:
        clock = FakeClock()
        with self.assertRaisesRegex(health.HealthError, "timed out"):
            health.wait_for_discovery(
                "ollama-rocm", 1, monotonic=clock.monotonic, sleep=clock.sleep, journal_reader=lambda: "starting\n"
            )


class EvidenceBindingTest(unittest.TestCase):
    def test_invocation_filter_is_required(self) -> None:
        source = (ROOT / "ops/platform_health.py").read_text(encoding="utf-8")
        ollama = (ROOT / "ops/platform_ollama.py").read_text(encoding="utf-8")
        orchestrator = (ROOT / "ops/platform_push_host.py").read_text(encoding="utf-8")
        self.assertIn("_SYSTEMD_INVOCATION_ID=", source)
        self.assertIn("_SYSTEMD_INVOCATION_ID=", orchestrator)
        self.assertIn("invocation_journal", ollama)
        self.assertNotIn('f"_PID={pid}"', ollama)

    def test_historical_success_does_not_classify_current_cpu(self) -> None:
        historical = ROCM
        current = CPU
        self.assertEqual(health.classify_discovery(historical), "rocm")
        self.assertEqual(health.classify_discovery(current), "cpu")
        with self.assertRaises(health.HealthError):
            health.require_profile_discovery("ollama-rocm", health.classify_discovery(current), current)


class OrchestratorHealthTest(unittest.TestCase):
    def test_device_health_detects_missing_render_association(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            add_kfd_cpu(root)
            write(root / "dev/kfd", "")
            status, detail = host.device_health(root)
            self.assertEqual(status, host.UNHEALTHY)
            self.assertIn("no AMD KFD compute device", detail)
            add_amd_gpu(root, minor=129)
            status, _detail = host.device_health(root)
            self.assertEqual(status, host.HEALTHY)

    def test_status_format_does_not_claim_inference(self) -> None:
        lines = host.format_health_lines({
            "profile": "ollama-rocm", "endpoint": "healthy", "model": "healthy", "devices": "healthy",
            "discovery": "unhealthy", "runtime": "unhealthy", "limitation": "",
        })
        text = "\n".join(lines)
        self.assertIn("GPU discovery: unhealthy", text)
        self.assertIn("Runtime health: unhealthy", text)
        self.assertIn("does not load a model", text)
        self.assertNotIn("Service health: ok", text)


class ProductionOverrideTest(unittest.TestCase):
    def test_production_health_refuses_fixture_overrides(self) -> None:
        with mock.patch.dict(os.environ, {"PLATFORM_HEALTH_ROOT": "/tmp/fixture"}, clear=False):
            with self.assertRaises(health.HealthError):
                health.reject_test_overrides()


if __name__ == "__main__":
    unittest.main()
