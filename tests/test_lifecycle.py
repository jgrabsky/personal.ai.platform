#!/usr/bin/env python3
"""Managed Ollama lifecycle convergence tests."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))

import platform_lifecycle as lifecycle


def completed(stdout: str = "", returncode: int = 0) -> mock.Mock:
    return mock.Mock(returncode=returncode, stdout=stdout, stderr="")


class LifecycleFixture:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.unit = root / "ollama.service"
        self.health = root / "helpers"
        self.health.mkdir()
        (self.health / "platform_health.py").write_text("health-v1\n", encoding="utf-8")
        (self.health / "platform_gpu_ready.py").write_text("ready-v1\n", encoding="utf-8")
        self.profile = root / "profile"
        self.profile.write_text("ollama-rocm\n", encoding="utf-8")
        self.vulkan = root / "vulkan"
        self.runtime = root / "current"
        self.runtime.write_text("runtime\n", encoding="utf-8")
        self.activation = root / "activation.json"
        self.unit.write_text("ExecStartPost=wait-discovery\n", encoding="utf-8")
        self.invocation = "aaa"
        self.pid = "11"
        self.active = "active"
        self.journal = "library=ROCm\n"

    def paths(self) -> dict[str, pathlib.Path]:
        return lifecycle.managed_paths(
            unit=self.unit,
            health_root=self.health,
            profile=self.profile,
            vulkan=self.vulkan,
            runtime=self.runtime,
        )

    def runner(self, argv: list[str]) -> mock.Mock:
        if argv[:2] == ["systemctl", "show"]:
            return completed(
                f"ActiveState={self.active}\nMainPID={self.pid}\nInvocationID={self.invocation}\n"
                "NeedDaemonReload=no\nFragmentPath=/etc/systemd/system/ollama.service\n"
            )
        if argv[:2] == ["journalctl", "-u"]:
            return completed(self.journal)
        raise AssertionError(argv)


class AssessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.fix = LifecycleFixture(pathlib.Path(self.temp.name))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def assess(self, **kwargs):
        return lifecycle.assess(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
            **kwargs,
        )

    def test_stale_healthy_invocation_requires_restart_when_startup_contract_missing(self) -> None:
        report = self.assess()
        self.assertTrue(report["active"])
        self.assertTrue(report["restart_required"])
        self.assertEqual(report["reason"], "stale-invocation")
        self.assertFalse(report["startup_contract"])

    def test_current_invocation_with_startup_contract_does_not_restart(self) -> None:
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"
        report = self.assess()
        self.assertFalse(report["restart_required"])
        self.assertEqual(report["reason"], "current")

    def test_helper_change_requires_restart_even_when_invocation_is_healthy(self) -> None:
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"
        report = self.assess(changed=True)
        self.assertTrue(report["restart_required"])
        self.assertEqual(report["reason"], "managed-configuration-changed")

    def test_fingerprint_drift_requires_restart_after_activation(self) -> None:
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"
        lifecycle.publish(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
            owner=None,
        )
        (self.fix.health / "platform_gpu_ready.py").write_text("ready-v2\n", encoding="utf-8")
        report = self.assess()
        self.assertTrue(report["restart_required"])
        self.assertEqual(report["reason"], "installed-configuration-drift")

    def test_inactive_service_does_not_require_restart(self) -> None:
        self.fix.active = "inactive"
        self.fix.pid = "0"
        self.fix.invocation = ""
        report = self.assess(changed=True)
        self.assertFalse(report["active"])
        self.assertFalse(report["restart_required"])
        self.assertTrue(report["start_required"])

    def test_corrupt_activation_evidence_requires_restart(self) -> None:
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"
        self.fix.activation.write_text("{not-json", encoding="utf-8")
        report = self.assess()
        self.assertTrue(report["restart_required"])
        self.assertEqual(report["reason"], "activation-evidence-corrupt")

    def test_reboot_preserves_current_invocation_when_fingerprint_matches(self) -> None:
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"
        lifecycle.publish(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
            owner=None,
        )
        self.fix.invocation = "bbb"
        self.fix.pid = "22"
        report = self.assess()
        self.assertFalse(report["restart_required"])
        self.assertEqual(report["invocation_id"], "bbb")


class TransitionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.fix = LifecycleFixture(pathlib.Path(self.temp.name))
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_missing_transition_is_rejected(self) -> None:
        with self.assertRaisesRegex(lifecycle.LifecycleError, "did not occur"):
            lifecycle.verify_transition(
                "aaa",
                paths=self.fix.paths(),
                runner=self.fix.runner,
            )

    def test_restart_success_without_new_invocation_is_rejected(self) -> None:
        with self.assertRaisesRegex(lifecycle.LifecycleError, "did not occur"):
            lifecycle.verify_transition("aaa", paths=self.fix.paths(), runner=self.fix.runner)

    def test_new_invocation_without_startup_contract_is_rejected(self) -> None:
        self.fix.invocation = "bbb"
        self.fix.journal = "library=ROCm\n"
        with self.assertRaisesRegex(lifecycle.LifecycleError, "startup contract"):
            lifecycle.verify_transition("aaa", paths=self.fix.paths(), runner=self.fix.runner)

    def test_successful_transition_requires_new_invocation_and_contract(self) -> None:
        self.fix.invocation = "bbb"
        self.fix.pid = "22"
        report = lifecycle.verify_transition("aaa", paths=self.fix.paths(), runner=self.fix.runner)
        self.assertEqual(report["invocation_id"], "bbb")

    def test_failed_restart_is_rejected(self) -> None:
        self.fix.active = "failed"
        self.fix.pid = "0"
        with self.assertRaisesRegex(lifecycle.LifecycleError, "did not leave the service active"):
            lifecycle.verify_transition("aaa", paths=self.fix.paths(), runner=self.fix.runner)

    def test_convergence_rejects_healthy_obsolete_invocation(self) -> None:
        self.fix.journal = "library=ROCm\n"
        with self.assertRaisesRegex(lifecycle.LifecycleError, "startup contract"):
            lifecycle.verify_convergence(
                paths=self.fix.paths(),
                activation_path=self.fix.activation,
                runner=self.fix.runner,
                boot_reader=lambda: "boot-1",
            )

    def test_convergence_accepts_new_invocation_before_activation_publish(self) -> None:
        lifecycle.publish(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
            owner=None,
        )
        (self.fix.health / "platform_gpu_ready.py").write_text("ready-v2\n", encoding="utf-8")
        with self.assertRaisesRegex(lifecycle.LifecycleError, "installed-configuration-drift"):
            lifecycle.verify_convergence(
                paths=self.fix.paths(),
                activation_path=self.fix.activation,
                runner=self.fix.runner,
                boot_reader=lambda: "boot-1",
            )
        self.fix.invocation = "bbb"
        self.fix.pid = "22"
        report = lifecycle.verify_convergence(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
        )
        self.assertEqual(report["invocation_id"], "bbb")


class PublishTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.fix = LifecycleFixture(pathlib.Path(self.temp.name))
        self.fix.journal = "library=ROCm\nollama-rocm discovery rocm\n"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_publish_is_idempotent_for_the_same_invocation(self) -> None:
        first = lifecycle.publish(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
            owner=None,
        )
        second = lifecycle.publish(
            paths=self.fix.paths(),
            activation_path=self.fix.activation,
            runner=self.fix.runner,
            boot_reader=lambda: "boot-1",
            owner=None,
        )
        self.assertTrue(first["changed"])
        self.assertFalse(second["changed"])
        payload = json.loads(self.fix.activation.read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["invocation_id"], "aaa")

    def test_publish_refuses_unconverged_runtime(self) -> None:
        self.fix.journal = "library=ROCm\n"
        with self.assertRaises(lifecycle.LifecycleError):
            lifecycle.publish(
                paths=self.fix.paths(),
                activation_path=self.fix.activation,
                runner=self.fix.runner,
                boot_reader=lambda: "boot-1",
                owner=None,
            )
        self.assertFalse(self.fix.activation.exists())


class SourceContractTest(unittest.TestCase):
    def test_notify_reports_change_and_assesses_runtime(self) -> None:
        notify = (ROOT / "ansible" / "playbooks" / "notify-ollama-restart.yml").read_text(encoding="utf-8")
        self.assertIn("changed_when: true", notify)
        self.assertIn("platform_lifecycle.py", notify)
        self.assertNotIn("changed_when: false\n  notify:", notify)

    def test_helper_copies_are_registered(self) -> None:
        profile = (ROOT / "ansible" / "roles" / "ollama_rocm" / "tasks" / "profile.yml").read_text(encoding="utf-8")
        self.assertIn("register: ollama_health_helper_copy", profile)
        self.assertIn("register: ollama_gpu_ready_copy", profile)

    def test_production_lifecycle_refuses_test_overrides(self) -> None:
        with mock.patch.dict(os.environ, {"PLATFORM_LIFECYCLE_ROOT": "/tmp/fixture"}):
            with self.assertRaises(lifecycle.LifecycleError):
                lifecycle.reject_test_overrides()

    def test_orchestrator_requires_convergence_before_success(self) -> None:
        host = (ROOT / "ops" / "platform_push_host.py").read_text(encoding="utf-8")
        self.assertIn("require_runtime_convergence", host)
        self.assertIn("require_legacy_startup_convergence", host)
        self.assertLess(host.index("self.playbook(source, self.venv(revision), revision, HEALTH"), host.index("self.require_runtime_convergence"))

    def test_check_mode_does_not_assess_or_restart(self) -> None:
        notify = (ROOT / "ansible" / "playbooks" / "notify-ollama-restart.yml").read_text(encoding="utf-8")
        self.assertIn("not ansible_check_mode", notify)
        verify = (ROOT / "ansible" / "playbooks" / "verify-ollama-lifecycle.yml").read_text(encoding="utf-8")
        self.assertIn("not ansible_check_mode", verify)

    def test_llamacpp_notify_already_reports_change(self) -> None:
        notify = (ROOT / "ansible" / "playbooks" / "notify-llamacpp-restart.yml").read_text(encoding="utf-8")
        self.assertIn("changed_when: true", notify)


if __name__ == "__main__":
    unittest.main()
