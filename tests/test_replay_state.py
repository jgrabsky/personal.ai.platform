#!/usr/bin/env python3
"""Offline qualification for protected replay-state bootstrap and validation."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_promotion
import platform_replay_state
import platform_verify


def sample_pointer(sequence: int = 1) -> platform_promotion.ReleasePointer:
    return platform_promotion.ReleasePointer(
        sequence=sequence,
        approval_id="a" * 32,
        bundle_sha256="b" * 64,
        source_commit="c" * 40,
        release_tag=f"prod-{sequence}",
    )


class ReplayStateSchemaTest(unittest.TestCase):
    def test_initial_state_is_empty_sequence_zero_history(self) -> None:
        payload = platform_replay_state.initial_state_bytes()
        state = platform_promotion.load_state_bytes(payload)
        self.assertEqual(state.schema_version, 1)
        self.assertTrue(state.initialized)
        self.assertEqual(state.highest_accepted_sequence, 0)
        self.assertIsNone(state.pending)
        self.assertIsNone(state.currently_deployed)
        self.assertIsNone(state.last_known_good)
        self.assertEqual(state.completed_approval_ids, ())
        self.assertEqual(payload, platform_promotion.serialize_state(platform_promotion.bootstrap_state()))
        self.assertNotEqual(state.highest_accepted_sequence, 1)

    def test_existing_histories_are_distinct_from_bootstrap(self) -> None:
        initial = platform_promotion.bootstrap_state()
        pending = platform_promotion.TrustedAuthorizationState(
            schema_version=1,
            initialized=True,
            highest_accepted_sequence=4,
            pending=sample_pointer(4),
            currently_deployed=sample_pointer(1),
            last_known_good=sample_pointer(1),
            completed_approval_ids=("d" * 32,),
        )
        self.assertNotEqual(
            platform_promotion.serialize_state(initial),
            platform_promotion.serialize_state(pending),
        )
        loaded = platform_promotion.load_state_bytes(platform_promotion.serialize_state(pending))
        self.assertEqual(loaded.highest_accepted_sequence, 4)
        self.assertIsNotNone(loaded.pending)
        self.assertEqual(loaded.completed_approval_ids, ("d" * 32,))
        self.assertIsNotNone(loaded.currently_deployed)
        self.assertIsNotNone(loaded.last_known_good)

    def test_corrupt_empty_truncated_and_unsupported_state_fail_closed(self) -> None:
        with self.assertRaises(platform_promotion.PromotionError):
            platform_promotion.load_state_bytes(b"")
        with self.assertRaises(platform_promotion.PromotionError):
            platform_promotion.load_state_bytes(b"{")
        with self.assertRaises(platform_promotion.PromotionError):
            platform_promotion.load_state_bytes(b'{"schema_version":1}\n')
        unsupported = platform_promotion.serialize_state(platform_promotion.bootstrap_state()).replace(
            b'"schema_version": 1',
            b'"schema_version": 2',
        )
        with self.assertRaises(platform_promotion.PromotionError):
            platform_promotion.load_state_bytes(unsupported)
        uninitialized = platform_promotion.serialize_state(platform_promotion.empty_uninitialized_state())
        loaded = platform_promotion.load_state_bytes(uninitialized)
        self.assertFalse(loaded.initialized)

    def test_write_state_atomic_remains_a_replace_capable_test_helper(self) -> None:
        source = (ROOT / "ops" / "platform_promotion.py").read_text(encoding="utf-8")
        self.assertIn("temporary.replace(path)", source)
        bootstrap = (ROOT / "ops" / "platform_replay_state.py").read_text(encoding="utf-8")
        self.assertNotIn("write_state_atomic", bootstrap)
        self.assertIn("os.link", bootstrap)
        self.assertNotIn("os.replace", bootstrap)
        self.assertNotIn("--force", bootstrap)
        self.assertNotIn("--reset", bootstrap)
        self.assertNotIn("--replace", bootstrap)
        publish = bootstrap.split("def _publish_create_once", 1)[1].split("def _existing_valid_state", 1)[0]
        self.assertLess(publish.index("os.fsync(fd)"), publish.index("os.fchmod(fd, mode)"))
        self.assertLess(publish.index("os.fchmod(fd, mode)"), publish.index("os.fchown(fd, 0, 0)"))
        self.assertLess(publish.index("os.fchown(fd, 0, 0)"), publish.rindex("os.fsync(fd)"))
        self.assertLess(publish.rindex("os.fsync(fd)"), publish.index("os.link(staging, destination)"))
        link_at = publish.index("os.link(staging, destination)")
        cleanup_at = publish.index("staging.unlink()", link_at)
        self.assertLess(link_at, cleanup_at)
        self.assertLess(cleanup_at, publish.index("_fsync_directory(destination.parent)"))
        with tempfile.TemporaryDirectory(prefix="platform-replay-helper-") as raw:
            path = pathlib.Path(raw) / "authorization-state.json"
            platform_promotion.write_state_atomic(path, platform_promotion.bootstrap_state())
            first = path.read_bytes()
            pending = platform_promotion.TrustedAuthorizationState(
                schema_version=1,
                initialized=True,
                highest_accepted_sequence=1,
                pending=sample_pointer(1),
                currently_deployed=None,
                last_known_good=None,
                completed_approval_ids=(),
            )
            platform_promotion.write_state_atomic(path, pending)
            self.assertNotEqual(path.read_bytes(), first)
            self.assertEqual(platform_promotion.load_state_file(path, bootstrap=False).highest_accepted_sequence, 1)

    def test_uninitialized_state_is_rejected_by_protected_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-replay-uninit-") as raw:
            path = pathlib.Path(raw) / "authorization-state.json"
            path.write_bytes(platform_promotion.serialize_state(platform_promotion.empty_uninitialized_state()))
            evaluated = platform_replay_state.evaluate_replay_state(path)
            self.assertFalse(evaluated["ready"])


class ReplayStateProtectionTest(unittest.TestCase):
    def test_operational_location_lock_rejects_alternate_destinations(self) -> None:
        with self.assertRaises(platform_replay_state.ReplayStateError):
            platform_replay_state.require_authorized_operational_location("/tmp/authorization-state.json")
        accepted = platform_replay_state.require_authorized_operational_location(
            platform_replay_state.OPERATIONAL_STATE_FILE
        )
        self.assertEqual(accepted, platform_replay_state.OPERATIONAL_STATE_FILE)

    def test_operational_cli_has_no_destination_override(self) -> None:
        parser = platform_replay_state.build_parser()
        destinations = {action.dest for action in parser._actions}
        self.assertNotIn("state_file", destinations)
        self.assertNotIn("initialized_file", destinations)
        self.assertNotIn("qualify", destinations)
        self.assertNotIn("force", destinations)
        self.assertNotIn("reset", destinations)
        with self.assertRaises(SystemExit) as raised:
            platform_replay_state.main(["--bootstrap", "--state-file", "/tmp/authorization-state.json"])
        self.assertEqual(raised.exception.code, 2)

    def test_symlink_and_missing_state_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-replay-") as raw:
            root = pathlib.Path(raw)
            missing = root / "authorization-state.json"
            evaluated = platform_replay_state.evaluate_replay_state(missing)
            self.assertFalse(evaluated["ready"])
            target = root / "target.json"
            target.write_bytes(platform_replay_state.initial_state_bytes())
            linked = root / "authorization-state.json"
            try:
                linked.symlink_to(target)
            except OSError:
                self.skipTest("file symlinks are required for replay-state rejection")
            evaluated = platform_replay_state.evaluate_replay_state(linked)
            self.assertFalse(evaluated["ready"])
            self.assertEqual(target.read_bytes(), platform_replay_state.initial_state_bytes())

    def test_fixture_state_fails_closed_without_root_control_on_posix(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX ownership checks are required")
        with tempfile.TemporaryDirectory(prefix="platform-replay-owner-") as raw:
            path = pathlib.Path(raw) / "authorization-state.json"
            path.write_bytes(platform_replay_state.initial_state_bytes())
            path.chmod(0o644)
            evaluated = platform_replay_state.evaluate_replay_state(path)
            self.assertFalse(evaluated["ready"])

    def test_bootstrap_requires_privileged_linux(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("Privileged bootstrap refusal is qualified as an unprivileged identity")
        with self.assertRaises(platform_replay_state.ReplayStateError):
            platform_replay_state.bootstrap_operational_replay_state()
        self.assertEqual(platform_replay_state.main(["--bootstrap"]), 2)
        self.assertEqual(platform_replay_state.main([]), 2)


class ReplayStateIntegrationTest(unittest.TestCase):
    def test_installation_activation_and_controller_do_not_bootstrap(self) -> None:
        install = (ROOT / "ansible" / "playbooks" / "install-verification.yml").read_text(encoding="utf-8")
        activate = (ROOT / "ansible" / "playbooks" / "activate-verification.yml").read_text(encoding="utf-8")
        manage = (ROOT / "ansible" / "playbooks" / "manage-platform.yml").read_text(encoding="utf-8")
        signer = (ROOT / "ansible" / "playbooks" / "provision-verification-signer-policy.yml").read_text(encoding="utf-8")
        trust = (ROOT / "ansible" / "playbooks" / "acquire-verification-trust-roots.yml").read_text(encoding="utf-8")
        bootstrap = (ROOT / "ansible" / "playbooks" / "bootstrap-verification-state.yml").read_text(encoding="utf-8")
        controller = (ROOT / "ops" / "platform_controller.py").read_text(encoding="utf-8")
        verify = (ROOT / "ops" / "platform_verify.py").read_text(encoding="utf-8")
        for text in (install, activate, manage, signer, trust):
            self.assertNotIn("bootstrap-verification-state.yml", text)
            self.assertNotIn("bootstrap_replay_state.yml", text)
            self.assertNotIn("bootstrap_operational_replay_state", text)
        self.assertIn("bootstrap_replay_state.yml", bootstrap)
        self.assertNotIn("bootstrap_replay_state_qualify.yml", bootstrap)
        self.assertNotIn("platform_verify_replay_qualify", bootstrap)
        operational_tasks = (
            ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "bootstrap_replay_state.yml"
        ).read_text(encoding="utf-8")
        qualify_tasks = (
            ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "bootstrap_replay_state_qualify.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("systemctl", operational_tasks)
        self.assertIn("is-active", operational_tasks)
        self.assertIn("is-enabled", operational_tasks)
        self.assertIn("/etc/personal-ai-platform/verifier/authorization-state.json", operational_tasks)
        self.assertIn("/etc/personal-ai-platform/verifier/authorization-initialized", operational_tasks)
        self.assertIn("--bootstrap", operational_tasks)
        self.assertIn("platform_replay_state.py", operational_tasks)
        self.assertNotIn("bootstrap_replay_state(", operational_tasks)
        self.assertNotIn("platform_verify_state_file | to_json", operational_tasks)
        self.assertIn("bootstrap_replay_state(", qualify_tasks)
        self.assertNotIn("--bootstrap", qualify_tasks)
        self.assertNotIn("bootstrap=True", controller)
        self.assertNotIn("bootstrap_replay_state", controller)
        self.assertNotIn("bootstrap_operational_replay_state", verify)
        self.assertIn("platform_replay_state.py", platform_verify.VERIFIER_MODULES)
        self.assertIn("apply_authorized", verify)

    def test_readiness_source_uses_protected_operational_validation(self) -> None:
        source = (ROOT / "ops" / "platform_verify.py").read_text(encoding="utf-8")
        self.assertIn("evaluate_replay_state", source)
        self.assertIn("require_authorized_operational_location", source)
        controller = (ROOT / "ops" / "platform_controller.py").read_text(encoding="utf-8")
        self.assertIn("require_operational_replay_state", controller)
        self.assertIn("require_authorized_operational_location", controller)
        self.assertIn("operational=bool(args.operational)", controller)
        self.assertIn('["payload"]', controller)


if __name__ == "__main__":
    unittest.main()
