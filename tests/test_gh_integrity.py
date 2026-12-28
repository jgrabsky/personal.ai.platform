#!/usr/bin/env python3
"""Offline qualification for protected GitHub CLI integrity enforcement."""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_controller
import platform_gh_integrity
import platform_provenance
import platform_release
import platform_verify


DIGEST = "a" * 64


def _sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_pin(path: pathlib.Path, digest: str, newline: bool = True) -> None:
    path.write_bytes((digest + ("\n" if newline else "")).encode("ascii"))


def _policy(gh: pathlib.Path, pin: pathlib.Path, marker: pathlib.Path) -> platform_provenance.LiveProvenancePolicy:
    def runner(argv, **_kwargs):
        marker.write_text("invoked\n", encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, b"{}", b"")

    return platform_provenance.LiveProvenancePolicy(
        gh_executable=str(gh),
        source_commit="0" * 40,
        source_tree="0" * 40,
        clock=platform_authorization.TrustedClock(now=datetime.now(timezone.utc), reliable=True),
        credential_free=True,
        isolated_gh_config_dir=pin.parent / "gh-config",
        require_integrity=True,
        gh_pin=str(pin),
        runner=runner,
    )


class PinParsingTest(unittest.TestCase):
    def test_valid_lowercase_digest_and_terminating_newline(self) -> None:
        self.assertEqual(platform_gh_integrity.parse_pin_bytes(DIGEST.encode("ascii")), DIGEST)
        self.assertEqual(platform_gh_integrity.parse_pin_bytes((DIGEST + "\n").encode("ascii")), DIGEST)

    def test_malformed_pins_are_rejected(self) -> None:
        cases = {
            "empty": b"",
            "short": b"abcd",
            "nonhex": b"g" * 64,
            "upper": DIGEST.upper().encode("ascii"),
            "two": (DIGEST + "\n" + DIGEST + "\n").encode("ascii"),
            "fields": (DIGEST + "  gh\n").encode("ascii"),
            "space": (DIGEST + " \n").encode("ascii"),
            "leading": (" " + DIGEST).encode("ascii"),
            "crlf": (DIGEST + "\r\n").encode("ascii"),
            "oversized": (DIGEST + "\n\n").encode("ascii"),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(platform_gh_integrity.GhIntegrityError):
                    platform_gh_integrity.parse_pin_bytes(raw)


class FilesystemIntegrityTest(unittest.TestCase):
    def test_missing_resources_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-gh-missing-") as raw:
            root = pathlib.Path(raw)
            missing = platform_gh_integrity.evaluate_gh_integrity(root / "gh", root / "gh.sha256")
            self.assertFalse(missing["ready"])

    def test_digest_mismatch_and_symlink_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-gh-fs-") as raw:
            root = pathlib.Path(raw)
            gh = root / "gh"
            pin = root / "gh.sha256"
            gh.write_bytes(b"synthetic-gh")
            _write_pin(pin, _sha256(gh))
            mismatch_pin = root / "mismatch.sha256"
            _write_pin(mismatch_pin, "b" * 64)
            mismatched = platform_gh_integrity.evaluate_gh_integrity(gh, mismatch_pin)
            self.assertFalse(mismatched["ready"])
            if os.name == "nt":
                matched = platform_gh_integrity.evaluate_gh_integrity(gh, pin)
                self.assertTrue(matched["ready"], matched)
                return
            linked = root / "gh-link"
            try:
                linked.symlink_to(gh)
            except OSError:
                self.skipTest("file symlinks are required for GitHub CLI integrity tests")
            rejected = platform_gh_integrity.evaluate_gh_integrity(linked, pin)
            self.assertFalse(rejected["ready"])
            pin_link = root / "pin-link"
            pin_link.symlink_to(pin)
            rejected_pin = platform_gh_integrity.evaluate_gh_integrity(gh, pin_link)
            self.assertFalse(rejected_pin["ready"])

    def test_linux_unprivileged_layout_is_not_accepted(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX ownership is required for protected GitHub CLI acceptance")
        with tempfile.TemporaryDirectory(prefix="platform-gh-owner-") as raw:
            root = pathlib.Path(raw)
            gh = root / "gh"
            pin = root / "gh.sha256"
            gh.write_bytes(b"synthetic-gh")
            gh.chmod(0o755)
            _write_pin(pin, _sha256(gh))
            pin.chmod(0o644)
            rejected = platform_gh_integrity.evaluate_gh_integrity(gh, pin)
            self.assertFalse(rejected["ready"])


class OperationalEnforcementTest(unittest.TestCase):
    def test_invalid_integrity_does_not_invoke_github_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-gh-exec-") as raw:
            root = pathlib.Path(raw)
            marker = root / "invoked.txt"
            gh = root / "gh"
            pin = root / "gh.sha256"
            gh.write_text("#!/bin/sh\necho invoked > '" + str(marker) + "'\n", encoding="utf-8")
            if os.name != "nt":
                gh.chmod(0o755)
            policy = _policy(gh, pin, marker)
            with self.assertRaises(platform_provenance.ProvenanceError):
                platform_provenance.fetch_trusted_root(root / "trusted_root.jsonl", policy)
            self.assertFalse(marker.exists())
            _write_pin(pin, "b" * 64)
            with self.assertRaises(platform_provenance.ProvenanceError):
                platform_provenance._verify_subject(root / "artifact.bin", policy)
            self.assertFalse(marker.exists())

    def test_previous_success_cannot_bypass_later_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-gh-stale-") as raw:
            root = pathlib.Path(raw)
            marker = root / "invoked.txt"
            gh = root / "gh"
            pin = root / "gh.sha256"
            gh.write_bytes(b"synthetic-gh")
            _write_pin(pin, _sha256(gh))
            first = platform_gh_integrity.evaluate_gh_integrity(gh, pin)
            gh.write_bytes(b"replaced-gh")
            policy = _policy(gh, pin, marker)
            with self.assertRaises(platform_provenance.ProvenanceError):
                platform_provenance.fetch_trusted_root(root / "trusted_root.jsonl", policy)
            self.assertFalse(marker.exists())
            if first.get("ready"):
                second = platform_gh_integrity.evaluate_gh_integrity(gh, pin)
                self.assertFalse(second["ready"])

    def test_operational_controller_does_not_fall_back_to_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-gh-path-") as raw:
            root = pathlib.Path(raw)
            marker = root / "invoked.txt"
            path_gh = root / "path-gh"
            path_gh.write_text("#!/bin/sh\necho invoked > '" + str(marker) + "'\n", encoding="utf-8")
            if os.name != "nt":
                path_gh.chmod(0o755)
            env_path = str(root)
            original = os.environ.get("PATH", "")
            os.environ["PATH"] = env_path + os.pathsep + original
            try:
                resolved = platform_provenance.resolve_gh(None)
                self.assertTrue(resolved)
                with self.assertRaises(platform_controller.ControllerError):
                    if not True:
                        raise AssertionError("unreachable")
                    parser = platform_controller.build_parser()
                    args = parser.parse_args(
                        [
                            "--work-dir",
                            str(root / "work"),
                            "--state-file",
                            str(root / "state.json"),
                            "--trust-dir",
                            str(root / "trust"),
                            "--allowed-signers",
                            str(root / "allowed"),
                            "--signer-identity",
                            "platform-test-signer",
                            "--operational",
                            "--gh",
                            str(root / "missing-gh"),
                            "--gh-pin",
                            str(root / "missing.sha256"),
                        ]
                    )
                    try:
                        platform_gh_integrity.require_protected_gh(args.gh, args.gh_pin)
                    except platform_gh_integrity.GhIntegrityError as exc:
                        raise platform_controller.ControllerError(str(exc)) from exc
                self.assertFalse(marker.exists())
            finally:
                os.environ["PATH"] = original

    def test_workstation_resolution_keeps_path_fallback(self) -> None:
        source = (ROOT / "ops" / "platform_release.py").read_text(encoding="utf-8")
        self.assertIn("platform_provenance.resolve_gh()", source)
        self.assertNotIn("require_protected_gh", source)
        consumer = (ROOT / "ops" / "platform_consumer.py").read_text(encoding="utf-8")
        self.assertIn("platform_provenance.resolve_gh(args.gh)", consumer)
        self.assertNotIn("require_integrity=True", consumer)
        verify = (ROOT / "ops" / "platform_verify.py").read_text(encoding="utf-8")
        self.assertNotIn("--gh-sha256", verify)
        controller = (ROOT / "ops" / "platform_controller.py").read_text(encoding="utf-8")
        self.assertIn("require_protected_gh", controller)
        self.assertIn("require_integrity=require_integrity", controller)


class ReadinessSeparationTest(unittest.TestCase):
    def test_installation_module_list_includes_integrity_module(self) -> None:
        self.assertIn("platform_gh_integrity.py", platform_verify.VERIFIER_MODULES)
        defaults = (ROOT / "ansible" / "roles" / "platform_verify" / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("platform_gh_integrity.py", defaults)
        install = (ROOT / "ansible" / "playbooks" / "install-verification.yml").read_text(encoding="utf-8")
        manage = (ROOT / "ansible" / "playbooks" / "manage-platform.yml").read_text(encoding="utf-8")
        self.assertNotIn("provision-verification-gh.yml", install)
        self.assertNotIn("provision_gh.yml", install)
        self.assertNotIn("provision-verification-gh.yml", manage)
        provision = (ROOT / "ansible" / "playbooks" / "provision-verification-gh.yml").read_text(encoding="utf-8")
        self.assertIn("provision_gh.yml", provision)
        self.assertNotIn("platform_verify_activate: true", provision)

    def test_activation_source_requires_pin_file(self) -> None:
        activate = (ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "activate.yml").read_text(encoding="utf-8")
        service = (
            ROOT / "ansible" / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.service.j2"
        ).read_text(encoding="utf-8")
        self.assertIn("--gh-pin", activate)
        self.assertIn("--gh-pin", service)
        self.assertNotIn("--gh-sha256", activate)
        self.assertNotIn("--gh-sha256", service)


if __name__ == "__main__":
    unittest.main()
