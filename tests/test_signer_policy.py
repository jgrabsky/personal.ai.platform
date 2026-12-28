#!/usr/bin/env python3
"""Offline qualification for protected production signer-policy validation."""

from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_signer_policy
import platform_verify
from test_authorization import generate_test_key, ssh_env


def public_key_line(public_key: pathlib.Path) -> str:
    return platform_signer_policy.parse_public_key_bytes(public_key.read_bytes())


def fingerprint_for(public_key: pathlib.Path) -> str:
    result = subprocess.run(
        ["ssh-keygen", "-lf", str(public_key), "-E", "sha256"],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
        env=ssh_env(),
    )
    if result.returncode != 0:
        raise AssertionError("Unable to compute a synthetic OpenSSH fingerprint")
    for token in result.stdout.split():
        if token.startswith("SHA256:"):
            return token
    raise AssertionError("Synthetic OpenSSH fingerprint is missing")


def write_policy(directory: pathlib.Path, public_key: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    allowed = directory / "allowed_signers"
    identity = directory / "signer-identity"
    allowed.write_bytes(platform_signer_policy.construct_allowed_signers(public_key_line(public_key)))
    identity.write_bytes(platform_signer_policy.construct_signer_identity())
    return allowed, identity


class SignerPolicySemanticsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-signer-policy-")
        self.directory = pathlib.Path(self.temp.name)
        self.key = generate_test_key(self.directory, "signer")
        self.public = pathlib.Path(str(self.key) + ".pub")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_fingerprint_and_signer_key_id_are_distinct(self) -> None:
        line = public_key_line(self.public)
        fingerprint = fingerprint_for(self.public)
        signer_key_id = platform_authorization.signer_key_id_from_public_key_line(line)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertRegex(signer_key_id, r"^[0-9a-f]{64}$")
        self.assertNotEqual(fingerprint, signer_key_id)
        self.assertNotEqual(fingerprint.split(":", 1)[1], signer_key_id)
        digest = hashlib.sha256(line.encode("ascii")).hexdigest()
        self.assertEqual(signer_key_id, digest)
        constructed = platform_signer_policy.construct_allowed_signers(line)
        parsed = platform_signer_policy.parse_allowed_signers(constructed)
        self.assertEqual(parsed["principal"], platform_signer_policy.PRODUCTION_PRINCIPAL)
        self.assertEqual(parsed["namespace"], platform_authorization.PRODUCTION_NAMESPACE)
        self.assertEqual(parsed["signer_key_id"], signer_key_id)
        self.assertEqual(
            platform_signer_policy.parse_signer_identity(platform_signer_policy.construct_signer_identity()),
            platform_signer_policy.PRODUCTION_PRINCIPAL,
        )

    def test_malformed_and_unexpected_policy_is_rejected(self) -> None:
        line = public_key_line(self.public)
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_allowed_signers(b"")
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_allowed_signers(
                f"* namespaces=\"{platform_authorization.PRODUCTION_NAMESPACE}\" {line}\n".encode("ascii")
            )
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_allowed_signers(
                f"{platform_signer_policy.PRODUCTION_PRINCIPAL} {line}\n".encode("ascii")
            )
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_allowed_signers(
                (
                    f"{platform_signer_policy.PRODUCTION_PRINCIPAL} "
                    f"namespaces=\"{platform_authorization.PRODUCTION_NAMESPACE}\" {line}\n"
                    f"{platform_signer_policy.PRODUCTION_PRINCIPAL} "
                    f"namespaces=\"{platform_authorization.PRODUCTION_NAMESPACE}\" {line}\n"
                ).encode("ascii")
            )
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_signer_identity(b"other@personal.ai.platform\n")
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_public_key_bytes(b"ssh-rsa AAAAB3NzaC1yc2E=\n")
        with self.assertRaises(platform_signer_policy.SignerPolicyError):
            platform_signer_policy.parse_public_key_bytes(self.key.read_bytes())

    def test_operational_locations_are_required(self) -> None:
        allowed, identity = write_policy(self.directory, self.public)
        with self.assertRaises(platform_signer_policy.SignerPolicyError) as raised:
            platform_signer_policy.require_operational_signer_policy(allowed, identity)
        self.assertIn("authorized locations", str(raised.exception))
        source = (ROOT / "ops" / "platform_controller.py").read_text(encoding="utf-8")
        self.assertIn("cannot override signer identity", source)
        self.assertIn("require_operational_signer_policy", source)
        verify = (ROOT / "ops" / "platform_verify.py").read_text(encoding="utf-8")
        self.assertIn("evaluate_signer_policy", verify)
        self.assertIn("platform_signer_policy.py", platform_verify.VERIFIER_MODULES)

    def test_fixture_policy_fails_closed_without_root_control_on_posix(self) -> None:
        allowed, identity = write_policy(self.directory, self.public)
        evaluated = platform_signer_policy.evaluate_signer_policy(allowed, identity)
        if os.name == "nt":
            self.assertTrue(evaluated["ready"], evaluated)
        else:
            self.assertFalse(evaluated["ready"], evaluated)
            self.assertTrue(evaluated["reasons"])

    def test_symlink_policy_is_rejected_on_posix(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX nofollow policy checks are required")
        allowed, identity = write_policy(self.directory, self.public)
        linked = self.directory / "allowed_signers.link"
        try:
            linked.symlink_to(allowed)
        except OSError:
            self.skipTest("file symlinks are required for signer-policy rejection")
        evaluated = platform_signer_policy.evaluate_signer_policy(linked, identity)
        self.assertFalse(evaluated["ready"], evaluated)


class SignerPolicyHygieneTest(unittest.TestCase):
    def test_source_does_not_provision_live_production_keys(self) -> None:
        source = (ROOT / "ops" / "platform_signer_policy.py").read_text(encoding="utf-8")
        self.assertIn("production-approver@personal.ai.platform", source)
        self.assertIn("PRODUCTION_NAMESPACE", source)
        self.assertEqual(platform_signer_policy.PRODUCTION_NAMESPACE, "production-approval@personal.ai.platform")
        self.assertNotIn("PRIVATE KEY-----", source)
        self.assertIn("public-only key material", source)
        playbook = (ROOT / "ansible" / "playbooks" / "provision-verification-signer-policy.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("platform_verify_activate: false", playbook)
        self.assertNotIn("install-verification.yml", playbook)


if __name__ == "__main__":
    unittest.main()
