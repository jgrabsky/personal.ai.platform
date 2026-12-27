#!/usr/bin/env python3
"""Offline tests for production authorization, SSHSIG verification and provenance."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_candidate


BOOTSTRAP_FILES = (
    "ops/bootstrap-controller.sh",
    "ops/platform_deploy.py",
    "ops/platform_venv.py",
    "ops/check-host.sh",
)
TEST_SIGNER = "test-only-authorization@personal.ai.platform"
OTHER_SIGNER = "other-test-only@personal.ai.platform"


def synthetic_verified_provenance_for_tests(**claims: object) -> platform_authorization.VerifiedProvenance:
    """Construct sealed synthetic provenance for isolated offline tests only."""

    required = (
        "repository",
        "repository_id",
        "workflow_path",
        "signer_workflow",
        "source_commit",
        "source_tree",
        "source_ref",
        "event_name",
        "workflow_run_id",
        "workflow_run_attempt",
        "runner_environment",
        "bundle_sha256",
        "manifest_sha256",
        "subjects",
    )
    missing = [name for name in required if name not in claims]
    if missing:
        raise AssertionError("Synthetic provenance fixture is incomplete")
    subjects = claims["subjects"]
    if not isinstance(subjects, (tuple, list)) or not subjects:
        raise AssertionError("Synthetic provenance subjects are invalid")
    return platform_authorization.VerifiedProvenance(
        seal=platform_authorization._PROVENANCE_SEAL,
        repository=str(claims["repository"]),
        repository_id=int(claims["repository_id"]),
        workflow_path=str(claims["workflow_path"]),
        signer_workflow=str(claims["signer_workflow"]),
        source_commit=str(claims["source_commit"]),
        source_tree=str(claims["source_tree"]),
        source_ref=str(claims["source_ref"]),
        event_name=str(claims["event_name"]),
        workflow_run_id=str(claims["workflow_run_id"]),
        workflow_run_attempt=str(claims["workflow_run_attempt"]),
        runner_environment=str(claims["runner_environment"]),
        bundle_sha256=str(claims["bundle_sha256"]),
        manifest_sha256=str(claims["manifest_sha256"]),
        subjects=tuple(str(item) for item in subjects),
    )


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def init_repo(directory: pathlib.Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=directory, check=True, capture_output=True, timeout=30)
    git(directory, "config", "user.email", "test@example.invalid")
    git(directory, "config", "user.name", "Test")
    git(directory, "config", "core.autocrlf", "false")
    git(directory, "config", "commit.gpgsign", "false")


def write_bootstrap_tree(repo: pathlib.Path) -> None:
    for relative in BOOTSTRAP_FILES:
        source = ROOT / relative
        destination = repo / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    (repo / "README.md").write_text("authorization fixture\n", encoding="utf-8", newline="\n")
    git(repo, "add", "--", "README.md", *BOOTSTRAP_FILES)
    git(repo, "update-index", "--chmod=+x", "ops/check-host.sh")
    git(repo, "commit", "-m", "fixture")


def ssh_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("SSH_AUTH_SOCK", None)
    env.pop("SSH_AGENT_PID", None)
    env["SSH_AUTH_SOCK"] = ""
    return env


def generate_test_key(directory: pathlib.Path, name: str) -> pathlib.Path:
    key_path = directory / name
    result = subprocess.run(
        [
            "ssh-keygen",
            "-t",
            "ed25519",
            "-f",
            str(key_path),
            "-N",
            "",
            "-C",
            "platform-test-only",
            "-q",
        ],
        check=False,
        capture_output=True,
        timeout=30,
        env=ssh_env(),
    )
    if result.returncode != 0:
        raise AssertionError("Unable to generate an ephemeral test key")
    return key_path


def write_allowed_signers(path: pathlib.Path, identity: str, public_key: pathlib.Path) -> None:
    key_text = public_key.read_text(encoding="utf-8").strip()
    path.write_text(
        f'{identity} namespaces="{platform_authorization.PRODUCTION_NAMESPACE}" {key_text}\n',
        encoding="utf-8",
        newline="\n",
    )


def sign_approval(
    key_path: pathlib.Path,
    approval_path: pathlib.Path,
    namespace: str,
    signature_path: pathlib.Path | None = None,
) -> pathlib.Path:
    destination = signature_path or pathlib.Path(str(approval_path) + ".sig")
    produced = pathlib.Path(str(approval_path) + ".sig")
    if produced.exists():
        produced.unlink()
    if destination.exists() and destination != produced:
        destination.unlink()
    result = subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(key_path),
            "-n",
            namespace,
            str(approval_path),
        ],
        check=False,
        capture_output=True,
        timeout=30,
        env=ssh_env(),
    )
    if result.returncode != 0:
        raise AssertionError("Unable to sign the synthetic approval fixture")
    if not produced.is_file():
        raise AssertionError("Synthetic signature file was not created")
    if produced != destination:
        destination.write_bytes(produced.read_bytes())
        produced.unlink()
    return destination


def sample_approval(**overrides: object) -> dict[str, object]:
    commit = "a" * 40
    payload: dict[str, object] = {
        "schema_version": 1,
        "kind": "production-approval",
        "repository": platform_authorization.EXPECTED_REPOSITORY,
        "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
        "channel": "production",
        "release_tag": "prod-1",
        "action": "deploy",
        "source_commit": commit,
        "source_tree": "b" * 40,
        "source_ref": "refs/heads/main",
        "workflow_path": platform_authorization.EXPECTED_WORKFLOW_REF,
        "workflow_run_id": "12",
        "workflow_run_attempt": "1",
        "bundle_filename": platform_candidate.bundle_filename(commit),
        "bundle_byte_size": 32,
        "bundle_sha256": "c" * 64,
        "manifest_filename": platform_candidate.manifest_filename(commit),
        "manifest_sha256": "d" * 64,
        "attestation_filename": "attestation.sigstore.json",
        "attestation_sha256": "e" * 64,
        "sequence": 1,
        "approval_id": "f" * 32,
        "issued_at": "2026-12-26T22:00:00Z",
        "expires_at": "2026-12-27T22:00:00Z",
        "signer_key_id": "1" * 64,
        "previous_bundle_sha256": None,
    }
    payload.update(overrides)
    return payload


class AuthorizationSchemaTest(unittest.TestCase):
    def test_canonical_round_trip(self) -> None:
        payload = sample_approval()
        encoded = platform_authorization.canonical_json_bytes(payload)
        loaded = platform_authorization.load_canonical_approval_bytes(encoded)
        self.assertEqual(loaded["approval_id"], payload["approval_id"])
        self.assertEqual(platform_authorization.canonical_json_bytes(loaded), encoded)

    def test_unsupported_version_is_rejected(self) -> None:
        payload = sample_approval(schema_version=2)
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(
                platform_authorization.canonical_json_bytes(payload)
            )

    def test_duplicate_keys_are_rejected(self) -> None:
        raw = b'{\n  "schema_version": 1,\n  "schema_version": 1\n}\n'
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(raw)

    def test_unexpected_and_missing_fields_are_rejected(self) -> None:
        extra = sample_approval()
        extra["notes"] = "ignore"
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(
                platform_authorization.canonical_json_bytes(extra)
            )
        missing = sample_approval()
        del missing["approval_id"]
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(
                platform_authorization.canonical_json_bytes(missing)
            )

    def test_boolean_integer_and_invalid_types_are_rejected(self) -> None:
        payload = sample_approval(sequence=True)
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(
                platform_authorization.canonical_json_bytes(payload)
            )

    def test_invalid_digest_timestamp_and_sequence_are_rejected(self) -> None:
        for overrides in (
            {"bundle_sha256": "zz"},
            {"issued_at": "2026-12-26 22:00:00"},
            {"issued_at": "2026-12-26T22:00:00+00:00"},
            {"sequence": 0},
            {"sequence": -1},
        ):
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.load_canonical_approval_bytes(
                    platform_authorization.canonical_json_bytes(sample_approval(**overrides))
                )

    def test_non_canonical_bytes_are_rejected(self) -> None:
        payload = sample_approval()
        pretty = (json.dumps(payload, indent=4, sort_keys=True) + "\n").encode("utf-8")
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(pretty)

    def test_invalid_repository_channel_and_tag_are_rejected(self) -> None:
        for overrides in (
            {"repository": "other/repo"},
            {"channel": "staging"},
            {"release_tag": "v1"},
            {"release_tag": "prod-2"},
        ):
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.load_canonical_approval_bytes(
                    platform_authorization.canonical_json_bytes(sample_approval(**overrides))
                )

    def test_excessive_input_is_rejected(self) -> None:
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(b"{" + b"a" * 20000 + b"}")

    def test_lifetime_over_seven_days_is_rejected(self) -> None:
        payload = sample_approval(expires_at="2027-01-03T22:00:01Z")
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.load_canonical_approval_bytes(
                platform_authorization.canonical_json_bytes(payload)
            )


class SignatureVerificationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-auth-test-")
        self.directory = pathlib.Path(self.temp.name)
        self.key = generate_test_key(self.directory, "test_only_ed25519")
        self.other = generate_test_key(self.directory, "other_test_only_ed25519")
        self.allowed = self.directory / "allowed_signers"
        write_allowed_signers(self.allowed, TEST_SIGNER, pathlib.Path(str(self.key) + ".pub"))
        public_line = pathlib.Path(str(self.key) + ".pub").read_text(encoding="utf-8")
        self.approval = sample_approval(
            signer_key_id=platform_authorization.signer_key_id_from_public_key_line(public_line)
        )
        self.approval_path = self.directory / "approval.json"
        self.approval_path.write_bytes(platform_authorization.canonical_json_bytes(self.approval))
        self.signature = sign_approval(
            self.key,
            self.approval_path,
            platform_authorization.PRODUCTION_NAMESPACE,
        )
        self.policy = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=None,
            ssh_keygen=platform_authorization.resolve_ssh_keygen(),
        )

    def tearDown(self) -> None:
        self.temp.cleanup()
        self.assertFalse(self.directory.exists())

    def test_valid_ephemeral_signature(self) -> None:
        loaded = platform_authorization.verify_signed_approval(
            self.approval_path,
            self.signature,
            self.policy,
        )
        self.assertEqual(loaded["sequence"], 1)

    def test_altered_approval_and_signature_are_rejected(self) -> None:
        altered = self.directory / "altered.json"
        payload = dict(self.approval)
        payload["approval_id"] = "a" * 32
        altered.write_bytes(platform_authorization.canonical_json_bytes(payload))
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(altered, self.signature, self.policy)
        broken = self.directory / "broken.sig"
        broken.write_bytes(self.signature.read_bytes()[:-8] + b"AAAAAAAA")
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, broken, self.policy)

    def test_wrong_key_identity_namespace_and_unknown_signer_are_rejected(self) -> None:
        other_sig = sign_approval(
            self.other,
            self.approval_path,
            platform_authorization.PRODUCTION_NAMESPACE,
            self.directory / "other.sig",
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, other_sig, self.policy)
        wrong_identity = platform_authorization.TrustPolicy(
            signer_identity=OTHER_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=None,
            ssh_keygen=self.policy.ssh_keygen,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, self.signature, wrong_identity)
        wrong_ns_sig = sign_approval(
            self.key,
            self.approval_path,
            "file",
            self.directory / "wrong-ns.sig",
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, wrong_ns_sig, self.policy)
        empty_allowed = self.directory / "empty_allowed"
        empty_allowed.write_text("# none\n", encoding="utf-8", newline="\n")
        unknown = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=empty_allowed,
            revoked_signers_path=None,
            ssh_keygen=self.policy.ssh_keygen,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, self.signature, unknown)

    def test_signer_key_id_must_match_verified_signing_identity(self) -> None:
        mismatched = dict(self.approval)
        mismatched["signer_key_id"] = "2" * 64
        path = self.directory / "mismatched-approval.json"
        path.write_bytes(platform_authorization.canonical_json_bytes(mismatched))
        signature = sign_approval(
            self.key,
            path,
            platform_authorization.PRODUCTION_NAMESPACE,
            self.directory / "mismatched-approval.json.sig",
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(path, signature, self.policy)

    def test_revoked_signer_is_rejected(self) -> None:
        invalid = self.directory / "revoked_keys"
        invalid.write_text(
            pathlib.Path(str(self.key) + ".pub").read_text(encoding="utf-8"),
            encoding="utf-8",
            newline="\n",
        )
        invalid_policy = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=invalid,
            ssh_keygen=self.policy.ssh_keygen,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, self.signature, invalid_policy)
        revoked = self.directory / "revoked.krl"
        created = subprocess.run(
            ["ssh-keygen", "-k", "-f", str(revoked), str(self.key) + ".pub"],
            check=False,
            capture_output=True,
            timeout=30,
            env=ssh_env(),
        )
        self.assertEqual(created.returncode, 0)
        policy = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=revoked,
            ssh_keygen=self.policy.ssh_keygen,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, self.signature, policy)
        other_krl = self.directory / "other.krl"
        created_other = subprocess.run(
            ["ssh-keygen", "-k", "-f", str(other_krl), str(self.other) + ".pub"],
            check=False,
            capture_output=True,
            timeout=30,
            env=ssh_env(),
        )
        self.assertEqual(created_other.returncode, 0)
        other_policy = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=other_krl,
            ssh_keygen=self.policy.ssh_keygen,
        )
        loaded = platform_authorization.verify_signed_approval(
            self.approval_path,
            self.signature,
            other_policy,
        )
        self.assertEqual(loaded["sequence"], 1)

    def test_missing_tool_invalid_trust_and_timeout_are_rejected(self) -> None:
        missing_tool = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=None,
            ssh_keygen=str(self.directory / "missing-ssh-keygen"),
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, self.signature, missing_tool)
        missing_allowed = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.directory / "no-such-allowed",
            revoked_signers_path=None,
            ssh_keygen=self.policy.ssh_keygen,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(self.approval_path, self.signature, missing_allowed)
        hang = self.directory / "hang_ssh_keygen.py"
        hang.write_text("import time\ntime.sleep(5)\n", encoding="utf-8", newline="\n")
        original = platform_authorization._run_ssh_keygen

        def hang_runner(argv: list[str], *, timeout_s: float, stdin: bytes | None = None):
            return original([sys.executable, str(hang)], timeout_s=timeout_s, stdin=stdin)

        platform_authorization._run_ssh_keygen = hang_runner  # type: ignore[method-assign]
        try:
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.verify_approval_signature(
                    self.approval_path.read_bytes(),
                    self.signature,
                    self.policy,
                    timeout_s=0.2,
                )
        finally:
            platform_authorization._run_ssh_keygen = original  # type: ignore[method-assign]


class CandidateProvenanceTest(unittest.TestCase):
    def _hosted_candidate(self, temp: pathlib.Path) -> dict[str, pathlib.Path | str]:
        repo = temp / "repo"
        repo.mkdir()
        init_repo(repo)
        write_bootstrap_tree(repo)
        commit = git(repo, "rev-parse", "HEAD").stdout.strip()
        tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
        output = temp / "candidate"
        generated = platform_candidate.generate_candidate(
            repo,
            output,
            commit=commit,
            repository=platform_candidate.EXPECTED_REPOSITORY,
            source_ref="refs/heads/main",
            workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
            event_name="push",
            workflow_run_id="12",
            workflow_run_attempt="1",
        )
        attestation = output / "attestation.sigstore.json"
        attestation.write_bytes(b'{"synthetic":true}\n')
        return {
            "commit": commit,
            "tree": tree,
            "bundle": generated["bundle"],
            "manifest": generated["manifest"],
            "attestation": attestation,
        }

    def _approval_for(self, candidate: dict[str, pathlib.Path | str], **overrides: object) -> dict[str, object]:
        bundle = pathlib.Path(str(candidate["bundle"]))
        manifest = pathlib.Path(str(candidate["manifest"]))
        attestation = pathlib.Path(str(candidate["attestation"]))
        payload = sample_approval(
            source_commit=candidate["commit"],
            source_tree=candidate["tree"],
            bundle_filename=bundle.name,
            bundle_byte_size=bundle.stat().st_size,
            bundle_sha256=platform_authorization.sha256_file(bundle),
            manifest_filename=manifest.name,
            manifest_sha256=platform_authorization.sha256_file(manifest),
            attestation_sha256=platform_authorization.sha256_file(attestation),
        )
        payload.update(overrides)
        return payload

    def _provenance(self, candidate: dict[str, pathlib.Path | str], **overrides: object):
        bundle = pathlib.Path(str(candidate["bundle"]))
        manifest = pathlib.Path(str(candidate["manifest"]))
        claims = {
            "repository": platform_authorization.EXPECTED_REPOSITORY,
            "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
            "workflow_path": platform_authorization.EXPECTED_WORKFLOW_REF,
            "signer_workflow": platform_authorization.EXPECTED_SIGNER_WORKFLOW,
            "source_commit": candidate["commit"],
            "source_tree": candidate["tree"],
            "source_ref": "refs/heads/main",
            "event_name": "push",
            "workflow_run_id": "12",
            "workflow_run_attempt": "1",
            "runner_environment": "github-hosted",
            "bundle_sha256": platform_authorization.sha256_file(bundle),
            "manifest_sha256": platform_authorization.sha256_file(manifest),
            "subjects": ("bundle", "manifest"),
        }
        claims.update(overrides)
        return synthetic_verified_provenance_for_tests(**claims)

    def _policy(self) -> platform_authorization.TrustPolicy:
        return platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=pathlib.Path("unused-allowed-signers"),
            revoked_signers_path=None,
            ssh_keygen="ssh-keygen",
        )

    def test_reconcile_valid_synthetic_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            approval = self._approval_for(candidate)
            result = platform_authorization.reconcile_candidate_authorization(
                approval=approval,
                bundle_path=pathlib.Path(str(candidate["bundle"])),
                manifest_path=pathlib.Path(str(candidate["manifest"])),
                attestation_path=pathlib.Path(str(candidate["attestation"])),
                provenance=self._provenance(candidate),
                policy=self._policy(),
            )
            self.assertEqual(result["provenance"], "verified")

    def test_altered_candidate_bytes_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            approval = self._approval_for(candidate)
            bundle = pathlib.Path(str(candidate["bundle"]))
            bundle.write_bytes(bundle.read_bytes() + b"x")
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.reconcile_candidate_authorization(
                    approval=approval,
                    bundle_path=bundle,
                    manifest_path=pathlib.Path(str(candidate["manifest"])),
                    attestation_path=pathlib.Path(str(candidate["attestation"])),
                    provenance=self._provenance(candidate),
                    policy=self._policy(),
                )

    def test_altered_manifest_and_attestation_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            approval = self._approval_for(candidate)
            manifest = pathlib.Path(str(candidate["manifest"]))
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["workflow_run_id"] = "99"
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.reconcile_candidate_authorization(
                    approval=approval,
                    bundle_path=pathlib.Path(str(candidate["bundle"])),
                    manifest_path=manifest,
                    attestation_path=pathlib.Path(str(candidate["attestation"])),
                    provenance=self._provenance(candidate),
                    policy=self._policy(),
                )
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            approval = self._approval_for(candidate)
            attestation = pathlib.Path(str(candidate["attestation"]))
            attestation.write_bytes(b'{"synthetic":false}\n')
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.reconcile_candidate_authorization(
                    approval=approval,
                    bundle_path=pathlib.Path(str(candidate["bundle"])),
                    manifest_path=pathlib.Path(str(candidate["manifest"])),
                    attestation_path=attestation,
                    provenance=self._provenance(candidate),
                    policy=self._policy(),
                )

    def test_provenance_mismatches_are_rejected(self) -> None:
        cases = (
            {"source_commit": "b" * 40},
            {"repository_id": 1},
            {"workflow_path": "other/.github/workflows/ci.yml"},
            {"workflow_run_id": "99"},
            {"workflow_run_attempt": "2"},
            {"event_name": "workflow_dispatch"},
            {"source_ref": "refs/heads/feature"},
            {"runner_environment": "self-hosted"},
            {"subjects": ("bundle",)},
            {"manifest_sha256": "0" * 64},
        )
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            approval = self._approval_for(candidate)
            for overrides in cases:
                with self.assertRaises(platform_authorization.AuthorizationError):
                    platform_authorization.reconcile_candidate_authorization(
                        approval=approval,
                        bundle_path=pathlib.Path(str(candidate["bundle"])),
                        manifest_path=pathlib.Path(str(candidate["manifest"])),
                        attestation_path=pathlib.Path(str(candidate["attestation"])),
                        provenance=self._provenance(candidate, **overrides),
                        policy=self._policy(),
                    )

    def test_structurally_valid_altered_run_id_is_not_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            manifest = pathlib.Path(str(candidate["manifest"]))
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["workflow_run_id"] = "99"
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            platform_candidate.validate_independent_artifact(
                pathlib.Path(str(candidate["bundle"])),
                manifest,
                expected_commit=str(candidate["commit"]),
                context="hosted",
            )
            approval = self._approval_for(candidate)
            approval["manifest_sha256"] = platform_authorization.sha256_file(manifest)
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.reconcile_candidate_authorization(
                    approval=approval,
                    bundle_path=pathlib.Path(str(candidate["bundle"])),
                    manifest_path=manifest,
                    attestation_path=pathlib.Path(str(candidate["attestation"])),
                    provenance=self._provenance(candidate),
                    policy=self._policy(),
                )

    def test_structural_validity_is_not_verified_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            platform_candidate.validate_independent_artifact(
                pathlib.Path(str(candidate["bundle"])),
                pathlib.Path(str(candidate["manifest"])),
                expected_commit=str(candidate["commit"]),
                context="hosted",
            )
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.reconcile_candidate_authorization(
                    approval=self._approval_for(candidate),
                    bundle_path=pathlib.Path(str(candidate["bundle"])),
                    manifest_path=pathlib.Path(str(candidate["manifest"])),
                    attestation_path=pathlib.Path(str(candidate["attestation"])),
                    provenance={"verified": True, "bundle_sha256": "0" * 64},
                    policy=self._policy(),
                )

    def test_live_github_verification_fails_closed(self) -> None:
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_live_github_provenance()
        self.assertFalse(hasattr(platform_authorization, "synthetic_verified_provenance_for_tests"))

    def test_production_interfaces_reject_untrusted_provenance_inputs(self) -> None:
        untrusted = (
            {"verified": True, "bundle_sha256": "0" * 64},
            True,
            '{"verified": true}',
            None,
        )
        for provenance in untrusted:
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.require_verified_provenance(provenance)
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.verify_live_github_provenance(provenance)
        source = (ROOT / "ops" / "platform_authorization.py").read_text(encoding="utf-8")
        promotion = (ROOT / "ops" / "platform_promotion.py").read_text(encoding="utf-8")
        self.assertNotIn("synthetic_verified_provenance_for_tests", source)
        self.assertNotIn("synthetic_verified_provenance_for_tests", promotion)
        self.assertNotIn("PLATFORM_OFFLINE_SUITE", source)

    def test_candidate_controlled_trust_claims_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            approval = self._approval_for(candidate)
            fake = platform_authorization.VerifiedProvenance(
                seal=object(),
                repository=platform_authorization.EXPECTED_REPOSITORY,
                repository_id=platform_authorization.EXPECTED_REPOSITORY_ID,
                workflow_path=platform_authorization.EXPECTED_WORKFLOW_REF,
                signer_workflow=platform_authorization.EXPECTED_SIGNER_WORKFLOW,
                source_commit=str(candidate["commit"]),
                source_tree=str(candidate["tree"]),
                source_ref="refs/heads/main",
                event_name="push",
                workflow_run_id="12",
                workflow_run_attempt="1",
                runner_environment="github-hosted",
                bundle_sha256=str(approval["bundle_sha256"]),
                manifest_sha256=str(approval["manifest_sha256"]),
                subjects=("bundle", "manifest"),
            )
            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_authorization.reconcile_candidate_authorization(
                    approval=approval,
                    bundle_path=pathlib.Path(str(candidate["bundle"])),
                    manifest_path=pathlib.Path(str(candidate["manifest"])),
                    attestation_path=pathlib.Path(str(candidate["attestation"])),
                    provenance=fake,
                    policy=self._policy(),
                )

    def test_verification_does_not_execute_candidate_code(self) -> None:
        source = (ROOT / "ops" / "platform_authorization.py").read_text(encoding="utf-8")
        self.assertNotIn("candidate-supplied", source)
        self.assertNotIn("exec(", source)
        with tempfile.TemporaryDirectory() as temp:
            candidate = self._hosted_candidate(pathlib.Path(temp))
            marker = pathlib.Path(temp) / "executed"
            bundle = pathlib.Path(str(candidate["bundle"]))
            original = bundle.read_bytes()
            platform_authorization.reconcile_candidate_authorization(
                approval=self._approval_for(candidate),
                bundle_path=bundle,
                manifest_path=pathlib.Path(str(candidate["manifest"])),
                attestation_path=pathlib.Path(str(candidate["attestation"])),
                provenance=self._provenance(candidate),
                policy=self._policy(),
            )
            self.assertEqual(bundle.read_bytes(), original)
            self.assertFalse(marker.exists())


class AuthorizationHygieneTest(unittest.TestCase):
    def test_no_tracked_test_keys_or_signatures(self) -> None:
        listed = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            check=True,
            capture_output=True,
            timeout=30,
        )
        names = [item for item in listed.stdout.decode("utf-8").split("\0") if item]
        for name in names:
            lowered = name.lower()
            self.assertFalse(lowered.endswith(".sig"))
            self.assertNotIn("id_ed25519", lowered)
            self.assertNotIn("test_only_ed25519", lowered)


if __name__ == "__main__":
    unittest.main()
