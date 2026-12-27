#!/usr/bin/env python3
"""Offline tests for release discovery, preparation and dry-run publication planning."""

from __future__ import annotations

import hashlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_candidate
import platform_promotion
import platform_release
from test_authorization import (
    TEST_SIGNER,
    generate_test_key,
    init_repo,
    synthetic_verified_provenance_for_tests,
    write_allowed_signers,
    write_bootstrap_tree,
    git,
)


NOW = datetime(2026, 12, 26, 22, 30, tzinfo=timezone.utc)
CLOCK = platform_authorization.TrustedClock(now=NOW, reliable=True)


class FakeReader:
    def __init__(self, payloads: dict[str, object], archives: dict[str, bytes] | None = None) -> None:
        self.payloads = payloads
        self.archives = archives or {}
        self.writes = 0

    def get_json(self, path: str) -> object:
        if path not in self.payloads:
            raise platform_release.ReleaseError("GitHub metadata is unavailable")
        payload = self.payloads[path]
        if payload == "timeout":
            raise platform_release.ReleaseError("GitHub metadata request timed out")
        if payload == "rate-limit":
            raise platform_release.ReleaseError("GitHub metadata request was rate limited")
        return payload

    def get_bytes(self, path: str) -> bytes:
        if path not in self.archives:
            raise platform_release.ReleaseError("GitHub metadata is unavailable")
        return self.archives[path]


def discovery_payloads(
    commit: str,
    *,
    extra_runs: list[dict[str, object]] | None = None,
    run_id: int = 44,
    **overrides: object,
) -> dict[str, object]:
    run = {
        "id": run_id,
        "run_attempt": 1,
        "head_sha": commit,
        "event": "push",
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "path": ".github/workflows/ci.yml",
    }
    runs = [run]
    if extra_runs:
        runs.extend(extra_runs)
    artifact = {
        "id": 55,
        "name": platform_candidate.artifact_name(commit),
        "expired": False,
        "expires_at": "2027-03-26T22:05:57Z",
        "size_in_bytes": 12,
        "digest": "sha256:" + ("a" * 64),
    }
    payloads: dict[str, object] = {
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}": {
            "id": platform_authorization.EXPECTED_REPOSITORY_ID,
            "full_name": platform_authorization.EXPECTED_REPOSITORY,
        },
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/main": {
            "sha": commit,
            "commit": {"tree": {"sha": "b" * 40}},
        },
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/workflows/ci.yml/runs?branch=main&event=push&per_page=20": {
            "workflow_runs": runs
        },
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/{run_id}": run,
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/{run_id}/attempts/1/jobs": {
            "jobs": [
                {"name": "windows-offline", "conclusion": "success"},
                {"name": "linux-offline", "conclusion": "success"},
                {"name": "dependency-integration", "conclusion": "success"},
                {"name": "release-candidate", "conclusion": "success"},
            ]
        },
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/{run_id}/artifacts?per_page=100": {
            "artifacts": [artifact]
        },
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/immutable-releases": {"enabled": False},
    }
    payloads.update(overrides)
    return payloads


class CandidateDiscoveryTest(unittest.TestCase):
    def test_valid_missing_expired_and_ambiguous_candidates(self) -> None:
        commit = "c" * 40
        discovered = platform_release.discover_candidate(FakeReader(discovery_payloads(commit)), clock=CLOCK)
        self.assertEqual(discovered["source_commit"], commit)
        self.assertEqual(discovered["workflow_run_id"], "44")
        self.assertTrue(discovered["current_main_match"])

        missing = discovery_payloads(commit)
        missing[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/44/artifacts?per_page=100"] = {
            "artifacts": []
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(missing), clock=CLOCK)

        expired = discovery_payloads(commit)
        expired[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/44/artifacts?per_page=100"] = {
            "artifacts": [
                {
                    "id": 55,
                    "name": platform_candidate.artifact_name(commit),
                    "expired": True,
                    "expires_at": "2026-01-01T00:00:00Z",
                    "size_in_bytes": 12,
                    "digest": "sha256:" + ("a" * 64),
                }
            ]
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(expired), clock=CLOCK)

        ambiguous = discovery_payloads(commit)
        artifact = {
            "id": 55,
            "name": platform_candidate.artifact_name(commit),
            "expired": False,
            "expires_at": "2027-03-26T22:05:57Z",
            "size_in_bytes": 12,
            "digest": "sha256:" + ("a" * 64),
        }
        ambiguous[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/44/artifacts?per_page=100"] = {
            "artifacts": [artifact, dict(artifact, id=56)]
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(ambiguous), clock=CLOCK)

    def test_failed_job_wrong_workflow_commit_attempt_and_outages(self) -> None:
        commit = "c" * 40
        failed = discovery_payloads(commit)
        failed[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/44/attempts/1/jobs"] = {
            "jobs": [
                {"name": "windows-offline", "conclusion": "failure"},
                {"name": "linux-offline", "conclusion": "success"},
                {"name": "dependency-integration", "conclusion": "success"},
                {"name": "release-candidate", "conclusion": "success"},
            ]
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(failed), clock=CLOCK)

        wrong_workflow = discovery_payloads(commit)
        wrong_workflow[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/44"] = {
            "id": 44,
            "run_attempt": 1,
            "head_sha": commit,
            "path": ".github/workflows/other.yml",
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(wrong_workflow), clock=CLOCK)

        wrong_commit = discovery_payloads(commit)
        wrong_commit[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/44"] = {
            "id": 44,
            "run_attempt": 1,
            "head_sha": "d" * 40,
            "path": ".github/workflows/ci.yml",
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(wrong_commit), clock=CLOCK)

        drifted = discovery_payloads(commit)
        drifted[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/main"] = {
            "sha": "e" * 40,
            "commit": {"tree": {"sha": "b" * 40}},
        }
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(FakeReader(drifted), clock=CLOCK)

        historical_tree = "f" * 40
        historical = discovery_payloads(platform_release.HISTORICAL_COMMIT)
        historical[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/main"] = {
            "sha": "e" * 40,
            "commit": {"tree": {"sha": "b" * 40}},
        }
        historical[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/{platform_release.HISTORICAL_COMMIT}"] = {
            "sha": platform_release.HISTORICAL_COMMIT,
            "commit": {"tree": {"sha": historical_tree}},
        }
        discovered_historical = platform_release.discover_candidate(
            FakeReader(historical),
            historical=True,
            clock=CLOCK,
        )
        self.assertEqual(discovered_historical["source_commit"], platform_release.HISTORICAL_COMMIT)
        self.assertEqual(discovered_historical["source_tree"], historical_tree)
        self.assertFalse(discovered_historical["current_main_match"])
        self.assertTrue(discovered_historical["download_authorized"])

        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(
                FakeReader({f"repos/{platform_authorization.EXPECTED_REPOSITORY}": "timeout"}),
                clock=CLOCK,
            )
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.discover_candidate(
                FakeReader({f"repos/{platform_authorization.EXPECTED_REPOSITORY}": "rate-limit"}),
                clock=CLOCK,
            )


class OperatorPreparationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-release-test-")
        self.directory = pathlib.Path(self.temp.name)
        repo = self.directory / "repo"
        repo.mkdir()
        init_repo(repo)
        write_bootstrap_tree(repo)
        self.commit = git(repo, "rev-parse", "HEAD").stdout.strip()
        self.tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
        output = self.directory / "candidate"
        generated = platform_candidate.generate_candidate(
            repo,
            output,
            commit=self.commit,
            repository=platform_candidate.EXPECTED_REPOSITORY,
            source_ref="refs/heads/main",
            workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
            event_name="push",
            workflow_run_id="12",
            workflow_run_attempt="1",
        )
        self.bundle = pathlib.Path(str(generated["bundle"]))
        self.manifest = pathlib.Path(str(generated["manifest"]))
        self.attestation = output / "attestation.sigstore.json"
        self.attestation.write_bytes(b'{"synthetic":true}\n')
        self.key = generate_test_key(self.directory, "test_only_ed25519")
        self.other_key = generate_test_key(self.directory, "other_test_only_ed25519")
        self.allowed = self.directory / "allowed_signers"
        write_allowed_signers(self.allowed, TEST_SIGNER, pathlib.Path(str(self.key) + ".pub"))
        self.public_line = pathlib.Path(str(self.key) + ".pub").read_text(encoding="utf-8")
        self.signer_key_id = platform_authorization.signer_key_id_from_public_key_line(self.public_line)
        self.policy = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=None,
            ssh_keygen=platform_authorization.resolve_ssh_keygen(),
        )

    def tearDown(self) -> None:
        leftovers = list(self.directory.glob("**/*ed25519*")) + list(self.directory.glob("**/*.sig"))
        self.temp.cleanup()
        self.assertFalse(self.directory.exists())
        self.assertTrue(all(not path.exists() for path in leftovers))

    def _candidate(self) -> dict[str, object]:
        return {
            "historical": False,
            "source_commit": self.commit,
            "bundle_path": self.bundle,
            "manifest_path": self.manifest,
            "attestation_path": self.attestation,
            "bundle_sha256": platform_authorization.sha256_file(self.bundle),
            "manifest_sha256": platform_authorization.sha256_file(self.manifest),
            "attestation_sha256": platform_authorization.sha256_file(self.attestation),
            "structural_validity": "accepted",
            "provenance": "verified",
        }

    def _provenance(self, **overrides: object):
        claims = {
            "repository": platform_authorization.EXPECTED_REPOSITORY,
            "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
            "workflow_path": platform_authorization.EXPECTED_WORKFLOW_REF,
            "signer_workflow": platform_authorization.EXPECTED_SIGNER_WORKFLOW,
            "source_commit": self.commit,
            "source_tree": self.tree,
            "source_ref": "refs/heads/main",
            "event_name": "push",
            "workflow_run_id": "12",
            "workflow_run_attempt": "1",
            "runner_environment": "github-hosted",
            "bundle_sha256": platform_authorization.sha256_file(self.bundle),
            "manifest_sha256": platform_authorization.sha256_file(self.manifest),
            "subjects": ("bundle", "manifest"),
        }
        claims.update(overrides)
        return synthetic_verified_provenance_for_tests(**claims)

    def test_summary_sequence_signing_and_dry_run(self) -> None:
        summary = platform_release.format_operator_summary(
            {
                "repository": platform_authorization.EXPECTED_REPOSITORY,
                "source_commit": self.commit,
                "source_tree": self.tree,
                "workflow_run_id": "12",
                "workflow_run_attempt": "1",
                "candidate_status": "verified",
                "provenance_status": "verified",
                "bundle_sha256": platform_authorization.sha256_file(self.bundle),
                "current_main_status": "match",
                "immutability_status": "disabled",
                "authorization_status": "absent",
                "publication_status": "not authorized",
                "status": "Publication blocked",
                "blockers": ["Release immutability is disabled", "evil\x1b[31m"],
            }
        )
        self.assertIn("Publication blocked", summary)
        self.assertNotIn("\x1b", summary)
        self.assertNotIn("authorized for production", summary.lower())

        with self.assertRaises(platform_release.ReleaseError):
            platform_release.allocate_sequence(None, bootstrap=False)
        self.assertEqual(platform_release.allocate_sequence(None, bootstrap=True), 1)
        self.assertEqual(
            platform_release.allocate_sequence({"initialized": True, "highest_published_sequence": 104}),
            105,
        )
        self.assertEqual(
            platform_release.allocate_sequence(
                {"initialized": True, "highest_published_sequence": 104},
                requested=150,
            ),
            150,
        )
        self.assertEqual(
            platform_release.allocate_sequence(
                {"initialized": True, "highest_published_sequence": 104, "pending_sequence": 106}
            ),
            106,
        )
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.prepare_unsigned_approval(
                candidate={**self._candidate(), "historical": True, "source_commit": platform_release.HISTORICAL_COMMIT},
                provenance=self._provenance(),
                sequence=1,
                signer_key_id=self.signer_key_id,
                clock=CLOCK,
            )

        approval = platform_release.prepare_unsigned_approval(
            candidate=self._candidate(),
            provenance=self._provenance(),
            sequence=1,
            signer_key_id=self.signer_key_id,
            clock=CLOCK,
        )
        approval_path = self.directory / "approval.json"
        approval_path.write_bytes(platform_authorization.canonical_json_bytes(approval))
        reviewed = platform_authorization.sha256_file(approval_path)
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.sign_reviewed_approval(
                approval_path=approval_path,
                reviewed_digest=reviewed,
                key_path=self.key,
                signature_path=self.directory / "approval.json.sig",
            )
        signature_path = platform_release.sign_reviewed_approval(
            approval_path=approval_path,
            reviewed_digest=reviewed,
            key_path=self.key,
            signature_path=self.directory / "approval.json.sig",
            production=False,
        )
        verified = platform_authorization.verify_signed_approval(approval_path, signature_path, self.policy)
        self.assertEqual(verified["sequence"], 1)
        platform_authorization.reconcile_candidate_authorization(
            approval=verified,
            bundle_path=self.bundle,
            manifest_path=self.manifest,
            attestation_path=self.attestation,
            provenance=self._provenance(),
            policy=self.policy,
        )

        with self.assertRaises(platform_release.ReleaseError):
            platform_release.sign_reviewed_approval(
                approval_path=approval_path,
                reviewed_digest="0" * 64,
                key_path=self.key,
                signature_path=self.directory / "other.sig",
                production=False,
            )
        wrong_sig = platform_release.sign_reviewed_approval(
            approval_path=approval_path,
            reviewed_digest=reviewed,
            key_path=self.other_key,
            signature_path=self.directory / "wrong.sig",
            production=False,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_signed_approval(approval_path, wrong_sig, self.policy)

        staged = platform_release.stage_release_assets(
            self.directory / "staging",
            bundle_path=self.bundle,
            manifest_path=self.manifest,
            attestation_path=self.attestation,
            approval_path=approval_path,
            signature_path=signature_path,
        )
        self.assertEqual(len(staged), 5)
        signed = platform_promotion.evaluate_signed_publication_eligibility(
            {
                "repository": platform_authorization.EXPECTED_REPOSITORY,
                "workflow_path": platform_authorization.EXPECTED_WORKFLOW_REF,
                "event_name": "push",
                "source_ref": "refs/heads/main",
                "source_commit": self.commit,
                "current_main": self.commit,
                "prerequisites": {
                    "windows-offline": "success",
                    "linux-offline": "success",
                    "dependency-integration": "success",
                },
                "workflow_run_id": "12",
                "workflow_run_attempt": "1",
                "artifact_name": platform_candidate.artifact_name(self.commit),
                "artifact_available": True,
                "artifact_expired": False,
                "structural_validity": "accepted",
                "provenance": self._provenance(),
                "verification_dependency_available": True,
                "outage_or_timeout": False,
                "approval_path": self.directory / "staging" / "approval.json",
                "signature_path": self.directory / "staging" / "approval.json.sig",
                "trust_policy": self.policy,
                "bundle_path": self.directory / "staging" / self.bundle.name,
                "manifest_path": self.directory / "staging" / self.manifest.name,
                "attestation_path": self.directory / "staging" / "attestation.sigstore.json",
                "clock": CLOCK,
                "release_tag": "prod-1",
                "immutability_enabled": True,
                "duplicate_release_identity": False,
                "draft_assets_mutated": False,
                "publication_outcome_uncertain": False,
                "release_assets": staged,
                "expected_asset_digests": dict(staged),
            }
        )
        self.assertTrue(signed["eligible"])
        self.assertFalse(signed["publication_authorized"])

        plan = platform_release.build_publication_plan(
            discovery={"repository_id": platform_authorization.EXPECTED_REPOSITORY_ID, "current_main": self.commit, "source_commit": self.commit},
            candidate=self._candidate(),
            approval=approval,
            staged_digests=staged,
            immutability_enabled=False,
            existing_release=False,
            existing_tag=False,
        )
        self.assertFalse(plan["publication_authorized"])
        self.assertFalse(plan["github_write_authorized"])
        self.assertFalse(plan["publication_performed"])
        self.assertIn("Release immutability is disabled", plan["blocked"])
        self.assertTrue(all(step["occurred"] is False for step in plan["steps"]))

        blocked_plan = platform_release.build_publication_plan(
            discovery={"repository_id": platform_authorization.EXPECTED_REPOSITORY_ID, "current_main": "f" * 40, "source_commit": self.commit},
            candidate=self._candidate(),
            approval=approval,
            staged_digests=staged,
            immutability_enabled=None,
            existing_release=True,
            existing_tag=True,
            publication_outcome="unknown",
        )
        self.assertIn("Candidate commit is not current main", blocked_plan["blocked"])
        self.assertIn("Release immutability is unknown", blocked_plan["blocked"])
        self.assertIn("Publication outcome is interrupted or uncertain", blocked_plan["blocked"])

        mutated = self.directory / "staging" / self.bundle.name
        mutated.write_bytes(mutated.read_bytes() + b"x")
        self.assertNotEqual(platform_authorization.sha256_file(mutated), staged[self.bundle.name])

        rollback = platform_release.prepare_unsigned_approval(
            candidate=self._candidate(),
            provenance=self._provenance(),
            sequence=2,
            signer_key_id=self.signer_key_id,
            clock=CLOCK,
            action="rollback",
            previous_bundle_sha256="9" * 64,
        )
        self.assertEqual(rollback["action"], "rollback")
        self.assertEqual(rollback["release_tag"], "prod-2")

    def test_archive_extraction_and_source_hygiene(self) -> None:
        archive = self.directory / "candidate.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.write(self.bundle, self.bundle.name)
            handle.write(self.manifest, self.manifest.name)
            handle.write(self.attestation, self.attestation.name)
        extracted = platform_release.extract_candidate_archive(archive, self.directory / "extracted", self.commit)
        self.assertEqual(set(extracted), {self.bundle.name, self.manifest.name, self.attestation.name})
        unsafe = self.directory / "unsafe.zip"
        with zipfile.ZipFile(unsafe, "w") as handle:
            handle.writestr("../escape.txt", "nope")
        with self.assertRaises(platform_release.ReleaseError):
            platform_release.extract_candidate_archive(unsafe, self.directory / "bad", self.commit)
        source = (ROOT / "ops" / "platform_release.py").read_text(encoding="utf-8")
        self.assertNotIn("52015574799", source)
        self.assertNotIn("17937758978", source)
        self.assertNotIn("synthetic_verified_provenance_for_tests", source)
        self.assertNotIn("gh release create", source)
        self.assertIn("Production signing is disabled", source)

    def test_inspect_retrieves_current_candidate_and_staging_rejects_extra_assets(self) -> None:
        archive = self.directory / "candidate.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.write(self.bundle, self.bundle.name)
            handle.write(self.manifest, self.manifest.name)
            handle.write(self.attestation, self.attestation.name)
        archive_bytes = archive.read_bytes()
        payloads = discovery_payloads(self.commit, run_id=12)
        payloads[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/main"] = {
            "sha": self.commit,
            "commit": {"tree": {"sha": self.tree}},
        }
        payloads[f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/12/artifacts?per_page=100"] = {
            "artifacts": [
                {
                    "id": 55,
                    "name": platform_candidate.artifact_name(self.commit),
                    "expired": False,
                    "expires_at": "2027-03-26T22:05:57Z",
                    "size_in_bytes": len(archive_bytes),
                    "digest": "sha256:" + hashlib.sha256(archive_bytes).hexdigest(),
                }
            ]
        }
        summary = platform_release.inspect_live_candidate(
            historical=False,
            work_dir=self.directory / "inspect",
            reader=FakeReader(
                payloads,
                archives={
                    f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/artifacts/55/zip": archive_bytes
                },
            ),
            clock=CLOCK,
            provenance_verifier=lambda *args, **kwargs: self._provenance(),
        )
        self.assertEqual(summary["candidate_status"], "verified")
        self.assertEqual(summary["provenance_status"], "verified")
        self.assertNotIn("Candidate download is not authorized for this commit", summary["blockers"])
        self.assertIn("Publication is not authorized", summary["blockers"])
        self.assertFalse(summary["publication_authorized"])
        self.assertEqual(summary["authorization_status"], "absent")
        approval = platform_release.prepare_unsigned_approval(
            candidate=self._candidate(),
            provenance=self._provenance(),
            sequence=1,
            signer_key_id=self.signer_key_id,
            clock=CLOCK,
        )
        approval_path = self.directory / "approval.json"
        approval_path.write_bytes(platform_authorization.canonical_json_bytes(approval))
        signature_path = platform_release.sign_reviewed_approval(
            approval_path=approval_path,
            reviewed_digest=platform_authorization.sha256_file(approval_path),
            key_path=self.key,
            signature_path=self.directory / "approval.json.sig",
            production=False,
        )
        staging = self.directory / "staging-extra"
        platform_release.stage_release_assets(
            staging,
            bundle_path=self.bundle,
            manifest_path=self.manifest,
            attestation_path=self.attestation,
            approval_path=approval_path,
            signature_path=signature_path,
        )
        (staging / "notes.txt").write_text("nope\n", encoding="utf-8")
        with self.assertRaises(platform_release.ReleaseError):
            extras = [path.name for path in staging.iterdir() if path.name not in platform_promotion.expected_production_assets(self.commit)]
            if extras:
                raise platform_release.ReleaseError("Staging directory contains unexpected assets")
        other = self.directory / "other.bundle"
        other.write_bytes(self.bundle.read_bytes())
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.reconcile_candidate_authorization(
                approval=approval,
                bundle_path=other,
                manifest_path=self.manifest,
                attestation_path=self.attestation,
                provenance=self._provenance(),
                policy=self.policy,
            )


if __name__ == "__main__":
    unittest.main()
