#!/usr/bin/env python3
"""Offline tests for authorization sequence policy and promotion preflight."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_candidate
import platform_promotion
from test_authorization import (
    TEST_SIGNER,
    generate_test_key,
    init_repo,
    sample_approval,
    sign_approval,
    synthetic_verified_provenance_for_tests,
    write_allowed_signers,
    write_bootstrap_tree,
    git,
)


NOW = datetime(2026, 12, 26, 22, 30, tzinfo=timezone.utc)
CLOCK = platform_authorization.TrustedClock(now=NOW, reliable=True)


def pending_state_after(approval: dict[str, object]) -> platform_promotion.TrustedAuthorizationState:
    result = platform_promotion.evaluate_authorization_policy(
        approval,
        platform_promotion.bootstrap_state(),
        CLOCK,
        bootstrap=True,
    )
    if not result["accepted"]:
        raise AssertionError(result["reason"])
    return result["state"]


class AuthorizationPolicyTest(unittest.TestCase):
    def test_valid_unexpired_authorization_is_accepted(self) -> None:
        result = platform_promotion.evaluate_authorization_policy(
            sample_approval(),
            None,
            CLOCK,
            bootstrap=True,
        )
        self.assertTrue(result["accepted"])
        self.assertEqual(result["outcome"], platform_promotion.OUTCOME_BOOTSTRAP)
        self.assertEqual(result["state"].highest_accepted_sequence, 1)
        self.assertIsNone(result["state"].currently_deployed)

    def test_future_expired_unreliable_and_missing_state_are_rejected(self) -> None:
        future = sample_approval(issued_at="2026-12-26T23:00:00Z", expires_at="2026-12-27T23:00:00Z")
        expired = sample_approval(issued_at="2026-12-25T22:00:00Z", expires_at="2026-12-26T22:00:00Z")
        unreliable = platform_authorization.TrustedClock(now=NOW, reliable=False)
        self.assertFalse(
            platform_promotion.evaluate_authorization_policy(
                future, platform_promotion.bootstrap_state(), CLOCK
            )["accepted"]
        )
        self.assertFalse(
            platform_promotion.evaluate_authorization_policy(
                expired, platform_promotion.bootstrap_state(), CLOCK
            )["accepted"]
        )
        self.assertFalse(
            platform_promotion.evaluate_authorization_policy(
                sample_approval(), platform_promotion.bootstrap_state(), unreliable
            )["accepted"]
        )
        missing = platform_promotion.evaluate_authorization_policy(
            sample_approval(), None, CLOCK, bootstrap=False
        )
        self.assertFalse(missing["accepted"])
        uninitialized = platform_promotion.evaluate_authorization_policy(
            sample_approval(),
            platform_promotion.empty_uninitialized_state(),
            CLOCK,
            bootstrap=False,
        )
        self.assertFalse(uninitialized["accepted"])

    def test_replay_conflict_retry_downgrade_and_rollback(self) -> None:
        first = sample_approval()
        pending = pending_state_after(first)
        retry = platform_promotion.evaluate_authorization_policy(first, pending, CLOCK)
        self.assertEqual(retry["outcome"], platform_promotion.OUTCOME_IDEMPOTENT_PENDING)
        conflict = sample_approval(approval_id="a" * 32, bundle_sha256="9" * 64)
        conflicted = platform_promotion.evaluate_authorization_policy(conflict, pending, CLOCK)
        self.assertEqual(conflicted["outcome"], platform_promotion.OUTCOME_CONFLICT)
        deployed = platform_promotion.record_successful_deployment(pending, first)
        completed = platform_promotion.evaluate_authorization_policy(first, deployed, CLOCK)
        self.assertEqual(completed["outcome"], platform_promotion.OUTCOME_ALREADY_COMPLETED)
        replay = sample_approval(sequence=2, release_tag="prod-2", approval_id=first["approval_id"])
        replayed = platform_promotion.evaluate_authorization_policy(replay, deployed, CLOCK)
        self.assertEqual(replayed["outcome"], platform_promotion.OUTCOME_REPLAY)
        downgrade = sample_approval(sequence=1, approval_id="b" * 32)
        lowered = platform_promotion.evaluate_authorization_policy(downgrade, deployed, CLOCK)
        self.assertIn(
            lowered["outcome"],
            {platform_promotion.OUTCOME_DOWNGRADE, platform_promotion.OUTCOME_CONFLICT},
        )
        rollback = sample_approval(
            sequence=2,
            release_tag="prod-2",
            approval_id="c" * 32,
            action="rollback",
            previous_bundle_sha256=first["bundle_sha256"],
            bundle_sha256="8" * 64,
            source_commit="d" * 40,
            bundle_filename=platform_candidate.bundle_filename("d" * 40),
            manifest_filename=platform_candidate.manifest_filename("d" * 40),
        )
        rolled = platform_promotion.evaluate_authorization_policy(rollback, deployed, CLOCK)
        self.assertEqual(rolled["outcome"], platform_promotion.OUTCOME_ROLLBACK)
        bad_rollback = dict(rollback)
        bad_rollback["previous_bundle_sha256"] = "7" * 64
        rejected = platform_promotion.evaluate_authorization_policy(bad_rollback, deployed, CLOCK)
        self.assertFalse(rejected["accepted"])

    def test_recovery_does_not_regress_sequence_and_invalid_higher_sequence_cannot_poison(self) -> None:
        first = sample_approval()
        pending = pending_state_after(first)
        failed = platform_promotion.record_failed_deployment(pending)
        self.assertEqual(failed.highest_accepted_sequence, 1)
        poisoned = platform_promotion.evaluate_authorization_policy(
            sample_approval(
                sequence=9,
                release_tag="prod-9",
                approval_id="e" * 32,
                issued_at="2026-12-25T22:00:00Z",
                expires_at="2026-12-26T22:00:00Z",
            ),
            failed,
            CLOCK,
        )
        self.assertFalse(poisoned["accepted"])
        self.assertEqual(poisoned["state"].highest_accepted_sequence, 1)
        self.assertEqual(poisoned["state"].pending.sequence, 1)

    def test_sequence_gaps_are_accepted_without_weakening_replay_protection(self) -> None:
        def sequenced(sequence: int, **overrides: object) -> dict[str, object]:
            payload = sample_approval(
                sequence=sequence,
                release_tag=f"prod-{sequence}",
                approval_id=f"{sequence:032x}",
            )
            payload.update(overrides)
            return payload

        accepted_104 = sequenced(104)
        pending_104 = pending_state_after(accepted_104)
        deployed_104 = platform_promotion.record_successful_deployment(pending_104, accepted_104)
        self.assertEqual(deployed_104.highest_accepted_sequence, 104)

        gap_106 = platform_promotion.evaluate_authorization_policy(
            sequenced(106, bundle_sha256="6" * 64, source_commit="6" * 40,
                      bundle_filename=platform_candidate.bundle_filename("6" * 40),
                      manifest_filename=platform_candidate.manifest_filename("6" * 40)),
            deployed_104,
            CLOCK,
        )
        self.assertTrue(gap_106["accepted"], gap_106["reason"])
        self.assertEqual(gap_106["outcome"], platform_promotion.OUTCOME_NEW)
        self.assertEqual(gap_106["state"].highest_accepted_sequence, 106)

        gap_150 = platform_promotion.evaluate_authorization_policy(
            sequenced(150, bundle_sha256="5" * 64, source_commit="5" * 40,
                      bundle_filename=platform_candidate.bundle_filename("5" * 40),
                      manifest_filename=platform_candidate.manifest_filename("5" * 40)),
            deployed_104,
            CLOCK,
        )
        self.assertTrue(gap_150["accepted"], gap_150["reason"])
        self.assertEqual(gap_150["state"].highest_accepted_sequence, 150)

        unavailable_intermediate = platform_promotion.evaluate_authorization_policy(
            sequenced(106, bundle_sha256="6" * 64, source_commit="6" * 40,
                      bundle_filename=platform_candidate.bundle_filename("6" * 40),
                      manifest_filename=platform_candidate.manifest_filename("6" * 40)),
            deployed_104,
            CLOCK,
        )
        self.assertTrue(unavailable_intermediate["accepted"])

        expired_105 = platform_promotion.evaluate_authorization_policy(
            sequenced(
                105,
                issued_at="2026-12-25T22:00:00Z",
                expires_at="2026-12-26T22:00:00Z",
            ),
            deployed_104,
            CLOCK,
        )
        self.assertFalse(expired_105["accepted"])
        self.assertEqual(expired_105["state"].highest_accepted_sequence, 104)
        after_expired_gap = platform_promotion.evaluate_authorization_policy(
            sequenced(106, bundle_sha256="6" * 64, source_commit="6" * 40,
                      bundle_filename=platform_candidate.bundle_filename("6" * 40),
                      manifest_filename=platform_candidate.manifest_filename("6" * 40)),
            expired_105["state"],
            CLOCK,
        )
        self.assertTrue(after_expired_gap["accepted"], after_expired_gap["reason"])

        pending_106 = after_expired_gap["state"]
        retry = platform_promotion.evaluate_authorization_policy(
            sequenced(106, bundle_sha256="6" * 64, source_commit="6" * 40,
                      bundle_filename=platform_candidate.bundle_filename("6" * 40),
                      manifest_filename=platform_candidate.manifest_filename("6" * 40)),
            pending_106,
            CLOCK,
        )
        self.assertEqual(retry["outcome"], platform_promotion.OUTCOME_IDEMPOTENT_PENDING)

        conflict = platform_promotion.evaluate_authorization_policy(
            sequenced(106, approval_id="a" * 32, bundle_sha256="4" * 64),
            pending_106,
            CLOCK,
        )
        self.assertEqual(conflict["outcome"], platform_promotion.OUTCOME_CONFLICT)
        self.assertEqual(conflict["state"].highest_accepted_sequence, 106)

        deployed_106 = platform_promotion.record_successful_deployment(
            pending_106,
            sequenced(106, bundle_sha256="6" * 64, source_commit="6" * 40,
                      bundle_filename=platform_candidate.bundle_filename("6" * 40),
                      manifest_filename=platform_candidate.manifest_filename("6" * 40)),
        )
        completed = platform_promotion.evaluate_authorization_policy(
            sequenced(106, bundle_sha256="6" * 64, source_commit="6" * 40,
                      bundle_filename=platform_candidate.bundle_filename("6" * 40),
                      manifest_filename=platform_candidate.manifest_filename("6" * 40)),
            deployed_106,
            CLOCK,
        )
        self.assertEqual(completed["outcome"], platform_promotion.OUTCOME_ALREADY_COMPLETED)

        lower = platform_promotion.evaluate_authorization_policy(
            sequenced(104, approval_id="b" * 32),
            deployed_106,
            CLOCK,
        )
        self.assertEqual(lower["outcome"], platform_promotion.OUTCOME_DOWNGRADE)
        replayed_completed = platform_promotion.evaluate_authorization_policy(
            accepted_104,
            deployed_106,
            CLOCK,
        )
        self.assertEqual(replayed_completed["outcome"], platform_promotion.OUTCOME_REPLAY)

        expired_newer = platform_promotion.evaluate_authorization_policy(
            sequenced(
                150,
                issued_at="2026-12-25T22:00:00Z",
                expires_at="2026-12-26T22:00:00Z",
                bundle_sha256="5" * 64,
            ),
            deployed_106,
            CLOCK,
        )
        self.assertFalse(expired_newer["accepted"])
        self.assertEqual(expired_newer["state"].currently_deployed.sequence, 106)
        self.assertEqual(expired_newer["state"].highest_accepted_sequence, 106)

        rollback = platform_promotion.evaluate_authorization_policy(
            sequenced(
                150,
                action="rollback",
                previous_bundle_sha256=deployed_106.currently_deployed.bundle_sha256,
                bundle_sha256=accepted_104["bundle_sha256"],
                source_commit=accepted_104["source_commit"],
                bundle_filename=accepted_104["bundle_filename"],
                manifest_filename=accepted_104["manifest_filename"],
            ),
            deployed_106,
            CLOCK,
        )
        self.assertEqual(rollback["outcome"], platform_promotion.OUTCOME_ROLLBACK)
        bad_rollback = platform_promotion.evaluate_authorization_policy(
            sequenced(
                151,
                action="rollback",
                previous_bundle_sha256="7" * 64,
                bundle_sha256=accepted_104["bundle_sha256"],
                source_commit=accepted_104["source_commit"],
                bundle_filename=accepted_104["bundle_filename"],
                manifest_filename=accepted_104["manifest_filename"],
            ),
            deployed_106,
            CLOCK,
        )
        self.assertFalse(bad_rollback["accepted"])
        self.assertEqual(bad_rollback["state"].highest_accepted_sequence, 106)

        failed = platform_promotion.record_failed_deployment(gap_106["state"])
        self.assertEqual(failed.highest_accepted_sequence, 106)
        self.assertEqual(failed.currently_deployed.sequence, 104)

    def test_completed_authorization_survives_expiration(self) -> None:
        first = sample_approval()
        pending = pending_state_after(first)
        deployed = platform_promotion.record_successful_deployment(pending, first)
        later = platform_authorization.TrustedClock(
            now=NOW + timedelta(days=8),
            reliable=True,
        )
        completed = platform_promotion.evaluate_authorization_policy(first, deployed, later)
        self.assertEqual(completed["outcome"], platform_promotion.OUTCOME_ALREADY_COMPLETED)
        self.assertTrue(completed["accepted"])
        self.assertEqual(completed["state"].currently_deployed.sequence, 1)

    def test_corrupted_state_is_rejected(self) -> None:
        with self.assertRaises(platform_promotion.PromotionError):
            platform_promotion.load_state_bytes(b'{"initialized":true}\n')
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "state.json"
            platform_promotion.write_state_atomic(path, platform_promotion.bootstrap_state())
            loaded = platform_promotion.load_state_file(path, bootstrap=False)
            self.assertTrue(loaded.initialized)
            path.write_bytes(b"not-json\n")
            with self.assertRaises(platform_promotion.PromotionError):
                platform_promotion.load_state_file(path, bootstrap=False)


class PromotionPreflightTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-preflight-test-")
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
        self.allowed = self.directory / "allowed_signers"
        write_allowed_signers(self.allowed, TEST_SIGNER, pathlib.Path(str(self.key) + ".pub"))
        public_line = pathlib.Path(str(self.key) + ".pub").read_text(encoding="utf-8")
        self.approval = platform_authorization.build_approval(
            source_commit=self.commit,
            source_tree=self.tree,
            workflow_run_id="12",
            workflow_run_attempt="1",
            bundle_path=self.bundle,
            manifest_path=self.manifest,
            attestation_path=self.attestation,
            sequence=1,
            approval_id="f" * 32,
            issued_at="2026-12-26T22:00:00Z",
            expires_at="2026-12-27T22:00:00Z",
            signer_key_id=platform_authorization.signer_key_id_from_public_key_line(public_line),
        )
        self.approval_path = self.directory / "approval.json"
        self.approval_path.write_bytes(platform_authorization.canonical_json_bytes(self.approval))
        self.signature_path = sign_approval(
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

    def _unsigned(self, **overrides: object) -> dict[str, object]:
        payload: dict[str, object] = {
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
        }
        payload.update(overrides)
        return payload

    def _asset_digests(self) -> dict[str, str]:
        return {
            self.bundle.name: platform_authorization.sha256_file(self.bundle),
            self.manifest.name: platform_authorization.sha256_file(self.manifest),
            "attestation.sigstore.json": platform_authorization.sha256_file(self.attestation),
            "approval.json": platform_authorization.sha256_file(self.approval_path),
            "approval.json.sig": platform_authorization.sha256_file(self.signature_path),
        }

    def _signed(self, **overrides: object) -> dict[str, object]:
        assets = self._asset_digests()
        payload = self._unsigned()
        payload.update(
            {
                "approval_path": self.approval_path,
                "signature_path": self.signature_path,
                "trust_policy": self.policy,
                "bundle_path": self.bundle,
                "manifest_path": self.manifest,
                "attestation_path": self.attestation,
                "clock": CLOCK,
                "release_tag": "prod-1",
                "immutability_enabled": True,
                "duplicate_release_identity": False,
                "draft_assets_mutated": False,
                "publication_outcome_uncertain": False,
                "release_assets": assets,
                "expected_asset_digests": dict(assets),
            }
        )
        payload.update(overrides)
        return payload

    def test_valid_unsigned_and_signed_preflight(self) -> None:
        unsigned = platform_promotion.evaluate_unsigned_candidate_eligibility(self._unsigned())
        signed = platform_promotion.evaluate_signed_publication_eligibility(self._signed())
        self.assertTrue(unsigned["eligible"], unsigned["reasons"])
        self.assertTrue(signed["eligible"], signed["reasons"])
        self.assertFalse(unsigned["github_write_authorized"])
        self.assertFalse(signed["github_write_authorized"])
        self.assertFalse(signed["publication_authorized"])
        self.assertTrue(signed["requires_main_recheck_before_publish"])
        self.assertFalse(signed["atomicity_claimed"])

    def test_preflight_negative_cases(self) -> None:
        cases = (
            {"prerequisites": {"windows-offline": "failure", "linux-offline": "success", "dependency-integration": "success"}},
            {"prerequisites": {"windows-offline": "success", "linux-offline": "success"}},
            {"current_main": "b" * 40},
            {"artifact_expired": True},
            {"verification_dependency_available": False},
            {"outage_or_timeout": True},
            {"provenance": {"verified": True}},
        )
        for overrides in cases:
            result = platform_promotion.evaluate_unsigned_candidate_eligibility(self._unsigned(**overrides))
            self.assertFalse(result["eligible"], overrides)
            self.assertFalse(result["github_write_authorized"])

        missing = dict(self._signed()["release_assets"])  # type: ignore[arg-type]
        del missing[self.bundle.name]
        unexpected = dict(self._signed()["release_assets"])  # type: ignore[arg-type]
        unexpected["notes.txt"] = "2" * 64
        expired_approval = dict(self.approval)
        expired_approval["issued_at"] = "2026-12-25T22:00:00Z"
        expired_approval["expires_at"] = "2026-12-26T22:00:00Z"
        expired_path = self.directory / "expired-approval.json"
        expired_path.write_bytes(platform_authorization.canonical_json_bytes(expired_approval))
        expired_sig = sign_approval(
            self.key,
            expired_path,
            platform_authorization.PRODUCTION_NAMESPACE,
            self.directory / "expired-approval.json.sig",
        )
        signed_cases = (
            {"release_assets": missing},
            {"release_assets": unexpected},
            {
                "release_assets": list(self._signed()["release_assets"].items())  # type: ignore[union-attr]
                + [(self.bundle.name, platform_authorization.sha256_file(self.bundle))]
            },
            {"release_assets": {**self._signed()["release_assets"], self.bundle.name: "0" * 64}},  # type: ignore[arg-type]
            {"immutability_enabled": False},
            {"immutability_enabled": None},
            {"duplicate_release_identity": True},
            {"draft_assets_mutated": True},
            {"publication_outcome_uncertain": True},
            {"approval_path": None, "signature_path": None, "trust_policy": None, "approval_signature_verified": True},
            {
                "approval_path": expired_path,
                "signature_path": expired_sig,
                "release_assets": {
                    **self._asset_digests(),
                    "approval.json": platform_authorization.sha256_file(expired_path),
                    "approval.json.sig": platform_authorization.sha256_file(expired_sig),
                },
                "expected_asset_digests": {
                    **self._asset_digests(),
                    "approval.json": platform_authorization.sha256_file(expired_path),
                    "approval.json.sig": platform_authorization.sha256_file(expired_sig),
                },
            },
        )
        for overrides in signed_cases:
            result = platform_promotion.evaluate_signed_publication_eligibility(self._signed(**overrides))
            self.assertFalse(result["eligible"], overrides)
            self.assertFalse(result["publication_authorized"])


if __name__ == "__main__":
    unittest.main()
