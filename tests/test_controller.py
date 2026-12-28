#!/usr/bin/env python3
"""Offline tests for the verification-only host controller."""

from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_candidate
import platform_consumer
import platform_controller
import platform_promotion
import platform_provenance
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
from test_consumer import SimulatedTransport, repo_urls


NOW = datetime(2026, 12, 26, 22, 30, tzinfo=timezone.utc)
RELIABLE = platform_controller.ClockHealth(status=platform_controller.CLOCK_RELIABLE, now=NOW)


def trusted_root_bytes() -> bytes:
    return b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n'


class ControllerFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-controller-test-")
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
        self.signer_key_id = platform_authorization.signer_key_id_from_public_key_line(
            pathlib.Path(str(self.key) + ".pub").read_text(encoding="utf-8")
        )
        self.policy = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=self.allowed,
            revoked_signers_path=None,
            ssh_keygen=platform_authorization.resolve_ssh_keygen(),
        )
        candidate = {
            "historical": False,
            "source_commit": self.commit,
            "bundle_path": self.bundle,
            "manifest_path": self.manifest,
            "attestation_path": self.attestation,
            "structural_validity": "accepted",
            "provenance": "verified",
        }
        self.provenance = synthetic_verified_provenance_for_tests(
            repository=platform_authorization.EXPECTED_REPOSITORY,
            repository_id=platform_authorization.EXPECTED_REPOSITORY_ID,
            workflow_path=platform_authorization.EXPECTED_WORKFLOW_REF,
            signer_workflow=platform_authorization.EXPECTED_SIGNER_WORKFLOW,
            source_commit=self.commit,
            source_tree=self.tree,
            source_ref="refs/heads/main",
            event_name="push",
            workflow_run_id="12",
            workflow_run_attempt="1",
            runner_environment="github-hosted",
            bundle_sha256=platform_authorization.sha256_file(self.bundle),
            manifest_sha256=platform_authorization.sha256_file(self.manifest),
            subjects=("bundle", "manifest"),
        )
        approval = platform_release.prepare_unsigned_approval(
            candidate=candidate,
            provenance=self.provenance,
            sequence=1,
            signer_key_id=self.signer_key_id,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
        )
        self.approval = approval
        self.approval_path = self.directory / "approval.json"
        self.approval_path.write_bytes(platform_authorization.canonical_json_bytes(approval))
        self.signature_path = platform_release.sign_reviewed_approval(
            approval_path=self.approval_path,
            reviewed_digest=platform_authorization.sha256_file(self.approval_path),
            key_path=self.key,
            signature_path=self.directory / "approval.json.sig",
            production=False,
        )
        self.staging_src = self.directory / "producer"
        platform_release.stage_release_assets(
            self.staging_src,
            bundle_path=self.bundle,
            manifest_path=self.manifest,
            attestation_path=self.attestation,
            approval_path=self.approval_path,
            signature_path=self.signature_path,
        )
        self.work = self.directory / "work"
        self.work.mkdir()
        self.state_file = self.directory / "authorization-state.json"
        platform_promotion.write_state_atomic(self.state_file, platform_promotion.bootstrap_state())
        self.trust_dir = self.directory / "trust"
        self.trust_dir.mkdir()
        self._seed_roots(NOW - timedelta(hours=1))
        self.gh = self.directory / "gh"
        self.gh.write_text("gh", encoding="utf-8")
        self.gh_config = self.directory / "gh-config"
        self.gh_config.mkdir()
        self.provenance_policy = platform_provenance.LiveProvenancePolicy(
            gh_executable=str(self.gh),
            source_commit=self.commit,
            source_tree=self.tree,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            trusted_root_path=self.trust_dir / "trusted_root.jsonl",
            trusted_root_retrieved_at=NOW - timedelta(hours=1),
            credential_free=True,
            isolated_gh_config_dir=self.gh_config,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _seed_roots(self, retrieved_at: datetime) -> None:
        root = self.trust_dir / "trusted_root.jsonl"
        root.write_bytes(trusted_root_bytes())
        platform_provenance.write_trusted_root_metadata(
            self.trust_dir,
            retrieved_at=retrieved_at,
            digest=platform_candidate.sha256_file(root),
            source="gh-attestation-trusted-root",
        )

    def _verifier(self, bundle, manifest, attestation, policy):
        return self.provenance

    def _transport(self, mutate: str | None = None) -> SimulatedTransport:
        transport = SimulatedTransport()
        assets = []
        for name in platform_promotion.expected_production_assets(self.commit):
            url = f"{platform_consumer.API_ROOT}/assets/{name}"
            payload = (self.staging_src / name).read_bytes()
            if mutate == name:
                payload = payload + b"x"
            transport.bytes[url] = payload
            assets.append({"name": name, "size": len((self.staging_src / name).read_bytes()), "url": url})
        repo_urls(
            transport,
            [
                {
                    "id": 11,
                    "tag_name": "prod-1",
                    "draft": False,
                    "prerelease": False,
                    "assets": assets,
                    "target_commitish": "main",
                    "immutable": True,
                }
            ],
            immutability="auth-required",
        )
        transport.json[
            f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-1"
        ] = {
            "status": 200,
            "etag": '"tag"',
            "payload": {"object": {"type": "commit", "sha": self.commit}},
            "link": None,
        }
        return transport

    def _empty_transport(self) -> SimulatedTransport:
        transport = SimulatedTransport()
        repo_urls(transport, [])
        return transport

    def _run(self, transport: SimulatedTransport, **kwargs):
        arguments = {
            "transport": transport,
            "clock_health": RELIABLE,
            "work_dir": self.work,
            "state_file": self.state_file,
            "trust_policy": self.policy,
            "provenance_policy": self.provenance_policy,
            "trust_dir": self.trust_dir,
            "refresh_roots": False,
            "provenance_verifier": self._verifier,
        }
        arguments.update(kwargs)
        before = self.state_file.read_bytes()
        result = platform_controller.run_verification_cycle(**arguments)
        self.assertEqual(self.state_file.read_bytes(), before)
        self.assertFalse(result["deployment_authorized"])
        self.assertFalse(result["apply_authorized"])
        self.assertFalse(result["state_advanced"])
        self.assertFalse(result["candidate_executed"])
        self.assertTrue(result["deployment_preserved"])
        return result


class DiscoveryCacheTest(ControllerFixture):
    def test_uncached_and_cached_request_accounting(self) -> None:
        uncached = 0
        for index in range(12):
            work = self.directory / f"uncached-{index}"
            transport = self._empty_transport()
            result = self._run(transport, work_dir=work)
            self.assertEqual(result["outcome"], platform_controller.OUTCOME_NONE)
            uncached += len(transport.calls)
        self.assertEqual(uncached, 24)

        first = self._empty_transport()
        initialized = self._run(first)
        self.assertEqual(initialized["outcome"], platform_controller.OUTCOME_NONE)
        self.assertEqual(len(first.calls), 2)
        cached = 0
        releases_url = platform_controller.expected_releases_url()
        for _ in range(12):
            transport = self._empty_transport()
            transport.json[releases_url] = {
                "status": 304,
                "etag": '"rel"',
                "payload": None,
                "link": None,
                "allow_304": True,
            }
            result = self._run(transport)
            self.assertEqual(result["outcome"], platform_controller.OUTCOME_NONE)
            cached += len(transport.calls)
            self.assertEqual(transport.calls, [releases_url])
        self.assertEqual(cached, 12)

    def test_changed_inventory_incomplete_pagination_and_cache_rejection(self) -> None:
        first = self._empty_transport()
        self._run(first)
        changed = self._empty_transport()
        changed.json[platform_controller.expected_releases_url()] = {
            "status": 200,
            "etag": '"rel2"',
            "payload": [
                {
                    "id": 4,
                    "tag_name": "prod-4",
                    "draft": False,
                    "prerelease": False,
                    "assets": [],
                    "immutable": False,
                }
            ],
            "link": None,
        }
        blocked = self._run(changed)
        self.assertEqual(blocked["outcome"], platform_controller.OUTCOME_REJECTED)

        paged = self._empty_transport()
        first_page = platform_controller.expected_releases_url()
        second_page = first_page.replace("page=1", "page=2")
        paged.json[first_page]["link"] = f'<{second_page}>; rel="next"'
        paged.rate_limit_remaining = 6
        incomplete = self._run(paged, work_dir=self.directory / "paged")
        self.assertEqual(incomplete["outcome"], platform_controller.OUTCOME_DEFERRED)

        cache_path = self.work / platform_controller.CACHE_FILENAME
        cache_path.write_text("{not-json", encoding="utf-8")
        recovered = self._empty_transport()
        result = self._run(recovered)
        self.assertEqual(result["outcome"], platform_controller.OUTCOME_NONE)
        self.assertEqual(len(recovered.calls), 2)

        payload = json.loads((self.work / platform_controller.CACHE_FILENAME).read_text(encoding="utf-8"))
        payload["url"] = "https://example.invalid/releases"
        cache_path.write_bytes(platform_authorization.canonical_json_bytes(payload))
        manipulated = self._empty_transport()
        redirected = self._run(manipulated)
        self.assertEqual(redirected["outcome"], platform_controller.OUTCOME_NONE)
        self.assertTrue(all(platform_consumer.API_ROOT in url for url in manipulated.calls))

        payload = json.loads(cache_path.read_text(encoding="utf-8"))
        payload["repository_id"] = 1
        cache_path.write_bytes(platform_authorization.canonical_json_bytes(payload))
        wrong_repo = self._empty_transport()
        identity = self._run(wrong_repo)
        self.assertEqual(identity["outcome"], platform_controller.OUTCOME_NONE)
        self.assertEqual(len(wrong_repo.calls), 2)

        cache_path.write_text('{"schema_version":1,"accepted":true}\n', encoding="utf-8")
        authority = self._empty_transport()
        denied = self._run(authority)
        self.assertFalse(denied["accepted"])
        self.assertFalse(denied["deployment_authorized"])


class RateLimitTest(ControllerFixture):
    def test_backoff_retry_after_and_restart(self) -> None:
        limited = self._empty_transport()
        limited.rate_limit_remaining = 0
        limited.retry_after = "90"
        deferred = self._run(limited)
        self.assertEqual(deferred["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(limited.calls, [])
        self.assertIsNotNone(deferred["next_eligible_at"])

        restarted = self._empty_transport()
        held = self._run(restarted)
        self.assertEqual(held["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(restarted.calls, [])

        invalid_delay = self._empty_transport()
        invalid_delay.rate_limit_remaining = 0
        invalid_delay.retry_after = "soon"
        ignored = self._run(invalid_delay, work_dir=self.directory / "invalid-delay")
        self.assertEqual(ignored["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(invalid_delay.calls, [])

        later = platform_controller.ClockHealth(
            status=platform_controller.CLOCK_RELIABLE,
            now=NOW + timedelta(seconds=90),
        )
        recovered_transport = self._empty_transport()
        recovered = self._run(recovered_transport, clock_health=later)
        self.assertEqual(recovered["outcome"], platform_controller.OUTCOME_NONE)
        self.assertGreaterEqual(len(recovered_transport.calls), 1)

        cache_path = self.work / platform_controller.CACHE_FILENAME
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
        cache["next_eligible_at"] = platform_controller.utc_timestamp(NOW + timedelta(days=3))
        cache_path.write_bytes(platform_authorization.canonical_json_bytes(cache))
        unbounded = self._empty_transport()
        resumed = self._run(
            unbounded,
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW + timedelta(seconds=120),
            ),
        )
        self.assertEqual(resumed["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(unbounded.calls, [])

        delay = platform_controller.bounded_delay_seconds(
            retry_after="999999",
            reset_at=None,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            failures=1,
        )
        self.assertEqual(delay, 999999)
        honored = platform_controller.bounded_delay_seconds(
            retry_after="7200",
            reset_at=None,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            failures=1,
        )
        self.assertEqual(honored, 7200)
        invalid = platform_controller.bounded_delay_seconds(
            retry_after="soon",
            reset_at="later",
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            failures=2,
        )
        self.assertEqual(invalid, 120)

    def test_http_rate_limit_persists_backoff_across_restart(self) -> None:
        class RateLimitTransport(SimulatedTransport):
            def get_json(self, url: str, *, etag: str | None = None) -> dict[str, object]:
                self.calls.append(url)
                self.rate_limit_remaining = 0
                self.retry_after = "90"
                raise platform_consumer.ConsumerError("GitHub rate limit or access restriction")

        limited = RateLimitTransport()
        repo_urls(limited, [])
        deferred = self._run(limited)
        self.assertEqual(deferred["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(deferred["reason"], "GitHub rate limit or access restriction")
        self.assertIsNotNone(deferred["next_eligible_at"])
        self.assertEqual(len(limited.calls), 1)
        cache = json.loads((self.work / platform_controller.CACHE_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(cache["next_eligible_at"], deferred["next_eligible_at"])
        self.assertEqual(cache["rate_limit_remaining"], 0)
        self.assertGreaterEqual(cache["consecutive_failures"], 1)

        restarted = RateLimitTransport()
        repo_urls(restarted, [])
        held = self._run(restarted)
        self.assertEqual(held["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(restarted.calls, [])
        self.assertEqual(held["next_eligible_at"], deferred["next_eligible_at"])


class ClockAndTrustTest(ControllerFixture):
    def test_clock_health_and_trust_root_freshness(self) -> None:
        for status in (platform_controller.CLOCK_UNRELIABLE, platform_controller.CLOCK_UNKNOWN):
            transport = self._empty_transport()
            result = self._run(
                transport,
                clock_health=platform_controller.ClockHealth(status=status, now=NOW),
            )
            self.assertEqual(result["outcome"], platform_controller.OUTCOME_DEFERRED)
            self.assertEqual(transport.calls, [])

        first = self._empty_transport()
        self._run(first)
        cache_path = self.work / platform_controller.CACHE_FILENAME
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
        cache["last_clock_at"] = platform_controller.utc_timestamp(NOW + timedelta(days=30))
        cache_path.write_bytes(platform_authorization.canonical_json_bytes(cache))
        untrusted = self._empty_transport()
        ignored_cache_clock = self._run(untrusted)
        self.assertEqual(ignored_cache_clock["outcome"], platform_controller.OUTCOME_NONE)
        self.assertGreaterEqual(len(untrusted.calls), 1)

        backward = self._empty_transport()
        moved = self._run(
            backward,
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW - timedelta(minutes=10),
                previous_now=NOW,
            ),
        )
        self.assertEqual(moved["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(backward.calls, [])

        self._seed_roots(NOW - timedelta(hours=1))
        fresh = self._run(self._empty_transport(), work_dir=self.directory / "fresh")
        self.assertEqual(fresh["outcome"], platform_controller.OUTCOME_NONE)

        self._seed_roots(NOW - timedelta(hours=24))
        due = self._run(self._empty_transport(), work_dir=self.directory / "due")
        self.assertEqual(due["outcome"], platform_controller.OUTCOME_NONE)
        meta = json.loads((self.trust_dir / platform_provenance.TRUST_ROOT_META_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(meta["retrieved_at"], platform_controller.utc_timestamp(NOW - timedelta(hours=24)))

        def refresh_fail(argv, **_kwargs):
            return __import__("subprocess").CompletedProcess(argv, 1, b"", b"unavailable")

        failed_policy = platform_provenance.LiveProvenancePolicy(
            gh_executable=str(self.gh),
            source_commit=self.commit,
            source_tree=self.tree,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            credential_free=True,
            isolated_gh_config_dir=self.gh_config,
            runner=refresh_fail,
        )
        retained = self._run(
            self._empty_transport(),
            work_dir=self.directory / "failed-refresh",
            provenance_policy=failed_policy,
            refresh_roots=True,
        )
        self.assertEqual(retained["outcome"], platform_controller.OUTCOME_NONE)
        meta_after = json.loads((self.trust_dir / platform_provenance.TRUST_ROOT_META_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(meta_after["retrieved_at"], meta["retrieved_at"])

        refreshed_root = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","refresh":true}\n'

        def refresh_ok(argv, **_kwargs):
            return __import__("subprocess").CompletedProcess(argv, 0, refreshed_root, b"")

        success_policy = platform_provenance.LiveProvenancePolicy(
            gh_executable=str(self.gh),
            source_commit=self.commit,
            source_tree=self.tree,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            credential_free=True,
            isolated_gh_config_dir=self.gh_config,
            runner=refresh_ok,
        )
        refreshed = self._run(
            self._empty_transport(),
            work_dir=self.directory / "successful-refresh",
            provenance_policy=success_policy,
            refresh_roots=True,
        )
        self.assertEqual(refreshed["outcome"], platform_controller.OUTCOME_NONE)
        meta_refreshed = json.loads((self.trust_dir / platform_provenance.TRUST_ROOT_META_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(meta_refreshed["retrieved_at"], platform_controller.utc_timestamp(NOW))
        self.assertEqual((self.trust_dir / "trusted_root.jsonl").read_bytes(), refreshed_root)

        self._seed_roots(NOW - timedelta(days=7))
        expired = self._run(self._empty_transport(), work_dir=self.directory / "expired-roots")
        self.assertEqual(expired["outcome"], platform_controller.OUTCOME_DEFERRED)

        missing = self._run(
            self._empty_transport(),
            work_dir=self.directory / "missing-roots",
            trust_dir=self.directory / "no-trust",
        )
        self.assertEqual(missing["outcome"], platform_controller.OUTCOME_DEFERRED)

        self._seed_roots(NOW + timedelta(hours=2))
        future = self._run(self._empty_transport(), work_dir=self.directory / "future-roots")
        self.assertEqual(future["outcome"], platform_controller.OUTCOME_DEFERRED)

        previous = self.trust_dir / platform_provenance.TRUST_ROOT_PREV_FILENAME
        previous_meta = self.trust_dir / platform_provenance.TRUST_ROOT_PREV_META_FILENAME
        if previous.exists():
            previous.unlink()
        if previous_meta.exists():
            previous_meta.unlink()
        (self.trust_dir / "trusted_root.jsonl").write_bytes(b"not-a-root\n")
        corrupt = self._run(self._empty_transport(), work_dir=self.directory / "corrupt-roots")
        self.assertEqual(corrupt["outcome"], platform_controller.OUTCOME_DEFERRED)


class AuthorizationReplayTest(ControllerFixture):
    def test_replay_policy_and_no_state_advancement(self) -> None:
        verified = self._run(self._transport())
        self.assertEqual(verified["outcome"], platform_controller.OUTCOME_VERIFIED)
        self.assertEqual(verified["sequence"], 1)
        state = platform_promotion.load_state_file(self.state_file, bootstrap=False)
        self.assertEqual(state.highest_accepted_sequence, 0)
        self.assertIsNone(state.pending)
        self.assertIsNone(state.currently_deployed)
        self.assertIsNone(state.last_known_good)

        missing = self.directory / "missing-state.json"
        absent = self._run(self._transport(), work_dir=self.directory / "missing-state", state_file=missing)
        self.assertEqual(absent["outcome"], platform_controller.OUTCOME_INVALID_STATE)

        corrupt = self.directory / "corrupt-state.json"
        corrupt.write_text("{bad", encoding="utf-8")
        broken = self._run(self._transport(), work_dir=self.directory / "corrupt-state", state_file=corrupt)
        self.assertEqual(broken["outcome"], platform_controller.OUTCOME_INVALID_STATE)

        deployed = platform_promotion.record_successful_deployment(
            platform_promotion.evaluate_authorization_policy(
                self.approval,
                platform_promotion.bootstrap_state(),
                platform_authorization.TrustedClock(now=NOW, reliable=True),
                bootstrap=True,
            )["state"],
            self.approval,
        )
        platform_promotion.write_state_atomic(self.state_file, deployed)
        retry = self._run(self._transport(), work_dir=self.directory / "retry")
        self.assertEqual(retry["outcome"], platform_controller.OUTCOME_VERIFIED)
        self.assertTrue(retry["accepted"])
        after = platform_promotion.load_state_file(self.state_file, bootstrap=False)
        self.assertEqual(after.highest_accepted_sequence, deployed.highest_accepted_sequence)
        self.assertEqual(after.currently_deployed, deployed.currently_deployed)
        self.assertEqual(after.last_known_good, deployed.last_known_good)

        gap = dict(self.approval)
        gap["sequence"] = 4
        gap["release_tag"] = "prod-4"
        gap["approval_id"] = "e" * 32
        gapped = platform_promotion.evaluate_authorization_policy(
            gap,
            deployed,
            platform_authorization.TrustedClock(now=NOW, reliable=True),
        )
        self.assertTrue(gapped["accepted"])
        conflict = platform_promotion.evaluate_authorization_policy(
            {**self.approval, "approval_id": "a" * 32},
            deployed,
            platform_authorization.TrustedClock(now=NOW, reliable=True),
        )
        self.assertFalse(conflict["accepted"])
        rollback = platform_promotion.evaluate_authorization_policy(
            {
                **self.approval,
                "sequence": 5,
                "release_tag": "prod-5",
                "approval_id": "b" * 32,
                "action": "rollback",
                "previous_bundle_sha256": self.approval["bundle_sha256"],
                "bundle_sha256": "c" * 64,
            },
            deployed,
            platform_authorization.TrustedClock(now=NOW, reliable=True),
        )
        self.assertTrue(rollback["accepted"])
        bad_rollback = platform_promotion.evaluate_authorization_policy(
            {
                **self.approval,
                "sequence": 6,
                "release_tag": "prod-6",
                "approval_id": "d" * 32,
                "action": "rollback",
                "previous_bundle_sha256": "e" * 64,
            },
            deployed,
            platform_authorization.TrustedClock(now=NOW, reliable=True),
        )
        self.assertFalse(bad_rollback["accepted"])


class StagingRestartTest(ControllerFixture):
    def test_staging_restart_and_tamper_rejection(self) -> None:
        first = self._run(self._transport())
        self.assertEqual(first["outcome"], platform_controller.OUTCOME_VERIFIED)
        staged = self.work / "staging" / "verified"
        for name in platform_promotion.expected_production_assets(self.commit):
            self.assertTrue((staged / name).is_file())

        transport = self._transport()
        transport.json[platform_controller.expected_releases_url()]["allow_304"] = True
        restarted = self._run(transport)
        self.assertEqual(restarted["outcome"], platform_controller.OUTCOME_REVALIDATED)

        cases = {
            "approval.json": staged / "approval.json",
            "approval.json.sig": staged / "approval.json.sig",
            self.bundle.name: staged / self.bundle.name,
            self.manifest.name: staged / self.manifest.name,
            "attestation.sigstore.json": staged / "attestation.sigstore.json",
        }
        for label, path in cases.items():
            original = path.read_bytes()
            path.write_bytes(b"tampered-staging-bytes\n")
            tampered = self._run(self._transport(), work_dir=self.work)
            self.assertEqual(tampered["outcome"], platform_controller.OUTCOME_REJECTED, label)
            path.write_bytes(original)

        missing = staged / self.bundle.name
        payload = missing.read_bytes()
        missing.unlink()
        absent = self._run(self._transport())
        self.assertEqual(absent["outcome"], platform_controller.OUTCOME_REJECTED)
        missing.write_bytes(payload)

        extra = staged / "unexpected.txt"
        extra.write_text("nope\n", encoding="utf-8")
        unexpected = self._run(self._transport())
        self.assertEqual(unexpected["outcome"], platform_controller.OUTCOME_REJECTED)
        extra.unlink()

        extra_dir = staged / "unexpected-dir"
        extra_dir.mkdir()
        unsafe = self._run(self._transport())
        self.assertEqual(unsafe["outcome"], platform_controller.OUTCOME_REJECTED)
        extra_dir.rmdir()

        marker = staged / platform_controller.SUCCESS_MARKER_NAME
        marker.write_text("verified\n", encoding="utf-8")
        flagged = self._run(self._transport())
        self.assertEqual(flagged["outcome"], platform_controller.OUTCOME_REJECTED)
        marker.unlink()

        other_allowed = self.directory / "other_signers"
        other_key = generate_test_key(self.directory, "other_test_only_ed25519")
        write_allowed_signers(other_allowed, TEST_SIGNER, pathlib.Path(str(other_key) + ".pub"))
        replaced = platform_authorization.TrustPolicy(
            signer_identity=TEST_SIGNER,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=other_allowed,
            revoked_signers_path=None,
            ssh_keygen=platform_authorization.resolve_ssh_keygen(),
        )
        policy_swap = self._run(self._transport(), trust_policy=replaced)
        self.assertEqual(policy_swap["outcome"], platform_controller.OUTCOME_REJECTED)

        expired_clock = platform_controller.ClockHealth(
            status=platform_controller.CLOCK_RELIABLE,
            now=NOW + timedelta(days=8),
        )
        self._seed_roots(NOW + timedelta(days=8) - timedelta(hours=1))
        expired = self._run(self._transport(), clock_health=expired_clock)
        self.assertEqual(expired["outcome"], platform_controller.OUTCOME_REJECTED)

        self._seed_roots(NOW - timedelta(hours=1))
        cache_path = self.work / platform_controller.CACHE_FILENAME
        if cache_path.exists():
            cache_path.unlink()
        restored = self._run(self._transport())
        self.assertIn(
            restored["outcome"],
            {platform_controller.OUTCOME_VERIFIED, platform_controller.OUTCOME_REVALIDATED},
        )


class FailureIsolationTest(ControllerFixture):
    def test_persistence_privilege_and_offline_boundaries(self) -> None:
        source = (ROOT / "ops" / "platform_controller.py").read_text(encoding="utf-8")
        self.assertNotIn("platform_deploy", source)
        self.assertNotIn("acquire_lock", source)
        self.assertNotIn("bootstrap=True", source)
        self.assertIn("deployment_authorized", source)
        self.assertNotIn("synthetic_verified_provenance_for_tests", source)

        cache_path = self.work / platform_controller.CACHE_FILENAME
        cache_path.write_bytes(b'{"schema_version":1')
        interrupted = self._run(self._empty_transport())
        self.assertEqual(interrupted["outcome"], platform_controller.OUTCOME_NONE)

        if os.name != "nt":
            locked = self.directory / "locked-work"
            locked.mkdir()
            locked.chmod(0o500)
            try:
                failed = platform_controller.run_verification_cycle(
                    transport=self._empty_transport(),
                    clock_health=RELIABLE,
                    work_dir=locked,
                    state_file=self.state_file,
                    trust_policy=self.policy,
                    provenance_policy=self.provenance_policy,
                    trust_dir=self.trust_dir,
                    provenance_verifier=self._verifier,
                )
                self.assertEqual(failed["outcome"], platform_controller.OUTCOME_FAILURE)
            finally:
                locked.chmod(0o700)
        else:
            readonly = self.directory / "readonly-cache.json"
            platform_controller.persist_discovery_cache(self.work / "tmp-cache.json", platform_controller.empty_cache())
            self.assertTrue((self.work / "tmp-cache.json").is_file())

        blocked = self.directory / "not-a-directory"
        blocked.write_text("blocked\n", encoding="utf-8")
        failed = platform_controller.run_verification_cycle(
            transport=self._empty_transport(),
            clock_health=RELIABLE,
            work_dir=blocked,
            state_file=self.state_file,
            trust_policy=self.policy,
            provenance_policy=self.provenance_policy,
            trust_dir=self.trust_dir,
            provenance_verifier=self._verifier,
        )
        self.assertEqual(failed["outcome"], platform_controller.OUTCOME_FAILURE)
        self.assertFalse(failed["deployment_authorized"])
        self.assertFalse(failed["state_advanced"])

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = platform_controller.main(
                [
                    "--work-dir",
                    str(self.directory / "cli-work"),
                    "--state-file",
                    str(self.state_file),
                    "--trust-dir",
                    str(self.trust_dir),
                    "--allowed-signers",
                    str(self.allowed),
                    "--signer-identity",
                    TEST_SIGNER,
                    "--clock-status",
                    "unknown",
                    "--gh",
                    str(self.directory / "missing-gh"),
                ]
            )
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, platform_controller.EXIT_FAILED)
        self.assertEqual(payload["outcome"], platform_controller.OUTCOME_FAILURE)
        self.assertFalse(payload["deployment_authorized"])

        signing = (ROOT / "ops" / "platform_release.py").read_text(encoding="utf-8")
        self.assertIn("Production signing is disabled", signing)
        self.assertIn("github_write_authorized", signing)


if __name__ == "__main__":
    unittest.main()
