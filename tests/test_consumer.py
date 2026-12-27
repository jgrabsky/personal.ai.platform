#!/usr/bin/env python3
"""Offline tests for anonymous release discovery and consumer verification."""

from __future__ import annotations

import json
import os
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
import platform_consumer
import platform_lock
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


NOW = datetime(2026, 12, 26, 22, 30, tzinfo=timezone.utc)
CLOCK = platform_authorization.TrustedClock(now=NOW, reliable=True)


class SimulatedTransport:
    def __init__(self) -> None:
        self.json: dict[str, dict[str, object]] = {}
        self.bytes: dict[str, bytes] = {}
        self.calls: list[str] = []
        self.headers_seen: list[dict[str, str]] = []
        self.rate_limit_remaining: int | None = None
        self.retry_after: str | None = None
        self.rate_limit_reset: str | None = None

    def get_json(self, url: str, *, etag: str | None = None) -> dict[str, object]:
        self.calls.append(url)
        if url not in self.json:
            raise platform_consumer.ConsumerError("GitHub resource is missing")
        payload = self.json[url]
        if payload.get("status") == 304 or (etag and payload.get("etag") == etag and payload.get("allow_304")):
            return {"status": 304, "etag": etag, "payload": None, "link": None}
        return payload

    def get_bytes(self, url: str, *, max_bytes: int) -> bytes:
        self.calls.append(url)
        if url not in self.bytes:
            raise platform_consumer.ConsumerError("GitHub resource is missing")
        payload = self.bytes[url]
        if len(payload) > max_bytes:
            raise platform_consumer.ConsumerError("GitHub response is excessive")
        return payload


def repo_urls(transport: SimulatedTransport, releases: list[dict[str, object]], *, immutability: object = True) -> None:
    transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}"] = {
        "status": 200,
        "etag": '"repo"',
        "payload": {
            "id": platform_authorization.EXPECTED_REPOSITORY_ID,
            "full_name": platform_authorization.EXPECTED_REPOSITORY,
        },
        "link": None,
    }
    if immutability == "auth-required":
        transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/immutable-releases"] = {
            "status": 401,
            "etag": None,
            "payload": None,
            "link": None,
        }
    else:
        transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/immutable-releases"] = {
            "status": 200,
            "etag": '"imm"',
            "payload": {"enabled": immutability} if immutability is not None else {},
            "link": None,
        }
    transport.json[
        f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=1"
    ] = {"status": 200, "etag": '"rel"', "payload": releases, "link": None}


class DiscoveryTransportTest(unittest.TestCase):
    def test_empty_draft_prerelease_pagination_and_conditional_cache(self) -> None:
        transport = SimulatedTransport()
        repo_urls(transport, [])
        empty = platform_consumer.discover_public_releases(transport)
        self.assertEqual(empty["releases"], [])
        self.assertTrue(empty["complete"])

        transport = SimulatedTransport()
        repo_urls(
            transport,
            [
                {"id": 1, "tag_name": "prod-1", "draft": True, "prerelease": False, "assets": []},
                {"id": 2, "tag_name": "prod-2", "draft": False, "prerelease": True, "assets": []},
                {"id": 3, "tag_name": "v1.0.0", "draft": False, "prerelease": False, "assets": []},
            ],
        )
        inventory = platform_consumer.discover_public_releases(transport)
        self.assertEqual(platform_consumer.eligible_release_hints(inventory["releases"]), [])

        transport = SimulatedTransport()
        first = f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=1"
        second = f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=2"
        transport.json[first] = {
            "status": 200,
            "etag": '"p1"',
            "payload": [{"id": 1, "tag_name": "prod-1", "draft": False, "prerelease": False, "assets": []}],
            "link": f'<{second}>; rel="next"',
        }
        transport.json[second] = {
            "status": 200,
            "etag": '"p2"',
            "payload": [{"id": 2, "tag_name": "prod-2", "draft": False, "prerelease": False, "assets": []}],
            "link": None,
        }
        paged = platform_consumer.discover_public_releases(transport)
        self.assertEqual(len(paged["releases"]), 2)
        self.assertTrue(paged["complete"])

        transport.json[first]["link"] = f'<{second}>; rel="next"'
        for page in range(2, 8):
            current = f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page={page}"
            nxt = f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page={page+1}"
            transport.json[current] = {"status": 200, "etag": f'"p{page}"', "payload": [], "link": f'<{nxt}>; rel="next"'}
        incomplete = platform_consumer.discover_public_releases(transport)
        self.assertFalse(incomplete["complete"])

        cached = {
            "url": first,
            "etag": '"p1"',
            "releases": [{"id": 9}],
            "complete": True,
            "pages": 1,
        }
        transport.json[first] = {"status": 304, "etag": '"p1"', "payload": None, "link": None, "allow_304": True}
        unmodified = platform_consumer.discover_public_releases(transport, cache=cached)
        self.assertTrue(unmodified["not_modified"])
        self.assertEqual(unmodified["releases"][0]["id"], 9)

    def test_duplicate_unsafe_and_credential_free_request_construction(self) -> None:
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.eligible_release_hints(
                [
                    {"id": 1, "tag_name": "prod-1", "draft": False, "prerelease": False, "assets": []},
                    {"id": 2, "tag_name": "prod-1", "draft": False, "prerelease": False, "assets": []},
                ]
            )
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer._asset_map({"assets": [{"name": "../approval.json"}]})
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer._validate_https_url("http://api.github.com/repos/x", platform_consumer.ALLOWED_API_HOSTS)
        env = platform_consumer.anonymous_environment()
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        context = platform_consumer.ssl_context()
        self.assertEqual(context.verify_mode, __import__("ssl").CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        retry = platform_consumer.recommended_retry(platform_consumer.ConsumerError("GitHub rate limit or access restriction"), retry_after="120")
        self.assertEqual(retry["delay_s"], 120)
        self.assertTrue(retry["deployment_preserved"])


class ProducerConsumerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-consumer-test-")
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
            clock=CLOCK,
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
        platform_authorization.verify_signed_approval(self.approval_path, self.signature_path, self.policy)
        self.staging = self.directory / "producer"
        self.staged = platform_release.stage_release_assets(
            self.staging,
            bundle_path=self.bundle,
            manifest_path=self.manifest,
            attestation_path=self.attestation,
            approval_path=self.approval_path,
            signature_path=self.signature_path,
        )
        self.plan = platform_release.build_publication_plan(
            discovery={
                "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
                "current_main": self.commit,
                "source_commit": self.commit,
            },
            candidate=candidate,
            approval=approval,
            staged_digests=self.staged,
            immutability_enabled=True,
            existing_release=False,
            existing_tag=False,
        )
        self.root = self.directory / "trusted_root.jsonl"
        self.root.write_bytes(b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n')
        self.gh_config = self.directory / "gh-config"
        self.gh_config.mkdir()
        self.provenance_policy = platform_provenance.LiveProvenancePolicy(
            gh_executable=str(self.directory / "gh"),
            source_commit=self.commit,
            source_tree=self.tree,
            clock=CLOCK,
            trusted_root_path=self.root,
            trusted_root_retrieved_at=NOW,
            credential_free=True,
            isolated_gh_config_dir=self.gh_config,
        )
        (self.directory / "gh").write_text("gh", encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()
        self.assertFalse(self.directory.exists())

    def _transport(self, mutate: str | None = None) -> SimulatedTransport:
        transport = SimulatedTransport()
        assets = []
        for name in platform_promotion.expected_production_assets(self.commit):
            url = f"{platform_consumer.API_ROOT}/assets/{name}"
            payload = (self.staging / name).read_bytes()
            if mutate == name:
                payload = payload + b"x"
            transport.bytes[url] = payload
            assets.append({"name": name, "size": len((self.staging / name).read_bytes()), "url": url})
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
        transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-1"] = {
            "status": 200,
            "etag": '"tag"',
            "payload": {"object": {"type": "commit", "sha": self.commit}},
            "link": None,
        }
        return transport

    def _verifier(self, bundle, manifest, attestation, policy):
        return self.provenance

    def test_producer_to_consumer_handoff_and_mutation_rejection(self) -> None:
        self.assertFalse(self.plan["publication_authorized"])
        transport = self._transport()
        result = platform_consumer.run_discovery_cycle(
            transport=transport,
            trust_policy=self.policy,
            provenance_policy=self.provenance_policy,
            staging_dir=self.directory / "consumer",
            clock=CLOCK,
            state=platform_promotion.bootstrap_state(),
            bootstrap=True,
            provenance_verifier=self._verifier,
        )
        self.assertTrue(result["accepted"])
        self.assertFalse(result["state_advanced"])
        self.assertFalse(result["deployment_authorized"])
        self.assertFalse(any("immutable-releases" in url for url in transport.calls))
        self.assertTrue(any("/git/ref/tags/prod-1" in url for url in transport.calls))
        self.assertEqual(transport.calls.count(f"{platform_consumer.API_ROOT}/assets/approval.json"), 1)
        self.assertEqual(transport.calls.count(f"{platform_consumer.API_ROOT}/assets/approval.json.sig"), 1)
        handoff = platform_consumer.require_handoff(result["handoff"])
        self.assertEqual(handoff.source_commit, self.commit)
        self.assertEqual(handoff.source_tree, self.tree)
        self.assertEqual(handoff.sequence, 1)
        self.assertEqual(handoff.release_tag, "prod-1")
        self.assertEqual(handoff.approval_id, self.approval["approval_id"])
        self.assertEqual(handoff.bundle_sha256, self.staged[self.bundle.name])
        self.assertEqual(handoff.manifest_sha256, self.staged[self.manifest.name])
        self.assertEqual(handoff.attestation_sha256, self.staged["attestation.sigstore.json"])
        verified_dir = self.directory / "consumer" / "verified"
        for name, digest in self.staged.items():
            self.assertEqual(platform_authorization.sha256_file(verified_dir / name), digest)
        (verified_dir / self.bundle.name).write_bytes((verified_dir / self.bundle.name).read_bytes() + b"x")
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.require_handoff(handoff)
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.require_handoff(object())

        for asset in (
            "approval.json",
            "approval.json.sig",
            self.bundle.name,
            self.manifest.name,
            "attestation.sigstore.json",
        ):
            mutated = platform_consumer.run_discovery_cycle(
                transport=self._transport(mutate=asset),
                trust_policy=self.policy,
                provenance_policy=self.provenance_policy,
                staging_dir=self.directory / f"mut-{asset}",
                clock=CLOCK,
                state=platform_promotion.bootstrap_state(),
                bootstrap=True,
                provenance_verifier=self._verifier,
            )
            self.assertFalse(mutated["accepted"])

    def test_selection_state_trust_and_failure_cases(self) -> None:
        missing = platform_promotion.evaluate_authorization_policy(self.approval, None, CLOCK, bootstrap=False)
        self.assertFalse(missing["accepted"])
        bootstrap = platform_promotion.evaluate_authorization_policy(
            self.approval, None, CLOCK, bootstrap=True
        )
        self.assertTrue(bootstrap["accepted"])
        gap = dict(self.approval)
        gap["sequence"] = 4
        gap["release_tag"] = "prod-4"
        gap["approval_id"] = "e" * 32
        pending = bootstrap["state"]
        deployed = platform_promotion.record_successful_deployment(pending, self.approval)
        gapped = platform_promotion.evaluate_authorization_policy(gap, deployed, CLOCK)
        self.assertTrue(gapped["accepted"])
        expired = dict(self.approval)
        expired["approval_id"] = "f" * 32
        expired["sequence"] = 5
        expired["release_tag"] = "prod-5"
        expired["issued_at"] = "2026-12-25T22:00:00Z"
        expired["expires_at"] = "2026-12-26T22:00:00Z"
        expired_result = platform_promotion.evaluate_authorization_policy(expired, deployed, CLOCK)
        self.assertFalse(expired_result["accepted"])
        replay = platform_promotion.evaluate_authorization_policy(self.approval, deployed, CLOCK)
        self.assertEqual(replay["outcome"], platform_promotion.OUTCOME_ALREADY_COMPLETED)
        lower = dict(self.approval)
        lower["sequence"] = 1
        downgrade = platform_promotion.evaluate_authorization_policy(
            {**self.approval, "sequence": 1, "approval_id": "a" * 32, "release_tag": "prod-1"},
            deployed,
            CLOCK,
        )
        self.assertIn(downgrade["outcome"], {platform_promotion.OUTCOME_DOWNGRADE, platform_promotion.OUTCOME_CONFLICT})
        rollback = {
            **self.approval,
            "sequence": 3,
            "release_tag": "prod-3",
            "approval_id": "b" * 32,
            "action": "rollback",
            "previous_bundle_sha256": self.approval["bundle_sha256"],
            "bundle_sha256": "c" * 64,
        }
        rolled = platform_promotion.evaluate_authorization_policy(rollback, deployed, CLOCK)
        self.assertTrue(rolled["accepted"])
        bad_rollback = dict(rollback)
        bad_rollback["previous_bundle_sha256"] = "d" * 64
        rejected = platform_promotion.evaluate_authorization_policy(bad_rollback, deployed, CLOCK)
        self.assertFalse(rejected["accepted"])

        empty = SimulatedTransport()
        repo_urls(empty, [])
        none = platform_consumer.run_discovery_cycle(
            transport=empty,
            trust_policy=self.policy,
            provenance_policy=self.provenance_policy,
            staging_dir=self.directory / "empty",
            clock=CLOCK,
            state=None,
            bootstrap=False,
        )
        self.assertEqual(none["outcome"], "no-published-release")
        self.assertTrue(none["deployment_preserved"])

        blocked = SimulatedTransport()
        repo_urls(
            blocked,
            [{"id": 1, "tag_name": "prod-1", "draft": False, "prerelease": False, "assets": [], "immutable": False}],
            immutability="auth-required",
        )
        blocked_result = platform_consumer.run_discovery_cycle(
            transport=blocked,
            trust_policy=self.policy,
            provenance_policy=self.provenance_policy,
            staging_dir=self.directory / "blocked",
            clock=CLOCK,
            state=None,
        )
        self.assertEqual(blocked_result["outcome"], "immutability-blocked")
        self.assertFalse(any("immutable-releases" in url for url in blocked.calls))

        mismatched = self._transport()
        mismatched.json[
            f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-1"
        ]["payload"] = {"object": {"type": "commit", "sha": "b" * 40}}
        mismatched.json[
            f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=1"
        ]["payload"][0]["target_commitish"] = self.commit
        mismatch_result = platform_consumer.run_discovery_cycle(
            transport=mismatched,
            trust_policy=self.policy,
            provenance_policy=self.provenance_policy,
            staging_dir=self.directory / "mismatch",
            clock=CLOCK,
            state=platform_promotion.bootstrap_state(),
            bootstrap=True,
            provenance_verifier=self._verifier,
        )
        self.assertFalse(mismatch_result["accepted"])
        self.assertEqual(mismatch_result["outcome"], "verification-failed")

        lock_dir = self.directory / "locked"
        lock_dir.mkdir()
        (lock_dir / "discovery.lock").write_text("locked\n", encoding="utf-8")
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.run_discovery_cycle(
                transport=empty,
                trust_policy=self.policy,
                provenance_policy=self.provenance_policy,
                staging_dir=lock_dir,
                clock=CLOCK,
                state=None,
            )
        live_dir = self.directory / "live-lock"
        live_dir.mkdir()
        (live_dir / "discovery.lock").write_text(json.dumps({"pid": os.getpid()}) + "\n", encoding="utf-8")
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.run_discovery_cycle(
                transport=empty,
                trust_policy=self.policy,
                provenance_policy=self.provenance_policy,
                staging_dir=live_dir,
                clock=CLOCK,
                state=None,
            )
        stale_dir = self.directory / "stale-lock"
        stale_dir.mkdir()
        dead_pid = 999_999
        if platform_lock.pid_alive(dead_pid):
            self.skipTest("unexpected live pid")
        (stale_dir / "discovery.lock").write_text(json.dumps({"pid": dead_pid}) + "\n", encoding="utf-8")
        recovered = platform_consumer.run_discovery_cycle(
            transport=empty,
            trust_policy=self.policy,
            provenance_policy=self.provenance_policy,
            staging_dir=stale_dir,
            clock=CLOCK,
            state=None,
        )
        self.assertEqual(recovered["outcome"], "no-published-release")
        self.assertFalse((stale_dir / "discovery.lock").exists())
        source = (ROOT / "ops" / "platform_consumer.py").read_text(encoding="utf-8")
        self.assertNotIn("synthetic_verified_provenance_for_tests", source)
        self.assertNotIn("52015574799", source)
        self.assertIn("deployment_authorized", source)
        self.assertNotIn("immutable-releases", source)


class ReleaseAssuranceTest(unittest.TestCase):
    def test_release_level_immutability_cases(self) -> None:
        cases = (
            ({"immutable": True}, True),
            ({"immutable": False}, False),
            ({}, False),
            ({"immutable": "true"}, False),
        )
        for payload, expected in cases:
            with self.subTest(payload=payload):
                if expected:
                    self.assertTrue(platform_consumer.release_immutability(payload))
                else:
                    with self.assertRaises(platform_consumer.ConsumerError):
                        platform_consumer.release_immutability(payload)

        transport = SimulatedTransport()
        repo_urls(
            transport,
            [
                {"id": 1, "tag_name": "prod-1", "draft": False, "prerelease": False, "assets": [], "immutable": True},
                {"id": 2, "tag_name": "prod-2", "draft": False, "prerelease": False, "assets": [], "immutable": False},
            ],
            immutability=False,
        )
        with tempfile.TemporaryDirectory(prefix="platform-immut-") as raw:
            result = platform_consumer.run_discovery_cycle(
                transport=transport,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
            )
        self.assertEqual(result["outcome"], "immutability-blocked")
        self.assertFalse(any("immutable-releases" in url for url in transport.calls))

        missing = SimulatedTransport()
        repo_urls(
            missing,
            [{"id": 3, "tag_name": "prod-3", "draft": False, "prerelease": False, "assets": []}],
            immutability="auth-required",
        )
        with tempfile.TemporaryDirectory(prefix="platform-immut-") as raw:
            missing_result = platform_consumer.run_discovery_cycle(
                transport=missing,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
            )
        self.assertEqual(missing_result["outcome"], "immutability-blocked")

    def test_tag_resolution_lightweight_annotated_and_mismatch(self) -> None:
        commit = "a" * 40
        other = "b" * 40
        transport = SimulatedTransport()
        transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-1"] = {
            "status": 200,
            "payload": {"object": {"type": "commit", "sha": commit}},
        }
        self.assertEqual(
            platform_consumer.resolve_tag_commit(transport, {"tag_name": "prod-1", "target_commitish": "main"}),
            commit,
        )
        transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-2"] = {
            "status": 200,
            "payload": {"object": {"type": "tag", "sha": "c" * 40}},
        }
        transport.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/tags/{'c' * 40}"] = {
            "status": 200,
            "payload": {"object": {"type": "commit", "sha": commit}},
        }
        self.assertEqual(
            platform_consumer.resolve_tag_commit(transport, {"tag_name": "prod-2", "target_commitish": commit}),
            commit,
        )
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.resolve_tag_commit(transport, {"tag_name": "prod-1", "target_commitish": other})
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.resolve_tag_commit(SimulatedTransport(), {"tag_name": "prod-9", "target_commitish": commit})
        nested = SimulatedTransport()
        nested.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-3"] = {
            "status": 200,
            "payload": {"object": {"type": "tag", "sha": "d" * 40}},
        }
        nested.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/tags/{'d' * 40}"] = {
            "status": 200,
            "payload": {"object": {"type": "tag", "sha": "e" * 40}},
        }
        nested.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/tags/{'e' * 40}"] = {
            "status": 200,
            "payload": {"object": {"type": "tag", "sha": "f" * 40}},
        }
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.resolve_tag_commit(nested, {"tag_name": "prod-3"})
        blob = SimulatedTransport()
        blob.json[f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/prod-4"] = {
            "status": 200,
            "payload": {"object": {"type": "blob", "sha": "a" * 40}},
        }
        with self.assertRaises(platform_consumer.ConsumerError):
            platform_consumer.resolve_tag_commit(blob, {"tag_name": "prod-4"})

    def test_network_accounting_and_rate_limits(self) -> None:
        transport = SimulatedTransport()
        repo_urls(transport, [])
        with tempfile.TemporaryDirectory(prefix="platform-net-") as raw:
            first = platform_consumer.run_discovery_cycle(
                transport=transport,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
            )
        self.assertEqual(first["outcome"], "no-published-release")
        self.assertEqual(len(transport.calls), 2)
        transport.json[
            f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=1"
        ] = {"status": 304, "etag": '"rel"', "payload": None, "link": None, "allow_304": True}
        unchanged = 0
        cache = first["cache"]
        for _ in range(12):
            transport.calls.clear()
            with tempfile.TemporaryDirectory(prefix="platform-net-") as raw:
                result = platform_consumer.run_discovery_cycle(
                    transport=transport,
                    trust_policy=None,
                    provenance_policy=None,
                    staging_dir=pathlib.Path(raw),
                    clock=CLOCK,
                    state=None,
                    cache=cache,
                )
            self.assertEqual(result["outcome"], "no-published-release")
            unchanged += len(transport.calls)
            cache = result["cache"]
        self.assertEqual(unchanged, 12)

        transport.json[
            f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=1"
        ] = {
            "status": 200,
            "etag": '"rel2"',
            "payload": [{"id": 4, "tag_name": "prod-4", "draft": False, "prerelease": False, "assets": [], "immutable": False}],
            "link": None,
        }
        transport.calls.clear()
        with tempfile.TemporaryDirectory(prefix="platform-net-") as raw:
            changed = platform_consumer.run_discovery_cycle(
                transport=transport,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
                cache=cache,
            )
        self.assertEqual(changed["outcome"], "immutability-blocked")
        self.assertEqual(len(transport.calls), 1)

        limited = SimulatedTransport()
        limited.rate_limit_remaining = 0
        repo_urls(limited, [])
        with tempfile.TemporaryDirectory(prefix="platform-net-") as raw:
            exhausted = platform_consumer.run_discovery_cycle(
                transport=limited,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
            )
        self.assertEqual(exhausted["outcome"], "rate-limited")
        self.assertEqual(limited.calls, [])

        low = SimulatedTransport()
        low.rate_limit_remaining = 3
        repo_urls(
            low,
            [{"id": 5, "tag_name": "prod-5", "draft": False, "prerelease": False, "assets": [], "immutable": True}],
        )
        with tempfile.TemporaryDirectory(prefix="platform-net-") as raw:
            reserved = platform_consumer.run_discovery_cycle(
                transport=low,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
            )
        self.assertEqual(reserved["outcome"], "rate-limited")

        paged = SimulatedTransport()
        paged.rate_limit_remaining = 6
        first_page = f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=1"
        second_page = f"{platform_consumer.API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page=30&page=2"
        repo_urls(paged, [{"id": 6, "tag_name": "prod-6", "draft": False, "prerelease": False, "assets": [], "immutable": True}])
        paged.json[first_page]["link"] = f'<{second_page}>; rel="next"'
        paged.json[second_page] = {"status": 200, "etag": '"p2"', "payload": [], "link": None}
        inventory = platform_consumer.discover_public_releases(paged)
        self.assertFalse(inventory["complete"])
        self.assertEqual(paged.calls, [first_page])

        shared_remaining = 0
        consumer_a = SimulatedTransport()
        consumer_b = SimulatedTransport()
        consumer_a.rate_limit_remaining = shared_remaining
        consumer_b.rate_limit_remaining = shared_remaining
        repo_urls(consumer_a, [])
        repo_urls(consumer_b, [])
        with tempfile.TemporaryDirectory(prefix="platform-net-") as raw:
            shared = platform_consumer.run_discovery_cycle(
                transport=consumer_b,
                trust_policy=None,
                provenance_policy=None,
                staging_dir=pathlib.Path(raw),
                clock=CLOCK,
                state=None,
            )
        self.assertEqual(shared["outcome"], "rate-limited")

        first_retry = platform_consumer.recommended_retry(
            platform_consumer.ConsumerError("GitHub network request failed"),
            failures=1,
        )
        second_retry = platform_consumer.recommended_retry(
            platform_consumer.ConsumerError("GitHub network request failed"),
            failures=2,
        )
        self.assertEqual(first_retry["delay_s"], 60)
        self.assertEqual(second_retry["delay_s"], 120)
        retry = platform_consumer.recommended_retry(
            platform_consumer.ConsumerError("GitHub rate limit or access restriction"),
            retry_after="90",
        )
        self.assertEqual(retry["delay_s"], 90)

    def test_tls_context_requires_verification(self) -> None:
        context = platform_consumer.ssl_context()
        self.assertEqual(context.verify_mode, __import__("ssl").CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        source = (ROOT / "ops" / "platform_consumer.py").read_text(encoding="utf-8")
        self.assertNotIn("_create_unverified_context", source)
        self.assertNotIn("CERT_NONE", source)
        self.assertIn("SERVER_AUTH_OID", source)


if __name__ == "__main__":
    unittest.main()
