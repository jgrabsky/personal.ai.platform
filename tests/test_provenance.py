#!/usr/bin/env python3
"""Offline tests for GitHub CLI provenance adapter policy and failures."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_candidate
import platform_provenance
from test_authorization import git, init_repo, write_bootstrap_tree


NOW = datetime(2026, 12, 26, 22, 30, tzinfo=timezone.utc)
CLOCK = platform_authorization.TrustedClock(now=NOW, reliable=True)
COMMIT = "a" * 40
TREE = "b" * 40
BUNDLE_NAME = platform_candidate.bundle_filename(COMMIT)
MANIFEST_NAME = platform_candidate.manifest_filename(COMMIT)


def trusted_root_bytes() -> bytes:
    return b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n'


def verification_payload(
    bundle_digest: str,
    manifest_digest: str,
    **overrides: object,
) -> list[dict[str, object]]:
    certificate = {
        "githubWorkflowRepository": platform_authorization.EXPECTED_REPOSITORY,
        "sourceRepositoryURI": f"https://github.com/{platform_authorization.EXPECTED_REPOSITORY}",
        "sourceRepositoryIdentifier": str(platform_authorization.EXPECTED_REPOSITORY_ID),
        "sourceRepositoryDigest": COMMIT,
        "sourceRepositoryRef": platform_authorization.EXPECTED_REF,
        "githubWorkflowTrigger": platform_authorization.EXPECTED_EVENT,
        "runnerEnvironment": "github-hosted",
        "issuer": platform_provenance.GITHUB_OIDC_ISSUER,
        "subjectAlternativeName": (
            f"https://github.com/{platform_authorization.EXPECTED_SIGNER_WORKFLOW}"
            f"@{platform_authorization.EXPECTED_REF}"
        ),
        "buildSignerURI": (
            f"https://github.com/{platform_authorization.EXPECTED_SIGNER_WORKFLOW}"
            f"@{platform_authorization.EXPECTED_REF}"
        ),
        "runInvocationURI": (
            f"https://github.com/{platform_authorization.EXPECTED_REPOSITORY}"
            "/actions/runs/12/attempts/1"
        ),
    }
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": platform_provenance.SLSA_PREDICATE_V1,
        "predicate": {},
        "subject": [
            {"name": BUNDLE_NAME, "digest": {"sha256": bundle_digest}},
            {"name": MANIFEST_NAME, "digest": {"sha256": manifest_digest}},
        ],
    }
    certificate.update(overrides.get("certificate", {}))  # type: ignore[arg-type]
    statement.update(overrides.get("statement", {}))  # type: ignore[arg-type]
    if "subjects" in overrides:
        statement["subject"] = overrides["subjects"]
    return [
        {
            "attestation": {},
            "verificationResult": {
                "signature": {"certificate": certificate},
                "verifiedTimestamps": [{"type": "Tlog", "uri": "https://rekor.example", "timestamp": "2026-12-26T22:00:00Z"}],
                "statement": statement,
            },
        }
    ]


class ProvenanceAdapterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-provenance-test-")
        self.directory = pathlib.Path(self.temp.name)
        self.bundle = self.directory / BUNDLE_NAME
        self.manifest = self.directory / MANIFEST_NAME
        self.attestation = self.directory / "attestation.sigstore.json"
        self.root = self.directory / "trusted_root.jsonl"
        self.bundle.write_bytes(b"bundle-bytes")
        self.manifest.write_bytes(b"manifest-bytes")
        self.attestation.write_bytes(b'{"bundle":true}\n')
        self.root.write_bytes(trusted_root_bytes())
        self.bundle_digest = platform_candidate.sha256_file(self.bundle)
        self.manifest_digest = platform_candidate.sha256_file(self.manifest)
        self.gh = self.directory / "gh"
        self.gh.write_text("gh", encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _policy(self, **overrides: object) -> platform_provenance.LiveProvenancePolicy:
        payload = {
            "gh_executable": str(self.gh),
            "source_commit": COMMIT,
            "source_tree": TREE,
            "clock": CLOCK,
            "portable_bundle_path": self.attestation,
            "trusted_root_path": self.root,
            "trusted_root_retrieved_at": NOW - timedelta(hours=1),
            "workflow_run_id": "12",
            "workflow_run_attempt": "1",
        }
        payload.update(overrides)
        return platform_provenance.LiveProvenancePolicy(**payload)  # type: ignore[arg-type]

    def test_missing_inputs_fail_closed(self) -> None:
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_authorization.verify_live_github_provenance()

    def test_tool_and_process_failures_are_rejected(self) -> None:
        missing = self._policy(gh_executable=str(self.directory / "missing-gh"))
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle, self.manifest, self.attestation, missing
            )

        def nonzero(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 1, b"", b"failed")

        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle, self.manifest, self.attestation, self._policy(runner=nonzero)
            )

        def timeout(argv, **_kwargs):
            raise subprocess.TimeoutExpired(argv, 1)

        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle, self.manifest, self.attestation, self._policy(runner=timeout)
            )

        cases = (
            b"",
            b"{",
            b"[]",
            b'[{"verificationResult":{}}]',
            b'[{"verificationResult":{}},{"verificationResult":{}}]',
            b"{" + b"a" * (platform_provenance.MAX_VERIFY_OUTPUT_BYTES + 10) + b"}",
        )
        for payload in cases:
            def runner(argv, data=payload, **_kwargs):
                return subprocess.CompletedProcess(argv, 0, data, b"")

            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_provenance.verify_live_github_provenance(
                    self.bundle, self.manifest, self.attestation, self._policy(runner=runner)
                )

    def test_trust_root_failures_are_rejected(self) -> None:
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.validate_trusted_root(
                self.directory / "missing-root.jsonl",
                retrieved_at=NOW,
                clock=CLOCK,
                max_age=platform_provenance.DEFAULT_TRUST_ROOT_MAX_AGE,
            )
        bad = self.directory / "bad-root.jsonl"
        bad.write_bytes(b"not-json\n")
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.validate_trusted_root(
                bad,
                retrieved_at=NOW,
                clock=CLOCK,
                max_age=platform_provenance.DEFAULT_TRUST_ROOT_MAX_AGE,
            )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.validate_trusted_root(
                self.root,
                retrieved_at=NOW - timedelta(days=8),
                clock=CLOCK,
                max_age=platform_provenance.DEFAULT_TRUST_ROOT_MAX_AGE,
            )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.validate_trusted_root(
                self.root,
                retrieved_at=NOW,
                clock=platform_authorization.TrustedClock(now=NOW, reliable=False),
                max_age=platform_provenance.DEFAULT_TRUST_ROOT_MAX_AGE,
            )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle,
                self.manifest,
                self.attestation,
                self._policy(trusted_root_path=None, credential_free=True, isolated_gh_config_dir=self.directory),
            )

        def refresh_fail(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 1, b"", b"unavailable")

        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.fetch_trusted_root(
                self.directory / "fetched.jsonl",
                self._policy(runner=refresh_fail),
            )

    def test_claim_and_subject_mismatches_are_rejected(self) -> None:
        cases = (
            {"certificate": {"githubWorkflowRepository": "other/repo"}},
            {"certificate": {"sourceRepositoryIdentifier": "1"}},
            {"certificate": {"buildSignerURI": "https://github.com/other/repo/.github/workflows/ci.yml@refs/heads/main"}},
            {"certificate": {"sourceRepositoryDigest": "b" * 40}},
            {"certificate": {"sourceRepositoryRef": "refs/heads/feature"}},
            {"certificate": {"githubWorkflowTrigger": "workflow_dispatch"}},
            {"certificate": {"runInvocationURI": f"https://github.com/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/99/attempts/1"}},
            {"certificate": {"runInvocationURI": f"https://github.com/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/12/attempts/2"}},
            {"certificate": {"runnerEnvironment": "self-hosted"}},
            {"statement": {"predicateType": "https://example.invalid/predicate"}},
            {"subjects": [{"name": BUNDLE_NAME, "digest": {"sha256": self.bundle_digest}}]},
            {"subjects": [
                {"name": BUNDLE_NAME, "digest": {"sha256": "0" * 64}},
                {"name": MANIFEST_NAME, "digest": {"sha256": self.manifest_digest}},
            ]},
            {"subjects": [
                {"name": "other.bundle", "digest": {"sha256": self.bundle_digest}},
                {"name": MANIFEST_NAME, "digest": {"sha256": self.manifest_digest}},
            ]},
        )
        for overrides in cases:
            payload = json.dumps(
                verification_payload(self.bundle_digest, self.manifest_digest, **overrides)
            ).encode("utf-8")

            def runner(argv, data=payload, **_kwargs):
                return subprocess.CompletedProcess(argv, 0, data, b"")

            with self.assertRaises(platform_authorization.AuthorizationError):
                platform_provenance.verify_live_github_provenance(
                    self.bundle, self.manifest, self.attestation, self._policy(runner=runner)
                )

    def test_unrelated_statements_are_rejected(self) -> None:
        first = json.dumps(
            verification_payload(self.bundle_digest, self.manifest_digest)
        ).encode("utf-8")
        second = json.dumps(
            verification_payload(
                self.bundle_digest,
                self.manifest_digest,
                subjects=[
                    {"name": BUNDLE_NAME, "digest": {"sha256": self.bundle_digest}},
                    {"name": MANIFEST_NAME, "digest": {"sha256": "e" * 64}},
                ],
            )
        ).encode("utf-8")
        calls = {"count": 0}

        def runner(argv, **_kwargs):
            calls["count"] += 1
            payload = first if calls["count"] == 1 else second
            return subprocess.CompletedProcess(argv, 0, payload, b"")

        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle, self.manifest, self.attestation, self._policy(runner=runner)
            )

    def test_candidate_cannot_select_trust_policy(self) -> None:
        other = self.directory / "candidate-root.jsonl"
        other.write_bytes(trusted_root_bytes())
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle,
                self.manifest,
                other,
                self._policy(),
            )

    def test_successful_mocked_verification_still_requires_candidate_structure(self) -> None:
        payload = json.dumps(
            verification_payload(self.bundle_digest, self.manifest_digest)
        ).encode("utf-8")

        def runner(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 0, payload, b"")

        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.verify_live_github_provenance(
                self.bundle, self.manifest, self.attestation, self._policy(runner=runner)
            )


class TrustRootCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="platform-trust-cache-test-")
        self.directory = pathlib.Path(self.temp.name)
        self.gh = self.directory / "gh"
        self.gh.write_text("gh", encoding="utf-8")
        self.cache = self.directory / "cache"
        self.cache.mkdir()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _policy(self, clock: platform_authorization.TrustedClock, runner) -> platform_provenance.LiveProvenancePolicy:
        return platform_provenance.LiveProvenancePolicy(
            gh_executable=str(self.gh),
            source_commit=COMMIT,
            source_tree=TREE,
            clock=clock,
            runner=runner,
        )

    def _seed(self, retrieved_at: datetime, payload: bytes | None = None) -> None:
        root = self.cache / "trusted_root.jsonl"
        root.write_bytes(payload or trusted_root_bytes())
        platform_provenance.write_trusted_root_metadata(
            self.cache,
            retrieved_at=retrieved_at,
            digest=platform_candidate.sha256_file(root),
            source="gh-attestation-trusted-root",
        )

    def test_cache_reuse_refresh_failure_and_expiry(self) -> None:
        self._seed(NOW - timedelta(hours=1))
        reused = platform_provenance.evaluate_trusted_root_cache(
            self.cache,
            self._policy(CLOCK, lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("refresh"))),
        )
        self.assertEqual(reused["refresh"], "not-due")

        due_clock = platform_authorization.TrustedClock(now=NOW + timedelta(hours=24), reliable=True)
        replacement = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","n":1}\n'

        def refresh_ok(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 0, replacement, b"")

        replaced = platform_provenance.evaluate_trusted_root_cache(
            self.cache,
            self._policy(due_clock, refresh_ok),
        )
        self.assertEqual(replaced["refresh"], "replaced")
        self.assertEqual((self.cache / "trusted_root.jsonl").read_bytes(), replacement)

        def refresh_fail(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 1, b"", b"unavailable")

        failed_clock = platform_authorization.TrustedClock(now=due_clock.now + timedelta(hours=24), reliable=True)
        retained = platform_provenance.evaluate_trusted_root_cache(
            self.cache,
            self._policy(failed_clock, refresh_fail),
        )
        self.assertEqual(retained["refresh"], "failed-cache-retained")
        self.assertEqual(retained["retrieved_at"], due_clock.now)

        expired_clock = platform_authorization.TrustedClock(
            now=due_clock.now + timedelta(days=7),
            reliable=True,
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.evaluate_trusted_root_cache(
                self.cache,
                self._policy(expired_clock, refresh_fail),
            )

        def refresh_bad(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 0, b"not-json\n", b"")

        self._seed(NOW - timedelta(hours=25))
        before = (self.cache / "trusted_root.jsonl").read_bytes()
        retained_bad = platform_provenance.evaluate_trusted_root_cache(
            self.cache,
            self._policy(CLOCK, refresh_bad),
        )
        self.assertEqual(retained_bad["refresh"], "failed-cache-retained")
        self.assertEqual((self.cache / "trusted_root.jsonl").read_bytes(), before)

        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.evaluate_trusted_root_cache(
                self.directory / "missing",
                self._policy(CLOCK, refresh_fail),
            )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.load_trusted_root_cache(
                self.cache,
                platform_authorization.TrustedClock(now=NOW, reliable=False),
            )
        for name in (
            platform_provenance.TRUST_ROOT_PREV_FILENAME,
            platform_provenance.TRUST_ROOT_PREV_META_FILENAME,
            platform_provenance.TRUST_ROOT_NEXT_FILENAME,
            platform_provenance.TRUST_ROOT_NEXT_META_FILENAME,
        ):
            leftover = self.cache / name
            if leftover.exists():
                leftover.unlink()
        (self.cache / "trusted_root.jsonl").write_bytes(
            b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","copied":true}\n'
        )
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.load_trusted_root_cache(self.cache, CLOCK)

    def test_interrupted_replacement_preserves_previous_generation(self) -> None:
        original = trusted_root_bytes()
        self._seed(NOW - timedelta(hours=1), original)
        previous_root = self.cache / platform_provenance.TRUST_ROOT_PREV_FILENAME
        previous_meta = self.cache / platform_provenance.TRUST_ROOT_PREV_META_FILENAME
        previous_root.write_bytes(original)
        previous_meta.write_bytes((self.cache / platform_provenance.TRUST_ROOT_META_FILENAME).read_bytes())
        (self.cache / "trusted_root.jsonl").write_bytes(
            b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","partial":true}\n'
        )
        restored = platform_provenance.load_trusted_root_cache(self.cache, CLOCK)
        self.assertEqual((self.cache / "trusted_root.jsonl").read_bytes(), original)
        self.assertEqual(restored["retrieved_at"], NOW - timedelta(hours=1))

        (self.cache / "trusted_root.jsonl").unlink()
        (self.cache / platform_provenance.TRUST_ROOT_META_FILENAME).unlink()
        next_root = self.cache / platform_provenance.TRUST_ROOT_NEXT_FILENAME
        next_meta = self.cache / platform_provenance.TRUST_ROOT_NEXT_META_FILENAME
        replacement = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","n":2}\n'
        next_root.write_bytes(replacement)
        platform_provenance.write_trusted_root_metadata(
            self.cache,
            retrieved_at=NOW,
            digest=platform_candidate.sha256_file(next_root),
            source="gh-attestation-trusted-root",
            filename=platform_provenance.TRUST_ROOT_NEXT_META_FILENAME,
        )
        previous_root.unlink(missing_ok=True)
        previous_meta.unlink(missing_ok=True)
        recovered_next = platform_provenance.load_trusted_root_cache(self.cache, CLOCK)
        self.assertEqual((self.cache / "trusted_root.jsonl").read_bytes(), replacement)
        self.assertEqual(recovered_next["retrieved_at"], NOW)

        (self.cache / "trusted_root.jsonl").write_bytes(b"mixed\n")
        (self.cache / platform_provenance.TRUST_ROOT_META_FILENAME).write_text("{}\n", encoding="utf-8")
        previous_root.unlink(missing_ok=True)
        previous_meta.unlink(missing_ok=True)
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.load_trusted_root_cache(self.cache, CLOCK)

    def test_independent_acquisition_does_not_require_replay_or_signer_policy(self) -> None:
        replacement = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","boot":true}\n'

        def refresh_ok(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 0, replacement, b"")

        acquired = platform_provenance.acquire_operational_trust_roots(
            self.cache,
            self._policy(CLOCK, refresh_ok),
        )
        self.assertEqual(acquired["refresh"], "replaced")
        self.assertEqual((self.cache / "trusted_root.jsonl").read_bytes(), replacement)
        source = (ROOT / "ops" / "platform_provenance.py").read_text(encoding="utf-8")
        self.assertIn("--acquire-trust-roots", source)
        self.assertNotIn("signer-identity", source)
        self.assertNotIn("authorization-state", source)

        lock = self.cache / platform_provenance.TRUST_ROOT_LOCK_FILENAME
        lock.write_text(f"{os.getpid()}\n", encoding="ascii")
        with self.assertRaises(platform_authorization.AuthorizationError):
            platform_provenance.evaluate_trusted_root_cache(
                self.cache,
                self._policy(
                    platform_authorization.TrustedClock(now=NOW + timedelta(hours=24), reliable=True),
                    refresh_ok,
                ),
            )
        lock.unlink()


class ProvenanceHygieneTest(unittest.TestCase):
    def test_offline_adapter_source_does_not_embed_historical_candidate(self) -> None:
        source = (ROOT / "ops" / "platform_provenance.py").read_text(encoding="utf-8")
        self.assertNotIn("52015574799", source)
        self.assertNotIn("17937758978", source)
        self.assertNotIn("attestation.sigstore.json content", source)
        self.assertNotIn("synthetic_verified_provenance_for_tests", source)


if __name__ == "__main__":
    unittest.main()
