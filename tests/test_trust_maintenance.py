#!/usr/bin/env python3
"""Offline regression tests for trust maintenance during discovery deferral."""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_consumer
import platform_controller
import platform_provenance
from test_consumer import SimulatedTransport, repo_urls
from test_controller import NOW, ControllerFixture, trusted_root_bytes

SECOND = timedelta(seconds=1)
CYCLE = timedelta(minutes=5)
DAY = timedelta(hours=24)
WEEK = timedelta(days=7)
LONG_DELAY = 999999
BACKOFF = "Retry backoff is still in effect"
CORRUPT = "Persisted retry eligibility is corrupted"
UNSAFE = "Server retry restriction cannot be represented safely"
CLOCK = "Trusted clock is unreliable or unknown"
STALE = "Trusted root material is stale"
REFRESHED = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","refresh":true}\n'
RELEASES = platform_controller.expected_releases_url()
stamp = platform_controller.utc_timestamp


class LimitedTransport(SimulatedTransport):
    """Answers the first discovery request the way an HTTP 429 does."""

    def __init__(self, retry_after: str | None = None, reset: str | None = None) -> None:
        super().__init__()
        self.guidance = (retry_after, reset)

    def get_json(self, url: str, *, etag: str | None = None) -> dict[str, object]:
        self.calls.append(url)
        self.rate_limit_remaining = 0
        self.retry_after, self.rate_limit_reset = self.guidance
        raise platform_consumer.ConsumerError("GitHub rate limit or access restriction")


class TrustMaintenanceTest(ControllerFixture):
    @classmethod
    def setUpClass(cls) -> None:
        # The signed candidate is read-only input, so every test shares one.
        cls.shared = ControllerFixture()
        cls.shared.setUp()
        cls.addClassCleanup(cls.shared.tearDown)

    def tearDown(self) -> None:
        pass

    def setUp(self) -> None:
        self.__dict__.update({key: value for key, value in vars(self.shared).items() if not key.startswith("_")})
        self.directory = self.shared.directory / self._testMethodName
        self.directory.mkdir()
        self.attempts: list[list[str]] = []
        self.verifications = 0
        self.available = True
        self.payload = REFRESHED
        self.cases = 0
        self.provenance_policy = replace(self.provenance_policy, runner=self._acquire)
        self.refresh = platform_controller.operational_refresh_roots(
            argparse.Namespace(operational=True, refresh_roots=False)
        )
        self.assertTrue(self.refresh)

    def _acquire(self, argv, **kwargs):
        self.assertEqual(argv[1:], ["attestation", "trusted-root"])
        self.assertEqual(kwargs["timeout"], platform_provenance.DEFAULT_GH_TIMEOUT_S)
        self.assertEqual(kwargs["env"]["GH_CONFIG_DIR"], str(self.gh_config))
        for key in platform_provenance.AUTH_ENV_KEYS:
            self.assertNotIn(key, kwargs["env"])
        self.attempts.append(argv)
        if not self.available:
            return subprocess.CompletedProcess(argv, 1, b"", b"unavailable")
        return subprocess.CompletedProcess(argv, 0, self.payload, b"")

    def _verifier(self, bundle, manifest, attestation, policy):
        self.verifications += 1
        return super()._verifier(bundle, manifest, attestation, policy)

    def _case(self, age: timedelta = DAY, now: datetime = NOW) -> datetime:
        self.cases += 1
        self.work = self.directory / f"work-{self.cases}"
        self.work.mkdir()
        self.trust_dir = self.directory / f"trust-{self.cases}"
        self.trust_dir.mkdir()
        self.available = True
        self.payload = REFRESHED
        self._seed_roots(now - age)
        return now - age

    @property
    def _cache_path(self) -> pathlib.Path:
        return self.work / platform_controller.CACHE_FILENAME

    def _cache(self) -> dict:
        return json.loads(self._cache_path.read_text(encoding="utf-8"))

    def _edit_cache(self, **changes) -> None:
        self._cache_path.write_text(json.dumps({**self._cache(), **changes}), encoding="utf-8")

    def _generation(self, generation: str = "current") -> tuple[datetime, bytes]:
        found = platform_provenance._inspect_generation(self.trust_dir, generation)
        return found["retrieved_at"], pathlib.Path(found["path"]).read_bytes()

    def _cycle(self, transport=None, now: datetime = NOW, *, attempts: int, outcome: str, requests=None, **kwargs):
        """Run one independent cycle, as a restarted service process would."""
        transport = transport if transport is not None else self._empty_transport()
        kwargs.setdefault("clock_health", platform_controller.ClockHealth("reliable", now))
        kwargs.setdefault("refresh_roots", self.refresh)
        before = len(self.attempts)
        result = self._run(transport, **kwargs)
        self.assertEqual(result["outcome"], outcome, result)
        self.assertEqual(len(self.attempts) - before, attempts)
        self.assertEqual(result["request_count"], len(transport.calls))
        if requests is not None:
            self.assertEqual(len(transport.calls), requests)
        return result

    def _healthy(self, transport=None, now: datetime = NOW, *, attempts: int = 0, requests: int = 2):
        return self._cycle(
            transport, now, attempts=attempts, outcome=platform_controller.OUTCOME_NONE, requests=requests
        )

    def _held(self, now: datetime, *, attempts: int, reason: str = BACKOFF, transport=None, **kwargs):
        """Run a deferred cycle and require untouched discovery state and no verification."""
        raw = self._cache_path.read_bytes()
        before = self._cache()
        verified = self.verifications
        result = self._cycle(
            transport, now, attempts=attempts, outcome=platform_controller.OUTCOME_DEFERRED, requests=0, **kwargs
        )
        self.assertEqual(self.verifications, verified)
        self.assertFalse(result["accepted"])
        self.assertTrue(result["reason"].startswith(reason), result)
        after = self._cache()
        if reason == BACKOFF:
            self.assertEqual(result["next_eligible_at"], before["next_eligible_at"])
            self.assertEqual({**after, "last_clock_at": None}, {**before, "last_clock_at": None})
        elif reason == CLOCK:
            self.assertEqual({**after, "last_clock_at": None}, {**before, "last_clock_at": None})
        else:
            self.assertIsNone(result["next_eligible_at"])
            self.assertEqual(self._cache_path.read_bytes(), raw)
        return result

    def _restrict(self, delay: int | str | None = None, *, reset: datetime | None = None, now: datetime = NOW):
        """Record a restriction through the controller's own rate-limit path."""
        transport = LimitedTransport(
            None if delay is None else str(delay), None if reset is None else str(int(reset.timestamp()))
        )
        result = self._cycle(transport, now, attempts=0, outcome=platform_controller.OUTCOME_DEFERRED, requests=1)
        if result["next_eligible_at"] is None:
            self.assertEqual(result["reason"], UNSAFE)
            self.assertEqual(self._cache()["retry_after"], delay)
        else:
            self.assertGreaterEqual(self._cache()["consecutive_failures"], 1)
        return result["next_eligible_at"]

    def _restricted_case(self, age: timedelta, delay: int | str | None = 3600, **kwargs) -> datetime:
        self._case(SECOND)
        self._healthy()
        self._restrict(delay, **kwargs)
        self._seed_roots(NOW - age)
        return NOW - age

    def _unchanged(self, releases=()) -> SimulatedTransport:
        transport = SimulatedTransport()
        repo_urls(transport, list(releases))
        transport.json[RELEASES]["allow_304"] = True
        return transport

    def test_fresh_and_due_trust_with_eligible_discovery(self) -> None:
        nonempty = [{"id": 3, "tag_name": "v1.0.0", "draft": False, "prerelease": False, "assets": []}]
        # A, C, D, F: fresh trust is reused.
        for releases in ([], nonempty):
            seeded = self._case(DAY - SECOND)
            self._healthy(self._unchanged(releases))
            self._healthy(self._unchanged(releases), requests=1)
            self.assertEqual(self._cache()["releases"], releases)
            self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
            # I: refresh proceeds over cached unchanged inventory.
            self._healthy(self._unchanged(releases), NOW + SECOND, attempts=1, requests=1)
            self.assertEqual(self._generation(), (NOW + SECOND, REFRESHED))
            self.assertEqual(self._generation("previous"), (seeded, trusted_root_bytes()))
        # E, G, H
        for age in (DAY, DAY + timedelta(hours=5)):
            seeded = self._case(age)
            self._healthy(attempts=1)
            self.assertEqual(self._generation(), (NOW, REFRESHED))
            self.assertEqual(self._generation("previous"), (seeded, trusted_root_bytes()))
        # B
        seeded = self._restricted_case(DAY - CYCLE - SECOND)
        self._held(NOW + CYCLE, attempts=0)
        self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))

    def test_refresh_proceeds_during_every_discovery_restriction(self) -> None:
        # J through P, AJ, AL, AM
        restrictions = [{"delay": value} for value in (3600, 7200, 86400, 90000, LONG_DELAY)]
        restrictions += [{"delay": None, "reset": NOW + timedelta(hours=3)}]
        restrictions += [{"delay": None, "reset": NOW + timedelta(days=9)}]
        for restriction in restrictions:
            with self.subTest(**{key: str(value) for key, value in restriction.items()}):
                seeded = self._restricted_case(DAY, **restriction)
                eligible = platform_authorization.parse_utc_timestamp(self._cache()["next_eligible_at"], "eligible")
                expected = restriction.get("reset") or NOW + timedelta(seconds=restriction["delay"])
                self.assertEqual(eligible, expected)
                self._held(NOW, attempts=1)
                self.assertEqual(self._generation(), (NOW, REFRESHED))
                self.assertEqual(self._generation("previous"), (seeded, trusted_root_bytes()))
                self._held(NOW + SECOND, attempts=0)
                self._held(NOW + CYCLE, attempts=0)
                self.assertEqual(self._generation(), (NOW, REFRESHED))
                due = 1 if eligible - NOW >= DAY else 0
                self._healthy(self._unchanged(), eligible, attempts=due, requests=1)
                self.assertIsNone(self._cache()["next_eligible_at"])
                self.assertIsNone(self._cache()["retry_after"])

        # Local backoff without server guidance.
        self._restricted_case(DAY, None)
        self._edit_cache(consecutive_failures=7, next_eligible_at=stamp(NOW + timedelta(hours=1)))
        self._held(NOW + CYCLE, attempts=1)
        self.assertEqual(self._generation(), (NOW + CYCLE, REFRESHED))

        # Manual cycles that did not request refresh keep their earlier behavior.
        seeded = self._restricted_case(DAY)
        result = self._held(NOW, attempts=0, refresh_roots=False)
        self.assertEqual(result["reason"], BACKOFF)
        self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))

    def test_blocked_discovery_never_verifies_candidates(self) -> None:
        self._restricted_case(DAY)
        self._held(NOW, attempts=1, transport=self._transport())
        self.assertEqual(self.verifications, 0)
        self.assertFalse((self.work / platform_controller.STAGING_RECORD_FILENAME).exists())

        self._case(SECOND)
        self._cycle(self._transport(), attempts=0, outcome=platform_controller.OUTCOME_VERIFIED)
        self.assertGreater(self.verifications, 0)
        self._restrict(3600)
        self._seed_roots(NOW - DAY)
        self._held(NOW + CYCLE, attempts=1, transport=self._transport())
        self._cycle(
            self._transport(), NOW + timedelta(hours=1), attempts=0, outcome=platform_controller.OUTCOME_REVALIDATED
        )

    def test_corrupt_and_unrepresentable_eligibility(self) -> None:
        # Q, T
        for value in ("not-a-timestamp", "2026-13-40T00:00:00Z", 12345, "", {"at": "later"}):
            with self.subTest(value=value):
                self._case(DAY)
                self._cache_path.write_bytes(
                    platform_authorization.canonical_json_bytes(platform_controller.empty_cache())
                )
                self._edit_cache(next_eligible_at=value, consecutive_failures=3)
                self._held(NOW, attempts=1, reason=CORRUPT)
                self.assertEqual(self._generation(), (NOW, REFRESHED))
                self._held(NOW + CYCLE, attempts=0, reason=CORRUPT)
        # R, S
        self._restricted_case(DAY, "9" * 40)
        self._edit_cache(consecutive_failures=3)
        self._held(NOW, attempts=1, reason=UNSAFE)
        self.assertEqual(self._generation(), (NOW, REFRESHED))
        self._held(NOW + CYCLE, attempts=0, reason=UNSAFE)
        self._held(NOW + 2 * DAY, attempts=1, reason=UNSAFE)
        self.assertEqual(self._generation(), (NOW + 2 * DAY, REFRESHED))
        self._edit_cache(retry_after=None, rate_limit_reset="9" * 40)
        self._held(NOW + 3 * DAY, attempts=1, reason=UNSAFE)

    def test_failed_refresh_and_recovery(self) -> None:
        # U, W, Y, Z, AK with eligible discovery.
        for age in (DAY, WEEK):
            seeded = self._case(age)
            self.available = False
            for step in range(3):
                now = NOW + step * CYCLE
                if age < WEEK:
                    self._healthy(now=now, attempts=1, requests=2 if step == 0 else 1)
                else:
                    result = self._cycle(
                        self._transport(), now, attempts=1, outcome=platform_controller.OUTCOME_DEFERRED, requests=0
                    )
                    self.assertEqual(result["reason"], STALE)
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
            self.assertEqual(self.verifications, 0)
            self.available = True
            self._healthy(now=NOW + 3 * CYCLE, attempts=1, requests=1 if age < WEEK else 2)
            self.assertEqual(self._generation(), (NOW + 3 * CYCLE, REFRESHED))

        # V, X, Y, Z, AK with deferred discovery.
        for age in (DAY, WEEK):
            seeded = self._restricted_case(age, LONG_DELAY)
            self.available = False
            for step in range(3):
                result = self._held(NOW + step * CYCLE, attempts=1)
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
                self.assertEqual(STALE in result["reason"], age >= WEEK)
            self.available = True
            self.payload = b"not-a-root\n"
            self._held(NOW + 3 * CYCLE, attempts=1)
            self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
            self.payload = REFRESHED
            result = self._held(NOW + 4 * CYCLE, attempts=1)
            self.assertEqual(result["reason"], BACKOFF)
            self.assertEqual(self._generation(), (NOW + 4 * CYCLE, REFRESHED))
            self.assertEqual(
                sorted(path.name for path in self.trust_dir.iterdir() if "next" in path.name or "lock" in path.name),
                [],
            )

    def test_seven_day_boundary(self) -> None:
        # AE, AF, AG
        for age in (WEEK - SECOND, WEEK, WEEK + DAY):
            with self.subTest(age=str(age)):
                seeded = self._case(age)
                self.available = False
                if age < WEEK:
                    self._healthy(attempts=1)
                else:
                    self._cycle(attempts=1, outcome=platform_controller.OUTCOME_DEFERRED, requests=0)
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
                # AH, AI
                seeded = self._restricted_case(age, LONG_DELAY)
                self.available = False
                result = self._held(NOW, attempts=1)
                self.assertEqual(STALE in result["reason"], age >= WEEK)
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
                self.available = True
                self._held(NOW + SECOND, attempts=1)
                self.assertEqual(self._generation(), (NOW + SECOND, REFRESHED))

        # Missing trust is reacquired during deferral.
        self._restricted_case(DAY)
        shutil.rmtree(self.trust_dir)
        self.trust_dir.mkdir()
        self._held(NOW, attempts=1)
        self.assertEqual(self._generation(), (NOW, REFRESHED))

    def test_unsafe_clock_and_prerequisites_block_maintenance(self) -> None:
        unsafe = (
            platform_controller.ClockHealth(platform_controller.CLOCK_UNKNOWN, NOW),
            platform_controller.ClockHealth(platform_controller.CLOCK_UNRELIABLE, NOW),
            platform_controller.ClockHealth(platform_controller.CLOCK_RELIABLE, NOW, NOW + timedelta(minutes=10)),
        )
        # AA, AB, AC, AD
        for health in unsafe:
            with self.subTest(clock=str(health)):
                seeded = self._case(DAY)
                result = self._cycle(
                    attempts=0, outcome=platform_controller.OUTCOME_DEFERRED, requests=0, clock_health=health
                )
                self.assertFalse(result["clock_reliable"])
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
                self._healthy(attempts=1)

                seeded = self._restricted_case(DAY)
                self._held(NOW, attempts=0, reason=CLOCK, clock_health=health)
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))
                self._held(NOW, attempts=1)

                seeded = self._restricted_case(DAY, "9" * 40)
                self._held(NOW, attempts=0, reason=CLOCK, clock_health=health)
                self._edit_cache(next_eligible_at="broken")
                self._held(NOW, attempts=0, reason=CORRUPT, clock_health=health)
                self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))

        # The integrated controller still requires valid replay state first.
        seeded = self._restricted_case(DAY)
        result = self._held(NOW, attempts=0, state_file=self.directory / "missing-state.json")
        self.assertIn("Trusted authorization state is missing", result["reason"])
        result = self._held(NOW, attempts=0, operational=True)
        self.assertNotEqual(result["reason"], BACKOFF)
        self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))

        # Protected executable enforcement applies on the deferred path.
        guarded = replace(
            self.provenance_policy, require_integrity=True, gh_pin=str(self.directory / "missing.sha256")
        )
        self._held(NOW, attempts=0, provenance_policy=guarded)
        self.assertEqual(self._generation(), (seeded, trusted_root_bytes()))

    def test_prolonged_restriction_keeps_daily_maintenance(self) -> None:
        # AN: trust is seeded once and only the controller renews it afterwards.
        self._case(SECOND)
        self._healthy()
        eligible = self._restrict(LONG_DELAY)
        end = NOW + timedelta(seconds=LONG_DELAY)
        self.assertEqual(eligible, stamp(end))
        renewed = NOW - SECOND
        renewals = 0
        moments = [NOW + timedelta(hours=6 * step) for step in range(1, LONG_DELAY // 21600 + 1)]
        for now in [*moments, end - SECOND]:
            due = now - renewed >= DAY
            self._held(now, attempts=int(due))
            if due:
                self.assertEqual(self._generation("previous")[0], renewed)
                renewed = now
                renewals += 1
            self.assertEqual(self._generation()[0], renewed)
            self.assertEqual(self._cache()["next_eligible_at"], eligible)
        self.assertEqual(renewals, 11)
        self._healthy(self._unchanged(), end, requests=1)
        self.assertIsNone(self._cache()["next_eligible_at"])
