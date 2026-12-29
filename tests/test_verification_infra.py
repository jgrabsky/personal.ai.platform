#!/usr/bin/env python3
"""Offline qualification for systemd, clock, trust, backoff and verification IaC."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_clock
import platform_controller
import platform_promotion
import platform_provenance
import platform_verify
from test_authorization import generate_test_key, git, init_repo
from test_signer_policy import write_policy
from test_controller import NOW, ControllerFixture


SERVICE_TEMPLATE = ROOT / "ansible" / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.service.j2"
TIMER_TEMPLATE = ROOT / "ansible" / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.timer.j2"
DEFAULTS = ROOT / "ansible" / "roles" / "platform_verify" / "defaults" / "main.yml"
INSTALL_TASKS = ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "main.yml"
ACTIVATE_TASKS = ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "activate.yml"
DISABLE_TASKS = ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "disable.yml"
MANAGE_PLATFORM = ROOT / "ansible" / "playbooks" / "manage-platform.yml"


def completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["timedatectl"], returncode, stdout, "")


class ClockHealthTest(unittest.TestCase):
    def test_synchronized_unsynchronized_unknown_and_failures(self) -> None:
        now = NOW

        def runner_for(stdout: str, returncode: int = 0):
            def runner(*_args, **_kwargs):
                return completed(stdout, returncode)

            return runner

        reliable = platform_clock.observe_clock_health(runner=runner_for("yes\n"), now_fn=lambda: now)
        self.assertEqual(reliable.status, platform_controller.CLOCK_RELIABLE)
        self.assertEqual(reliable.now, now)

        unsync = platform_clock.observe_clock_health(runner=runner_for("no\n"), now_fn=lambda: now)
        self.assertEqual(unsync.status, platform_controller.CLOCK_UNRELIABLE)

        unknown = platform_clock.observe_clock_health(runner=runner_for("maybe\n"), now_fn=lambda: now)
        self.assertEqual(unknown.status, platform_controller.CLOCK_UNKNOWN)

        failed = platform_clock.observe_clock_health(runner=runner_for("yes\n", 1), now_fn=lambda: now)
        self.assertEqual(failed.status, platform_controller.CLOCK_UNKNOWN)

        def missing(*_args, **_kwargs):
            raise FileNotFoundError("timedatectl")

        self.assertEqual(
            platform_clock.observe_clock_health(runner=missing, now_fn=lambda: now).status,
            platform_controller.CLOCK_UNKNOWN,
        )

        def timeout(*_args, **_kwargs):
            raise subprocess.TimeoutExpired(["timedatectl"], 5)

        self.assertEqual(
            platform_clock.observe_clock_health(runner=timeout, now_fn=lambda: now).status,
            platform_controller.CLOCK_UNKNOWN,
        )

        def denied(*_args, **_kwargs):
            raise PermissionError("denied")

        self.assertEqual(
            platform_clock.observe_clock_health(runner=denied, now_fn=lambda: now).status,
            platform_controller.CLOCK_UNKNOWN,
        )

    def test_backward_movement_and_cache_cannot_establish_time(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-clock-") as raw:
            observation = pathlib.Path(raw) / platform_clock.OBSERVATION_FILENAME
            cache = pathlib.Path(raw) / platform_controller.CACHE_FILENAME
            cache.write_text('{"cached_at":"2026-12-26T22:30:00Z","last_clock_at":"2026-12-26T22:30:00Z"}\n', encoding="utf-8")

            def runner(*_args, **_kwargs):
                return completed("yes\n")

            first = platform_clock.observe_clock_health(
                observation_path=observation,
                runner=runner,
                now_fn=lambda: NOW,
            )
            self.assertEqual(first.status, platform_controller.CLOCK_RELIABLE)
            moved = platform_clock.observe_clock_health(
                observation_path=observation,
                runner=runner,
                now_fn=lambda: NOW - timedelta(minutes=10),
            )
            self.assertEqual(moved.status, platform_controller.CLOCK_UNRELIABLE)
            self.assertEqual(moved.previous_now, NOW)

            observation.write_text("{bad", encoding="utf-8")
            corrupt = platform_clock.observe_clock_health(
                observation_path=observation,
                runner=runner,
                now_fn=lambda: NOW,
            )
            self.assertEqual(corrupt.status, platform_controller.CLOCK_UNKNOWN)

    def test_unreliable_adapter_defers_verification(self) -> None:
        fixture = ControllerFixture()
        fixture.setUp()
        try:
            transport = fixture._empty_transport()
            result = fixture._run(
                transport,
                clock_health=platform_controller.ClockHealth(
                    status=platform_controller.CLOCK_UNRELIABLE,
                    now=NOW,
                ),
            )
            self.assertEqual(result["outcome"], platform_controller.OUTCOME_DEFERRED)
            self.assertEqual(transport.calls, [])
        finally:
            fixture.tearDown()


class OperationalTrustTest(ControllerFixture):
    def test_operational_invocation_requires_refresh_and_clock_adapter(self) -> None:
        parser = platform_controller.build_parser()
        args = parser.parse_args(
            [
                "--work-dir",
                str(self.work),
                "--state-file",
                str(self.state_file),
                "--trust-dir",
                str(self.trust_dir),
                "--allowed-signers",
                str(self.allowed),
                "--signer-identity-file",
                str(self.directory / "signer-identity"),
                "--gh",
                str(self.gh),
                "--operational",
            ]
        )
        self.assertTrue(platform_controller.operational_refresh_roots(args))
        identity_file = self.directory / "signer-identity"
        identity_file.write_text("platform-test-signer\n", encoding="utf-8")
        self.assertEqual(platform_controller.resolve_signer_identity(args), "platform-test-signer")
        with self.assertRaises(platform_controller.ControllerError):
            platform_controller.resolve_cli_clock_health(
                parser.parse_args(
                    [
                        "--work-dir",
                        str(self.work),
                        "--state-file",
                        str(self.state_file),
                        "--trust-dir",
                        str(self.trust_dir),
                        "--allowed-signers",
                        str(self.allowed),
                        "--signer-identity",
                        "platform-test-signer",
                        "--operational",
                        "--clock-status",
                        "reliable",
                    ]
                )
            )

        self._seed_roots(NOW - timedelta(hours=24))
        due = self._run(self._empty_transport(), work_dir=self.directory / "due-no-refresh")
        self.assertEqual(due["outcome"], platform_controller.OUTCOME_NONE)
        meta = json.loads((self.trust_dir / platform_provenance.TRUST_ROOT_META_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(meta["retrieved_at"], platform_controller.utc_timestamp(NOW - timedelta(hours=24)))

        refreshed_root = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","refresh":true}\n'

        def refresh_ok(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 0, refreshed_root, b"")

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
            work_dir=self.directory / "operational-refresh",
            provenance_policy=success_policy,
            refresh_roots=True,
        )
        self.assertEqual(refreshed["outcome"], platform_controller.OUTCOME_NONE)
        meta_refreshed = json.loads(
            (self.trust_dir / platform_provenance.TRUST_ROOT_META_FILENAME).read_text(encoding="utf-8")
        )
        self.assertEqual(meta_refreshed["retrieved_at"], platform_controller.utc_timestamp(NOW))

        def refresh_fail(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, 1, b"", b"unavailable")

        self._seed_roots(NOW - timedelta(hours=25))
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
            work_dir=self.directory / "failed-refresh-age",
            provenance_policy=failed_policy,
            refresh_roots=True,
        )
        self.assertEqual(retained["outcome"], platform_controller.OUTCOME_NONE)
        meta_after = json.loads((self.trust_dir / platform_provenance.TRUST_ROOT_META_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(meta_after["retrieved_at"], platform_controller.utc_timestamp(NOW - timedelta(hours=25)))

        self._seed_roots(NOW - timedelta(days=7))
        expired = self._run(
            self._empty_transport(),
            work_dir=self.directory / "seven-day",
            provenance_policy=failed_policy,
            refresh_roots=True,
        )
        self.assertEqual(expired["outcome"], platform_controller.OUTCOME_DEFERRED)

        unreliable = self._run(
            self._empty_transport(),
            work_dir=self.directory / "unreliable-refresh",
            clock_health=platform_controller.ClockHealth(status=platform_controller.CLOCK_UNKNOWN, now=NOW),
            refresh_roots=True,
        )
        self.assertEqual(unreliable["outcome"], platform_controller.OUTCOME_DEFERRED)


class RepeatedBackoffTest(ControllerFixture):
    def _delay_seconds(self, result: dict) -> int:
        eligible = platform_authorization.parse_utc_timestamp(str(result["next_eligible_at"]), "next_eligible_at")
        clock_now = NOW
        return int((eligible - clock_now).total_seconds())

    def test_repeated_failures_grow_persist_and_recover(self) -> None:
        limited = self._empty_transport()
        limited.rate_limit_remaining = 0
        first = self._run(limited)
        self.assertEqual(first["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(limited.calls, [])
        self.assertEqual(self._delay_seconds(first), 60)
        cache = json.loads((self.work / platform_controller.CACHE_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(cache["consecutive_failures"], 1)

        held = self._empty_transport()
        held.rate_limit_remaining = 0
        blocked = self._run(held)
        self.assertEqual(blocked["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(held.calls, [])
        self.assertEqual(blocked["next_eligible_at"], first["next_eligible_at"])

        later = platform_controller.ClockHealth(
            status=platform_controller.CLOCK_RELIABLE,
            now=NOW + timedelta(seconds=60),
        )
        second_transport = self._empty_transport()
        second_transport.rate_limit_remaining = 0
        second = self._run(second_transport, clock_health=later)
        self.assertEqual(second["outcome"], platform_controller.OUTCOME_DEFERRED)
        second_eligible = platform_authorization.parse_utc_timestamp(str(second["next_eligible_at"]), "next_eligible_at")
        self.assertEqual(int((second_eligible - later.now).total_seconds()), 120)
        cache = json.loads((self.work / platform_controller.CACHE_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(cache["consecutive_failures"], 2)

        class ForbiddenTransport(type(self._empty_transport())):
            def get_json(self, url: str, *, etag: str | None = None) -> dict[str, object]:
                self.calls.append(url)
                self.rate_limit_remaining = 0
                raise __import__("platform_consumer").ConsumerError("GitHub rate limit or access restriction")

        http_dir = self.directory / "http-403"
        http_dir.mkdir()
        forbidden = ForbiddenTransport()
        from test_consumer import repo_urls

        repo_urls(forbidden, [])
        http_first = self._run(forbidden, work_dir=http_dir)
        self.assertEqual(http_first["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertGreaterEqual(len(forbidden.calls), 1)
        http_later = platform_controller.ClockHealth(
            status=platform_controller.CLOCK_RELIABLE,
            now=NOW + timedelta(seconds=60),
        )
        forbidden_again = ForbiddenTransport()
        repo_urls(forbidden_again, [])
        http_second = self._run(forbidden_again, work_dir=http_dir, clock_health=http_later)
        self.assertEqual(http_second["outcome"], platform_controller.OUTCOME_DEFERRED)
        http_eligible = platform_authorization.parse_utc_timestamp(str(http_second["next_eligible_at"]), "next_eligible_at")
        self.assertEqual(int((http_eligible - http_later.now).total_seconds()), 120)

        retry_dir = self.directory / "retry-after"
        retry_dir.mkdir()
        guided = self._empty_transport()
        guided.rate_limit_remaining = 0
        guided.retry_after = "90"
        retry = self._run(guided, work_dir=retry_dir)
        self.assertEqual(self._delay_seconds(retry), 90)

        reset_dir = self.directory / "reset"
        reset_dir.mkdir()
        reset = self._empty_transport()
        reset.rate_limit_remaining = 0
        reset.rate_limit_reset = str(int((NOW + timedelta(seconds=150)).timestamp()))
        reset_result = self._run(reset, work_dir=reset_dir)
        self.assertEqual(self._delay_seconds(reset_result), 150)

        invalid_dir = self.directory / "invalid-meta"
        invalid_dir.mkdir()
        invalid = self._empty_transport()
        invalid.rate_limit_remaining = 0
        invalid.retry_after = "soon"
        invalid.rate_limit_reset = "later"
        invalid_result = self._run(invalid, work_dir=invalid_dir)
        self.assertEqual(self._delay_seconds(invalid_result), 60)

        recovered = self._run(
            self._empty_transport(),
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW + timedelta(seconds=180),
            ),
        )
        self.assertEqual(recovered["outcome"], platform_controller.OUTCOME_NONE)
        recovered_cache = json.loads((self.work / platform_controller.CACHE_FILENAME).read_text(encoding="utf-8"))
        self.assertIsNone(recovered_cache["next_eligible_at"])

        excessive = self.work / platform_controller.CACHE_FILENAME
        payload = json.loads(excessive.read_text(encoding="utf-8"))
        payload["next_eligible_at"] = platform_controller.utc_timestamp(NOW + timedelta(days=3))
        excessive.write_bytes(platform_authorization.canonical_json_bytes(payload))
        held_transport = self._empty_transport()
        unbounded = self._run(
            held_transport,
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW + timedelta(seconds=200),
            ),
        )
        self.assertEqual(unbounded["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(held_transport.calls, [])

    def test_four_failures_grow_until_the_hourly_cap(self) -> None:
        delays = []
        clock_now = NOW
        for expected_failures, expected_delay in ((1, 60), (2, 120), (3, 240), (4, 480)):
            limited = self._empty_transport()
            limited.rate_limit_remaining = 0
            result = self._run(
                limited,
                clock_health=platform_controller.ClockHealth(
                    status=platform_controller.CLOCK_RELIABLE,
                    now=clock_now,
                ),
            )
            self.assertEqual(result["outcome"], platform_controller.OUTCOME_DEFERRED)
            self.assertEqual(limited.calls, [])
            eligible = platform_authorization.parse_utc_timestamp(str(result["next_eligible_at"]), "next_eligible_at")
            delay = int((eligible - clock_now).total_seconds())
            delays.append(delay)
            self.assertEqual(delay, expected_delay)
            cache = json.loads((self.work / platform_controller.CACHE_FILENAME).read_text(encoding="utf-8"))
            self.assertEqual(cache["consecutive_failures"], expected_failures)
            clock_now = eligible
        self.assertEqual(delays, [60, 120, 240, 480])
        capped = platform_controller.bounded_delay_seconds(
            retry_after=None,
            reset_at=None,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            failures=8,
        )
        self.assertEqual(capped, platform_controller.MAX_BACKOFF_S)

    def test_long_server_restriction_is_honored_across_restart(self) -> None:
        guided = self._empty_transport()
        guided.rate_limit_remaining = 0
        guided.retry_after = "7200"
        first = self._run(guided)
        self.assertEqual(first["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(self._delay_seconds(first), 7200)
        held = self._empty_transport()
        blocked = self._run(
            held,
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW + timedelta(minutes=5),
            ),
        )
        self.assertEqual(blocked["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(held.calls, [])
        self.assertEqual(blocked["next_eligible_at"], first["next_eligible_at"])
        recovered = self._run(
            self._empty_transport(),
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW + timedelta(seconds=7200),
            ),
        )
        self.assertEqual(recovered["outcome"], platform_controller.OUTCOME_NONE)
        self.assertGreaterEqual(int(recovered.get("request_count") or 0), 1)

        day = self._empty_transport()
        day.rate_limit_remaining = 0
        day.retry_after = "86400"
        day_result = self._run(day, work_dir=self.directory / "day-retry")
        day_eligible = platform_authorization.parse_utc_timestamp(str(day_result["next_eligible_at"]), "next_eligible_at")
        self.assertEqual(int((day_eligible - NOW).total_seconds()), 86400)

        longer = self._empty_transport()
        longer.rate_limit_remaining = 0
        longer.retry_after = "90000"
        longer_result = self._run(longer, work_dir=self.directory / "longer-retry")
        longer_eligible = platform_authorization.parse_utc_timestamp(str(longer_result["next_eligible_at"]), "next_eligible_at")
        self.assertEqual(int((longer_eligible - NOW).total_seconds()), 90000)

        excessive = self._empty_transport()
        excessive.rate_limit_remaining = 0
        excessive.retry_after = "999999"
        honored = self._run(excessive, work_dir=self.directory / "excessive-retry")
        eligible = platform_authorization.parse_utc_timestamp(str(honored["next_eligible_at"]), "next_eligible_at")
        self.assertEqual(int((eligible - NOW).total_seconds()), 999999)
        held = self._empty_transport()
        blocked = self._run(
            held,
            work_dir=self.directory / "excessive-retry",
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=NOW + timedelta(hours=2),
            ),
        )
        self.assertEqual(blocked["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(held.calls, [])
        recovered_at = NOW + timedelta(seconds=999999)
        self._seed_roots(recovered_at - timedelta(hours=1))
        recovered_long = self._run(
            self._empty_transport(),
            work_dir=self.directory / "excessive-retry",
            clock_health=platform_controller.ClockHealth(
                status=platform_controller.CLOCK_RELIABLE,
                now=recovered_at,
            ),
        )
        self.assertEqual(recovered_long["outcome"], platform_controller.OUTCOME_NONE)
        self.assertGreaterEqual(int(recovered_long.get("request_count") or 0), 1)
        self._seed_roots(NOW - timedelta(hours=1))

        reset_dir = self.directory / "future-reset"
        reset_dir.mkdir()
        reset = self._empty_transport()
        reset.rate_limit_remaining = 0
        reset.rate_limit_reset = str(int((NOW + timedelta(seconds=90000)).timestamp()))
        reset_result = self._run(reset, work_dir=reset_dir)
        reset_eligible = platform_authorization.parse_utc_timestamp(str(reset_result["next_eligible_at"]), "next_eligible_at")
        self.assertEqual(int((reset_eligible - NOW).total_seconds()), 90000)

        negative = platform_controller.bounded_delay_seconds(
            retry_after="-5",
            reset_at=None,
            clock=platform_authorization.TrustedClock(now=NOW, reliable=True),
            failures=1,
        )
        self.assertEqual(negative, platform_controller.MIN_BACKOFF_S)

        unsafe = self._empty_transport()
        unsafe.rate_limit_remaining = 0
        unsafe.retry_after = "9" * 40
        unsafe_result = self._run(unsafe, work_dir=self.directory / "unsafe-retry")
        self.assertEqual(unsafe_result["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertIn("cannot be represented safely", str(unsafe_result["reason"]))
        held_unsafe = self._empty_transport()
        still_unsafe = self._run(held_unsafe, work_dir=self.directory / "unsafe-retry")
        self.assertEqual(still_unsafe["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(held_unsafe.calls, [])

        corrupt_dir = self.directory / "corrupt-eligibility"
        corrupt_dir.mkdir()
        self._run(self._empty_transport(), work_dir=corrupt_dir)
        corrupt_path = corrupt_dir / platform_controller.CACHE_FILENAME
        corrupt = json.loads(corrupt_path.read_text(encoding="utf-8"))
        corrupt["next_eligible_at"] = "not-a-timestamp"
        corrupt_path.write_text(json.dumps(corrupt), encoding="utf-8")
        corrupt_transport = self._empty_transport()
        corrupt_result = self._run(corrupt_transport, work_dir=corrupt_dir)
        self.assertEqual(corrupt_result["outcome"], platform_controller.OUTCOME_DEFERRED)
        self.assertEqual(corrupt_transport.calls, [])
        self.assertIn("eligibility is corrupted", str(corrupt_result["reason"]))


class SystemdAndIacStaticTest(unittest.TestCase):
    def test_service_timer_and_defaults(self) -> None:
        service = SERVICE_TEMPLATE.read_text(encoding="utf-8")
        timer = TIMER_TEMPLATE.read_text(encoding="utf-8")
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        self.assertIn("Type=oneshot", service)
        self.assertIn("User={{ platform_verify_user }}", service)
        self.assertIn("--operational", service)
        self.assertNotIn("--clock-status reliable", service)
        self.assertNotIn("--refresh-roots", service)
        self.assertIn("--timedatectl", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertIn("PrivateTmp=true", service)
        self.assertIn("ProtectSystem=strict", service)
        self.assertIn("ProtectHome=true", service)
        self.assertIn("ReadWritePaths={{ platform_verify_state_dir }}", service)
        self.assertIn("CapabilityBoundingSet=", service)
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", service)
        self.assertIn("TimeoutStartSec={{ platform_verify_timeout_start_sec }}", service)
        self.assertIn("UMask=0077", service)
        self.assertNotIn("sudo", service)
        self.assertNotIn("platform_deploy", service)
        self.assertNotIn("GH_TOKEN", service)
        self.assertNotIn("/home/", service)
        self.assertIn("OnUnitActiveSec={{ platform_verify_on_unit_active_sec }}", timer)
        self.assertIn("Persistent=false", timer)
        self.assertIn("OnBootSec={{ platform_verify_on_boot_sec }}", timer)
        self.assertEqual(defaults["platform_verify_user"], "platform-verify")
        self.assertEqual(defaults["platform_verify_on_unit_active_sec"], "5min")
        self.assertFalse(defaults["platform_verify_activate"])
        self.assertEqual(defaults["platform_verify_gh_pin"], "{{ platform_verify_policy_dir }}/gh.sha256")
        self.assertNotIn("platform_verify_gh_sha256", defaults)
        self.assertEqual(defaults["platform_verify_root"], "/srv/platform/verifier")
        self.assertEqual(defaults["platform_verify_state_parent"], "/var/lib/personal-ai-platform")
        self.assertEqual(defaults["platform_verify_state_dir"], "{{ platform_verify_state_parent }}/verifier")
        self.assertEqual(defaults["platform_verify_policy_dir"], "/etc/personal-ai-platform/verifier")
        self.assertNotIn("/srv/platform/controller/venv", service)
        self.assertIn("{{ platform_verify_root }}/venv/bin/python -I", service)
        self.assertIn("--gh-pin {{ platform_verify_gh_pin }}", service)

    def test_install_activation_and_ordinary_deploy_separation(self) -> None:
        install = INSTALL_TASKS.read_text(encoding="utf-8")
        activate = ACTIVATE_TASKS.read_text(encoding="utf-8")
        disable = DISABLE_TASKS.read_text(encoding="utf-8")
        manage = MANAGE_PLATFORM.read_text(encoding="utf-8")
        self.assertIn("platform_verify_activate: false", (ROOT / "ansible" / "playbooks" / "install-verification.yml").read_text(encoding="utf-8"))
        self.assertNotIn("enabled: true", install)
        self.assertIn("--check-source", install)
        self.assertIn("--install-revision", install)
        self.assertIn("--check-selection", install)
        self.assertLess(install.index("--install-revision"), install.index("--check-selection"))
        self.assertNotIn("Install verifier modules from the selected trusted revision", install)
        self.assertIn("Refuse operator-owned controller paths", install)
        self.assertIn("platform_verify.py", activate)
        self.assertIn("--gh-pin", activate)
        self.assertNotIn("--gh-sha256", activate)
        self.assertIn("enabled: true", activate)
        self.assertIn("Disable the verification timer when prerequisites are missing", activate)
        self.assertLess(
            activate.index("Disable the verification timer when prerequisites are missing"),
            activate.index("Enable and start the verification timer"),
        )
        self.assertIn("enabled: false", disable)
        self.assertNotIn("platform_verify", manage)
        self.assertNotIn("install-verification.yml", manage)
        self.assertIn("Refuse operator-owned controller paths", install)
        directories = (ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "directories.yml").read_text(encoding="utf-8")
        runtime = (ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "protect_runtime.yml").read_text(encoding="utf-8")
        qualify = (ROOT / "ansible" / "playbooks" / "qualify-verification-filesystem.yml").read_text(encoding="utf-8")
        self.assertIn("import_tasks: directories.yml", install)
        self.assertIn("import_tasks: protect_runtime.yml", install)
        self.assertLess(install.index("import_tasks: directories.yml"), install.index("--install-revision"))
        self.assertLess(install.index("--install-revision"), install.index("import_tasks: protect_runtime.yml"))
        self.assertIn("platform_verify_state_parent", directories)
        self.assertLess(directories.index("platform_verify_state_parent"), directories.index("platform_verify_state_dir"))
        self.assertNotIn("recurse:", directories)
        self.assertNotIn("recurse:", runtime)
        self.assertNotIn("recurse: true", install)
        self.assertIn("follow: false", directories)
        self.assertIn("follow: false", runtime)
        self.assertIn("--check-runtime-protection", runtime)
        self.assertIn("tasks_from: directories.yml", qualify)
        self.assertIn("tasks_from: protect_runtime.yml", qualify)
        self.assertNotIn("install-verification.yml", qualify)
        self.assertNotIn("systemd", qualify)
        for path in [
            ROOT / "ansible" / "playbooks" / "install-verification.yml",
            ROOT / "ansible" / "playbooks" / "activate-verification.yml",
            ROOT / "ansible" / "playbooks" / "disable-verification.yml",
            ROOT / "ansible" / "playbooks" / "qualify-verification-filesystem.yml",
            ROOT / "ansible" / "playbooks" / "provision-verification-gh.yml",
            ROOT / "ansible" / "playbooks" / "qualify-verification-gh.yml",
            ROOT / "ansible" / "playbooks" / "provision-verification-signer-policy.yml",
            ROOT / "ansible" / "playbooks" / "qualify-verification-signer-policy.yml",
            ROOT / "ansible" / "playbooks" / "acquire-verification-trust-roots.yml",
            ROOT / "ansible" / "playbooks" / "qualify-verification-trust-roots.yml",
            ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "provision_gh.yml",
            ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "provision_signer_policy.yml",
            DEFAULTS,
            INSTALL_TASKS,
            ACTIVATE_TASKS,
            DISABLE_TASKS,
            ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "directories.yml",
            ROOT / "ansible" / "roles" / "platform_verify" / "tasks" / "protect_runtime.yml",
        ]:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertIsNotNone(loaded, path.name)

    def test_runtime_protection_fails_closed_for_missing_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-runtime-protect-") as raw:
            missing = platform_verify.evaluate_runtime_protection(pathlib.Path(raw), "a" * 40)
            self.assertFalse(missing["ready"])
            self.assertTrue(any("missing or unsafe" in item for item in missing["reasons"]))

    def test_runtime_protection_rejects_unprivileged_runtime_owner(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX ownership is required for runtime protection acceptance")
        with tempfile.TemporaryDirectory(prefix="platform-runtime-owner-") as raw:
            runtime = pathlib.Path(raw) / "venvs" / ("a" * 40)
            (runtime / "bin").mkdir(parents=True)
            ordinary = runtime / "ordinary.txt"
            ordinary.write_text("data\n", encoding="utf-8")
            ordinary.chmod(0o644)
            rejected = platform_verify.evaluate_runtime_protection(pathlib.Path(raw), "a" * 40)
            self.assertFalse(rejected["ready"])
            self.assertTrue(any("root-controlled" in item for item in rejected["reasons"]))

    def test_readiness_fails_closed_without_production_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-ready-") as raw:
            root = pathlib.Path(raw)
            source = root / "current"
            (source / "ops").mkdir(parents=True)
            for name in platform_verify.VERIFIER_MODULES:
                (source / "ops" / name).write_text("print('x')\n", encoding="utf-8")
            python = pathlib.Path(sys.executable)
            gh = root / "gh"
            gh.write_bytes(b"gh-bytes")
            ssh_keygen = root / "ssh-keygen"
            ssh_keygen.write_text("ssh\n", encoding="utf-8")
            timedatectl = root / "timedatectl"
            timedatectl.write_text("time\n", encoding="utf-8")
            key = generate_test_key(root, "ready-signer")
            allowed, identity = write_policy(root, pathlib.Path(str(key) + ".pub"))
            state = root / "authorization-state.json"
            platform_promotion.write_state_atomic(state, platform_promotion.bootstrap_state())
            trust = root / "trust"
            work = root / "work"
            trust.mkdir()
            work.mkdir()
            digest = platform_authorization.sha256_file(gh)
            pin = root / "gh.sha256"
            pin.write_bytes((digest + "\n").encode("ascii"))
            config = {
                "source_root": str(source),
                "python_executable": str(python),
                "gh_executable": str(gh),
                "gh_pin": str(pin),
                "ssh_keygen": str(ssh_keygen),
                "timedatectl": str(timedatectl),
                "allowed_signers": str(allowed),
                "signer_identity_file": str(identity),
                "state_file": str(state),
                "trust_dir": str(trust),
                "work_dir": str(work),
            }
            ready = platform_verify.evaluate_readiness(config)
            if os.name != "nt":
                gh.chmod(0o755)
                pin.chmod(0o644)
                ready = platform_verify.evaluate_readiness(config)
            self.assertTrue(ready["installation_ready"], ready)
            self.assertFalse(ready["deployment_ready"])
            self.assertFalse(ready["apply_authorized"])
            if os.name == "nt":
                self.assertTrue(ready["ready"], ready)
            else:
                self.assertFalse(ready["ready"], ready)

            missing_pin = platform_verify.evaluate_readiness({**config, "gh_pin": str(root / "missing.sha256")})
            self.assertFalse(missing_pin["ready"])
            self.assertTrue(missing_pin["installation_ready"], missing_pin)
            self.assertTrue(missing_pin["reasons"])

            missing_state = platform_verify.evaluate_readiness(
                {**config, "state_file": str(root / "missing-state.json")}
            )
            self.assertFalse(missing_state["ready"])
            self.assertTrue(missing_state["installation_ready"], missing_state)
            self.assertFalse((root / "missing-state.json").exists())

            uninitialized = root / "uninitialized-state.json"
            platform_promotion.write_state_atomic(uninitialized, platform_promotion.empty_uninitialized_state())
            uninitialized_ready = platform_verify.evaluate_readiness({**config, "state_file": str(uninitialized)})
            self.assertFalse(uninitialized_ready["ready"])
            self.assertTrue(any("uninitialized" in item for item in uninitialized_ready["reasons"]))

            operator = platform_verify.evaluate_readiness(
                {**config, "source_root": "/srv/platform/controller/revisions/" + ("a" * 40)}
            )
            self.assertFalse(operator["ready"])

    def test_readiness_accepts_installed_current_symlink(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX verifier layout is required for installed current-selector readiness")
        with tempfile.TemporaryDirectory(prefix="platform-ready-link-") as raw:
            root = pathlib.Path(raw)
            revision = root / "revisions" / ("a" * 40)
            (revision / "ops").mkdir(parents=True)
            for name in platform_verify.VERIFIER_MODULES:
                (revision / "ops" / name).write_text("print('x')\n", encoding="utf-8")
            current = root / "current"
            runtime = root / "venvs" / ("a" * 40)
            created = subprocess.run(
                [sys.executable, "-m", "venv", "--without-pip", str(runtime)],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            venv = root / "venv"
            try:
                current.symlink_to(revision, target_is_directory=True)
                venv.symlink_to(runtime, target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks are required for installed current-selector readiness")
            python = venv / "bin" / "python"
            if os.name == "nt":
                python = venv / "Scripts" / "python.exe"
            gh = root / "gh"
            gh.write_bytes(b"gh-bytes")
            if os.name != "nt":
                gh.chmod(0o755)
            ssh_keygen = root / "ssh-keygen"
            ssh_keygen.write_text("ssh\n", encoding="utf-8")
            timedatectl = root / "timedatectl"
            timedatectl.write_text("time\n", encoding="utf-8")
            key = generate_test_key(root, "ready-link-signer")
            allowed, identity = write_policy(root, pathlib.Path(str(key) + ".pub"))
            state = root / "authorization-state.json"
            platform_promotion.write_state_atomic(state, platform_promotion.bootstrap_state())
            trust = root / "trust"
            work = root / "work"
            trust.mkdir()
            work.mkdir()
            (root / "gh.sha256").write_bytes((platform_authorization.sha256_file(gh) + "\n").encode("ascii"))
            linked = platform_verify.evaluate_readiness(
                {
                    "source_root": str(current),
                    "python_executable": str(python),
                    "gh_executable": str(gh),
                    "gh_pin": str(root / "gh.sha256"),
                    "ssh_keygen": str(ssh_keygen),
                    "timedatectl": str(timedatectl),
                    "allowed_signers": str(allowed),
                    "signer_identity_file": str(identity),
                    "state_file": str(state),
                    "trust_dir": str(trust),
                    "work_dir": str(work),
                }
            )
            self.assertTrue(linked["installation_ready"], linked)
            self.assertFalse(linked["ready"], linked)

    def test_controller_source_keeps_apply_boundary(self) -> None:
        source = (ROOT / "ops" / "platform_controller.py").read_text(encoding="utf-8")
        self.assertNotIn("load_staging_record", source)
        self.assertNotIn("platform_deploy", source)
        self.assertNotIn("bootstrap=True", source)
        self.assertIn("--operational", source)
        clock = (ROOT / "ops" / "platform_clock.py").read_text(encoding="utf-8")
        self.assertNotIn("discovery-cache.json", clock)
        self.assertIn("NTPSynchronized", clock)

    def test_source_revision_must_be_clean_and_approved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-source-") as raw:
            repo = pathlib.Path(raw) / "repo"
            repo.mkdir()
            init_repo(repo)
            ops = repo / "ops"
            ops.mkdir()
            for name in platform_verify.VERIFIER_MODULES:
                shutil.copy2(ROOT / "ops" / name, ops / name)
            git(repo, "add", "--", "ops")
            git(repo, "commit", "-m", "verifier source")
            revision = git(repo, "rev-parse", "HEAD").stdout.strip()
            accepted = platform_verify.evaluate_source_revision(repo, revision)
            self.assertTrue(accepted["ready"], accepted)

            wrong = platform_verify.evaluate_source_revision(repo, "b" * 40)
            self.assertFalse(wrong["ready"])

            (ops / "platform_verify.py").write_text("print('dirty')\n", encoding="utf-8")
            dirty = platform_verify.evaluate_source_revision(repo, revision)
            self.assertFalse(dirty["ready"])

    def test_isolated_controller_help_resolves_sibling_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-isolated-") as raw:
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            env["PYTHONNOUSERSITE"] = "1"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "ops" / "platform_controller.py"), "--help"],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
                cwd=raw,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--operational", result.stdout)
            verify = subprocess.run(
                [sys.executable, "-I", str(ROOT / "ops" / "platform_verify.py"), "--help"],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
                cwd=raw,
                env=env,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("--check-source", verify.stdout)

    def _source_repo(self, raw: str) -> tuple[pathlib.Path, str]:
        repo = pathlib.Path(raw) / "repo"
        repo.mkdir()
        init_repo(repo)
        ops = repo / "ops"
        ops.mkdir()
        for name in platform_verify.VERIFIER_MODULES:
            shutil.copy2(ROOT / "ops" / name, ops / name)
        (repo / "ops" / "platform_deploy.py").write_text((ROOT / "ops" / "platform_deploy.py").read_text(encoding="utf-8"), encoding="utf-8")
        git(repo, "add", "--", "ops")
        git(repo, "commit", "-m", "verifier source")
        return repo, git(repo, "rev-parse", "HEAD").stdout.strip()

    def test_install_reuses_valid_revision_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="platform-install-") as raw:
            if os.name == "nt":
                self.skipTest("POSIX verifier layout is required for selection installation tests")
            repo, revision = self._source_repo(raw)
            verifier = pathlib.Path(raw) / "verifier"
            verifier.mkdir()
            try:
                probe = verifier / "probe"
                probe.symlink_to(verifier, target_is_directory=True)
                probe.unlink()
            except OSError:
                self.skipTest("directory symlinks are required for verifier selection tests")
            first = platform_verify.install_revision(
                verifier_root=verifier,
                source_root=repo,
                revision=revision,
                python_executable=pathlib.Path(sys.executable),
            )
            self.assertTrue(first["ready"], first)
            self.assertFalse(first["reused"])
            self.assertFalse(first["timer_enabled"])
            current = verifier / "current"
            venv = verifier / "venv"
            before_current = current.lstat()
            before_venv = venv.lstat()
            second = platform_verify.install_revision(
                verifier_root=verifier,
                source_root=repo,
                revision=revision,
                python_executable=pathlib.Path(sys.executable),
            )
            self.assertTrue(second["reused"], second)
            after_current = current.lstat()
            after_venv = venv.lstat()
            self.assertEqual(after_current.st_ino, before_current.st_ino)
            self.assertEqual(after_current.st_mtime_ns, before_current.st_mtime_ns)
            self.assertEqual(after_venv.st_ino, before_venv.st_ino)
            self.assertEqual(after_venv.st_mtime_ns, before_venv.st_mtime_ns)
            self.assertEqual(os.readlink(current), os.readlink(current))
            self.assertTrue(current.is_symlink())
            self.assertTrue(venv.is_symlink())
            original = (verifier / "revisions" / revision / "ops" / "platform_verify.py").read_bytes()
            (verifier / "revisions" / revision / "ops" / "platform_verify.py").write_text("print('changed')\n", encoding="utf-8")
            with self.assertRaises(platform_verify.VerifierInstallError):
                platform_verify.install_revision(
                    verifier_root=verifier,
                    source_root=repo,
                    revision=revision,
                    python_executable=pathlib.Path(sys.executable),
                )
            self.assertEqual(
                (verifier / "revisions" / revision / "ops" / "platform_verify.py").read_text(encoding="utf-8"),
                "print('changed')\n",
            )
            self.assertNotEqual(original, b"print('changed')\n")

            other = "b" * 40
            other_source = verifier / "revisions" / other
            (other_source / "ops").mkdir(parents=True)
            for name in platform_verify.VERIFIER_MODULES:
                shutil.copy2(ROOT / "ops" / name, other_source / "ops" / name)
            other_runtime = verifier / "venvs" / other
            created = subprocess.run(
                [sys.executable, "-m", "venv", "--without-pip", str(other_runtime)],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            (verifier / "venv").unlink()
            (verifier / "venv").symlink_to(other_runtime, target_is_directory=True)
            mismatched = platform_verify.evaluate_selection(verifier)
            self.assertFalse(mismatched["ready"])
            self.assertTrue(any("do not match" in item for item in mismatched["reasons"]))
            restored = platform_verify.select_revision(verifier, revision)
            self.assertTrue(restored["ready"], restored)

            (verifier / "venv").unlink()
            interrupted = platform_verify.evaluate_selection(verifier)
            self.assertFalse(interrupted["ready"])
            recovered = platform_verify.select_revision(verifier, revision)
            self.assertTrue(recovered["ready"], recovered)

            marker = (repo / "ops" / "platform_clock.py").read_text(encoding="utf-8")
            (repo / "ops" / "platform_clock.py").write_text(marker + "\n", encoding="utf-8")
            git(repo, "add", "--", "ops/platform_clock.py")
            git(repo, "commit", "-m", "verifier upgrade")
            upgraded_revision = git(repo, "rev-parse", "HEAD").stdout.strip()
            upgraded = platform_verify.install_revision(
                verifier_root=verifier,
                source_root=repo,
                revision=upgraded_revision,
                python_executable=pathlib.Path(sys.executable),
            )
            self.assertTrue(upgraded["ready"], upgraded)
            self.assertEqual((verifier / "current").resolve().name, upgraded_revision)
            self.assertEqual((verifier / "venv").resolve().name, upgraded_revision)
            self.assertTrue((verifier / "revisions" / revision).is_dir())
            with self.assertRaises(platform_verify.VerifierInstallError):
                platform_verify.select_revision(verifier, "c" * 40)
            self.assertEqual((verifier / "current").resolve().name, upgraded_revision)
            self.assertEqual((verifier / "venv").resolve().name, upgraded_revision)


if __name__ == "__main__":
    unittest.main()
