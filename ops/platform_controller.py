#!/usr/bin/env python3
"""Verification-only host controller for one bounded release cycle.

This module discovers, verifies and stages a published release. It does not
deploy, execute candidate code, acquire the mutation lock or advance
authoritative production replay state.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_candidate
import platform_consumer
import platform_gh_integrity
import platform_promotion
import platform_provenance
import platform_release
import platform_replay_state
import platform_signer_policy


CONTROLLER_SCHEMA_VERSION = 1
CACHE_SCHEMA_VERSION = 1
STAGING_SCHEMA_VERSION = 1
MAX_CACHE_BYTES = 1024 * 1024
MAX_CACHE_RELEASES = platform_consumer.MAX_PAGES * platform_consumer.PER_PAGE
MAX_BACKOFF_S = platform_consumer.MAX_LOCAL_RETRY_S
MIN_BACKOFF_S = platform_consumer.MIN_RETRY_S
CLOCK_SKEW = platform_authorization.MAX_CLOCK_SKEW
CACHE_FILENAME = "discovery-cache.json"
STAGING_RECORD_FILENAME = "staging-record.json"
STAGING_DIRNAME = "staging"
SUCCESS_MARKER_NAME = "verified.ok"

OUTCOME_NONE = "no-eligible-release"
OUTCOME_VERIFIED = "verification-completed"
OUTCOME_REVALIDATED = "previously-verified"
OUTCOME_DEFERRED = "deferred"
OUTCOME_REJECTED = "rejected"
OUTCOME_INVALID_STATE = "invalid-local-state"
OUTCOME_FAILURE = "controller-failure"

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_DEFERRED = 2

CLOCK_RELIABLE = "reliable"
CLOCK_UNRELIABLE = "unreliable"
CLOCK_UNKNOWN = "unknown"
CLOCK_STATUSES = (CLOCK_RELIABLE, CLOCK_UNRELIABLE, CLOCK_UNKNOWN)

CACHE_FIELDS = {
    "schema_version",
    "repository",
    "repository_id",
    "repository_verified",
    "url",
    "etag",
    "releases",
    "complete",
    "pages",
    "cached_at",
    "rate_limit_remaining",
    "rate_limit_reset",
    "retry_after",
    "consecutive_failures",
    "next_eligible_at",
    "last_clock_at",
}
class ControllerError(Exception):
    """Raised when the verification controller fails closed."""


@dataclass(frozen=True)
class ClockHealth:
    """Independently supplied clock health. Availability of a timestamp is not enough."""

    status: str
    now: datetime | None = None
    previous_now: datetime | None = None


def utc_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def expected_releases_url() -> str:
    return (
        f"{platform_consumer.API_ROOT}/repos/"
        f"{platform_authorization.EXPECTED_REPOSITORY}/releases"
        f"?per_page={platform_consumer.PER_PAGE}&page=1"
    )


def outcome_exit_code(outcome: str) -> int:
    if outcome in {OUTCOME_NONE, OUTCOME_VERIFIED, OUTCOME_REVALIDATED}:
        return EXIT_OK
    if outcome == OUTCOME_DEFERRED:
        return EXIT_DEFERRED
    return EXIT_FAILED


def sanitize_reason(value: object) -> str:
    return platform_release.sanitize_display(value)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for key, value in pairs:
        if key in payload:
            raise ControllerError("Persisted controller metadata is corrupted")
        payload[key] = value
    return payload


def _require_directory(path: pathlib.Path, label: str) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ControllerError(f"{label} is missing or unsafe")


def _require_regular_file(path: pathlib.Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise ControllerError(f"{label} is missing or unsafe")


def write_bytes_atomic(path: pathlib.Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_bytes(payload)
        temporary.replace(path)
    except OSError:
        if temporary.exists() and not temporary.is_symlink():
            try:
                temporary.unlink()
            except OSError:
                pass
        raise


def evaluate_clock_health(health: ClockHealth) -> platform_authorization.TrustedClock:
    if health.status not in CLOCK_STATUSES:
        raise ControllerError("Clock health status is invalid")
    if health.status != CLOCK_RELIABLE or health.now is None or health.now.tzinfo is None:
        now = health.now if health.now is not None and health.now.tzinfo is not None else datetime.now(timezone.utc)
        return platform_authorization.TrustedClock(now=now, reliable=False)
    now = health.now.astimezone(timezone.utc)
    if health.previous_now is not None:
        if health.previous_now.tzinfo is None:
            return platform_authorization.TrustedClock(now=now, reliable=False)
        previous = health.previous_now.astimezone(timezone.utc)
        if now + CLOCK_SKEW < previous:
            return platform_authorization.TrustedClock(now=now, reliable=False)
    return platform_authorization.TrustedClock(now=now, reliable=True)


def _parse_optional_timestamp(value: object, label: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ControllerError(f"{label} is invalid")
    return platform_authorization.parse_utc_timestamp(value, label)


def empty_cache() -> dict[str, Any]:
    return {
        "schema_version": CACHE_SCHEMA_VERSION,
        "repository": platform_authorization.EXPECTED_REPOSITORY,
        "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
        "repository_verified": False,
        "url": expected_releases_url(),
        "etag": None,
        "releases": [],
        "complete": False,
        "pages": 0,
        "cached_at": None,
        "rate_limit_remaining": None,
        "rate_limit_reset": None,
        "retry_after": None,
        "consecutive_failures": 0,
        "next_eligible_at": None,
        "last_clock_at": None,
    }


def validate_cache(payload: Mapping[str, Any]) -> dict[str, Any]:
    if set(payload) != CACHE_FIELDS:
        raise ControllerError("Discovery cache schema is incompatible")
    if payload.get("schema_version") != CACHE_SCHEMA_VERSION:
        raise ControllerError("Discovery cache schema is incompatible")
    if payload.get("repository") != platform_authorization.EXPECTED_REPOSITORY:
        raise ControllerError("Discovery cache repository identity is invalid")
    if payload.get("repository_id") != platform_authorization.EXPECTED_REPOSITORY_ID:
        raise ControllerError("Discovery cache repository identity is invalid")
    if not isinstance(payload.get("repository_verified"), bool):
        raise ControllerError("Discovery cache is corrupted")
    if payload.get("url") != expected_releases_url():
        raise ControllerError("Discovery cache destination is invalid")
    etag = payload.get("etag")
    if etag is not None and (not isinstance(etag, str) or len(etag) > 256):
        raise ControllerError("Discovery cache is corrupted")
    releases = payload.get("releases")
    if not isinstance(releases, list) or len(releases) > MAX_CACHE_RELEASES:
        raise ControllerError("Discovery cache is corrupted")
    if any(not isinstance(item, dict) for item in releases):
        raise ControllerError("Discovery cache is corrupted")
    if not isinstance(payload.get("complete"), bool):
        raise ControllerError("Discovery cache is corrupted")
    pages = payload.get("pages")
    if isinstance(pages, bool) or not isinstance(pages, int) or pages < 0 or pages > platform_consumer.MAX_PAGES:
        raise ControllerError("Discovery cache is corrupted")
    remaining = payload.get("rate_limit_remaining")
    if remaining is not None and (isinstance(remaining, bool) or not isinstance(remaining, int) or remaining < 0 or remaining > 10000):
        raise ControllerError("Discovery cache rate-limit metadata is invalid")
    failures = payload.get("consecutive_failures")
    if isinstance(failures, bool) or not isinstance(failures, int) or failures < 0 or failures > 32:
        raise ControllerError("Discovery cache is corrupted")
    cache = dict(payload)
    cache["cached_at"] = None if payload.get("cached_at") is None else utc_timestamp(
        platform_authorization.parse_utc_timestamp(str(payload["cached_at"]), "cached_at")
    )
    for field in ("rate_limit_reset", "retry_after", "next_eligible_at", "last_clock_at"):
        value = payload.get(field)
        if value is None:
            cache[field] = None
        elif isinstance(value, str) and field in {"rate_limit_reset", "retry_after"} and value.isdigit():
            cache[field] = value
        else:
            cache[field] = utc_timestamp(platform_authorization.parse_utc_timestamp(str(value), field))
    return cache


def load_discovery_cache(path: pathlib.Path) -> dict[str, Any]:
    if not path.exists():
        return empty_cache()
    if not path.is_file() or path.is_symlink():
        return empty_cache()
    try:
        raw = path.read_bytes()
        if len(raw) == 0 or len(raw) > MAX_CACHE_BYTES:
            return empty_cache()
        loaded = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        if not isinstance(loaded, dict):
            return empty_cache()
        return validate_cache(loaded)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ControllerError, platform_authorization.AuthorizationError):
        return empty_cache()


def persist_discovery_cache(path: pathlib.Path, cache: Mapping[str, Any]) -> None:
    validated = validate_cache(cache)
    write_bytes_atomic(path, platform_authorization.canonical_json_bytes(validated))


def cache_for_consumer(cache: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "repository_verified": cache.get("repository_verified") is True,
        "url": expected_releases_url(),
        "etag": cache.get("etag"),
        "releases": list(cache.get("releases") or []),
        "complete": cache.get("complete") is True,
        "pages": cache.get("pages") or 0,
        "consecutive_failures": cache.get("consecutive_failures") or 0,
    }


def _optional_nonnegative_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _optional_digit_or_timestamp(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return str(value)
    if not isinstance(value, str) or not value:
        return None
    if value.isdigit():
        return value
    try:
        return utc_timestamp(platform_authorization.parse_utc_timestamp(value, "delay"))
    except platform_authorization.AuthorizationError:
        return None


def bounded_delay_seconds(
    *,
    retry_after: str | None,
    reset_at: str | None,
    clock: platform_authorization.TrustedClock,
    failures: int,
) -> int:
    return platform_consumer.bounded_retry_delay_seconds(
        retry_after=retry_after,
        reset_at=reset_at,
        clock=clock,
        failures=failures,
    )


def server_retry_unsafe(
    *,
    retry_after: str | None,
    reset_at: str | None,
    clock: platform_authorization.TrustedClock,
) -> bool:
    status, _delay = platform_consumer.classify_server_retry(
        retry_after=retry_after,
        reset_at=reset_at,
        clock=clock,
    )
    return status == platform_consumer.SERVER_RETRY_UNSAFE


def persisted_eligibility_error(path: pathlib.Path) -> str | None:
    if not path.exists() or not path.is_file() or path.is_symlink():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(loaded, dict) or "next_eligible_at" not in loaded:
        return None
    value = loaded.get("next_eligible_at")
    if value is None:
        return None
    try:
        platform_authorization.parse_utc_timestamp(str(value), "next_eligible_at")
    except platform_authorization.AuthorizationError:
        return "Persisted retry eligibility is corrupted"
    return None


def rate_limit_failure(reason: object, transport: object) -> bool:
    remaining = platform_consumer.remaining_quota(transport)
    if remaining is not None and remaining <= 0:
        return True
    text = str(reason or "").lower()
    return "rate limit" in text or "access restriction" in text


def server_retry_guided(transport: object, clock: platform_authorization.TrustedClock) -> bool:
    retry_after = getattr(transport, "retry_after", None)
    reset_at = getattr(transport, "rate_limit_reset", None)
    if isinstance(retry_after, str) and retry_after.isdigit():
        return True
    return bool(isinstance(reset_at, str) and reset_at.isdigit() and clock.reliable)


def cycle_backoff_delay(
    *,
    transport: platform_consumer.ReleaseTransport,
    clock: platform_authorization.TrustedClock,
    failures: int,
    retry: Mapping[str, Any] | None = None,
) -> int:
    retry_after = getattr(transport, "retry_after", None)
    reset_at = getattr(transport, "rate_limit_reset", None)
    if server_retry_unsafe(retry_after=retry_after, reset_at=reset_at, clock=clock):
        raise ControllerError("Server retry restriction cannot be represented safely")
    delay = bounded_delay_seconds(
        retry_after=retry_after,
        reset_at=reset_at,
        clock=clock,
        failures=max(failures, 1),
    )
    retry_payload = retry if isinstance(retry, Mapping) else {}
    if server_retry_guided(transport, clock):
        return delay
    if isinstance(retry_payload.get("delay_s"), int) and not isinstance(retry_payload.get("delay_s"), bool):
        delay = max(delay, min(max(int(retry_payload["delay_s"]), MIN_BACKOFF_S), MAX_BACKOFF_S))
    return delay


def persist_rate_limit_backoff(
    cache_path: pathlib.Path,
    cache: Mapping[str, Any],
    *,
    transport: platform_consumer.ReleaseTransport,
    clock: platform_authorization.TrustedClock,
    retry: Mapping[str, Any] | None = None,
) -> str:
    updated = dict(cache)
    failures = int(updated.get("consecutive_failures") or 0) + 1
    delay = cycle_backoff_delay(transport=transport, clock=clock, failures=failures, retry=retry)
    eligible = utc_timestamp(clock.now + timedelta(seconds=delay))
    updated.update(
        {
            "schema_version": CACHE_SCHEMA_VERSION,
            "repository": platform_authorization.EXPECTED_REPOSITORY,
            "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
            "url": expected_releases_url(),
            "rate_limit_remaining": _optional_nonnegative_int(
                getattr(transport, "rate_limit_remaining", updated.get("rate_limit_remaining"))
            ),
            "rate_limit_reset": _optional_digit_or_timestamp(
                getattr(transport, "rate_limit_reset", updated.get("rate_limit_reset"))
            ),
            "retry_after": _optional_digit_or_timestamp(getattr(transport, "retry_after", None)),
            "consecutive_failures": min(failures, 32),
            "next_eligible_at": eligible,
            "last_clock_at": utc_timestamp(clock.now),
        }
    )
    persist_discovery_cache(cache_path, updated)
    return eligible


def load_authoritative_state(
    path: pathlib.Path,
    *,
    operational: bool = False,
) -> platform_promotion.TrustedAuthorizationState:
    if operational:
        try:
            return platform_replay_state.require_operational_replay_state(path)["state"]
        except platform_replay_state.ReplayStateError as exc:
            raise ControllerError(str(exc)) from exc
    if not path.exists():
        raise ControllerError("Trusted authorization state is missing")
    try:
        return platform_promotion.load_state_file(path, bootstrap=False)
    except platform_promotion.PromotionError as exc:
        raise ControllerError(str(exc)) from exc


def snapshot_authoritative_state(path: pathlib.Path, *, operational: bool = False) -> bytes:
    if operational:
        try:
            return platform_replay_state.require_operational_replay_state(path)["payload"]
        except platform_replay_state.ReplayStateError as exc:
            raise ControllerError(str(exc)) from exc
    _require_regular_file(path, "Trusted authorization state")
    return path.read_bytes()


def evaluate_trust_roots(
    trust_dir: pathlib.Path,
    policy: platform_provenance.LiveProvenancePolicy,
    *,
    refresh: bool,
) -> dict[str, Any]:
    try:
        return platform_provenance.evaluate_trusted_root_cache(trust_dir, policy, refresh=refresh)
    except (platform_provenance.ProvenanceError, platform_authorization.AuthorizationError) as exc:
        raise ControllerError(str(exc)) from exc


def expected_staging_names(commit: str) -> tuple[str, ...]:
    return platform_promotion.expected_production_assets(commit)


def inspect_staging_directory(staging_dir: pathlib.Path, expected: tuple[str, ...]) -> None:
    _require_directory(staging_dir, "Staging directory")
    names = []
    for child in staging_dir.iterdir():
        if child.is_symlink() or not child.is_file():
            raise ControllerError("Staging contains an unexpected filesystem object")
        names.append(child.name)
    if set(names) != set(expected):
        raise ControllerError("Staging asset inventory is invalid")


def write_staging_record(path: pathlib.Path, approval: Mapping[str, Any], digests: Mapping[str, str]) -> None:
    payload = {
        "schema_version": STAGING_SCHEMA_VERSION,
        "approval_id": approval["approval_id"],
        "sequence": approval["sequence"],
        "release_tag": approval["release_tag"],
        "source_commit": approval["source_commit"],
        "staged_digests": dict(digests),
    }
    write_bytes_atomic(path, platform_authorization.canonical_json_bytes(payload))


def revalidate_staged_material(
    *,
    staging_dir: pathlib.Path,
    trust_policy: platform_authorization.TrustPolicy,
    provenance_policy: platform_provenance.LiveProvenancePolicy,
    clock: platform_authorization.TrustedClock,
    state: platform_promotion.TrustedAuthorizationState,
    provenance_verifier: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    approval_path = staging_dir / platform_authorization.APPROVAL_FILENAME
    signature_path = staging_dir / platform_authorization.APPROVAL_SIGNATURE_FILENAME
    _require_regular_file(approval_path, "Staged approval")
    _require_regular_file(signature_path, "Staged signature")
    approval = platform_authorization.verify_signed_approval(approval_path, signature_path, trust_policy)
    platform_authorization.evaluate_authorization_time(approval, clock)
    expected = expected_staging_names(str(approval["source_commit"]))
    inspect_staging_directory(staging_dir, expected)
    bundle = staging_dir / str(approval["bundle_filename"])
    manifest = staging_dir / str(approval["manifest_filename"])
    attestation = staging_dir / str(approval["attestation_filename"])
    bound_policy = replace(
        provenance_policy,
        source_commit=str(approval["source_commit"]),
        source_tree=str(approval["source_tree"]),
        clock=clock,
        workflow_run_id=str(approval["workflow_run_id"]),
        workflow_run_attempt=str(approval["workflow_run_attempt"]),
        portable_bundle_path=attestation,
        credential_free=True,
    )
    verifier = provenance_verifier or platform_authorization.verify_live_github_provenance
    provenance = verifier(bundle, manifest, attestation, bound_policy)
    platform_authorization.reconcile_candidate_authorization(
        approval=approval,
        bundle_path=bundle,
        manifest_path=manifest,
        attestation_path=attestation,
        provenance=provenance,
        policy=trust_policy,
    )
    policy = platform_promotion.evaluate_authorization_policy(approval, state, clock, bootstrap=False)
    if not policy["accepted"] and policy["outcome"] != platform_promotion.OUTCOME_ALREADY_COMPLETED:
        raise ControllerError(str(policy.get("reason") or policy["outcome"]))
    digests = {name: platform_authorization.sha256_file(staging_dir / name) for name in expected}
    return {
        "approval": approval,
        "policy": policy,
        "digests": digests,
        "deployment_authorized": False,
        "requires_revalidation_before_apply": True,
    }


def _result(
    *,
    outcome: str,
    reason: str,
    clock: platform_authorization.TrustedClock | None,
    request_count: int = 0,
    next_eligible_at: str | None = None,
    accepted: bool = False,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload = {
        "schema_version": CONTROLLER_SCHEMA_VERSION,
        "outcome": outcome,
        "accepted": accepted,
        "reason": sanitize_reason(reason),
        "deployment_authorized": False,
        "deployment_preserved": True,
        "apply_authorized": False,
        "state_advanced": False,
        "candidate_executed": False,
        "request_count": request_count,
        "next_eligible_at": next_eligible_at,
        "clock_reliable": bool(clock.reliable) if clock is not None else False,
    }
    if extra:
        payload.update(extra)
    return payload


def run_verification_cycle(
    *,
    transport: platform_consumer.ReleaseTransport,
    clock_health: ClockHealth,
    work_dir: pathlib.Path,
    state_file: pathlib.Path,
    trust_policy: platform_authorization.TrustPolicy,
    provenance_policy: platform_provenance.LiveProvenancePolicy,
    trust_dir: pathlib.Path,
    refresh_roots: bool = False,
    provenance_verifier: Callable[..., Any] | None = None,
    operational: bool = False,
) -> dict[str, Any]:
    cache_path = work_dir / CACHE_FILENAME
    staging_root = work_dir / STAGING_DIRNAME
    staging_dir = staging_root / "verified"
    record_path = work_dir / STAGING_RECORD_FILENAME
    clock = evaluate_clock_health(clock_health)
    request_count_before = getattr(transport, "request_count", None)
    calls_before = len(getattr(transport, "calls", []) or [])

    def counted() -> int:
        current = getattr(transport, "request_count", None)
        if isinstance(current, int) and isinstance(request_count_before, int):
            return max(current - request_count_before, 0)
        calls = getattr(transport, "calls", None)
        if isinstance(calls, list):
            return max(len(calls) - calls_before, 0)
        return 0

    def persist(updated: dict[str, Any]) -> None:
        persist_discovery_cache(cache_path, updated)

    def trust_policy_for_cycle() -> platform_provenance.LiveProvenancePolicy:
        bound = replace(
            provenance_policy,
            clock=clock,
            trusted_root_path=trust_dir / "trusted_root.jsonl",
            credential_free=True,
            isolated_gh_config_dir=provenance_policy.isolated_gh_config_dir or (work_dir / "gh-config"),
        )
        pathlib.Path(bound.isolated_gh_config_dir).mkdir(parents=True, exist_ok=True)
        return bound

    def defer_discovery(reason: str, next_eligible_at: str | None = None) -> dict[str, Any]:
        """Maintain trust, then return the discovery deferral.

        Discovery restrictions come from the GitHub REST API. Trust roots come
        from separate TUF repositories, so those restrictions do not suspend
        refresh. The same clock and replay-state prerequisites still apply.
        """
        if refresh_roots and clock.reliable:
            try:
                load_authoritative_state(state_file, operational=operational)
                evaluate_trust_roots(trust_dir, trust_policy_for_cycle(), refresh=True)
            except ControllerError as exc:
                reason = f"{reason}; trust maintenance unavailable: {exc}"
        return _result(
            outcome=OUTCOME_DEFERRED,
            reason=reason,
            clock=clock,
            request_count=0,
            next_eligible_at=next_eligible_at,
        )

    try:
        work_dir.mkdir(parents=True, exist_ok=True)
        eligibility_error = persisted_eligibility_error(cache_path)
        if eligibility_error:
            return defer_discovery(eligibility_error)
        cache = load_discovery_cache(cache_path)
        cached_retry = cache.get("retry_after") if isinstance(cache.get("retry_after"), str) else None
        cached_reset = cache.get("rate_limit_reset") if isinstance(cache.get("rate_limit_reset"), str) else None
        if clock.reliable and server_retry_unsafe(retry_after=cached_retry, reset_at=cached_reset, clock=clock):
            return defer_discovery("Server retry restriction cannot be represented safely")
        if not clock.reliable:
            cache["last_clock_at"] = utc_timestamp(clock.now) if clock.now.tzinfo else cache.get("last_clock_at")
            persist(cache)
            return _result(
                outcome=OUTCOME_DEFERRED,
                reason="Trusted clock is unreliable or unknown",
                clock=clock,
                request_count=0,
            )

        cache["last_clock_at"] = utc_timestamp(clock.now)
        next_eligible = _parse_optional_timestamp(cache.get("next_eligible_at"), "next_eligible_at")
        if next_eligible is not None and clock.now < next_eligible:
            persist(cache)
            return defer_discovery("Retry backoff is still in effect", utc_timestamp(next_eligible))

        try:
            state_before = snapshot_authoritative_state(state_file, operational=operational)
            state = load_authoritative_state(state_file, operational=operational)
        except ControllerError as exc:
            persist(cache)
            return _result(
                outcome=OUTCOME_INVALID_STATE,
                reason=str(exc),
                clock=clock,
            )

        bound_provenance = trust_policy_for_cycle()
        try:
            roots = evaluate_trust_roots(trust_dir, bound_provenance, refresh=refresh_roots)
        except ControllerError as exc:
            persist(cache)
            return _result(
                outcome=OUTCOME_DEFERRED,
                reason=str(exc),
                clock=clock,
                request_count=counted(),
            )
        bound_provenance = replace(
            bound_provenance,
            clock=clock,
            trusted_root_path=pathlib.Path(roots["path"]),
            trusted_root_retrieved_at=roots["retrieved_at"],
            credential_free=True,
        )

        revalidated = None
        if staging_dir.exists() or record_path.exists():
            marker = staging_dir / SUCCESS_MARKER_NAME
            if marker.exists():
                persist(cache)
                return _result(
                    outcome=OUTCOME_REJECTED,
                    reason="Staged success marker cannot bypass verification",
                    clock=clock,
                )
            try:
                revalidated = revalidate_staged_material(
                    staging_dir=staging_dir,
                    trust_policy=trust_policy,
                    provenance_policy=bound_provenance,
                    clock=clock,
                    state=state,
                    provenance_verifier=provenance_verifier,
                )
            except (
                ControllerError,
                platform_authorization.AuthorizationError,
                platform_consumer.ConsumerError,
                platform_candidate.CandidateError,
                platform_promotion.PromotionError,
            ) as exc:
                persist(cache)
                return _result(
                    outcome=OUTCOME_REJECTED,
                    reason=str(exc),
                    clock=clock,
                )

        consumer_cache = cache_for_consumer(cache)
        cycle = platform_consumer.run_discovery_cycle(
            transport=transport,
            trust_policy=trust_policy,
            provenance_policy=bound_provenance,
            staging_dir=staging_root,
            clock=clock,
            state=state,
            bootstrap=False,
            cache=consumer_cache,
            provenance_verifier=provenance_verifier,
        )
        updated_cache = dict(cache)
        cycle_cache = cycle.get("cache") if isinstance(cycle.get("cache"), dict) else {}
        updated_cache.update(
            {
                "schema_version": CACHE_SCHEMA_VERSION,
                "repository": platform_authorization.EXPECTED_REPOSITORY,
                "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
                "repository_verified": cycle_cache.get("repository_verified") is True,
                "url": expected_releases_url(),
                "etag": cycle_cache.get("etag"),
                "releases": list(cycle_cache.get("releases") or []),
                "complete": cycle_cache.get("complete") is True,
                "pages": int(cycle_cache.get("pages") or 0),
                "cached_at": utc_timestamp(clock.now),
                "rate_limit_remaining": _optional_nonnegative_int(
                    getattr(transport, "rate_limit_remaining", cache.get("rate_limit_remaining"))
                ),
                "rate_limit_reset": _optional_digit_or_timestamp(
                    getattr(transport, "rate_limit_reset", cache.get("rate_limit_reset"))
                ),
                "retry_after": _optional_digit_or_timestamp(getattr(transport, "retry_after", None)),
                "consecutive_failures": int(cycle_cache.get("consecutive_failures") or 0),
                "next_eligible_at": None,
                "last_clock_at": utc_timestamp(clock.now),
            }
        )

        if snapshot_authoritative_state(state_file, operational=operational) != state_before:
            raise ControllerError("Authoritative authorization state changed during verification")

        outcome = str(cycle.get("outcome") or "")
        if cycle.get("accepted") and cycle.get("handoff") is not None:
            handoff = platform_consumer.require_handoff(cycle["handoff"])
            verified_dir = pathlib.Path(handoff.staging_dir)
            newly_verified = revalidate_staged_material(
                staging_dir=verified_dir,
                trust_policy=trust_policy,
                provenance_policy=bound_provenance,
                clock=clock,
                state=state,
                provenance_verifier=provenance_verifier,
            )
            write_staging_record(record_path, newly_verified["approval"], newly_verified["digests"])
            persist(updated_cache)
            same_as_prior = (
                revalidated is not None
                and revalidated["approval"]["approval_id"] == newly_verified["approval"]["approval_id"]
            )
            return _result(
                outcome=OUTCOME_REVALIDATED if same_as_prior else OUTCOME_VERIFIED,
                reason=(
                    "Previously staged material remains verified"
                    if same_as_prior
                    else "Verified release staged for later independent apply revalidation"
                ),
                clock=clock,
                request_count=counted(),
                accepted=True,
                extra={
                    "approval_id": newly_verified["approval"]["approval_id"],
                    "sequence": newly_verified["approval"]["sequence"],
                    "source_commit": newly_verified["approval"]["source_commit"],
                    "requires_revalidation_before_apply": True,
                },
            )

        if revalidated is not None and outcome in {
            "no-published-release",
            "already-verified",
            "no-eligible-release",
        }:
            persist(updated_cache)
            return _result(
                outcome=OUTCOME_REVALIDATED,
                reason="Previously staged material remains verified",
                clock=clock,
                request_count=counted(),
                accepted=True,
                extra={
                    "approval_id": revalidated["approval"]["approval_id"],
                    "sequence": revalidated["approval"]["sequence"],
                    "requires_revalidation_before_apply": True,
                },
            )

        if outcome == "no-published-release":
            persist(updated_cache)
            return _result(
                outcome=OUTCOME_NONE,
                reason="No published production release is available",
                clock=clock,
                request_count=counted(),
            )

        if outcome in {"rate-limited", "incomplete-discovery"} or (
            outcome == "verification-failed" and rate_limit_failure(cycle.get("reason"), transport)
        ):
            retry = cycle.get("retry") if isinstance(cycle.get("retry"), dict) else {}
            failures = int(updated_cache.get("consecutive_failures") or 0)
            if outcome != "verification-failed":
                failures += 1
            try:
                delay = cycle_backoff_delay(
                    transport=transport,
                    clock=clock,
                    failures=max(failures, 1),
                    retry=retry,
                )
            except ControllerError as exc:
                updated_cache["consecutive_failures"] = min(max(failures, 1), 32)
                updated_cache["retry_after"] = _optional_digit_or_timestamp(getattr(transport, "retry_after", None))
                updated_cache["rate_limit_reset"] = _optional_digit_or_timestamp(
                    getattr(transport, "rate_limit_reset", updated_cache.get("rate_limit_reset"))
                )
                persist(updated_cache)
                return _result(
                    outcome=OUTCOME_DEFERRED,
                    reason=str(exc),
                    clock=clock,
                    request_count=counted(),
                )
            eligible = clock.now + timedelta(seconds=delay)
            updated_cache["consecutive_failures"] = min(max(failures, 1), 32)
            updated_cache["next_eligible_at"] = utc_timestamp(eligible)
            persist(updated_cache)
            return _result(
                outcome=OUTCOME_DEFERRED,
                reason=str(cycle.get("reason") or outcome),
                clock=clock,
                request_count=counted(),
                next_eligible_at=utc_timestamp(eligible),
            )

        persist(updated_cache)
        return _result(
            outcome=OUTCOME_REJECTED,
            reason=str(cycle.get("reason") or outcome or "Release verification failed"),
            clock=clock,
            request_count=counted(),
        )
    except OSError as exc:
        return _result(
            outcome=OUTCOME_FAILURE,
            reason="Controller persistence failed",
            clock=clock,
            request_count=counted(),
        )
    except platform_consumer.ConsumerError as exc:
        if clock.reliable and rate_limit_failure(exc, transport):
            try:
                eligible = persist_rate_limit_backoff(
                    cache_path,
                    load_discovery_cache(cache_path),
                    transport=transport,
                    clock=clock,
                )
            except ControllerError as unsafe:
                cache = load_discovery_cache(cache_path)
                cache["retry_after"] = _optional_digit_or_timestamp(getattr(transport, "retry_after", None))
                cache["rate_limit_reset"] = _optional_digit_or_timestamp(
                    getattr(transport, "rate_limit_reset", cache.get("rate_limit_reset"))
                )
                persist_discovery_cache(cache_path, cache)
                return _result(
                    outcome=OUTCOME_DEFERRED,
                    reason=str(unsafe),
                    clock=clock,
                    request_count=counted(),
                )
            return _result(
                outcome=OUTCOME_DEFERRED,
                reason=str(exc),
                clock=clock,
                request_count=counted(),
                next_eligible_at=eligible,
            )
        return _result(
            outcome=OUTCOME_FAILURE,
            reason=str(exc),
            clock=clock,
            request_count=counted(),
        )
    except (
        ControllerError,
        platform_authorization.AuthorizationError,
        platform_promotion.PromotionError,
        platform_provenance.ProvenanceError,
        platform_candidate.CandidateError,
    ) as exc:
        return _result(
            outcome=OUTCOME_FAILURE,
            reason=str(exc),
            clock=clock,
            request_count=counted(),
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="One bounded verification-only release cycle")
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--trust-dir", required=True)
    parser.add_argument("--allowed-signers", required=True)
    parser.add_argument("--signer-identity")
    parser.add_argument("--signer-identity-file")
    parser.add_argument("--revoked-signers")
    parser.add_argument("--gh")
    parser.add_argument("--gh-pin")
    parser.add_argument("--ssh-keygen")
    parser.add_argument("--clock-status", choices=CLOCK_STATUSES)
    parser.add_argument("--observe-clock", action="store_true")
    parser.add_argument("--operational", action="store_true")
    parser.add_argument("--refresh-roots", action="store_true")
    parser.add_argument("--clock-observation")
    parser.add_argument("--timedatectl", default="/usr/bin/timedatectl")
    return parser


def resolve_cli_clock_health(args: argparse.Namespace) -> ClockHealth:
    observe = bool(args.observe_clock or args.operational)
    if args.operational and args.clock_status:
        raise ControllerError("Operational invocation cannot supply clock status")
    if observe:
        import platform_clock

        observation = pathlib.Path(args.clock_observation) if args.clock_observation else (
            pathlib.Path(args.work_dir) / platform_clock.OBSERVATION_FILENAME
        )
        return platform_clock.observe_clock_health(
            observation_path=observation,
            timedatectl=args.timedatectl,
        )
    if args.clock_status not in CLOCK_STATUSES:
        raise ControllerError("Clock health status is required")
    return ClockHealth(
        status=args.clock_status,
        now=datetime.now(timezone.utc) if args.clock_status == CLOCK_RELIABLE else None,
    )


def operational_refresh_roots(args: argparse.Namespace) -> bool:
    return True if args.operational else bool(args.refresh_roots)


def resolve_signer_identity(args: argparse.Namespace) -> str:
    if args.signer_identity and args.signer_identity_file:
        raise ControllerError("Signer identity must come from one independent source")
    if args.signer_identity_file:
        path = pathlib.Path(args.signer_identity_file)
        _require_regular_file(path, "Signer identity")
        identity = path.read_text(encoding="utf-8").strip()
        if not identity or any(ch.isspace() for ch in identity):
            raise ControllerError("Signer identity is invalid")
        return identity
    if args.signer_identity:
        return str(args.signer_identity)
    raise ControllerError("Signer identity is required")


def installed_selection_error() -> str | None:
    source = pathlib.Path(__file__).resolve()
    runtime = pathlib.Path(sys.prefix).resolve()
    if "revisions" not in source.parts or "venvs" not in runtime.parts:
        return None
    try:
        source_revision = source.parts[source.parts.index("revisions") + 1]
        runtime_revision = runtime.parts[runtime.parts.index("venvs") + 1]
    except (ValueError, IndexError):
        return "Verifier selection is inconsistent"
    if source_revision != runtime_revision:
        return "Verifier source and runtime selections do not match"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.operational and not args.gh:
            raise ControllerError("Operational invocation requires an explicit GitHub CLI path")
        if args.operational:
            mismatch = installed_selection_error()
            if mismatch:
                raise ControllerError(mismatch)
            if args.signer_identity:
                raise ControllerError("Operational invocation cannot override signer identity")
            if not args.signer_identity_file:
                raise ControllerError("Operational invocation requires the protected signer identity file")
            try:
                policy = platform_signer_policy.require_operational_signer_policy(
                    args.allowed_signers,
                    args.signer_identity_file,
                )
            except platform_signer_policy.SignerPolicyError as exc:
                raise ControllerError(str(exc)) from exc
            try:
                platform_replay_state.require_authorized_operational_location(args.state_file)
            except platform_replay_state.ReplayStateError as exc:
                raise ControllerError(str(exc)) from exc
            signer_identity = str(policy["principal"])
        else:
            signer_identity = resolve_signer_identity(args)
        clock_health = resolve_cli_clock_health(args)
        trust = platform_authorization.TrustPolicy(
            signer_identity=signer_identity,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=pathlib.Path(args.allowed_signers),
            revoked_signers_path=pathlib.Path(args.revoked_signers) if args.revoked_signers else None,
            ssh_keygen=platform_authorization.resolve_ssh_keygen(args.ssh_keygen),
        )
        require_integrity = bool(args.operational)
        gh_pin = None
        if require_integrity:
            gh_pin = args.gh_pin or str(platform_gh_integrity.OPERATIONAL_PIN)
            try:
                gh_executable = platform_gh_integrity.require_operational_gh(args.gh, gh_pin)
            except platform_gh_integrity.GhIntegrityError as exc:
                raise ControllerError(str(exc)) from exc
        else:
            gh_executable = platform_provenance.resolve_gh(args.gh)
        provenance = platform_provenance.LiveProvenancePolicy(
            gh_executable=gh_executable,
            source_commit="0" * 40,
            source_tree="0" * 40,
            clock=platform_authorization.TrustedClock(now=datetime.now(timezone.utc), reliable=False),
            credential_free=True,
            isolated_gh_config_dir=pathlib.Path(args.work_dir) / "gh-config",
            require_integrity=require_integrity,
            gh_pin=gh_pin,
        )
        result = run_verification_cycle(
            transport=platform_consumer.AnonymousGitHubTransport(),
            clock_health=clock_health,
            work_dir=pathlib.Path(args.work_dir),
            state_file=pathlib.Path(args.state_file),
            trust_policy=trust,
            provenance_policy=provenance,
            trust_dir=pathlib.Path(args.trust_dir),
            refresh_roots=operational_refresh_roots(args),
            operational=bool(args.operational),
        )
    except (
        ControllerError,
        platform_authorization.AuthorizationError,
        platform_consumer.ConsumerError,
        platform_promotion.PromotionError,
        platform_provenance.ProvenanceError,
        platform_candidate.CandidateError,
        platform_gh_integrity.GhIntegrityError,
        platform_replay_state.ReplayStateError,
        platform_signer_policy.SignerPolicyError,
        OSError,
    ) as exc:
        result = _result(
            outcome=OUTCOME_FAILURE,
            reason=str(exc),
            clock=None,
        )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return outcome_exit_code(str(result["outcome"]))


if __name__ == "__main__":
    sys.exit(main())
