#!/usr/bin/env python3
"""Ubuntu clock-health adapter for unattended verification.

A plausible UTC timestamp is not proof of synchronized time. Discovery cache
contents are never used as clock authority.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Callable

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization


CLOCK_TOOL = "/usr/bin/timedatectl"
CLOCK_TIMEOUT_S = 5
CLOCK_RELIABLE = "reliable"
CLOCK_UNRELIABLE = "unreliable"
CLOCK_UNKNOWN = "unknown"
CLOCK_SKEW = platform_authorization.MAX_CLOCK_SKEW
OBSERVATION_FILENAME = "clock-observation.json"
OBSERVATION_SCHEMA_VERSION = 1
MAX_OBSERVATION_BYTES = 4096
Runner = Callable[..., subprocess.CompletedProcess[str]]
NowFn = Callable[[], datetime]


class ClockAdapterError(Exception):
    """Raised when clock-health observation cannot be completed safely."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for key, value in pairs:
        if key in payload:
            raise ClockAdapterError("Clock observation is corrupted")
        payload[key] = value
    return payload


def parse_ntp_synchronized(payload: str) -> str:
    text = str(payload or "").strip().lower()
    if text == "yes":
        return CLOCK_RELIABLE
    if text == "no":
        return CLOCK_UNRELIABLE
    return CLOCK_UNKNOWN


def load_clock_observation(path: pathlib.Path) -> datetime | None:
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise ClockAdapterError("Clock observation is missing or unsafe")
    raw = path.read_bytes()
    if len(raw) == 0 or len(raw) > MAX_OBSERVATION_BYTES:
        raise ClockAdapterError("Clock observation is corrupted")
    try:
        loaded = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ClockAdapterError) as exc:
        raise ClockAdapterError("Clock observation is corrupted") from exc
    if not isinstance(loaded, dict) or set(loaded) != {"schema_version", "observed_at", "status"}:
        raise ClockAdapterError("Clock observation is corrupted")
    if loaded.get("schema_version") != OBSERVATION_SCHEMA_VERSION:
        raise ClockAdapterError("Clock observation is corrupted")
    if loaded.get("status") != CLOCK_RELIABLE:
        raise ClockAdapterError("Clock observation is corrupted")
    try:
        return platform_authorization.parse_utc_timestamp(str(loaded["observed_at"]), "observed_at")
    except platform_authorization.AuthorizationError as exc:
        raise ClockAdapterError("Clock observation is corrupted") from exc


def persist_clock_observation(path: pathlib.Path, observed_at: datetime) -> None:
    import platform_controller

    payload = {
        "schema_version": OBSERVATION_SCHEMA_VERSION,
        "observed_at": utc_timestamp(observed_at),
        "status": CLOCK_RELIABLE,
    }
    platform_controller.write_bytes_atomic(path, platform_authorization.canonical_json_bytes(payload))


def query_ntp_synchronized(
    *,
    timedatectl: str = CLOCK_TOOL,
    runner: Runner | None = None,
    timeout_s: float = CLOCK_TIMEOUT_S,
) -> str:
    execute = runner or subprocess.run
    try:
        result = execute(
            [timedatectl, "show", "--property=NTPSynchronized", "--value"],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except FileNotFoundError:
        return CLOCK_UNKNOWN
    except subprocess.TimeoutExpired:
        return CLOCK_UNKNOWN
    except PermissionError:
        return CLOCK_UNKNOWN
    except OSError:
        return CLOCK_UNKNOWN
    if result.returncode != 0:
        return CLOCK_UNKNOWN
    stdout = result.stdout if isinstance(result.stdout, str) else ""
    return parse_ntp_synchronized(stdout)


def observe_clock_health(
    *,
    observation_path: pathlib.Path | None = None,
    timedatectl: str = CLOCK_TOOL,
    runner: Runner | None = None,
    now_fn: NowFn | None = None,
    timeout_s: float = CLOCK_TIMEOUT_S,
) -> Any:
    import platform_controller

    now = (now_fn or utc_now)()
    if now.tzinfo is None:
        return platform_controller.ClockHealth(status=CLOCK_UNKNOWN, now=None)
    now = now.astimezone(timezone.utc)
    status = query_ntp_synchronized(timedatectl=timedatectl, runner=runner, timeout_s=timeout_s)
    previous_now = None
    if observation_path is not None:
        try:
            previous_now = load_clock_observation(observation_path)
        except (ClockAdapterError, OSError):
            return platform_controller.ClockHealth(status=CLOCK_UNKNOWN, now=now)
    if status == CLOCK_RELIABLE and previous_now is not None and now + CLOCK_SKEW < previous_now:
        status = CLOCK_UNRELIABLE
    health = platform_controller.ClockHealth(status=status, now=now, previous_now=previous_now)
    if observation_path is not None and status == CLOCK_RELIABLE and health.now is not None:
        try:
            persist_clock_observation(observation_path, health.now)
        except OSError:
            return platform_controller.ClockHealth(
                status=CLOCK_UNKNOWN,
                now=now,
                previous_now=previous_now,
            )
    return health
