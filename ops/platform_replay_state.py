#!/usr/bin/env python3
"""Protected authoritative replay-state validation and create-once bootstrap.

Operational verification trusts only the authorized replay-state destination.
Bootstrap publishes the accepted empty sequence-zero history once. It never
resets, replaces or repairs existing authoritative state.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys
from typing import Any

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_promotion
import platform_release


OPERATIONAL_STATE_FILE = pathlib.Path("/etc/personal-ai-platform/verifier/authorization-state.json")
OPERATIONAL_INITIALIZED_FILE = pathlib.Path("/etc/personal-ai-platform/verifier/authorization-initialized")
STATE_MODE = 0o644
INITIALIZED_MODE = 0o644
MAX_INITIALIZED_BYTES = 256
STATE_STAGING_NAME = ".authorization-state.publish"
INITIALIZED_STAGING_NAME = ".authorization-initialized.publish"


class ReplayStateError(Exception):
    """Raised when authoritative replay state cannot be validated or bootstrapped."""


def sanitize_reason(value: object) -> str:
    return platform_release.sanitize_display(value)


def _fail(message: str) -> None:
    raise ReplayStateError(message)


def _posix_protection() -> bool:
    return os.name != "nt"


def _lstat(path: pathlib.Path, label: str) -> os.stat_result:
    try:
        return path.lstat()
    except FileNotFoundError as exc:
        raise ReplayStateError(f"{label} is missing") from exc
    except OSError as exc:
        raise ReplayStateError(f"{label} is inaccessible") from exc


def _lstat_optional(path: pathlib.Path, label: str) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ReplayStateError(f"{label} is inaccessible") from exc


def _open_nofollow(path: pathlib.Path, label: str) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        return os.open(path, flags)
    except FileNotFoundError as exc:
        raise ReplayStateError(f"{label} is missing") from exc
    except OSError as exc:
        raise ReplayStateError(f"{label} is inaccessible") from exc


def _read_opened(fd: int, limit: int, label: str) -> tuple[bytes, os.stat_result]:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        _fail(f"{label} is missing or unsafe")
    chunks: list[bytes] = []
    remaining = limit + 1
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    payload = b"".join(chunks)
    after = os.fstat(fd)
    if after.st_ino != info.st_ino or after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
        _fail(f"{label} changed during validation")
    if len(payload) > limit:
        _fail(f"{label} is missing or invalid")
    return payload, info


def _require_root_owner(info: os.stat_result, label: str) -> None:
    if not _posix_protection():
        return
    if info.st_uid != 0 or info.st_gid != 0:
        _fail(f"{label} is not root-controlled")


def _require_mode(info: os.stat_result, expected: int, label: str) -> None:
    if not _posix_protection():
        return
    mode = stat.S_IMODE(info.st_mode)
    if mode != expected:
        _fail(f"{label} permissions are unsafe")
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        _fail(f"{label} permissions are unsafe")


def _require_directory_component(path: pathlib.Path, label: str) -> os.stat_result:
    info = _lstat(path, label)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _fail(f"{label} is missing or unsafe")
    if _posix_protection():
        _require_root_owner(info, label)
        if stat.S_IMODE(info.st_mode) & 0o022:
            _fail(f"{label} is writable by group or other")
    return info


def _walk_ancestry(path: pathlib.Path, label: str) -> None:
    current = path.parent
    seen: set[str] = set()
    while True:
        key = str(current)
        if key in seen:
            _fail(f"{label} ancestry is unsafe")
        seen.add(key)
        _require_directory_component(current, f"{label} parent")
        parent = current.parent
        if parent == current:
            break
        current = parent


def _require_regular_nofollow(path: pathlib.Path, label: str) -> os.stat_result:
    info = _lstat(path, label)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _fail(f"{label} is missing or unsafe")
    return info


def initialized_record_bytes() -> bytes:
    return platform_authorization.canonical_json_bytes({"initialized": True, "schema_version": 1})


def initial_state_bytes() -> bytes:
    payload = platform_promotion.serialize_state(platform_promotion.bootstrap_state())
    loaded = platform_promotion.load_state_bytes(payload)
    if (
        not loaded.initialized
        or loaded.highest_accepted_sequence != 0
        or loaded.pending is not None
        or loaded.currently_deployed is not None
        or loaded.last_known_good is not None
        or loaded.completed_approval_ids
    ):
        _fail("Initial authoritative replay state is invalid")
    return payload


def require_authorized_operational_location(state_file: str | pathlib.Path) -> pathlib.Path:
    path = pathlib.Path(state_file)
    if path != OPERATIONAL_STATE_FILE:
        _fail("Operational replay state is not the authorized location")
    return path


def _load_protected_bytes(path: pathlib.Path, *, limit: int, mode: int, label: str) -> bytes:
    if not path.is_absolute():
        _fail(f"{label} path must be absolute")
    _walk_ancestry(path, label)
    _require_regular_nofollow(path, label)
    fd = _open_nofollow(path, label)
    try:
        payload, info = _read_opened(fd, limit, label)
    finally:
        os.close(fd)
    if _posix_protection():
        _require_root_owner(info, label)
        _require_mode(info, mode, label)
    return payload


def validate_protected_replay_state(
    state_file: str | pathlib.Path,
    *,
    require_initialized_record: bool = False,
    initialized_file: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    state_path = pathlib.Path(state_file)
    payload = _load_protected_bytes(
        state_path,
        limit=platform_promotion.MAX_STATE_BYTES,
        mode=STATE_MODE,
        label="Authoritative replay state",
    )
    try:
        state = platform_promotion.load_state_bytes(payload)
    except platform_promotion.PromotionError as exc:
        raise ReplayStateError(str(exc)) from exc
    if not state.initialized:
        _fail("Authoritative replay state is uninitialized")
    record_path = pathlib.Path(initialized_file) if initialized_file is not None else state_path.with_name(
        OPERATIONAL_INITIALIZED_FILE.name
    )
    record_info = _lstat_optional(record_path, "Replay-state initialization record")
    if require_initialized_record or record_info is not None:
        if record_info is None:
            _fail("Replay-state initialization record is missing")
        record = _load_protected_bytes(
            record_path,
            limit=MAX_INITIALIZED_BYTES,
            mode=INITIALIZED_MODE,
            label="Replay-state initialization record",
        )
        if record != initialized_record_bytes():
            _fail("Replay-state initialization record is invalid")
    return {
        "schema_version": 1,
        "ready": True,
        "initialized": True,
        "highest_accepted_sequence": state.highest_accepted_sequence,
        "pending": state.pending is not None,
        "currently_deployed": state.currently_deployed is not None,
        "last_known_good": state.last_known_good is not None,
        "completed_approval_count": len(state.completed_approval_ids),
        "state_file": str(state_path),
        "payload": payload,
        "state": state,
    }


def evaluate_replay_state(state_file: str | pathlib.Path) -> dict[str, Any]:
    try:
        result = validate_protected_replay_state(
            state_file,
            require_initialized_record=pathlib.Path(state_file) == OPERATIONAL_STATE_FILE,
        )
    except ReplayStateError as exc:
        return {
            "schema_version": 1,
            "ready": False,
            "reasons": [sanitize_reason(str(exc))],
        }
    public = dict(result)
    public.pop("state", None)
    public.pop("payload", None)
    return public


def load_protected_state(
    state_file: str | pathlib.Path,
    *,
    require_initialized_record: bool = False,
) -> platform_promotion.TrustedAuthorizationState:
    return validate_protected_replay_state(
        state_file,
        require_initialized_record=require_initialized_record,
    )["state"]


def require_operational_replay_state(state_file: str | pathlib.Path) -> dict[str, Any]:
    path = require_authorized_operational_location(state_file)
    return validate_protected_replay_state(path, require_initialized_record=True)


def _require_privileged() -> None:
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        _fail("Replay-state bootstrap requires a privileged Linux identity")


def _identity(path: pathlib.Path) -> dict[str, int] | None:
    info = _lstat_optional(path, "Authoritative replay resource")
    if info is None:
        return None
    return {
        "ino": info.st_ino,
        "mtime_ns": info.st_mtime_ns,
        "size": info.st_size,
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
    }


def _classify_resource(path: pathlib.Path, label: str) -> str:
    info = _lstat_optional(path, label)
    if info is None:
        return "missing"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _fail(f"{label} is unexpected or unsafe")
    return "present"


def _staging_path(destination: pathlib.Path, name: str) -> pathlib.Path:
    return destination.parent / name


def _fsync_directory(path: pathlib.Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_create_once(destination: pathlib.Path, staging: pathlib.Path, payload: bytes, mode: int) -> None:
    if _lstat_optional(staging, "Replay-state staging") is not None:
        _fail("Interrupted replay-state bootstrap requires controlled recovery")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(staging, flags, 0o600)
    try:
        written = 0
        while written < len(payload):
            chunk = os.write(fd, payload[written:])
            if chunk <= 0:
                _fail("Replay-state publication write failed")
            written += chunk
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.fchown(fd, 0, 0)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            if _lstat_optional(staging, "Replay-state staging") is not None:
                staging.unlink()
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    try:
        os.link(staging, destination)
    except FileExistsError as exc:
        try:
            staging.unlink()
        except OSError:
            pass
        raise ReplayStateError("Protected replay-state resource already exists") from exc
    except OSError as exc:
        try:
            staging.unlink()
        except OSError:
            pass
        raise ReplayStateError("Replay-state publication failed") from exc
    try:
        staging.unlink()
    except OSError as exc:
        raise ReplayStateError("Replay-state staging cleanup failed") from exc
    try:
        _fsync_directory(destination.parent)
    except OSError as exc:
        raise ReplayStateError("Replay-state publication durability is uncertain") from exc


def _existing_valid_state(state_path: pathlib.Path) -> platform_promotion.TrustedAuthorizationState:
    result = validate_protected_replay_state(state_path)
    return result["state"]


def bootstrap_replay_state(
    *,
    state_file: str | pathlib.Path = OPERATIONAL_STATE_FILE,
    initialized_file: str | pathlib.Path = OPERATIONAL_INITIALIZED_FILE,
) -> dict[str, Any]:
    _require_privileged()
    state_path = pathlib.Path(state_file)
    record_path = pathlib.Path(initialized_file)
    if not state_path.is_absolute() or not record_path.is_absolute():
        _fail("Replay-state bootstrap paths must be absolute")
    if state_path.parent != record_path.parent:
        _fail("Replay-state initialization record must share the protected policy directory")
    _require_directory_component(state_path.parent, "Authoritative replay-state directory")
    _walk_ancestry(state_path, "Authoritative replay state")
    _walk_ancestry(record_path, "Replay-state initialization record")

    state_staging = _staging_path(state_path, STATE_STAGING_NAME)
    record_staging = _staging_path(record_path, INITIALIZED_STAGING_NAME)
    if (
        _lstat_optional(state_staging, "Replay-state staging") is not None
        or _lstat_optional(record_staging, "Replay-state staging") is not None
    ):
        _fail("Interrupted replay-state bootstrap requires controlled recovery")

    state_status = _classify_resource(state_path, "Authoritative replay state")
    record_status = _classify_resource(record_path, "Replay-state initialization record")

    if state_status == "present" and record_status == "present":
        before_state = _identity(state_path)
        before_record = _identity(record_path)
        state = _existing_valid_state(state_path)
        record = _load_protected_bytes(
            record_path,
            limit=MAX_INITIALIZED_BYTES,
            mode=INITIALIZED_MODE,
            label="Replay-state initialization record",
        )
        if record != initialized_record_bytes():
            _fail("Replay-state initialization record is invalid")
        after_state = _identity(state_path)
        after_record = _identity(record_path)
        if before_state != after_state or before_record != after_record:
            _fail("Identical replay-state bootstrap rewrote protected resources")
        return {
            "schema_version": 1,
            "ready": True,
            "changed": False,
            "action": "unchanged",
            "initialized": True,
            "highest_accepted_sequence": state.highest_accepted_sequence,
            "state_file": str(state_path),
            "initialized_file": str(record_path),
            "state_identity": after_state,
            "initialized_identity": after_record,
        }

    if state_status == "missing" and record_status == "missing":
        initial = initial_state_bytes()
        marker = initialized_record_bytes()
        try:
            _publish_create_once(record_path, record_staging, marker, INITIALIZED_MODE)
        except ReplayStateError as exc:
            if str(exc) != "Protected replay-state resource already exists":
                raise
            record_status = _classify_resource(record_path, "Replay-state initialization record")
            state_status = _classify_resource(state_path, "Authoritative replay state")
            if state_status == "present" and record_status == "present":
                return bootstrap_replay_state(state_file=state_path, initialized_file=record_path)
            _fail("Concurrent replay-state bootstrap did not publish a complete generation")
        try:
            _publish_create_once(state_path, state_staging, initial, STATE_MODE)
        except ReplayStateError as exc:
            if str(exc) == "Protected replay-state resource already exists":
                return bootstrap_replay_state(state_file=state_path, initialized_file=record_path)
            raise
        validated = validate_protected_replay_state(
            state_path,
            require_initialized_record=True,
            initialized_file=record_path,
        )
        return {
            "schema_version": 1,
            "ready": True,
            "changed": True,
            "action": "initialized",
            "initialized": True,
            "highest_accepted_sequence": validated["highest_accepted_sequence"],
            "state_file": str(state_path),
            "initialized_file": str(record_path),
            "state_identity": _identity(state_path),
            "initialized_identity": _identity(record_path),
        }

    if record_status == "present" and state_status == "missing":
        _fail("Authoritative replay state is missing after prior initialization")
    if state_status == "present" and record_status == "missing":
        _fail("Replay-state initialization evidence is inconsistent")
    _fail("Existing replay-state resources cannot be classified safely")
    raise AssertionError("unreachable")


def bootstrap_operational_replay_state() -> dict[str, Any]:
    return bootstrap_replay_state(
        state_file=OPERATIONAL_STATE_FILE,
        initialized_file=OPERATIONAL_INITIALIZED_FILE,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Protected authoritative replay state")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--bootstrap", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.bootstrap:
            result = bootstrap_operational_replay_state()
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
        if args.check:
            result = require_operational_replay_state(OPERATIONAL_STATE_FILE)
            public = dict(result)
            public.pop("state", None)
            public.pop("payload", None)
            print(json.dumps(public, sort_keys=True, separators=(",", ":")))
            return 0
        raise ReplayStateError("Replay-state action is required")
    except (ReplayStateError, platform_promotion.PromotionError) as exc:
        payload = {
            "schema_version": 1,
            "ready": False,
            "reasons": [sanitize_reason(str(exc))],
        }
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
        return 2


if __name__ == "__main__":
    sys.exit(main())
