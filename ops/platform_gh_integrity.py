#!/usr/bin/env python3
"""Protected GitHub CLI integrity validation and privileged provisioning.

Operational host execution trusts only the authorized executable and the
root-owned digest pin. Workstation release tooling does not use this module.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_release


OPERATIONAL_GH = pathlib.Path("/srv/platform/verifier/gh/gh")
OPERATIONAL_PIN = pathlib.Path("/etc/personal-ai-platform/verifier/gh.sha256")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_PIN_BYTES = 65
EXECUTABLE_MODE = 0o755
PIN_MODE = 0o644
STAGING_EXECUTABLE_NAME = ".gh.provision"
STAGING_PIN_NAME = ".gh.sha256.provision"


class GhIntegrityError(Exception):
    """Raised when protected GitHub CLI integrity cannot be established."""


def sanitize_reason(value: object) -> str:
    return platform_release.sanitize_display(value)


def parse_pin_bytes(raw: bytes) -> str:
    if not raw:
        raise GhIntegrityError("Official GitHub CLI integrity pin is missing")
    if len(raw) > MAX_PIN_BYTES:
        raise GhIntegrityError("Official GitHub CLI integrity pin is invalid")
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw or b"\x00" in raw:
        raise GhIntegrityError("Official GitHub CLI integrity pin is invalid")
    if raw.endswith(b"\n"):
        body = raw[:-1]
        if b"\n" in body:
            raise GhIntegrityError("Official GitHub CLI integrity pin is invalid")
    else:
        body = raw
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError as exc:
        raise GhIntegrityError("Official GitHub CLI integrity pin is invalid") from exc
    if not SHA256_RE.fullmatch(text):
        raise GhIntegrityError("Official GitHub CLI integrity pin is invalid")
    return text


def require_approved_digest(value: str) -> str:
    digest = str(value or "")
    if not SHA256_RE.fullmatch(digest):
        raise GhIntegrityError("Approved GitHub CLI digest is missing or invalid")
    return digest


def _posix_protection() -> bool:
    return os.name != "nt"


def _fail(message: str) -> None:
    raise GhIntegrityError(message)


def _lstat(path: pathlib.Path) -> os.stat_result:
    try:
        return path.lstat()
    except FileNotFoundError as exc:
        raise GhIntegrityError("Protected GitHub CLI resource is missing") from exc
    except OSError as exc:
        raise GhIntegrityError("Protected GitHub CLI resource is inaccessible") from exc


def _lstat_optional(path: pathlib.Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise GhIntegrityError("Protected GitHub CLI resource is inaccessible") from exc


def _open_nofollow(path: pathlib.Path) -> int:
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
        raise GhIntegrityError("Protected GitHub CLI resource is missing") from exc
    except OSError as exc:
        raise GhIntegrityError("Protected GitHub CLI resource is inaccessible") from exc


def _read_bounded(path: pathlib.Path, limit: int) -> bytes:
    fd = _open_nofollow(path)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            _fail("Protected GitHub CLI resource is missing or unsafe")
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
            _fail("Protected GitHub CLI resource changed during validation")
        return payload
    finally:
        os.close(fd)


def sha256_nofollow(path: pathlib.Path) -> str:
    fd = _open_nofollow(path)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            _fail("Protected GitHub CLI resource is missing or unsafe")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(fd)
        if after.st_ino != info.st_ino or after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
            _fail("Protected GitHub CLI resource changed during validation")
        return digest.hexdigest()
    finally:
        os.close(fd)


def _has_capabilities(path: pathlib.Path) -> bool:
    listxattr = getattr(os, "listxattr", None)
    if listxattr is None:
        return False
    try:
        names = listxattr(path, follow_symlinks=False)
    except OSError:
        return False
    return "security.capability" in names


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
    info = _lstat(path)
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
    info = _lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _fail(f"{label} is missing or unsafe")
    return info


def validate_protected_gh(
    executable: str | pathlib.Path,
    pin: str | pathlib.Path,
) -> dict[str, Any]:
    executable_path = pathlib.Path(executable)
    pin_path = pathlib.Path(pin)
    if not executable_path.is_absolute() or not pin_path.is_absolute():
        _fail("Protected GitHub CLI paths must be absolute")
    _walk_ancestry(executable_path, "Official GitHub CLI")
    _walk_ancestry(pin_path, "Official GitHub CLI integrity pin")
    exe_info = _require_regular_nofollow(executable_path, "Official GitHub CLI")
    pin_info = _require_regular_nofollow(pin_path, "Official GitHub CLI integrity pin")
    if _posix_protection():
        _require_root_owner(exe_info, "Official GitHub CLI")
        _require_root_owner(pin_info, "Official GitHub CLI integrity pin")
        _require_mode(exe_info, EXECUTABLE_MODE, "Official GitHub CLI")
        _require_mode(pin_info, PIN_MODE, "Official GitHub CLI integrity pin")
        if not (exe_info.st_mode & stat.S_IXUSR):
            _fail("Official GitHub CLI is missing or unsafe")
        if _has_capabilities(executable_path) or _has_capabilities(pin_path):
            _fail("Official GitHub CLI has unexpected file capabilities")
    pin_digest = parse_pin_bytes(_read_bounded(pin_path, MAX_PIN_BYTES))
    digest = sha256_nofollow(executable_path)
    if digest != pin_digest:
        _fail("Official GitHub CLI integrity does not match the approved pin")
    after_exe = _lstat(executable_path)
    after_pin = _lstat(pin_path)
    if after_exe.st_ino != exe_info.st_ino or after_pin.st_ino != pin_info.st_ino:
        _fail("Protected GitHub CLI resource changed during validation")
    return {
        "schema_version": 1,
        "ready": True,
        "executable": str(executable_path),
        "pin": str(pin_path),
        "sha256": digest,
    }


def require_protected_gh(
    executable: str | pathlib.Path,
    pin: str | pathlib.Path | None = None,
) -> str:
    pin_path = pathlib.Path(pin) if pin else OPERATIONAL_PIN
    result = validate_protected_gh(executable, pin_path)
    return str(result["executable"])


def require_authorized_operational_locations(
    executable: str | pathlib.Path,
    pin: str | pathlib.Path | None = None,
) -> tuple[pathlib.Path, pathlib.Path]:
    executable_path = pathlib.Path(executable)
    pin_path = pathlib.Path(pin) if pin else OPERATIONAL_PIN
    if executable_path != OPERATIONAL_GH or pin_path != OPERATIONAL_PIN:
        _fail("Operational GitHub CLI resources are not the authorized locations")
    return executable_path, pin_path


def require_operational_gh(
    executable: str | pathlib.Path,
    pin: str | pathlib.Path | None = None,
) -> str:
    executable_path, pin_path = require_authorized_operational_locations(executable, pin)
    return require_protected_gh(executable_path, pin_path)


def evaluate_gh_integrity(
    executable: str | pathlib.Path,
    pin: str | pathlib.Path,
) -> dict[str, Any]:
    try:
        return validate_protected_gh(executable, pin)
    except GhIntegrityError as exc:
        return {
            "schema_version": 1,
            "ready": False,
            "reasons": [sanitize_reason(str(exc))],
        }


def _require_privileged() -> None:
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        _fail("GitHub CLI provisioning requires a privileged Linux identity")


def _classify_existing(path: pathlib.Path, label: str) -> str:
    info = _lstat_optional(path)
    if info is None:
        return "missing"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _fail(f"{label} is unexpected or unsafe")
    if _posix_protection() and (info.st_uid != 0 or info.st_gid != 0):
        _fail(f"{label} is unexpected or unsafe")
    return "present"


def _staging_path(destination: pathlib.Path, name: str) -> pathlib.Path:
    return destination.parent / name


def _remove_staging(path: pathlib.Path) -> None:
    info = _lstat_optional(path)
    if info is None:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _fail("Protected GitHub CLI staging is unexpected or unsafe")
    path.unlink()


def _write_staging_bytes(path: pathlib.Path, payload: bytes, mode: int) -> None:
    _remove_staging(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags, mode)
    try:
        os.write(fd, payload)
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.fchown(fd, 0, 0)
    finally:
        os.close(fd)


def _copy_source_to_staging(source: pathlib.Path, staging: pathlib.Path) -> None:
    digest_before = sha256_nofollow(source)
    fd_in = _open_nofollow(source)
    try:
        _remove_staging(staging)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd_out = os.open(staging, flags, EXECUTABLE_MODE)
        try:
            while True:
                chunk = os.read(fd_in, 1024 * 1024)
                if not chunk:
                    break
                os.write(fd_out, chunk)
            os.fsync(fd_out)
            os.fchmod(fd_out, EXECUTABLE_MODE)
            os.fchown(fd_out, 0, 0)
        finally:
            os.close(fd_out)
    finally:
        os.close(fd_in)
    if sha256_nofollow(staging) != digest_before:
        _fail("Staged GitHub CLI bytes do not match the independently verified source")


def _promote(staging: pathlib.Path, destination: pathlib.Path) -> None:
    os.replace(staging, destination)
    os.chown(destination, 0, 0)
    os.chmod(destination, EXECUTABLE_MODE if destination.name == "gh" else PIN_MODE)


def _identity(path: pathlib.Path) -> dict[str, int] | None:
    info = _lstat_optional(path)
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


def provision_protected_gh(
    *,
    source: str | pathlib.Path,
    approved_sha256: str,
    executable: str | pathlib.Path = OPERATIONAL_GH,
    pin: str | pathlib.Path = OPERATIONAL_PIN,
    replace: bool = False,
    recover: bool = False,
    version: str | None = None,
) -> dict[str, Any]:
    _require_privileged()
    approved = require_approved_digest(approved_sha256)
    source_path = pathlib.Path(source)
    executable_path = pathlib.Path(executable)
    pin_path = pathlib.Path(pin)
    if not source_path.is_absolute() or not executable_path.is_absolute() or not pin_path.is_absolute():
        _fail("GitHub CLI provisioning paths must be absolute")
    source_info = _require_regular_nofollow(source_path, "Independently verified GitHub CLI source")
    if stat.S_ISLNK(source_info.st_mode):
        _fail("Independently verified GitHub CLI source is missing or unsafe")
    source_digest = sha256_nofollow(source_path)
    if source_digest != approved:
        _fail("Independently verified GitHub CLI source does not match the approved digest")
    _require_directory_component(executable_path.parent, "Official GitHub CLI directory")
    _require_directory_component(pin_path.parent, "Official GitHub CLI pin directory")
    _walk_ancestry(executable_path, "Official GitHub CLI")
    _walk_ancestry(pin_path, "Official GitHub CLI integrity pin")

    exe_state = _classify_existing(executable_path, "Official GitHub CLI")
    pin_state = _classify_existing(pin_path, "Official GitHub CLI integrity pin")
    staging_exe = _staging_path(executable_path, STAGING_EXECUTABLE_NAME)
    staging_pin = _staging_path(pin_path, STAGING_PIN_NAME)
    staging_present = _lstat_optional(staging_exe) is not None or _lstat_optional(staging_pin) is not None

    current_digest = sha256_nofollow(executable_path) if exe_state == "present" else None
    current_pin = None
    if pin_state == "present":
        current_pin = parse_pin_bytes(_read_bounded(pin_path, MAX_PIN_BYTES))

    valid = False
    if exe_state == "present" and pin_state == "present":
        try:
            validate_protected_gh(executable_path, pin_path)
            valid = True
        except GhIntegrityError:
            valid = False

    if staging_present and not recover and not replace:
        _fail("Interrupted GitHub CLI provisioning requires controlled recovery")

    changed = False
    action = "unchanged"
    if valid and current_digest == approved and current_pin == approved and not staging_present:
        action = "unchanged"
    elif exe_state == "missing" and pin_state == "missing" and not staging_present:
        action = "provision"
    elif valid and current_digest != approved:
        if not replace:
            _fail("Existing protected GitHub CLI requires explicit replacement authority")
        action = "replace"
    elif recover and (
        exe_state != "present"
        or pin_state != "present"
        or current_digest != current_pin
        or staging_present
        or current_digest != approved
    ):
        if current_digest not in {None, approved} and current_pin not in {None, approved}:
            _fail("Interrupted GitHub CLI state cannot be classified safely")
        if current_digest not in {None, approved} and not replace:
            if current_pin == approved and current_digest != approved:
                action = "recover"
            else:
                _fail("Interrupted GitHub CLI state cannot be classified safely")
        else:
            action = "recover"
    else:
        _fail("Existing GitHub CLI resources cannot be classified safely")

    before_exe = _identity(executable_path)
    before_pin = _identity(pin_path)
    if action != "unchanged":
        if recover or staging_present:
            _remove_staging(staging_exe)
            _remove_staging(staging_pin)
        if action in {"provision", "replace", "recover"}:
            if current_digest != approved:
                _copy_source_to_staging(source_path, staging_exe)
                os.replace(staging_exe, executable_path)
                os.chown(executable_path, 0, 0)
                os.chmod(executable_path, EXECUTABLE_MODE)
            pin_bytes = (approved + "\n").encode("ascii")
            if current_pin != approved or pin_state != "present":
                _write_staging_bytes(staging_pin, pin_bytes, PIN_MODE)
                os.replace(staging_pin, pin_path)
                os.chown(pin_path, 0, 0)
                os.chmod(pin_path, PIN_MODE)
        changed = True

    result = validate_protected_gh(executable_path, pin_path)
    after_exe = _identity(executable_path)
    after_pin = _identity(pin_path)
    if action == "unchanged" and (before_exe != after_exe or before_pin != after_pin):
        _fail("Identical GitHub CLI reapplication rewrote protected resources")
    payload = {
        "schema_version": 1,
        "ready": True,
        "changed": changed,
        "action": action,
        "sha256": result["sha256"],
        "executable": result["executable"],
        "pin": result["pin"],
        "version": version or "",
        "executable_identity": after_exe,
        "pin_identity": after_pin,
    }
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Protected GitHub CLI integrity")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--provision", action="store_true")
    parser.add_argument("--source")
    parser.add_argument("--sha256")
    parser.add_argument("--executable", default=str(OPERATIONAL_GH))
    parser.add_argument("--pin", default=str(OPERATIONAL_PIN))
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--recover", action="store_true")
    parser.add_argument("--version", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.check:
            result = validate_protected_gh(args.executable, args.pin)
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
        if args.provision:
            if not args.source or not args.sha256:
                raise GhIntegrityError("GitHub CLI provisioning requires an independent source and digest")
            result = provision_protected_gh(
                source=args.source,
                approved_sha256=args.sha256,
                executable=args.executable,
                pin=args.pin,
                replace=args.replace,
                recover=args.recover,
                version=args.version or None,
            )
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
        raise GhIntegrityError("Protected GitHub CLI integrity action is required")
    except GhIntegrityError as exc:
        payload = {
            "schema_version": 1,
            "ready": False,
            "changed": False,
            "reasons": [sanitize_reason(str(exc))],
        }
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
        return 2


if __name__ == "__main__":
    sys.exit(main())
