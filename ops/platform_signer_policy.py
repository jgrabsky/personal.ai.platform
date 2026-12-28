#!/usr/bin/env python3
"""Protected production signer-policy validation and privileged provisioning.

Operational verification trusts only the authorized policy locations, the
approved production principal and one independently approved Ed25519 public
key. OpenSSH fingerprints and application signer_key_id values are distinct.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
from typing import Any

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_release


OPERATIONAL_ALLOWED_SIGNERS = pathlib.Path("/etc/personal-ai-platform/verifier/allowed_signers")
OPERATIONAL_SIGNER_IDENTITY = pathlib.Path("/etc/personal-ai-platform/verifier/signer-identity")
PRODUCTION_PRINCIPAL = "production-approver@personal.ai.platform"
PRODUCTION_NAMESPACE = platform_authorization.PRODUCTION_NAMESPACE
POLICY_MODE = 0o644
MAX_POLICY_BYTES = 64 * 1024
MAX_IDENTITY_BYTES = 256
MAX_PUBLIC_KEY_BYTES = 16 * 1024
STAGING_ALLOWED_NAME = ".allowed_signers.provision"
STAGING_IDENTITY_NAME = ".signer-identity.provision"
FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]+$")
NAMESPACE_OPTION = f'namespaces="{PRODUCTION_NAMESPACE}"'
SSH_KEYGEN_TIMEOUT_S = 15


class SignerPolicyError(Exception):
    """Raised when protected signer policy cannot be established."""


def sanitize_reason(value: object) -> str:
    return platform_release.sanitize_display(value)


def _fail(message: str) -> None:
    raise SignerPolicyError(message)


def _posix_protection() -> bool:
    return os.name != "nt"


def _lstat(path: pathlib.Path) -> os.stat_result:
    try:
        return path.lstat()
    except FileNotFoundError as exc:
        raise SignerPolicyError("Protected signer policy is missing") from exc
    except OSError as exc:
        raise SignerPolicyError("Protected signer policy is inaccessible") from exc


def _lstat_optional(path: pathlib.Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SignerPolicyError("Protected signer policy is inaccessible") from exc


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
        raise SignerPolicyError("Protected signer policy is missing") from exc
    except OSError as exc:
        raise SignerPolicyError("Protected signer policy is inaccessible") from exc


def _read_bounded(path: pathlib.Path, limit: int) -> bytes:
    fd = _open_nofollow(path)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            _fail("Protected signer policy is missing or unsafe")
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
            _fail("Protected signer policy changed during validation")
        if len(payload) > limit:
            _fail("Protected signer policy is missing or invalid")
        return payload
    finally:
        os.close(fd)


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


def normalize_fingerprint(value: str) -> str:
    text = str(value or "").strip()
    if text.lower().startswith("sha256:"):
        text = "SHA256:" + text.split(":", 1)[1]
    if not FINGERPRINT_RE.fullmatch(text):
        _fail("Approved OpenSSH public-key fingerprint is missing or invalid")
    return text


def parse_public_key_bytes(raw: bytes) -> str:
    if not raw or len(raw) > MAX_PUBLIC_KEY_BYTES:
        _fail("Independently approved public key is missing or invalid")
    if raw.startswith(b"\xef\xbb\xbf") or b"\x00" in raw:
        _fail("Independently approved public key is missing or invalid")
    if b"\r\n" in raw:
        raw = raw.replace(b"\r\n", b"\n")
    if b"\r" in raw:
        _fail("Independently approved public key is missing or invalid")
    if b"PRIVATE KEY" in raw or raw.lstrip().startswith(b"-----"):
        _fail("Signer-policy provisioning requires public-only key material")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SignerPolicyError("Independently approved public key is missing or invalid") from exc
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if len(lines) != 1:
        _fail("Independently approved public key is missing or invalid")
    parts = lines[0].split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        _fail("Production signer policy requires one Ed25519 public key")
    if any(token in {"*", "?"} or "*" in token or "?" in token for token in parts[:1]):
        _fail("Production signer policy requires one Ed25519 public key")
    return f"ssh-ed25519 {parts[1]}"


def signer_key_id_from_public_key_line(public_key_line: str) -> str:
    try:
        return platform_authorization.signer_key_id_from_public_key_line(public_key_line)
    except platform_authorization.AuthorizationError as exc:
        raise SignerPolicyError("Trusted public key is invalid") from exc


def openssh_fingerprint(
    public_key_path: pathlib.Path,
    *,
    ssh_keygen: str | None = None,
) -> str:
    tool = ssh_keygen or ("ssh-keygen" if os.name == "nt" else "/usr/bin/ssh-keygen")
    try:
        result = subprocess.run(
            [tool, "-lf", str(public_key_path), "-E", "sha256"],
            check=False,
            capture_output=True,
            timeout=SSH_KEYGEN_TIMEOUT_S,
            env={**os.environ, "SSH_AUTH_SOCK": "", "GIT_TERMINAL_PROMPT": "0"},
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        raise SignerPolicyError("OpenSSH public-key fingerprint is unavailable") from exc
    if result.returncode != 0:
        _fail("OpenSSH public-key fingerprint is unavailable")
    stdout = result.stdout.decode("utf-8", "replace") if isinstance(result.stdout, bytes) else str(result.stdout)
    for token in stdout.split():
        if token.startswith("SHA256:"):
            return normalize_fingerprint(token)
    _fail("OpenSSH public-key fingerprint is unavailable")
    raise AssertionError("unreachable")


def construct_allowed_signers(public_key_line: str, *, principal: str = PRODUCTION_PRINCIPAL) -> bytes:
    if principal != PRODUCTION_PRINCIPAL:
        _fail("Production signer principal is not approved")
    key_line = parse_public_key_bytes((public_key_line.strip() + "\n").encode("ascii"))
    return f'{principal} {NAMESPACE_OPTION} {key_line}\n'.encode("ascii")


def construct_signer_identity(*, principal: str = PRODUCTION_PRINCIPAL) -> bytes:
    if principal != PRODUCTION_PRINCIPAL:
        _fail("Production signer principal is not approved")
    return f"{principal}\n".encode("ascii")


def parse_allowed_signers(raw: bytes, *, principal: str = PRODUCTION_PRINCIPAL) -> dict[str, str]:
    if not raw or len(raw) > MAX_POLICY_BYTES:
        _fail("Allowed signers policy is missing or invalid")
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw or b"\x00" in raw:
        _fail("Allowed signers policy is missing or invalid")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SignerPolicyError("Allowed signers policy is missing or invalid") from exc
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if len(lines) != 1:
        _fail("Allowed signers policy must contain one approved signer")
    parts = lines[0].split()
    if len(parts) != 4:
        _fail("Allowed signers policy is missing or invalid")
    observed_principal, option, key_type, key_blob = parts
    if observed_principal != principal or "*" in observed_principal or "?" in observed_principal or "," in observed_principal:
        _fail("Allowed signers principal is not approved")
    if option != NAMESPACE_OPTION:
        _fail("Allowed signers namespace restriction is missing or invalid")
    if key_type != "ssh-ed25519":
        _fail("Allowed signers policy requires one Ed25519 public key")
    public_key_line = f"{key_type} {key_blob}"
    parse_public_key_bytes((public_key_line + "\n").encode("ascii"))
    return {
        "principal": observed_principal,
        "namespace": PRODUCTION_NAMESPACE,
        "public_key": public_key_line,
        "signer_key_id": signer_key_id_from_public_key_line(public_key_line),
    }


def parse_signer_identity(raw: bytes, *, principal: str = PRODUCTION_PRINCIPAL) -> str:
    if not raw or len(raw) > MAX_IDENTITY_BYTES:
        _fail("Signer identity policy is missing or invalid")
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw or b"\x00" in raw:
        _fail("Signer identity policy is missing or invalid")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SignerPolicyError("Signer identity policy is missing or invalid") from exc
    identity = text.strip()
    if identity != principal or any(ch.isspace() for ch in identity):
        _fail("Signer identity policy is not the approved production principal")
    if text not in {principal, principal + "\n"}:
        _fail("Signer identity policy is missing or invalid")
    return identity


def require_authorized_operational_locations(
    allowed_signers: str | pathlib.Path,
    signer_identity: str | pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path]:
    allowed_path = pathlib.Path(allowed_signers)
    identity_path = pathlib.Path(signer_identity)
    if allowed_path != OPERATIONAL_ALLOWED_SIGNERS or identity_path != OPERATIONAL_SIGNER_IDENTITY:
        _fail("Operational signer policy resources are not the authorized locations")
    return allowed_path, identity_path


def validate_protected_signer_policy(
    allowed_signers: str | pathlib.Path,
    signer_identity: str | pathlib.Path,
    *,
    principal: str = PRODUCTION_PRINCIPAL,
) -> dict[str, Any]:
    allowed_path = pathlib.Path(allowed_signers)
    identity_path = pathlib.Path(signer_identity)
    if not allowed_path.is_absolute() or not identity_path.is_absolute():
        _fail("Protected signer policy paths must be absolute")
    _walk_ancestry(allowed_path, "Allowed signers policy")
    _walk_ancestry(identity_path, "Signer identity policy")
    allowed_info = _require_regular_nofollow(allowed_path, "Allowed signers policy")
    identity_info = _require_regular_nofollow(identity_path, "Signer identity policy")
    if _posix_protection():
        _require_root_owner(allowed_info, "Allowed signers policy")
        _require_root_owner(identity_info, "Signer identity policy")
        _require_mode(allowed_info, POLICY_MODE, "Allowed signers policy")
        _require_mode(identity_info, POLICY_MODE, "Signer identity policy")
    allowed = parse_allowed_signers(_read_bounded(allowed_path, MAX_POLICY_BYTES), principal=principal)
    identity = parse_signer_identity(_read_bounded(identity_path, MAX_IDENTITY_BYTES), principal=principal)
    if identity != allowed["principal"]:
        _fail("Signer identity does not match allowed-signers policy")
    return {
        "schema_version": 1,
        "ready": True,
        "principal": identity,
        "namespace": allowed["namespace"],
        "public_key": allowed["public_key"],
        "signer_key_id": allowed["signer_key_id"],
        "allowed_signers": str(allowed_path),
        "signer_identity": str(identity_path),
    }


def evaluate_signer_policy(
    allowed_signers: str | pathlib.Path,
    signer_identity: str | pathlib.Path,
) -> dict[str, Any]:
    try:
        return validate_protected_signer_policy(allowed_signers, signer_identity)
    except SignerPolicyError as exc:
        return {
            "schema_version": 1,
            "ready": False,
            "reasons": [sanitize_reason(str(exc))],
        }


def require_operational_signer_policy(
    allowed_signers: str | pathlib.Path,
    signer_identity: str | pathlib.Path,
) -> dict[str, Any]:
    allowed_path, identity_path = require_authorized_operational_locations(allowed_signers, signer_identity)
    return validate_protected_signer_policy(allowed_path, identity_path)


def _require_privileged() -> None:
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        _fail("Signer-policy provisioning requires a privileged Linux identity")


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
        _fail("Protected signer-policy staging is unexpected or unsafe")
    path.unlink()


def _write_staging_bytes(path: pathlib.Path, payload: bytes) -> None:
    _remove_staging(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags, POLICY_MODE)
    try:
        os.write(fd, payload)
        os.fsync(fd)
        os.fchmod(fd, POLICY_MODE)
        os.fchown(fd, 0, 0)
    finally:
        os.close(fd)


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


def provision_signer_policy(
    *,
    public_key: str | pathlib.Path,
    approved_fingerprint: str,
    allowed_signers: str | pathlib.Path = OPERATIONAL_ALLOWED_SIGNERS,
    signer_identity: str | pathlib.Path = OPERATIONAL_SIGNER_IDENTITY,
    replace: bool = False,
    recover: bool = False,
    ssh_keygen: str | None = None,
) -> dict[str, Any]:
    _require_privileged()
    fingerprint = normalize_fingerprint(approved_fingerprint)
    source_path = pathlib.Path(public_key)
    allowed_path = pathlib.Path(allowed_signers)
    identity_path = pathlib.Path(signer_identity)
    if not source_path.is_absolute() or not allowed_path.is_absolute() or not identity_path.is_absolute():
        _fail("Signer-policy provisioning paths must be absolute")
    source_info = _require_regular_nofollow(source_path, "Independently approved public key")
    if stat.S_ISLNK(source_info.st_mode):
        _fail("Independently approved public key is missing or unsafe")
    public_key_line = parse_public_key_bytes(_read_bounded(source_path, MAX_PUBLIC_KEY_BYTES))
    observed_fingerprint = openssh_fingerprint(source_path, ssh_keygen=ssh_keygen)
    if observed_fingerprint != fingerprint:
        _fail("Independently approved public key does not match the approved fingerprint")
    allowed_bytes = construct_allowed_signers(public_key_line)
    identity_bytes = construct_signer_identity()
    signer_key_id = signer_key_id_from_public_key_line(public_key_line)
    _require_directory_component(allowed_path.parent, "Allowed signers policy directory")
    _require_directory_component(identity_path.parent, "Signer identity policy directory")
    _walk_ancestry(allowed_path, "Allowed signers policy")
    _walk_ancestry(identity_path, "Signer identity policy")

    allowed_state = _classify_existing(allowed_path, "Allowed signers policy")
    identity_state = _classify_existing(identity_path, "Signer identity policy")
    staging_allowed = _staging_path(allowed_path, STAGING_ALLOWED_NAME)
    staging_identity = _staging_path(identity_path, STAGING_IDENTITY_NAME)
    staging_present = _lstat_optional(staging_allowed) is not None or _lstat_optional(staging_identity) is not None

    current_allowed = _read_bounded(allowed_path, MAX_POLICY_BYTES) if allowed_state == "present" else None
    current_identity = _read_bounded(identity_path, MAX_IDENTITY_BYTES) if identity_state == "present" else None
    valid = False
    if allowed_state == "present" and identity_state == "present":
        try:
            validate_protected_signer_policy(allowed_path, identity_path)
            valid = True
        except SignerPolicyError:
            valid = False

    if staging_present and not recover and not replace:
        _fail("Interrupted signer-policy provisioning requires controlled recovery")

    changed = False
    action = "unchanged"
    matching = current_allowed == allowed_bytes and current_identity == identity_bytes
    if valid and matching and not staging_present:
        action = "unchanged"
    elif allowed_state == "missing" and identity_state == "missing" and not staging_present:
        action = "provision"
    elif valid and not matching:
        if not replace:
            _fail("Existing protected signer policy requires explicit replacement authority")
        action = "replace"
    elif recover and (
        allowed_state != "present"
        or identity_state != "present"
        or not matching
        or staging_present
        or not valid
    ):
        action = "recover"
    else:
        _fail("Existing signer-policy resources cannot be classified safely")

    before_allowed = _identity(allowed_path)
    before_identity = _identity(identity_path)
    if action != "unchanged":
        if recover or staging_present:
            _remove_staging(staging_allowed)
            _remove_staging(staging_identity)
        if current_allowed != allowed_bytes:
            _write_staging_bytes(staging_allowed, allowed_bytes)
            os.replace(staging_allowed, allowed_path)
            os.chown(allowed_path, 0, 0)
            os.chmod(allowed_path, POLICY_MODE)
        if current_identity != identity_bytes:
            _write_staging_bytes(staging_identity, identity_bytes)
            os.replace(staging_identity, identity_path)
            os.chown(identity_path, 0, 0)
            os.chmod(identity_path, POLICY_MODE)
        changed = True

    result = validate_protected_signer_policy(allowed_path, identity_path)
    after_allowed = _identity(allowed_path)
    after_identity = _identity(identity_path)
    if action == "unchanged" and (before_allowed != after_allowed or before_identity != after_identity):
        _fail("Identical signer-policy reapplication rewrote protected resources")
    return {
        "schema_version": 1,
        "ready": True,
        "changed": changed,
        "action": action,
        "principal": result["principal"],
        "namespace": result["namespace"],
        "fingerprint": fingerprint,
        "signer_key_id": signer_key_id,
        "allowed_signers": result["allowed_signers"],
        "signer_identity": result["signer_identity"],
        "allowed_signers_identity": after_allowed,
        "signer_identity_file_identity": after_identity,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Protected production signer policy")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--provision", action="store_true")
    parser.add_argument("--public-key")
    parser.add_argument("--fingerprint")
    parser.add_argument("--allowed-signers", default=str(OPERATIONAL_ALLOWED_SIGNERS))
    parser.add_argument("--signer-identity", default=str(OPERATIONAL_SIGNER_IDENTITY))
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--recover", action="store_true")
    parser.add_argument("--ssh-keygen", default="/usr/bin/ssh-keygen")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.check:
            result = validate_protected_signer_policy(args.allowed_signers, args.signer_identity)
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
        if args.provision:
            if not args.public_key or not args.fingerprint:
                raise SignerPolicyError("Signer-policy provisioning requires an independent public key and fingerprint")
            result = provision_signer_policy(
                public_key=args.public_key,
                approved_fingerprint=args.fingerprint,
                allowed_signers=args.allowed_signers,
                signer_identity=args.signer_identity,
                replace=args.replace,
                recover=args.recover,
                ssh_keygen=args.ssh_keygen,
            )
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
        raise SignerPolicyError("Protected signer-policy action is required")
    except SignerPolicyError as exc:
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
