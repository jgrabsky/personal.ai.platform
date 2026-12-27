#!/usr/bin/env python3
"""Readiness checks for the verification-only systemd service.

Installation readiness, verification readiness and production deployment
readiness remain distinct. This module never initializes production state,
installs units or authorizes apply.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys
from typing import Any, Mapping

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_release


VERIFIER_MODULES = (
    "platform_authorization.py",
    "platform_candidate.py",
    "platform_clock.py",
    "platform_consumer.py",
    "platform_controller.py",
    "platform_lock.py",
    "platform_promotion.py",
    "platform_provenance.py",
    "platform_release.py",
    "platform_verify.py",
)
FORBIDDEN_CONTROLLER_PREFIXES = (
    "/srv/platform/controller/revisions",
    "/srv/platform/controller/venvs",
    "/srv/platform/controller/venv",
    "/srv/platform/controller/private",
    "/srv/platform/controller/managed",
)


def sanitize_reason(value: object) -> str:
    return platform_release.sanitize_display(value)


def _result(*, ready: bool, reasons: list[str], extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    payload = {
        "schema_version": 1,
        "ready": ready,
        "installation_ready": extra.get("installation_ready") if extra else False,
        "verification_ready": ready,
        "deployment_ready": False,
        "deployment_authorized": False,
        "apply_authorized": False,
        "reasons": [sanitize_reason(item) for item in reasons],
    }
    if extra:
        payload.update({key: extra[key] for key in extra if key not in payload})
    return payload


def _is_within(path: pathlib.Path, prefix: str) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    prefix_path = pathlib.Path(prefix)
    try:
        resolved.relative_to(prefix_path)
        return True
    except ValueError:
        return False


def _require_regular_file(path: pathlib.Path, label: str, reasons: list[str]) -> bool:
    if path.is_symlink() or not path.is_file():
        reasons.append(f"{label} is missing or unsafe")
        return False
    return True


def _require_executable(path: pathlib.Path, label: str, reasons: list[str]) -> bool:
    candidate = path
    if path.is_symlink():
        try:
            candidate = path.resolve()
        except OSError:
            reasons.append(f"{label} is missing or unsafe")
            return False
    if not candidate.is_file() or candidate.is_symlink():
        reasons.append(f"{label} is missing or unsafe")
        return False
    for prefix in FORBIDDEN_CONTROLLER_PREFIXES:
        if _is_within(candidate, prefix):
            reasons.append("Verifier runtime must not use the operator-owned controller environment")
            return False
    return True


def _require_directory(path: pathlib.Path, label: str, reasons: list[str]) -> bool:
    if path.is_symlink() or not path.is_dir():
        reasons.append(f"{label} is missing or unsafe")
        return False
    return True


def _mode(path: pathlib.Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def evaluate_readiness(config: Mapping[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    source_root = pathlib.Path(str(config["source_root"]))
    python_executable = pathlib.Path(str(config["python_executable"]))
    gh_executable = pathlib.Path(str(config["gh_executable"]))
    ssh_keygen = pathlib.Path(str(config["ssh_keygen"]))
    timedatectl = pathlib.Path(str(config["timedatectl"]))
    allowed_signers = pathlib.Path(str(config["allowed_signers"]))
    signer_identity_file = pathlib.Path(str(config["signer_identity_file"]))
    state_file = pathlib.Path(str(config["state_file"]))
    trust_dir = pathlib.Path(str(config["trust_dir"]))
    work_dir = pathlib.Path(str(config["work_dir"]))
    expected_gh_sha256 = str(config.get("gh_sha256") or "").strip().lower()

    installation_ready = True
    if not _require_directory(source_root, "Verifier source", reasons):
        installation_ready = False
    else:
        for name in VERIFIER_MODULES:
            if not _require_regular_file(source_root / "ops" / name, f"Verifier module {name}", reasons):
                installation_ready = False
        for prefix in FORBIDDEN_CONTROLLER_PREFIXES:
            if _is_within(source_root, prefix) or _is_within(python_executable, prefix):
                reasons.append("Verifier runtime must not use the operator-owned controller environment")
                installation_ready = False
                break

    if not _require_executable(python_executable, "Verifier Python runtime", reasons):
        installation_ready = False
    if not _require_executable(ssh_keygen, "OpenSSH verifier", reasons):
        installation_ready = False
    if not _require_executable(timedatectl, "Clock-health adapter", reasons):
        installation_ready = False
    if not _require_directory(trust_dir, "Trust-root directory", reasons):
        installation_ready = False
    if not _require_directory(work_dir, "Verification work directory", reasons):
        installation_ready = False

    gh_ready = _require_executable(gh_executable, "Official GitHub CLI", reasons)
    gh_target = gh_executable.resolve() if gh_ready and gh_executable.exists() else gh_executable
    if gh_ready:
        if os.name != "nt":
            gh_mode = _mode(gh_target)
            if gh_mode is not None and gh_mode & 0o022:
                reasons.append("Official GitHub CLI is writable by group or other")
                gh_ready = False
        if not expected_gh_sha256:
            reasons.append("Official GitHub CLI integrity pin is missing")
            gh_ready = False
        elif len(expected_gh_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in expected_gh_sha256):
            reasons.append("Official GitHub CLI integrity pin is invalid")
            gh_ready = False
        else:
            digest = platform_authorization.sha256_file(gh_target)
            if digest != expected_gh_sha256:
                reasons.append("Official GitHub CLI integrity does not match the approved pin")
                gh_ready = False
    if not gh_ready:
        installation_ready = False

    policy_ready = True
    if not _require_regular_file(allowed_signers, "Allowed signers policy", reasons):
        policy_ready = False
    if not _require_regular_file(signer_identity_file, "Signer identity policy", reasons):
        policy_ready = False
    else:
        identity = signer_identity_file.read_text(encoding="utf-8").strip()
        if not identity or any(ch.isspace() for ch in identity):
            reasons.append("Signer identity policy is invalid")
            policy_ready = False
    revoked = config.get("revoked_signers")
    if revoked:
        if not _require_regular_file(pathlib.Path(str(revoked)), "Revocation policy", reasons):
            policy_ready = False

    state_ready = _require_regular_file(state_file, "Authoritative replay state", reasons)
    if state_ready:
        try:
            import platform_promotion

            platform_promotion.load_state_file(state_file, bootstrap=False)
        except Exception:
            reasons.append("Authoritative replay state is missing or invalid")
            state_ready = False

    ready = installation_ready and policy_ready and state_ready and not reasons
    if not ready and not reasons:
        reasons.append("Verification prerequisites are incomplete")
    return _result(
        ready=ready,
        reasons=reasons,
        extra={
            "installation_ready": installation_ready and policy_ready and state_ready,
            "gh_integrity_required": True,
        },
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verification service readiness")
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--python-executable", required=True)
    parser.add_argument("--gh", required=True)
    parser.add_argument("--gh-sha256", default="")
    parser.add_argument("--ssh-keygen", default="/usr/bin/ssh-keygen")
    parser.add_argument("--timedatectl", default="/usr/bin/timedatectl")
    parser.add_argument("--allowed-signers", required=True)
    parser.add_argument("--signer-identity-file", required=True)
    parser.add_argument("--revoked-signers")
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--trust-dir", required=True)
    parser.add_argument("--work-dir", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = evaluate_readiness(
        {
            "source_root": args.source_root,
            "python_executable": args.python_executable,
            "gh_executable": args.gh,
            "gh_sha256": args.gh_sha256,
            "ssh_keygen": args.ssh_keygen,
            "timedatectl": args.timedatectl,
            "allowed_signers": args.allowed_signers,
            "signer_identity_file": args.signer_identity_file,
            "revoked_signers": args.revoked_signers,
            "state_file": args.state_file,
            "trust_dir": args.trust_dir,
            "work_dir": args.work_dir,
        }
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["ready"] else 2


if __name__ == "__main__":
    sys.exit(main())
