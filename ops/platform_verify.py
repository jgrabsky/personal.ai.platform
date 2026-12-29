#!/usr/bin/env python3
"""Readiness checks for the verification-only systemd service.

Installation readiness, verification readiness and production deployment
readiness remain distinct. This module never initializes production state,
installs units or authorizes apply.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
from typing import Any, Mapping

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_gh_integrity
import platform_release
import platform_replay_state
import platform_signer_policy


VERIFIER_MODULES = (
    "platform_authorization.py",
    "platform_candidate.py",
    "platform_clock.py",
    "platform_consumer.py",
    "platform_controller.py",
    "platform_gh_integrity.py",
    "platform_lock.py",
    "platform_promotion.py",
    "platform_provenance.py",
    "platform_release.py",
    "platform_replay_state.py",
    "platform_signer_policy.py",
    "platform_verify.py",
)
FORBIDDEN_CONTROLLER_PREFIXES = (
    "/srv/platform/controller/revisions",
    "/srv/platform/controller/venvs",
    "/srv/platform/controller/venv",
    "/srv/platform/controller/private",
    "/srv/platform/controller/managed",
)
RUNTIME_PROBE_TIMEOUT_S = 10
REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
SELECTION_LINK_NAMES = ("current", "venv")


class VerifierInstallError(Exception):
    """Raised when a verifier revision cannot be installed or selected safely."""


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


def runtime_starts(python_executable: pathlib.Path) -> bool:
    try:
        result = subprocess.run(
            [str(python_executable), "-I", "-c", "import sys"],
            check=False,
            capture_output=True,
            timeout=RUNTIME_PROBE_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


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


def _require_directory(
    path: pathlib.Path,
    label: str,
    reasons: list[str],
    *,
    allow_symlink: bool = False,
) -> pathlib.Path | None:
    if path.is_symlink():
        if not allow_symlink:
            reasons.append(f"{label} is missing or unsafe")
            return None
        try:
            resolved = path.resolve()
        except OSError:
            reasons.append(f"{label} is missing or unsafe")
            return None
        if not resolved.is_dir() or resolved.is_symlink():
            reasons.append(f"{label} is missing or unsafe")
            return None
        return resolved
    if not path.is_dir():
        reasons.append(f"{label} is missing or unsafe")
        return None
    return path


def _mode(path: pathlib.Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _lstat(path: pathlib.Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except OSError:
        return None


def _require_root_controlled(path: pathlib.Path, label: str, reasons: list[str], *, directory: bool) -> None:
    info = _lstat(path)
    if info is None:
        reasons.append(f"{label} is missing or unsafe")
        return
    if stat.S_ISLNK(info.st_mode):
        if os.name != "nt" and (info.st_uid != 0 or info.st_gid != 0):
            reasons.append(f"{label} is not root-controlled")
        return
    if directory and not stat.S_ISDIR(info.st_mode):
        reasons.append(f"{label} is missing or unsafe")
        return
    if not directory and not stat.S_ISREG(info.st_mode):
        reasons.append(f"{label} is missing or unsafe")
        return
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o022:
        reasons.append(f"{label} is writable by group or other")
    if directory and not mode & 0o100:
        reasons.append(f"{label} is not executable")
    if os.name != "nt" and (info.st_uid != 0 or info.st_gid != 0):
        reasons.append(f"{label} is not root-controlled")


def evaluate_runtime_protection(verifier_root: pathlib.Path, revision: str) -> dict[str, Any]:
    reasons: list[str] = []
    if not REVISION_RE.fullmatch(revision):
        reasons.append("Revision must be an approved full 40-character Git commit SHA")
        return {
            "schema_version": 1,
            "ready": False,
            "revision": revision,
            "reasons": [sanitize_reason(item) for item in reasons],
        }
    runtime = verifier_root / "venvs" / revision
    if runtime.is_symlink() or not runtime.is_dir():
        reasons.append("Verifier runtime is missing or unsafe")
    else:
        _require_root_controlled(runtime, "Verifier runtime", reasons, directory=True)
        for dirpath, dirnames, filenames in os.walk(runtime, followlinks=False):
            current = pathlib.Path(dirpath)
            for name in [*dirnames, *filenames]:
                path = current / name
                relative = path.relative_to(runtime).as_posix()
                info = _lstat(path)
                if info is None:
                    reasons.append(f"Verifier runtime path {relative} is missing or unsafe")
                    continue
                if stat.S_ISLNK(info.st_mode):
                    _require_root_controlled(path, f"Verifier runtime path {relative}", reasons, directory=False)
                    continue
                if stat.S_ISDIR(info.st_mode):
                    _require_root_controlled(path, f"Verifier runtime path {relative}", reasons, directory=True)
                    continue
                if stat.S_ISREG(info.st_mode):
                    _require_root_controlled(path, f"Verifier runtime path {relative}", reasons, directory=False)
                    continue
                reasons.append(f"Verifier runtime path {relative} is missing or unsafe")
    ready = not reasons
    return {
        "schema_version": 1,
        "ready": ready,
        "revision": revision,
        "reasons": [sanitize_reason(item) for item in reasons],
    }


def evaluate_source_revision(source_root: pathlib.Path, revision: str) -> dict[str, Any]:
    reasons: list[str] = []
    try:
        import platform_deploy

        platform_deploy.verify_checkout(source_root, revision)
    except Exception as exc:
        reasons.append(str(exc) or "Verifier source is not the approved clean revision")
    source_dir = _require_directory(source_root, "Verifier source", reasons, allow_symlink=True)
    if source_dir is not None:
        for name in VERIFIER_MODULES:
            _require_regular_file(source_dir / "ops" / name, f"Verifier module {name}", reasons)
        for prefix in FORBIDDEN_CONTROLLER_PREFIXES:
            if _is_within(source_dir, prefix):
                reasons.append("Verifier runtime must not use the operator-owned controller environment")
                break
    ready = not reasons
    return {
        "schema_version": 1,
        "ready": ready,
        "source_identity_ready": ready,
        "revision": revision,
        "reasons": [sanitize_reason(item) for item in reasons],
    }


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
    gh_pin = pathlib.Path(str(config.get("gh_pin") or platform_gh_integrity.OPERATIONAL_PIN))

    installation_reasons: list[str] = []
    source_dir = _require_directory(
        source_root,
        "Verifier source",
        installation_reasons,
        allow_symlink=True,
    )
    if source_dir is not None:
        for name in VERIFIER_MODULES:
            _require_regular_file(source_dir / "ops" / name, f"Verifier module {name}", installation_reasons)
        for prefix in FORBIDDEN_CONTROLLER_PREFIXES:
            if _is_within(source_dir, prefix) or _is_within(python_executable, prefix):
                installation_reasons.append(
                    "Verifier runtime must not use the operator-owned controller environment"
                )
                break

    python_ready = _require_executable(python_executable, "Verifier Python runtime", installation_reasons)
    if python_ready and not runtime_starts(python_executable):
        installation_reasons.append("Verifier Python runtime failed isolated startup")
    _require_executable(ssh_keygen, "OpenSSH verifier", installation_reasons)
    _require_executable(timedatectl, "Clock-health adapter", installation_reasons)
    _require_directory(trust_dir, "Trust-root directory", installation_reasons)
    _require_directory(work_dir, "Verification work directory", installation_reasons)

    if source_root.name == "current" and source_root.is_symlink():
        selection = evaluate_selection(source_root.parent)
        if not selection["ready"]:
            installation_reasons.extend(selection["reasons"])

    installation_ready = not installation_reasons
    reasons.extend(installation_reasons)

    gh_integrity = platform_gh_integrity.evaluate_gh_integrity(gh_executable, gh_pin)
    gh_ready = bool(gh_integrity.get("ready"))
    if not gh_ready:
        reasons.extend(str(item) for item in gh_integrity.get("reasons") or ["Official GitHub CLI integrity is incomplete"])

    policy = platform_signer_policy.evaluate_signer_policy(allowed_signers, signer_identity_file)
    policy_ready = bool(policy.get("ready"))
    if not policy_ready:
        reasons.extend(str(item) for item in policy.get("reasons") or ["Allowed signers policy is missing or unsafe"])
    revoked = config.get("revoked_signers")
    if revoked:
        if not _require_regular_file(pathlib.Path(str(revoked)), "Revocation policy", reasons):
            policy_ready = False

    if state_file == platform_replay_state.OPERATIONAL_STATE_FILE:
        protected = platform_replay_state.evaluate_replay_state(state_file)
        state_ready = bool(protected.get("ready"))
        if not state_ready:
            reasons.extend(
                str(item) for item in protected.get("reasons") or ["Authoritative replay state is missing or unsafe"]
            )
    else:
        state_ready = _require_regular_file(state_file, "Authoritative replay state", reasons)
        if state_ready:
            try:
                import platform_promotion

                state = platform_promotion.load_state_file(state_file, bootstrap=False)
                if not state.initialized:
                    reasons.append("Authoritative replay state is uninitialized")
                    state_ready = False
            except Exception:
                reasons.append("Authoritative replay state is missing or invalid")
                state_ready = False

    ready = installation_ready and gh_ready and policy_ready and state_ready and not reasons
    if not ready and not reasons:
        reasons.append("Verification prerequisites are incomplete")
    return _result(
        ready=ready,
        reasons=reasons,
        extra={
            "installation_ready": installation_ready,
            "gh_integrity_required": True,
        },
    )


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def _module_hashes(ops_dir: pathlib.Path) -> dict[str, str] | None:
    hashes: dict[str, str] = {}
    for name in VERIFIER_MODULES:
        path = ops_dir / name
        if path.is_symlink() or not path.is_file():
            return None
        hashes[name] = _sha256_file(path)
    return hashes


def _read_selection_target(link: pathlib.Path) -> pathlib.Path | None:
    if not link.is_symlink():
        return None
    try:
        return link.resolve()
    except OSError:
        return None


def evaluate_selection(verifier_root: pathlib.Path) -> dict[str, Any]:
    reasons: list[str] = []
    current = verifier_root / "current"
    venv = verifier_root / "venv"
    source = _read_selection_target(current)
    runtime = _read_selection_target(venv)
    if source is None:
        reasons.append("Verifier source selector is missing or unsafe")
    if runtime is None:
        reasons.append("Verifier runtime selector is missing or unsafe")
    source_revision = None
    runtime_revision = None
    if source is not None:
        try:
            source.relative_to((verifier_root / "revisions").resolve())
        except (OSError, ValueError):
            reasons.append("Verifier source selector resolves outside the revision tree")
        else:
            source_revision = source.name
            if not REVISION_RE.fullmatch(source_revision):
                reasons.append("Verifier source selector revision is invalid")
            if _module_hashes(source / "ops") is None:
                reasons.append("Selected verifier source is incomplete")
    if runtime is not None:
        try:
            runtime.relative_to((verifier_root / "venvs").resolve())
        except (OSError, ValueError):
            reasons.append("Verifier runtime selector resolves outside the runtime tree")
        else:
            runtime_revision = runtime.name
            if not REVISION_RE.fullmatch(runtime_revision or ""):
                reasons.append("Verifier runtime selector revision is invalid")
            python = runtime / "bin" / "python"
            if not runtime_starts(python):
                reasons.append("Selected verifier runtime failed isolated startup")
    if source_revision and runtime_revision and source_revision != runtime_revision:
        reasons.append("Verifier source and runtime selections do not match")
    ready = not reasons
    return {
        "schema_version": 1,
        "ready": ready,
        "source_revision": source_revision,
        "runtime_revision": runtime_revision,
        "reasons": [sanitize_reason(item) for item in reasons],
    }


def _replace_symlink(link: pathlib.Path, target: pathlib.Path) -> None:
    temporary = link.with_name(f".{link.name}-next")
    if temporary.exists() or temporary.is_symlink():
        temporary.unlink()
    temporary.symlink_to(target, target_is_directory=True)
    os.replace(temporary, link)


def _restore_symlink(link: pathlib.Path, previous: str | None) -> None:
    if link.exists() or link.is_symlink():
        link.unlink()
    if previous is not None:
        link.symlink_to(previous, target_is_directory=True)


def select_revision(verifier_root: pathlib.Path, revision: str) -> dict[str, Any]:
    if not REVISION_RE.fullmatch(revision):
        raise VerifierInstallError("Revision must be an approved full 40-character Git commit SHA")
    source = verifier_root / "revisions" / revision
    runtime = verifier_root / "venvs" / revision
    if _module_hashes(source / "ops") is None:
        raise VerifierInstallError("Verifier source revision is incomplete")
    if not runtime_starts(runtime / "bin" / "python"):
        raise VerifierInstallError("Verifier runtime failed isolated startup")
    current = verifier_root / "current"
    venv = verifier_root / "venv"
    previous_current = os.readlink(current) if current.is_symlink() else None
    previous_venv = os.readlink(venv) if venv.is_symlink() else None
    if (current.exists() and not current.is_symlink()) or (venv.exists() and not venv.is_symlink()):
        raise VerifierInstallError("Verifier selectors must be symbolic links")
    selected = evaluate_selection(verifier_root)
    if (
        selected["ready"]
        and selected.get("source_revision") == revision
        and selected.get("runtime_revision") == revision
        and _read_selection_target(current) == source.resolve()
        and _read_selection_target(venv) == runtime.resolve()
    ):
        return selected
    try:
        _replace_symlink(current, source)
        _replace_symlink(venv, runtime)
        selected = evaluate_selection(verifier_root)
        if not selected["ready"]:
            raise VerifierInstallError("; ".join(selected["reasons"]) or "Verifier selection is inconsistent")
        return selected
    except Exception:
        _restore_symlink(current, previous_current)
        _restore_symlink(venv, previous_venv)
        raise


def _revision_is_live(verifier_root: pathlib.Path, revision: str) -> bool:
    for name in SELECTION_LINK_NAMES:
        target = _read_selection_target(verifier_root / name)
        if target is not None and target.name == revision:
            return True
    return False


def _ensure_runtime(runtime: pathlib.Path, python_executable: pathlib.Path) -> None:
    python = runtime / "bin" / "python"
    if runtime.exists() and runtime_starts(python):
        return
    if runtime.exists():
        shutil.rmtree(runtime)
    created = subprocess.run(
        [str(python_executable), "-m", "venv", "--without-pip", str(runtime)],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if created.returncode != 0 or not runtime_starts(python):
        raise VerifierInstallError(created.stderr.strip() or "Verifier runtime creation failed")


def install_revision(
    *,
    verifier_root: pathlib.Path,
    source_root: pathlib.Path,
    revision: str,
    python_executable: pathlib.Path,
) -> dict[str, Any]:
    source_check = evaluate_source_revision(source_root, revision)
    if not source_check["ready"]:
        raise VerifierInstallError("; ".join(source_check["reasons"]) or "Verifier source is not the approved clean revision")
    source_modules = _module_hashes(source_root / "ops")
    if source_modules is None:
        raise VerifierInstallError("Approved verifier source is incomplete")
    (verifier_root / "revisions").mkdir(parents=True, exist_ok=True)
    (verifier_root / "venvs").mkdir(parents=True, exist_ok=True)
    revision_root = verifier_root / "revisions" / revision
    runtime_root = verifier_root / "venvs" / revision
    installed_modules = _module_hashes(revision_root / "ops") if revision_root.exists() else None
    live = _revision_is_live(verifier_root, revision)
    runtime_ready = runtime_starts(runtime_root / "bin" / "python")
    reused = False
    if installed_modules == source_modules and runtime_ready:
        reused = True
    elif live:
        raise VerifierInstallError(
            "The selected verifier revision is incomplete or inconsistent and cannot be repaired in place"
        )
    else:
        if revision_root.exists():
            shutil.rmtree(revision_root)
        ops_dir = revision_root / "ops"
        ops_dir.mkdir(parents=True, exist_ok=True)
        for name in VERIFIER_MODULES:
            shutil.copy2(source_root / "ops" / name, ops_dir / name)
        _ensure_runtime(runtime_root, python_executable)
        if _module_hashes(ops_dir) != source_modules:
            raise VerifierInstallError("Installed verifier modules do not match the approved source")
    if not runtime_ready and not live:
        _ensure_runtime(runtime_root, python_executable)
    current = verifier_root / "current"
    venv = verifier_root / "venv"
    before_current = current.lstat() if current.is_symlink() else None
    before_venv = venv.lstat() if venv.is_symlink() else None
    before_current_target = os.readlink(current) if current.is_symlink() else None
    before_venv_target = os.readlink(venv) if venv.is_symlink() else None
    selection = select_revision(verifier_root, revision)
    after_current = current.lstat() if current.is_symlink() else None
    after_venv = venv.lstat() if venv.is_symlink() else None
    selectors_unchanged = (
        before_current is not None
        and before_venv is not None
        and after_current is not None
        and after_venv is not None
        and before_current.st_ino == after_current.st_ino
        and before_current.st_mtime_ns == after_current.st_mtime_ns
        and before_venv.st_ino == after_venv.st_ino
        and before_venv.st_mtime_ns == after_venv.st_mtime_ns
        and before_current_target == os.readlink(current)
        and before_venv_target == os.readlink(venv)
    )
    return {
        "schema_version": 1,
        "ready": True,
        "reused": reused and selectors_unchanged,
        "revision": revision,
        "selection": selection,
        "timer_enabled": False,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verification service readiness")
    parser.add_argument("--check-source", action="store_true")
    parser.add_argument("--check-selection", action="store_true")
    parser.add_argument("--check-runtime-protection", action="store_true")
    parser.add_argument("--install-revision", action="store_true")
    parser.add_argument("--revision")
    parser.add_argument("--verifier-root")
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--python-executable")
    parser.add_argument("--gh")
    parser.add_argument("--gh-pin", default=str(platform_gh_integrity.OPERATIONAL_PIN))
    parser.add_argument("--ssh-keygen", default="/usr/bin/ssh-keygen")
    parser.add_argument("--timedatectl", default="/usr/bin/timedatectl")
    parser.add_argument("--allowed-signers")
    parser.add_argument("--signer-identity-file")
    parser.add_argument("--revoked-signers")
    parser.add_argument("--state-file")
    parser.add_argument("--trust-dir")
    parser.add_argument("--work-dir")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.check_source:
        if not args.revision:
            raise SystemExit("Approved revision is required")
        result = evaluate_source_revision(pathlib.Path(args.source_root), args.revision)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0 if result["ready"] else 2
    if args.check_selection:
        if not args.verifier_root:
            raise SystemExit("Verifier root is required")
        result = evaluate_selection(pathlib.Path(args.verifier_root))
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0 if result["ready"] else 2
    if args.check_runtime_protection:
        if not args.revision or not args.verifier_root:
            raise SystemExit("Verifier runtime protection requires revision and root")
        result = evaluate_runtime_protection(pathlib.Path(args.verifier_root), args.revision)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0 if result["ready"] else 2
    if args.install_revision:
        if not args.revision or not args.verifier_root or not args.python_executable:
            raise SystemExit("Verifier installation requires revision, root and Python runtime")
        try:
            result = install_revision(
                verifier_root=pathlib.Path(args.verifier_root),
                source_root=pathlib.Path(args.source_root),
                revision=args.revision,
                python_executable=pathlib.Path(args.python_executable),
            )
        except VerifierInstallError as exc:
            result = {
                "schema_version": 1,
                "ready": False,
                "reused": False,
                "timer_enabled": False,
                "reasons": [sanitize_reason(str(exc))],
            }
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 2
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    required = {
        "python executable": args.python_executable,
        "GitHub CLI": args.gh,
        "allowed signers": args.allowed_signers,
        "signer identity": args.signer_identity_file,
        "replay state": args.state_file,
        "trust directory": args.trust_dir,
        "work directory": args.work_dir,
    }
    missing = [label for label, value in required.items() if not value]
    if missing:
        raise SystemExit("Verification readiness is missing required inputs")
    result = evaluate_readiness(
        {
            "source_root": args.source_root,
            "python_executable": args.python_executable,
            "gh_executable": args.gh,
            "gh_pin": args.gh_pin,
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
    location_reasons: list[str] = []
    try:
        platform_gh_integrity.require_authorized_operational_locations(args.gh, args.gh_pin)
    except platform_gh_integrity.GhIntegrityError as exc:
        location_reasons.append(platform_gh_integrity.sanitize_reason(str(exc)))
    try:
        platform_signer_policy.require_authorized_operational_locations(
            args.allowed_signers,
            args.signer_identity_file,
        )
    except platform_signer_policy.SignerPolicyError as exc:
        location_reasons.append(platform_signer_policy.sanitize_reason(str(exc)))
    try:
        platform_replay_state.require_authorized_operational_location(args.state_file)
    except platform_replay_state.ReplayStateError as exc:
        location_reasons.append(platform_replay_state.sanitize_reason(str(exc)))
    if location_reasons:
        reasons = location_reasons
        reasons.extend(str(item) for item in result.get("reasons") or [])
        result = dict(result)
        result["ready"] = False
        result["reasons"] = reasons
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["ready"] else 2


if __name__ == "__main__":
    sys.exit(main())
