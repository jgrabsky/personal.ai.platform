#!/usr/bin/env python3
"""Managed Ollama configuration convergence and activation evidence.

Installed files, systemd's loaded unit and the running invocation are distinct.
A healthy process is not proof that the current managed startup contract ran.
Production commands refuse test path overrides. Activation evidence is
root-owned and published only after a successful managed transition.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable

SCHEMA = 1
UNIT_NAME = "ollama"
STARTUP_MARKER = "ollama-rocm discovery"
TEST_OVERRIDE_VARS = ("PLATFORM_LIFECYCLE_ROOT", "PLATFORM_SYSROOT")
DEFAULT_UNIT = pathlib.Path("/etc/systemd/system/ollama.service")
DEFAULT_HEALTH_ROOT = pathlib.Path("/usr/lib/personal-ai-platform")
DEFAULT_PROFILE = pathlib.Path("/srv/platform/controller/managed/ollama-profile")
DEFAULT_VULKAN = pathlib.Path("/srv/platform/controller/managed/ollama-vulkan-device")
DEFAULT_RUNTIME = pathlib.Path("/srv/ai/runtimes/ollama/current")
DEFAULT_ACTIVATION = pathlib.Path("/var/lib/personal-ai-platform/ollama-activation.json")
RECORD_FIELDS = {"schema", "fingerprint", "invocation_id", "boot_id", "profile"}


class LifecycleError(Exception):
    """Raised when managed service convergence cannot be established."""


def reject_test_overrides() -> None:
    present = [name for name in TEST_OVERRIDE_VARS if os.environ.get(name)]
    if present:
        raise LifecycleError(
            "Production lifecycle commands refuse test or alternate-path overrides: " + ", ".join(present)
        )


def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def read_regular(path: pathlib.Path, limit: int = 1024 * 1024) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise LifecycleError(f"Required managed file is missing: {path}")
    data = path.read_bytes()
    if len(data) > limit:
        raise LifecycleError(f"Managed file is too large: {path}")
    return data


def fingerprint(paths: dict[str, pathlib.Path]) -> str:
    digest = hashlib.sha256()
    for name in sorted(paths):
        path = paths[name]
        digest.update(name.encode("ascii"))
        digest.update(b"\0")
        if path.is_symlink():
            digest.update(b"symlink:")
            digest.update(os.readlink(path).encode("utf-8", "surrogateescape"))
        elif path.is_file():
            digest.update(read_regular(path))
        elif path.exists():
            raise LifecycleError(f"Managed path is not a regular file: {path}")
        else:
            digest.update(b"absent")
        digest.update(b"\0")
    return digest.hexdigest()


def managed_paths(
    *,
    unit: pathlib.Path = DEFAULT_UNIT,
    health_root: pathlib.Path = DEFAULT_HEALTH_ROOT,
    profile: pathlib.Path = DEFAULT_PROFILE,
    vulkan: pathlib.Path = DEFAULT_VULKAN,
    runtime: pathlib.Path = DEFAULT_RUNTIME,
) -> dict[str, pathlib.Path]:
    return {
        "unit": unit,
        "health": health_root / "platform_health.py",
        "gpu_ready": health_root / "platform_gpu_ready.py",
        "profile": profile,
        "vulkan": vulkan,
        "runtime": runtime,
    }


def unit_requires_startup_contract(unit_text: str) -> bool:
    return "wait-discovery" in unit_text


def boot_id(root: pathlib.Path = pathlib.Path("/")) -> str:
    path = root / "proc/sys/kernel/random/boot_id"
    try:
        value = path.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise LifecycleError("Unable to read the kernel boot identity") from exc
    if not value:
        raise LifecycleError("Kernel boot identity is empty")
    return value


def service_state(unit: str = UNIT_NAME, runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = run) -> dict[str, str]:
    result = runner(["systemctl", "show", unit, "--property=ActiveState,MainPID,InvocationID,NeedDaemonReload,FragmentPath"])
    if result.returncode != 0:
        raise LifecycleError(result.stderr.strip() or f"Unable to inspect the {unit} service")
    values: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip()
    return {
        "active_state": values.get("ActiveState") or "",
        "pid": values.get("MainPID") or "",
        "invocation_id": values.get("InvocationID") or "",
        "need_daemon_reload": values.get("NeedDaemonReload") or "",
        "fragment_path": values.get("FragmentPath") or "",
    }


def invocation_journal(
    invocation_id: str,
    unit: str = UNIT_NAME,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = run,
) -> str:
    result = runner(
        ["journalctl", "-u", unit, f"_SYSTEMD_INVOCATION_ID={invocation_id}", "--no-pager", "--output=cat"]
    )
    if result.returncode != 0:
        raise LifecycleError(result.stderr.strip() or f"Unable to read the {unit} journal")
    return result.stdout or ""


def load_activation(path: pathlib.Path) -> dict[str, Any] | None:
    if not os.path.lexists(path):
        return None
    if path.is_symlink() or not path.is_file():
        raise LifecycleError("Activation evidence is not a regular file")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LifecycleError("Activation evidence is corrupt") from exc
    if not isinstance(payload, dict) or set(payload) != RECORD_FIELDS or payload.get("schema") != SCHEMA:
        raise LifecycleError("Activation evidence is corrupt")
    for key in ("fingerprint", "invocation_id", "boot_id", "profile"):
        if not isinstance(payload.get(key), str) or not payload[key]:
            raise LifecycleError("Activation evidence is corrupt")
    return payload


def activation_status(path: pathlib.Path) -> tuple[dict[str, Any] | None, str]:
    try:
        return load_activation(path), "present" if os.path.lexists(path) else "missing"
    except LifecycleError:
        return None, "corrupt"


def startup_contract_executed(unit_text: str, journal: str) -> bool:
    if not unit_requires_startup_contract(unit_text):
        return True
    return STARTUP_MARKER in journal


def assess(
    *,
    paths: dict[str, pathlib.Path] | None = None,
    activation_path: pathlib.Path = DEFAULT_ACTIVATION,
    unit_name: str = UNIT_NAME,
    changed: bool = False,
    force: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = run,
    journal_reader: Callable[[str], str] | None = None,
    boot_reader: Callable[[], str] | None = None,
) -> dict[str, Any]:
    managed = paths or managed_paths()
    unit_text = read_regular(managed["unit"]).decode("utf-8", "replace") if managed["unit"].is_file() else ""
    current_fingerprint = fingerprint(managed)
    state = service_state(unit_name, runner)
    active = state["active_state"] == "active" and state["pid"] not in ("", "0") and bool(state["invocation_id"])
    record, record_state = activation_status(activation_path)
    journal = ""
    contract_ok = False
    if active:
        journal = journal_reader(state["invocation_id"]) if journal_reader else invocation_journal(state["invocation_id"], unit_name, runner)
        contract_ok = startup_contract_executed(unit_text, journal)
    reason = "current"
    restart_required = False
    if not active:
        reason = "inactive"
    elif force:
        restart_required, reason = True, "forced"
    elif changed:
        restart_required, reason = True, "managed-configuration-changed"
    elif record_state == "corrupt":
        restart_required, reason = True, "activation-evidence-corrupt"
    elif record is not None and record["fingerprint"] != current_fingerprint:
        restart_required, reason = True, "installed-configuration-drift"
    elif unit_requires_startup_contract(unit_text) and not contract_ok:
        restart_required, reason = True, "stale-invocation"
    return {
        "active": active,
        "restart_required": restart_required,
        "start_required": not active,
        "reason": reason,
        "invocation_id": state["invocation_id"],
        "pid": state["pid"],
        "fingerprint": current_fingerprint,
        "activation": record_state,
        "startup_contract": contract_ok,
        "need_daemon_reload": state["need_daemon_reload"],
        "boot_id": (boot_reader or boot_id)(),
    }


def verify_transition(
    previous_invocation: str,
    *,
    paths: dict[str, pathlib.Path] | None = None,
    unit_name: str = UNIT_NAME,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = run,
    journal_reader: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    if not previous_invocation:
        raise LifecycleError("Previous service invocation identity is required")
    managed = paths or managed_paths()
    unit_text = read_regular(managed["unit"]).decode("utf-8", "replace")
    state = service_state(unit_name, runner)
    if state["active_state"] != "active" or state["pid"] in ("", "0") or not state["invocation_id"]:
        raise LifecycleError("Managed restart did not leave the service active")
    if state["invocation_id"] == previous_invocation:
        raise LifecycleError("Required service transition did not occur")
    journal = journal_reader(state["invocation_id"]) if journal_reader else invocation_journal(state["invocation_id"], unit_name, runner)
    if not startup_contract_executed(unit_text, journal):
        raise LifecycleError("New invocation has not executed the installed startup contract")
    return {
        "previous_invocation": previous_invocation,
        "invocation_id": state["invocation_id"],
        "pid": state["pid"],
        "startup_contract": True,
    }


def verify_convergence(
    *,
    paths: dict[str, pathlib.Path] | None = None,
    activation_path: pathlib.Path = DEFAULT_ACTIVATION,
    unit_name: str = UNIT_NAME,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = run,
    journal_reader: Callable[[str], str] | None = None,
    boot_reader: Callable[[], str] | None = None,
) -> dict[str, Any]:
    report = assess(
        paths=paths,
        activation_path=activation_path,
        unit_name=unit_name,
        runner=runner,
        journal_reader=journal_reader,
        boot_reader=boot_reader,
    )
    if not report["active"]:
        raise LifecycleError("Managed service is not active")
    managed = paths or managed_paths()
    unit_text = read_regular(managed["unit"]).decode("utf-8", "replace")
    journal = journal_reader(report["invocation_id"]) if journal_reader else invocation_journal(report["invocation_id"], unit_name, runner)
    if not startup_contract_executed(unit_text, journal):
        raise LifecycleError("Current invocation has not executed the installed startup contract")
    record, record_state = activation_status(activation_path)
    if record_state == "corrupt":
        raise LifecycleError("Activation evidence is corrupt")
    if (
        record is not None
        and record["invocation_id"] == report["invocation_id"]
        and record["fingerprint"] != report["fingerprint"]
    ):
        raise LifecycleError("Running service invocation is not current: installed-configuration-drift")
    if report["reason"] == "stale-invocation":
        raise LifecycleError("Running service invocation is not current: stale-invocation")
    return report


def publish(
    *,
    paths: dict[str, pathlib.Path] | None = None,
    activation_path: pathlib.Path = DEFAULT_ACTIVATION,
    unit_name: str = UNIT_NAME,
    profile: str = "ollama-rocm",
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = run,
    journal_reader: Callable[[str], str] | None = None,
    boot_reader: Callable[[], str] | None = None,
    owner: tuple[int, int] | None = (0, 0),
) -> dict[str, Any]:
    report = verify_convergence(
        paths=paths,
        activation_path=activation_path,
        unit_name=unit_name,
        runner=runner,
        journal_reader=journal_reader,
        boot_reader=boot_reader,
    )
    payload = {
        "schema": SCHEMA,
        "fingerprint": report["fingerprint"],
        "invocation_id": report["invocation_id"],
        "boot_id": (boot_reader or boot_id)(),
        "profile": profile,
    }
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    existing, state = activation_status(activation_path)
    if (
        state == "present"
        and existing is not None
        and existing["fingerprint"] == payload["fingerprint"]
        and existing["invocation_id"] == payload["invocation_id"]
        and existing["boot_id"] == payload["boot_id"]
        and existing["profile"] == payload["profile"]
    ):
        return {"changed": False, **payload}
    parent = activation_path.parent
    parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".ollama-activation-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        if owner is not None and os.name != "nt":
            os.chown(temporary, owner[0], owner[1])
        os.replace(temporary, activation_path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    if os.name != "nt":
        info = activation_path.stat()
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise LifecycleError("Activation evidence mode is incorrect")
        if owner is not None and (info.st_uid, info.st_gid) != owner:
            raise LifecycleError("Activation evidence ownership is incorrect")
    return {"changed": True, **payload}


def add_path_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--unit-path", type=pathlib.Path, default=DEFAULT_UNIT)
    parser.add_argument("--health-root", type=pathlib.Path, default=DEFAULT_HEALTH_ROOT)
    parser.add_argument("--profile-path", type=pathlib.Path, default=DEFAULT_PROFILE)
    parser.add_argument("--vulkan-path", type=pathlib.Path, default=DEFAULT_VULKAN)
    parser.add_argument("--runtime-path", type=pathlib.Path, default=DEFAULT_RUNTIME)
    parser.add_argument("--activation-path", type=pathlib.Path, default=DEFAULT_ACTIVATION)
    parser.add_argument("--unit-name", default=UNIT_NAME)


def paths_from_args(args: argparse.Namespace) -> dict[str, pathlib.Path]:
    return managed_paths(
        unit=args.unit_path,
        health_root=args.health_root,
        profile=args.profile_path,
        vulkan=args.vulkan_path,
        runtime=args.runtime_path,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Managed Ollama lifecycle convergence")
    sub = parser.add_subparsers(dest="command", required=True)
    assess_parser = sub.add_parser("assess")
    add_path_arguments(assess_parser)
    assess_parser.add_argument("--changed", action="store_true")
    assess_parser.add_argument("--force", action="store_true")
    verify_transition_parser = sub.add_parser("verify-transition")
    add_path_arguments(verify_transition_parser)
    verify_transition_parser.add_argument("--previous-invocation", required=True)
    verify_parser = sub.add_parser("verify-convergence")
    add_path_arguments(verify_parser)
    publish_parser = sub.add_parser("publish")
    add_path_arguments(publish_parser)
    publish_parser.add_argument("--profile", default="ollama-rocm")
    args = parser.parse_args(argv)
    try:
        reject_test_overrides()
        paths = paths_from_args(args)
        if args.command == "assess":
            json.dump(
                assess(paths=paths, activation_path=args.activation_path, unit_name=args.unit_name,
                       changed=args.changed, force=args.force),
                sys.stdout,
                sort_keys=True,
            )
            sys.stdout.write("\n")
            return 0
        if args.command == "verify-transition":
            json.dump(
                verify_transition(args.previous_invocation, paths=paths, unit_name=args.unit_name),
                sys.stdout,
                sort_keys=True,
            )
            sys.stdout.write("\n")
            return 0
        if args.command == "verify-convergence":
            json.dump(
                verify_convergence(paths=paths, activation_path=args.activation_path, unit_name=args.unit_name),
                sys.stdout,
                sort_keys=True,
            )
            sys.stdout.write("\n")
            return 0
        json.dump(
            publish(paths=paths, activation_path=args.activation_path, unit_name=args.unit_name, profile=args.profile),
            sys.stdout,
            sort_keys=True,
        )
        sys.stdout.write("\n")
        return 0
    except (LifecycleError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
