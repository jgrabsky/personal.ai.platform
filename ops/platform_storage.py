#!/usr/bin/env python3
"""Read-only storage discovery and validation.

Production commands always inspect live storage. This module makes no
configuration changes.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
from typing import Any

PUBLIC_INTENT = pathlib.Path(__file__).resolve().parents[1] / "config" / "platform.example.yml"
PLACEHOLDER = "REVIEW_AND_REPLACE"
NTFS_TYPES = {"ntfs", "ntfs3"}
NTFS_SOURCE_MARKERS = ("ntfs-3g", "fuse.ntfs", "ntfs3")
TEST_OVERRIDE_VARS = (
    "PLATFORM_STORAGE_FIXTURE",
    "PLATFORM_SYSROOT",
    "PLATFORM_BOOTSTRAP_EXPECTED",
    "PLATFORM_CONTROLLER_ROOT",
    "PLATFORM_RECOVERY_ROOT",
)


class StorageError(Exception):
    """Raised when storage discovery or validation fails."""


def reject_test_overrides() -> None:
    present = [name for name in TEST_OVERRIDE_VARS if os.environ.get(name)]
    if present:
        raise StorageError(
            "Production storage commands refuse test or alternate-path overrides: "
            + ", ".join(present)
        )


def load_intent() -> dict[str, Any]:
    try:
        import yaml
    except ImportError:
        return {
            "platform_mounts": {
                "/": {"fstype": "ext4", "required": True},
                "/boot": {"fstype": "ext4", "required": True},
                "/boot/efi": {"fstype": "vfat", "required": True},
                "/srv/platform": {"fstype": "ext4", "required": True, "independent_of_root": True},
                "/srv/ai": {"fstype": "ext4", "required": True, "independent_of_root": True},
                "/mnt/models": {"fstype": "ntfs", "required": True, "independent_of_root": True},
            },
            "platform_swap_required": True,
            "platform_var_on_root": True,
        }
    loaded = yaml.safe_load(PUBLIC_INTENT.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise StorageError("Public mount intent is malformed")
    return loaded


def run_command(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=False, capture_output=True, text=True)


def parse_positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or value in (None, "", PLACEHOLDER):
        raise StorageError(f"{label} is missing or invalid")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise StorageError(f"{label} is missing or invalid") from exc
    if number <= 0:
        raise StorageError(f"{label} must be positive")
    return number


def parse_findmnt(payload: str) -> dict[str, Any]:
    data = json.loads(payload)
    filesystems = data.get("filesystems") or []
    if not filesystems:
        raise StorageError("findmnt returned no filesystem records")
    record = filesystems[0]
    required = ("target", "source", "fstype", "uuid", "size", "options")
    missing = [field for field in required if field not in record or record[field] in (None, "")]
    if missing:
        raise StorageError("findmnt omitted required fields: " + ", ".join(missing))
    if str(record["uuid"]).lower() in {"null", "none"}:
        raise StorageError("findmnt returned a null UUID")
    return record


def resolve_block_device(path: str, source: str) -> str:
    if source.startswith("/dev/"):
        return source
    majmin = run_command(["findmnt", "--mountpoint", path, "--noheadings", "--output", "MAJ:MIN"])
    if majmin.returncode == 0 and majmin.stdout.strip():
        resolved = run_command(["lsblk", "--noheadings", "--nodeps", "--output", "PATH", majmin.stdout.strip()])
        if resolved.returncode == 0 and resolved.stdout.strip():
            return resolved.stdout.strip().splitlines()[0].strip()
    raise StorageError(f"Unable to resolve the block device for {path}")


def block_device_bytes(device: str) -> int:
    lsblk = run_command(["lsblk", "--bytes", "--noheadings", "--nodeps", "--output", "SIZE", device])
    if lsblk.returncode == 0 and lsblk.stdout.strip().split():
        size = lsblk.stdout.strip().split()[0]
        if size.isdigit():
            return int(size)
    blockdev = run_command(["blockdev", "--getsize64", device])
    if blockdev.returncode == 0 and blockdev.stdout.strip().isdigit():
        return int(blockdev.stdout.strip())
    raise StorageError(f"Unable to read block-device capacity for {device}")


def collect_live_mount(path: str) -> dict[str, Any]:
    probe = run_command(
        [
            "findmnt",
            "--mountpoint",
            path,
            "--json",
            "--bytes",
            "--output",
            "TARGET,SOURCE,FSTYPE,UUID,SIZE,OPTIONS,MAJ:MIN",
        ]
    )
    if probe.returncode != 0 or not probe.stdout.strip():
        raise StorageError(f"Required mount {path} is missing")
    record = parse_findmnt(probe.stdout)
    usable = run_command(["df", "--output=size", "-B1", path])
    if usable.returncode != 0:
        raise StorageError(f"Unable to read filesystem capacity for {path}")
    usable_lines = [line.strip() for line in usable.stdout.splitlines() if line.strip()]
    if len(usable_lines) < 2 or not usable_lines[-1].isdigit():
        raise StorageError(f"Filesystem capacity for {path} is missing")
    source = str(record["source"])
    device = resolve_block_device(path, source)
    device_fstype = ""
    blkid = run_command(["blkid", "-o", "value", "-s", "TYPE", device])
    if blkid.returncode == 0:
        device_fstype = blkid.stdout.strip()
    if not device_fstype:
        lsblk = run_command(["lsblk", "-no", "FSTYPE", device])
        if lsblk.returncode == 0:
            device_fstype = lsblk.stdout.strip()
    return {
        "path": path,
        "source": source,
        "device": device,
        "fstype": str(record["fstype"]),
        "uuid": str(record["uuid"]),
        "device_bytes": block_device_bytes(device),
        "filesystem_bytes": int(record["size"]),
        "usable_bytes": int(usable_lines[-1]),
        "options": str(record["options"]),
        "device_fstype": device_fstype,
    }


def collect_live_state() -> dict[str, Any]:
    intent = load_intent()
    mounts: dict[str, Any] = {}
    errors: list[str] = []
    for path in intent["platform_mounts"]:
        try:
            mounts[path] = collect_live_mount(path)
        except StorageError as exc:
            errors.append(str(exc))
            mounts[path] = None
    var_probe = run_command(["findmnt", "--target", "/var", "--noheadings", "--output", "TARGET"])
    swap_probe = run_command(["swapon", "--bytes", "--noheadings", "--show=SIZE"])
    swap_bytes = 0
    if swap_probe.returncode == 0:
        swap_bytes = sum(int(line) for line in swap_probe.stdout.split() if line.isdigit())
    root_source = mounts.get("/") or {}
    return {
        "root_source": (root_source or {}).get("source", ""),
        "mounts": mounts,
        "var_target": var_probe.stdout.strip(),
        "swap_bytes": swap_bytes,
        "errors": errors,
    }


def ntfs_identity_ok(mount: dict[str, Any]) -> bool:
    fstype = str(mount.get("fstype") or "")
    device_fstype = str(mount.get("device_fstype") or "")
    source = str(mount.get("source") or "").lower()
    options = str(mount.get("options") or "").lower()
    if fstype in NTFS_TYPES or device_fstype in NTFS_TYPES:
        return True
    if fstype != "fuseblk":
        return False
    source_ok = any(marker in source for marker in NTFS_SOURCE_MARKERS)
    options_ok = any(marker in options for marker in NTFS_SOURCE_MARKERS)
    device_ok = device_fstype in NTFS_TYPES
    return device_ok and (source_ok or options_ok)


def require_fields(path: str, mount: dict[str, Any] | None) -> dict[str, Any]:
    if not mount:
        raise StorageError(f"Required mount {path} is missing")
    for field in ("source", "fstype", "uuid", "device_bytes", "filesystem_bytes", "usable_bytes"):
        value = mount.get(field)
        if value in (None, "", "null"):
            raise StorageError(f"{path} is missing {field}")
    if str(mount["uuid"]).lower() in {"null", "none"}:
        raise StorageError(f"{path} has a null UUID")
    return mount


def require_complete_baseline(expected: Any) -> dict[str, Any]:
    if not isinstance(expected, dict) or not expected:
        raise StorageError("Private baseline is missing, empty, null or malformed")
    mounts = expected.get("platform_expected_mounts")
    if not isinstance(mounts, dict) or not mounts:
        raise StorageError("Private baseline is missing required mount entries")
    intent = load_intent()
    for path in intent["platform_mounts"]:
        entry = mounts.get(path)
        if not isinstance(entry, dict):
            raise StorageError(f"Private baseline is missing required mount {path}")
        uuid = entry.get("uuid")
        if uuid in (None, "", PLACEHOLDER) or str(uuid).lower() in {"null", "none"}:
            raise StorageError(f"Private baseline for {path} is missing a reviewed UUID")
        parse_positive_int(entry.get("min_usable_bytes"), f"{path} min_usable_bytes")
        parse_positive_int(entry.get("min_filesystem_bytes"), f"{path} min_filesystem_bytes")
        parse_positive_int(entry.get("min_device_bytes"), f"{path} min_device_bytes")
    parse_positive_int(expected.get("platform_expected_swap_min_bytes"), "platform_expected_swap_min_bytes")
    return expected


def load_expected_file(path: pathlib.Path) -> dict[str, Any]:
    if not path.is_file():
        raise StorageError("Private baseline is missing")
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        raise StorageError("Private baseline is missing, empty, null or malformed")
    if path.suffix == ".json":
        loaded = json.loads(text)
    else:
        try:
            import yaml
        except ImportError as exc:
            raise StorageError("PyYAML is required to read expected.yml") from exc
        loaded = yaml.safe_load(text)
    return require_complete_baseline(loaded)


def validate_mount(
    path: str,
    expected_fstype: str,
    independent: bool,
    root_source: str,
    mount: dict[str, Any] | None,
    expected: dict[str, Any],
) -> None:
    observed = require_fields(path, mount)
    if independent and observed["source"] == root_source:
        raise StorageError(f"{path} resolves to the root filesystem source and is not an independent mount")
    if expected_fstype == "ntfs":
        if not ntfs_identity_ok(observed):
            raise StorageError(f"{path} is not a verified NTFS filesystem; fuseblk alone is insufficient")
    elif observed["fstype"] != expected_fstype:
        raise StorageError(f"{path} has fstype {observed['fstype']}, expected {expected_fstype}")
    if observed["uuid"] != expected["uuid"]:
        raise StorageError(f"{path} identity does not match the reviewed private baseline")
    if int(observed["usable_bytes"]) < int(expected["min_usable_bytes"]):
        raise StorageError(f"{path} usable capacity is below the reviewed baseline")
    if int(observed["filesystem_bytes"]) < int(expected["min_filesystem_bytes"]):
        raise StorageError(f"{path} filesystem capacity is below the reviewed baseline")
    if int(observed["device_bytes"]) < int(expected["min_device_bytes"]):
        raise StorageError(f"{path} device capacity is below the reviewed baseline")


def validate_state(state: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    baseline = require_complete_baseline(expected)
    intent = load_intent()
    messages: list[str] = []
    if state.get("errors"):
        raise StorageError("; ".join(state["errors"]))
    root = require_fields("/", state.get("mounts", {}).get("/"))
    root_source = state.get("root_source") or root["source"]
    expected_mounts = baseline["platform_expected_mounts"]
    for path, spec in intent["platform_mounts"].items():
        validate_mount(
            path,
            spec["fstype"],
            bool(spec.get("independent_of_root")),
            root_source,
            state.get("mounts", {}).get(path),
            expected_mounts[path],
        )
        messages.append(f"Mount valid: {path}")
    if intent.get("platform_var_on_root") and state.get("var_target") != "/":
        raise StorageError("/var is not on the root filesystem")
    if intent.get("platform_swap_required") and int(state.get("swap_bytes") or 0) <= 0:
        raise StorageError("Swap is missing")
    if int(state.get("swap_bytes") or 0) < int(baseline["platform_expected_swap_min_bytes"]):
        raise StorageError("Swap capacity is below the reviewed baseline")
    return messages


def bootstrap_check(expected_path: pathlib.Path, state: dict[str, Any] | None = None) -> dict[str, Any]:
    if not expected_path.is_file():
        raise StorageError(
            "Reviewed bootstrap identity is absent. Enroll /etc/personal-ai-platform "
            "after discovery and review before writing beneath /srv/platform."
        )
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    if not isinstance(expected, dict):
        raise StorageError("Bootstrap identity is malformed")
    observed_state = state if state is not None else collect_live_state()
    mount = require_fields("/srv/platform", observed_state.get("mounts", {}).get("/srv/platform"))
    root_source = observed_state.get("root_source") or ""
    if mount["source"] == root_source:
        raise StorageError("/srv/platform resolves to the root filesystem")
    if mount["fstype"] != "ext4":
        raise StorageError("/srv/platform is not ext4")
    if expected.get("platform_uuid") in (None, "", PLACEHOLDER):
        raise StorageError("Bootstrap identity is missing a reviewed UUID")
    if mount["uuid"] != expected["platform_uuid"]:
        raise StorageError("/srv/platform identity does not match the reviewed bootstrap baseline")
    if expected.get("platform_fstype") not in (None, "ext4"):
        raise StorageError("Bootstrap identity fstype is not ext4")
    return mount


def discover_report(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "mounts": state.get("mounts") or {},
        "swap_bytes": state.get("swap_bytes"),
        "var_target": state.get("var_target"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only platform storage checks")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("discover")
    validate = sub.add_parser("validate")
    validate.add_argument("--expected", required=True)
    bootstrap = sub.add_parser("bootstrap-check")
    bootstrap.add_argument("--expected", required=True)
    args = parser.parse_args(argv)
    try:
        reject_test_overrides()
        if args.command == "validate":
            expected = load_expected_file(pathlib.Path(args.expected))
            state = collect_live_state()
            for message in validate_state(state, expected):
                print(message)
            print("Storage validation passed")
            return 0
        state = collect_live_state()
        if args.command == "discover":
            json.dump(discover_report(state), sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        bootstrap_check(pathlib.Path(args.expected), state)
        print("/srv/platform matches the reviewed bootstrap identity")
        return 0
    except (StorageError, json.JSONDecodeError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
