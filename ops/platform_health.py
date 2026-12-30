#!/usr/bin/env python3
"""Shared operational health, AMD GPU readiness and discovery classification.

Production commands inspect live devices and refuse test path overrides.
Discovery evidence is bound to the current systemd invocation. Device nodes
are identified from KFD topology and DRM vendor data rather than fixed names.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable

AMD_VENDOR_ID = 0x1002
PROFILE_ROCM = "ollama-rocm"
PROFILE_VULKAN = "ollama-vulkan"
OLLAMA_PROFILES = (PROFILE_ROCM, PROFILE_VULKAN)
INFERENCE_PROFILES = ("ollama-rocm", "ollama-vulkan", "llamacpp-hip", "llamacpp-vulkan")
HEALTHY = "healthy"
UNHEALTHY = "unhealthy"
UNKNOWN = "unknown"
UNVERIFIED = "unverified"
NOT_APPLICABLE = "not-applicable"
DEVICE_WAIT_S = 45.0
DISCOVERY_WAIT_S = 30.0
POLL_S = 0.25
OLLAMA_HOST = "127.0.0.1:11434"
APPROVED_MODEL = "qwen4:35b-a3b-q4_K_M"
PROFILE_MARKER = pathlib.Path("/srv/platform/controller/managed/inference-profile")
OLLAMA_PROFILE_MARKER = pathlib.Path("/srv/platform/controller/managed/ollama-profile")
TEST_OVERRIDE_VARS = ("PLATFORM_HEALTH_ROOT", "PLATFORM_SYSROOT")
ROCM_DISCOVERY_RE = re.compile(r"library=ROCm\b")
VULKAN_DISCOVERY_RE = re.compile(r"library=Vulkan\b")
CPU_COMPUTE_RE = re.compile(r"library=cpu\b")
PROPERTY_RE = re.compile(r"^([A-Za-z0-9_]+)\s+(-?(?:0x)?[0-9A-Fa-f]+|\d+)\s*$")
KFD_TOPOLOGY_CANDIDATES = (
    pathlib.Path("sys/class/kfd/kfd/topology/nodes"),
    pathlib.Path("sys/class/kfd/topology/nodes"),
)


class HealthError(Exception):
    """Raised when operational health or GPU readiness fails closed."""


def reject_test_overrides() -> None:
    present = [name for name in TEST_OVERRIDE_VARS if os.environ.get(name)]
    if present:
        raise HealthError(
            "Production health commands refuse test or alternate-path overrides: " + ", ".join(present)
        )


def sysroot(root: pathlib.Path | None = None) -> pathlib.Path:
    if root is not None:
        return root
    override = os.environ.get("PLATFORM_HEALTH_ROOT") or os.environ.get("PLATFORM_SYSROOT")
    return pathlib.Path(override) if override else pathlib.Path("/")


def classify_discovery(journal: str) -> str:
    has_rocm = bool(ROCM_DISCOVERY_RE.search(journal))
    has_vulkan = bool(VULKAN_DISCOVERY_RE.search(journal))
    if has_rocm and has_vulkan:
        return "mixed"
    if has_rocm:
        return "rocm"
    if has_vulkan:
        return "vulkan"
    if CPU_COMPUTE_RE.search(journal):
        return "cpu"
    return "unknown"


def parse_int(value: str) -> int | None:
    text = value.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def read_text(path: pathlib.Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def parse_properties(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for raw in text.splitlines():
        match = PROPERTY_RE.match(raw.strip())
        if match is None:
            continue
        parsed = parse_int(match.group(2))
        if parsed is not None:
            values[match.group(1)] = parsed
    return values


def kfd_nodes_dir(root: pathlib.Path) -> pathlib.Path | None:
    for relative in KFD_TOPOLOGY_CANDIDATES:
        path = root / relative
        if path.is_dir():
            return path
    return None


def drm_vendor(root: pathlib.Path, render_minor: int) -> int | None:
    vendor_path = root / "sys" / "class" / "drm" / f"renderD{render_minor}" / "device" / "vendor"
    text = read_text(vendor_path)
    return None if text is None else parse_int(text)


def identify_amd_compute_devices(root: pathlib.Path | None = None) -> list[dict[str, Any]]:
    """Return AMD KFD compute devices and their matching DRM render nodes."""
    base = sysroot(root)
    nodes = kfd_nodes_dir(base)
    found: list[dict[str, Any]] = []
    if nodes is None:
        return found
    for node in sorted(nodes.iterdir(), key=lambda path: path.name):
        if not node.is_dir() or not node.name.isdigit():
            continue
        gpu_id = parse_int(read_text(node / "gpu_id") or "")
        properties = parse_properties(read_text(node / "properties") or "")
        vendor = properties.get("vendor_id")
        render_minor = properties.get("drm_render_minor")
        if gpu_id in (None, 0) or vendor in (None, 0):
            continue
        if vendor != AMD_VENDOR_ID:
            continue
        render_name = None if render_minor is None or render_minor < 0 else f"renderD{render_minor}"
        drm_vendor_id = None if render_minor is None or render_minor < 0 else drm_vendor(base, render_minor)
        render_sysfs = None if render_name is None else base / "sys" / "class" / "drm" / render_name
        render_node = None if render_name is None else base / "dev" / "dri" / render_name
        associated = (
            render_name is not None
            and drm_vendor_id == AMD_VENDOR_ID
            and render_sysfs is not None
            and render_sysfs.exists()
        )
        found.append(
            {
                "node": node.name,
                "gpu_id": gpu_id,
                "vendor_id": vendor,
                "render_minor": render_minor,
                "render_name": render_name,
                "render_node": None if render_node is None else str(render_node),
                "associated": associated,
            }
        )
    return found


def device_paths(root: pathlib.Path | None = None) -> tuple[pathlib.Path, list[pathlib.Path], list[str]]:
    base = sysroot(root)
    kfd = base / "dev" / "kfd"
    devices = identify_amd_compute_devices(base)
    missing: list[str] = []
    renders: list[pathlib.Path] = []
    if not kfd.exists():
        missing.append(f"{kfd} is missing")
    if not devices:
        missing.append("no AMD KFD compute device is registered")
    for device in devices:
        if not device["associated"] or not device["render_node"]:
            missing.append(
                f"AMD KFD node {device['node']} has no matching DRM render device"
            )
            continue
        render = pathlib.Path(device["render_node"])
        if not render.exists():
            missing.append(f"{render} is missing")
            continue
        renders.append(render)
    return kfd, renders, missing


def check_device_access(paths: list[pathlib.Path]) -> list[str]:
    denied: list[str] = []
    for path in paths:
        try:
            fd = os.open(path, os.O_RDWR)
        except OSError as exc:
            denied.append(f"{path} is not accessible: {exc.strerror or exc}")
            continue
        os.close(fd)
    return denied


def wait_for_devices(
    timeout_s: float = DEVICE_WAIT_S,
    *,
    root: pathlib.Path | None = None,
    require_access: bool = True,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> list[str]:
    deadline = monotonic() + timeout_s
    last_missing = ["AMD GPU devices are not ready"]
    while True:
        kfd, renders, missing = device_paths(root)
        if not missing:
            required = [kfd, *renders]
            denied = check_device_access(required) if require_access else []
            if not denied:
                names = ", ".join(path.name for path in renders)
                return [f"AMD compute devices ready: {kfd.name}, {names}"]
            raise HealthError("; ".join(denied))
        last_missing = missing
        if timeout_s <= 0 or monotonic() >= deadline:
            raise HealthError("AMD GPU readiness timed out: " + "; ".join(last_missing))
        sleep(POLL_S)


def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def service_identity(unit: str = "ollama") -> dict[str, str]:
    result = run(["systemctl", "show", unit, "--property=MainPID,InvocationID,ActiveState,NRestarts"])
    if result.returncode != 0:
        raise HealthError(result.stderr.strip() or f"Unable to inspect the {unit} service identity")
    values: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip()
    pid = values.get("MainPID") or ""
    invocation = values.get("InvocationID") or ""
    if not pid or pid == "0":
        raise HealthError(f"{unit} service PID is unavailable")
    if not invocation:
        raise HealthError(f"{unit} service invocation identity is unavailable")
    return {
        "pid": pid,
        "invocation_id": invocation,
        "active_state": values.get("ActiveState") or "",
        "nrestarts": values.get("NRestarts") or "",
    }


def invocation_journal(unit: str, invocation_id: str) -> str:
    result = run(
        [
            "journalctl",
            "-u",
            unit,
            f"_SYSTEMD_INVOCATION_ID={invocation_id}",
            "--no-pager",
            "--output=cat",
        ]
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise HealthError(detail or f"Unable to read the {unit} journal")
    return result.stdout or ""


def current_invocation_journal(unit: str = "ollama") -> tuple[dict[str, str], str]:
    identity = service_identity(unit)
    env_invocation = os.environ.get("INVOCATION_ID") or ""
    if env_invocation and env_invocation != identity["invocation_id"]:
        raise HealthError("Service invocation identity changed during discovery qualification")
    journal = invocation_journal(unit, identity["invocation_id"])
    again = service_identity(unit)
    if again["invocation_id"] != identity["invocation_id"] or again["pid"] != identity["pid"]:
        raise HealthError("Service identity changed while reading discovery evidence")
    return identity, journal


def wait_for_discovery(
    profile: str,
    timeout_s: float = DISCOVERY_WAIT_S,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    journal_reader: Callable[[], str] | None = None,
) -> tuple[str, str]:
    deadline = monotonic() + timeout_s
    last_journal = ""
    last_discovery = "unknown"
    last_error = "Discovery evidence is not yet available"
    while True:
        try:
            last_journal = journal_reader() if journal_reader else current_invocation_journal()[1]
            last_discovery = classify_discovery(last_journal)
            if last_discovery != "unknown":
                break
            last_error = "Current invocation has not reported GPU discovery"
        except HealthError as exc:
            last_error = str(exc)
        if monotonic() >= deadline:
            raise HealthError(f"GPU discovery qualification timed out: {last_error}")
        sleep(POLL_S)
    require_profile_discovery(profile, last_discovery, last_journal)
    return last_journal, last_discovery


def require_profile_discovery(profile: str, discovery: str, journal: str) -> None:
    if profile == PROFILE_ROCM:
        if discovery == "cpu":
            raise HealthError("ROCm profile fell back to CPU-only GPU discovery")
        if discovery != "rocm":
            raise HealthError("Ollama did not report ROCm GPU discovery")
        return
    if profile == PROFILE_VULKAN:
        if discovery == "rocm":
            raise HealthError("Vulkan qualification selected ROCm instead of Vulkan")
        if discovery == "cpu":
            raise HealthError("Vulkan profile fell back to CPU-only GPU discovery")
        if discovery == "mixed":
            raise HealthError("Vulkan profile discovered both ROCm and Vulkan devices")
        if discovery != "vulkan":
            raise HealthError("Ollama did not report Vulkan GPU discovery")
        return
    raise HealthError(f"Unsupported discovery profile: {profile}")


def api_json(path: str, timeout: int = 5) -> dict[str, Any]:
    request = urllib.request.Request(f"http://{OLLAMA_HOST}{path}", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            loaded = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise HealthError(f"Local Ollama API request failed: {exc}") from exc
    if not isinstance(loaded, dict):
        raise HealthError("Local Ollama API returned a malformed response")
    return loaded


def read_profile(path: pathlib.Path | None = None) -> str:
    marker = path or PROFILE_MARKER
    if marker.is_file():
        value = marker.read_text(encoding="utf-8").strip()
        if value:
            return value
    ollama_marker = OLLAMA_PROFILE_MARKER
    if ollama_marker.is_file():
        value = ollama_marker.read_text(encoding="utf-8").strip()
        if value:
            return value
    return PROFILE_ROCM


def unit_state(unit: str) -> str:
    result = run(["systemctl", "is-active", unit])
    return (result.stdout or "").strip() or "unknown"


def model_available(payload: dict[str, Any], tag: str = APPROVED_MODEL) -> bool:
    for model in payload.get("models") or []:
        if not isinstance(model, dict):
            continue
        names = {str(model.get("name") or ""), str(model.get("model") or "")}
        if tag in names:
            return True
    return False


def evaluate_operational_health(
    *,
    privileged: bool,
    profile: str | None = None,
    root: pathlib.Path | None = None,
    require_model: bool = True,
) -> dict[str, Any]:
    selected = profile or read_profile()
    report: dict[str, Any] = {
        "profile": selected,
        "service": UNKNOWN,
        "endpoint": UNKNOWN,
        "model": UNKNOWN,
        "devices": NOT_APPLICABLE,
        "discovery": NOT_APPLICABLE,
        "runtime": UNKNOWN,
        "inference": NOT_APPLICABLE,
        "detail": "",
        "limitation": "",
    }
    wanted = "llamacpp" if selected.startswith("llamacpp-") else "ollama"
    try:
        states = {unit: unit_state(unit) for unit in ("ollama", "llamacpp")}
    except Exception as exc:  # noqa: BLE001 - health reporting must stay classifiable
        report["service"] = UNKNOWN
        report["runtime"] = UNKNOWN
        report["detail"] = str(exc)
        return report
    service_ok = selected in INFERENCE_PROFILES and all(
        states[unit] == "active" if unit == wanted else states[unit] == "inactive" for unit in states
    )
    report["service"] = HEALTHY if service_ok else UNHEALTHY
    report["detail"] = f"{selected}, " + ", ".join(f"{unit} {states[unit]}" for unit in states)
    if wanted != "ollama":
        report["endpoint"] = NOT_APPLICABLE
        report["model"] = NOT_APPLICABLE
        report["runtime"] = report["service"]
        return report
    try:
        api_json("/api/version")
        report["endpoint"] = HEALTHY
    except HealthError as exc:
        report["endpoint"] = UNHEALTHY
        report["detail"] = f"{report['detail']}; {exc}"
    if require_model:
        try:
            tags = api_json("/api/tags")
            report["model"] = HEALTHY if model_available(tags) else UNHEALTHY
        except HealthError:
            report["model"] = UNVERIFIED if report["endpoint"] != HEALTHY else UNHEALTHY
    else:
        report["model"] = NOT_APPLICABLE
    if selected == PROFILE_ROCM:
        _kfd, _renders, missing = device_paths(root)
        if missing:
            report["devices"] = UNHEALTHY
            report["detail"] = f"{report['detail']}; " + "; ".join(missing)
        else:
            report["devices"] = HEALTHY
        try:
            _identity, journal = current_invocation_journal("ollama")
            discovery = classify_discovery(journal)
            if discovery == "unknown":
                report["discovery"] = UNVERIFIED
            elif discovery == "rocm":
                report["discovery"] = HEALTHY
            else:
                report["discovery"] = UNHEALTHY
                report["detail"] = f"{report['detail']}; discovery {discovery}"
        except HealthError as exc:
            report["discovery"] = UNVERIFIED if not privileged else UNKNOWN
            report["limitation"] = (
                "GPU discovery evidence is unavailable to this inspection"
                if not privileged
                else str(exc)
            )
    elif selected == PROFILE_VULKAN:
        report["devices"] = NOT_APPLICABLE
        try:
            _identity, journal = current_invocation_journal("ollama")
            discovery = classify_discovery(journal)
            report["discovery"] = HEALTHY if discovery == "vulkan" else (
                UNVERIFIED if discovery == "unknown" else UNHEALTHY
            )
        except HealthError as exc:
            report["discovery"] = UNVERIFIED if not privileged else UNKNOWN
            report["limitation"] = str(exc) if privileged else "GPU discovery evidence is unavailable to this inspection"
    required = [report["service"], report["endpoint"], report["model"], report["devices"], report["discovery"]]
    if any(item == UNHEALTHY for item in required):
        report["runtime"] = UNHEALTHY
    elif any(item in (UNKNOWN, UNVERIFIED) for item in required):
        report["runtime"] = UNVERIFIED if UNVERIFIED in required else UNKNOWN
    else:
        report["runtime"] = HEALTHY
    return report


def health_blocks_forward_deploy(report: dict[str, Any]) -> bool:
    return report.get("runtime") != HEALTHY


def format_status_lines(report: dict[str, Any]) -> list[str]:
    lines = [
        f"Inference profile: {report['profile']}",
        f"Service availability: {report['service']} ({report['detail']})",
        f"Inference endpoint: {report['endpoint']}",
        f"Required model: {report['model']}",
        f"GPU devices: {report['devices']}",
        f"GPU discovery: {report['discovery']}",
        f"Runtime health: {report['runtime']}",
        "Inference execution: not-applicable (routine health does not load a model)",
    ]
    if report.get("limitation"):
        lines.append(f"Health limitation: {report['limitation']}")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Operational GPU and runtime health")
    sub = parser.add_subparsers(dest="command", required=True)
    wait_devices = sub.add_parser("wait-devices")
    wait_devices.add_argument("--timeout", type=float, default=DEVICE_WAIT_S)
    sub.add_parser("check-devices")
    discovery = sub.add_parser("wait-discovery")
    discovery.add_argument("--profile", choices=OLLAMA_PROFILES, default=PROFILE_ROCM)
    discovery.add_argument("--timeout", type=float, default=DISCOVERY_WAIT_S)
    evaluate = sub.add_parser("evaluate")
    evaluate.add_argument("--privileged", action="store_true")
    args = parser.parse_args(argv)
    try:
        reject_test_overrides()
        if args.command == "wait-devices":
            for message in wait_for_devices(args.timeout):
                print(message)
            return 0
        if args.command == "check-devices":
            for message in wait_for_devices(0):
                print(message)
            return 0
        if args.command == "wait-discovery":
            _journal, discovery_name = wait_for_discovery(args.profile, args.timeout)
            print(f"{args.profile} discovery {discovery_name}")
            return 0
        report = evaluate_operational_health(privileged=args.privileged or os.geteuid() == 0)
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0 if report["runtime"] == HEALTHY else 1
    except (HealthError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
