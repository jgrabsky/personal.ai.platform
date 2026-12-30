#!/usr/bin/env python3
"""Pinned Ollama runtime, backend profiles and model acquisition helpers.

Production commands inspect live storage and refuse test path overrides.
Model acquisition is a separate command from ordinary runtime installation.
Ordinary deployment keeps the ROCm profile. Vulkan is an explicit alternate profile.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_health

PINS_FILE = ROOT / "config" / "ollama.example.yml"
STORAGE_HELPER = ROOT / "ops" / "platform_storage.py"
TEST_OVERRIDE_VARS = (
    "PLATFORM_OLLAMA_ROOT",
    "PLATFORM_OLLAMA_PINS",
    "PLATFORM_STORAGE_FIXTURE",
    "PLATFORM_SYSROOT",
)
GITHUB_PREFIX = "https://github.com/ollama/ollama/releases/download/"
MARKER_NAME = ".platform-install.json"
PROFILE_ROCM = "ollama-rocm"
PROFILE_VULKAN = "ollama-vulkan"
ALLOWED_PROFILES = (PROFILE_ROCM, PROFILE_VULKAN)
PROFILE_PATH = pathlib.Path("/srv/platform/controller/managed/ollama-profile")
VULKAN_DEVICE_PATH = pathlib.Path("/srv/platform/controller/managed/ollama-vulkan-device")
VULKAN_PACKAGES = ("libvulkan1", "mesa-vulkan-drivers", "vulkan-tools")
SOFTWARE_VULKAN_RE = re.compile(r"llvmpipe|lavapipe|swiftshader|software rasterizer", re.I)
AMD_VULKAN_RE = re.compile(r"8060S|RADV|AMD Radeon", re.I)
TEST_A_PROMPT = "What is 2+2? Reply with only the number."
TEST_B_PROMPT = (
    "Write Unreal Engine 5.8 C++ for a bounded inventory resource transfer.\n"
    "Requirements:\n"
    "- Provide a UCLASS component method that transfers an integer quantity of a resource "
    "from a source inventory to a destination inventory.\n"
    "- Reject invalid UObject pointers.\n"
    "- Reject a null source or destination.\n"
    "- Reject self-transfer.\n"
    "- Validate destination capacity before mutating state.\n"
    "- Prevent integer overflow when adding to the destination or subtracting from the source.\n"
    "- Apply source and destination changes atomically.\n"
    "- If the transfer fails, leave both inventories unchanged.\n"
    "Reply with C++ header and source only."
)
OBSERVE_OPTIONS = {
    "num_ctx": 32768,
    "num_predict": 16384,
    "temperature": 0,
}


class OllamaError(Exception):
    """Raised when Ollama runtime or model operations fail closed."""


def reject_test_overrides() -> None:
    present = [name for name in TEST_OVERRIDE_VARS if os.environ.get(name)]
    if present:
        raise OllamaError(
            "Production Ollama commands refuse test or alternate-path overrides: "
            + ", ".join(present)
        )


def load_pins(path: pathlib.Path | None = None) -> dict[str, Any]:
    pins_path = path or PINS_FILE
    try:
        import yaml
    except ImportError as exc:
        raise OllamaError("PyYAML is required to read Ollama pins") from exc
    loaded = yaml.safe_load(pins_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise OllamaError("Ollama pins are malformed")
    validate_pins(loaded)
    return loaded


def validate_pins(pins: dict[str, Any]) -> None:
    version = str(pins.get("ollama_version") or "")
    release = str(pins.get("ollama_release") or "")
    if not version or version.lower() == "latest":
        raise OllamaError("Ollama version pin is missing or floating")
    if release != f"v{version}":
        raise OllamaError("Ollama release tag does not match the pinned version")
    artifacts = pins.get("ollama_artifacts")
    if not isinstance(artifacts, list) or len(artifacts) != 2:
        raise OllamaError("Both pinned Ollama artifacts are required")
    expected_names = {
        "ollama-linux-amd64.tar.zst",
        "ollama-linux-amd64-rocm.tar.zst",
    }
    seen: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise OllamaError("Ollama artifact pin is malformed")
        name = str(artifact.get("name") or "")
        url = str(artifact.get("url") or "")
        digest = str(artifact.get("sha256") or "")
        if name not in expected_names:
            raise OllamaError(f"Unexpected Ollama artifact {name}")
        if "latest" in url or f"/{release}/{name}" not in url:
            raise OllamaError(f"Artifact URL is not the official version-specific GitHub release: {name}")
        if not url.startswith(GITHUB_PREFIX):
            raise OllamaError(f"Artifact URL is not an official GitHub release URL: {name}")
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise OllamaError(f"Artifact SHA256 is missing or invalid: {name}")
        seen.add(name)
    if seen != expected_names:
        raise OllamaError("Pinned Ollama artifacts are incomplete")
    model = pins.get("ollama_model")
    if not isinstance(model, dict):
        raise OllamaError("Approved model pin is missing")
    for field in (
        "tag",
        "registry",
        "repository",
        "reference",
        "manifest_sha256",
        "weight_sha256",
        "projector_sha256",
        "quantization",
    ):
        if not model.get(field):
            raise OllamaError(f"Approved model pin is missing {field}")
    if int(model.get("weight_size") or 0) <= 0:
        raise OllamaError("Approved model weight size is missing")
    host = str(pins.get("ollama_host") or "")
    if host != "127.0.0.1:11434":
        raise OllamaError("Ollama listener must remain loopback-only")
    runtime_root = str(pins.get("ollama_runtime_root") or "")
    models_dir = str(pins.get("ollama_models_dir") or "")
    cache_dir = str(pins.get("ollama_cache_dir") or "")
    for path in (runtime_root, models_dir, cache_dir):
        if not path.startswith("/srv/ai/"):
            raise OllamaError("Ollama paths must stay beneath /srv/ai")
    if "/mnt/models" in json.dumps(pins):
        raise OllamaError("This increment must not use the shared NTFS model store")
    if str(pins.get("ollama_default_profile") or "") != PROFILE_ROCM:
        raise OllamaError("Ordinary deployment must keep the ROCm profile as the default")
    profiles = pins.get("ollama_profiles")
    if not isinstance(profiles, list) or tuple(profiles) != ALLOWED_PROFILES:
        raise OllamaError("Ollama profiles must be the explicit ROCm and Vulkan pair")
    packages = pins.get("ollama_vulkan_packages")
    if not isinstance(packages, list) or tuple(packages) != VULKAN_PACKAGES:
        raise OllamaError("Vulkan package pins must stay limited to the Ubuntu loader, Mesa drivers and tools")


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def run(argv: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=False, capture_output=True, text=True, env=env)


def require_storage(expected: pathlib.Path) -> None:
    result = run([sys.executable, str(STORAGE_HELPER), "validate", "--expected", str(expected)])
    if result.returncode != 0:
        raise OllamaError(result.stderr.strip() or "Storage validation failed")
    mount = run(["findmnt", "--mountpoint", "/srv/ai", "--noheadings", "--output", "FSTYPE,TARGET"])
    if mount.returncode != 0 or "/srv/ai" not in mount.stdout:
        raise OllamaError("/srv/ai is not a verified mountpoint")
    if "ext4" not in mount.stdout:
        raise OllamaError("/srv/ai is not the native ext4 AI filesystem")
    root = pathlib.Path("/srv/ai")
    if root.is_symlink():
        raise OllamaError("/srv/ai is a symlink")
    stat = root.stat()
    if stat.st_uid != 0:
        raise OllamaError("/srv/ai mount root is not owned by root")


def runtime_root(pins: dict[str, Any]) -> pathlib.Path:
    return pathlib.Path(str(pins["ollama_runtime_root"]))


def version_dir(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / str(pins["ollama_version"])


def current_link(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / "current"


def artifact_dir(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / ".artifacts"


def staging_dir(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / f".staging-{pins['ollama_version']}"


def previous_file(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / ".previous-version"


def marker_path(directory: pathlib.Path) -> pathlib.Path:
    return directory / MARKER_NAME


def installed_marker(pins: dict[str, Any]) -> dict[str, Any] | None:
    marker = marker_path(version_dir(pins))
    if not marker.is_file():
        return None
    try:
        loaded = json.loads(marker.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return loaded if isinstance(loaded, dict) else None


def find_rocm_dir(libraries: pathlib.Path) -> pathlib.Path | None:
    if not libraries.is_dir():
        return None
    candidates = []
    direct = libraries / "rocm"
    if direct.is_dir():
        candidates.append(direct)
    candidates.extend(sorted(path for path in libraries.glob("rocm_*") if path.is_dir()))
    for candidate in candidates:
        if (candidate / "libggml-hip.so").is_file() or any(candidate.glob("libggml-hip.so*")):
            return candidate
    return candidates[0] if candidates else None


def find_vulkan_lib(libraries: pathlib.Path) -> pathlib.Path | None:
    if not libraries.is_dir():
        return None
    direct = libraries / "vulkan" / "libggml-vulkan.so"
    if direct.is_file():
        return direct
    matches = sorted(libraries.rglob("libggml-vulkan.so"))
    return matches[0] if matches else None


def runtime_library_path(libraries: pathlib.Path, vulkan_lib: pathlib.Path) -> str:
    parts = [str(vulkan_lib.parent), str(libraries)]
    existing = os.environ.get("LD_LIBRARY_PATH", "").strip()
    if existing:
        parts.append(existing)
    return ":".join(parts)


def unresolved_shared_libraries(ldd_text: str) -> list[str]:
    missing: list[str] = []
    for raw in ldd_text.splitlines():
        line = raw.strip()
        if "not found" not in line:
            continue
        name = line.split()[0]
        if name not in missing:
            missing.append(name)
    return missing


def runtime_complete(pins: dict[str, Any]) -> bool:
    directory = version_dir(pins)
    binary = directory / "bin" / "ollama"
    libraries = directory / "lib" / "ollama"
    marker = installed_marker(pins)
    if marker is None:
        return False
    if marker.get("version") != pins["ollama_version"]:
        return False
    expected = {item["name"]: item["sha256"] for item in pins["ollama_artifacts"]}
    if marker.get("artifacts") != expected:
        return False
    return (
        binary.is_file()
        and os.access(binary, os.X_OK)
        and libraries.is_dir()
        and find_rocm_dir(libraries) is not None
        and find_vulkan_lib(libraries) is not None
    )


def current_points_to_pin(pins: dict[str, Any]) -> bool:
    link = current_link(pins)
    if not link.is_symlink():
        return False
    try:
        return link.resolve() == version_dir(pins).resolve()
    except OSError:
        return False


def download_artifact(url: str, destination: pathlib.Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".partial")
    argv = [
        "curl",
        "--fail",
        "--location",
        "--retry",
        "5",
        "--retry-delay",
        "2",
        "--continue-at",
        "-",
        "--output",
        str(partial),
        url,
    ]
    result = run(argv)
    if result.returncode != 0:
        raise OllamaError(result.stderr.strip() or f"Download failed for {destination.name}")
    partial.replace(destination)


def ensure_artifact(artifact: dict[str, Any], directory: pathlib.Path, allow_download: bool) -> pathlib.Path:
    path = directory / str(artifact["name"])
    expected = str(artifact["sha256"])
    if path.is_file() and sha256_file(path) == expected:
        return path
    if path.is_file():
        path.unlink()
    if not allow_download:
        raise OllamaError(f"Verified artifact is absent: {artifact['name']}")
    download_artifact(str(artifact["url"]), path)
    actual = sha256_file(path)
    if actual != expected:
        path.unlink(missing_ok=True)
        raise OllamaError(f"Checksum mismatch for {artifact['name']}")
    return path


def assert_safe_archive(archive: pathlib.Path) -> None:
    listed = run(["tar", "--zstd", "-tf", str(archive)])
    if listed.returncode != 0:
        raise OllamaError(listed.stderr.strip() or f"Unable to list {archive.name}")
    for raw in listed.stdout.splitlines():
        name = raw.strip()
        if not name:
            continue
        path = pathlib.PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts:
            raise OllamaError(f"Archive {archive.name} contains an unsafe path")


def extract_archive(archive: pathlib.Path, destination: pathlib.Path) -> None:
    assert_safe_archive(archive)
    destination.mkdir(parents=True, exist_ok=True)
    extracted = run(["tar", "--zstd", "-xf", str(archive), "-C", str(destination)])
    if extracted.returncode != 0:
        raise OllamaError(extracted.stderr.strip() or f"Extraction failed for {archive.name}")


def protect_runtime_tree(directory: pathlib.Path) -> None:
    for current, dirnames, filenames in os.walk(directory):
        os.chown(current, 0, 0)
        os.chmod(current, 0o755)
        for name in dirnames + filenames:
            path = pathlib.Path(current) / name
            if path.is_symlink():
                os.lchown(path, 0, 0)
                continue
            os.chown(path, 0, 0)
            mode = 0o755 if path.is_dir() or os.access(path, os.X_OK) else 0o644
            os.chmod(path, mode)


def validate_extracted_runtime(directory: pathlib.Path, version: str) -> None:
    binary = directory / "bin" / "ollama"
    libraries = directory / "lib" / "ollama"
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise OllamaError("Extracted runtime is missing the Ollama binary")
    if not libraries.is_dir():
        raise OllamaError("Extracted runtime is missing lib/ollama")
    if find_rocm_dir(libraries) is None:
        raise OllamaError("Extracted runtime is missing bundled ROCm libraries")
    if find_vulkan_lib(libraries) is None:
        raise OllamaError("Extracted runtime is missing the bundled Vulkan library")
    probe = run([str(binary), "--version"])
    output = (probe.stdout + probe.stderr).strip()
    if probe.returncode != 0 or version not in output:
        raise OllamaError(output or "Extracted Ollama binary did not report the pinned version")


def write_marker(directory: pathlib.Path, pins: dict[str, Any]) -> None:
    payload = {
        "version": pins["ollama_version"],
        "artifacts": {item["name"]: item["sha256"] for item in pins["ollama_artifacts"]},
    }
    marker_path(directory).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chown(marker_path(directory), 0, 0)
    os.chmod(marker_path(directory), 0o644)


def activate_version(pins: dict[str, Any]) -> None:
    root = runtime_root(pins)
    link = current_link(pins)
    target = version_dir(pins)
    previous = None
    if link.is_symlink():
        previous = os.readlink(link)
        previous_file(pins).write_text(previous + "\n", encoding="utf-8")
        os.chown(previous_file(pins), 0, 0)
    elif link.exists():
        raise OllamaError("Runtime current path exists and is not a symlink")
    temp_link = root / f".current-next-{pins['ollama_version']}"
    if temp_link.exists() or temp_link.is_symlink():
        temp_link.unlink()
    temp_link.symlink_to(target.name, target_is_directory=True)
    os.replace(temp_link, link)
    if hasattr(os, "geteuid") and os.geteuid() == 0 and hasattr(os, "lchown"):
        os.lchown(link, 0, 0)
    if not current_points_to_pin(pins):
        if previous is not None:
            restore = root / ".current-restore"
            if restore.exists() or restore.is_symlink():
                restore.unlink()
            restore.symlink_to(previous, target_is_directory=True)
            os.replace(restore, link)
        raise OllamaError("Runtime activation did not select the pinned version")


def install_runtime(pins: dict[str, Any], expected: pathlib.Path, check: bool) -> str:
    require_storage(expected)
    complete = runtime_complete(pins)
    active = current_points_to_pin(pins)
    if complete and active:
        return "OK runtime already installed"
    if check:
        return "CHANGED runtime installation required"
    if os.geteuid() != 0:
        raise OllamaError("Runtime installation requires root")
    root = runtime_root(pins)
    root.mkdir(parents=True, exist_ok=True)
    os.chown(root, 0, 0)
    os.chmod(root, 0o755)
    artifacts = artifact_dir(pins)
    artifacts.mkdir(parents=True, exist_ok=True)
    os.chown(artifacts, 0, 0)
    os.chmod(artifacts, 0o750)
    verified = [ensure_artifact(item, artifacts, allow_download=True) for item in pins["ollama_artifacts"]]
    staging = staging_dir(pins)
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        for archive in verified:
            extract_archive(archive, staging)
        validate_extracted_runtime(staging, str(pins["ollama_version"]))
        protect_runtime_tree(staging)
        write_marker(staging, pins)
        target = version_dir(pins)
        from platform_llamacpp import load_pins as load_llamacpp_pins
        from platform_llamacpp import validate_profile_switch

        validate_profile_switch(load_llamacpp_pins(), "ollama-rocm")
        loaded = run(["systemctl", "show", "-p", "LoadState", "--value", "ollama"])
        load_state = (loaded.stdout or "").strip()
        if loaded.returncode != 0 or load_state not in {"loaded", "not-found"}:
            raise OllamaError(loaded.stderr.strip() or "Unable to determine whether the Ollama unit is loaded")
        if load_state == "loaded":
            stop = run(["systemctl", "stop", "ollama"])
            if stop.returncode != 0:
                raise OllamaError(stop.stderr.strip() or "Unable to stop Ollama before runtime replacement")
        if target.exists():
            shutil.rmtree(target)
        staging.rename(target)
        activate_version(pins)
        validate_extracted_runtime(target, str(pins["ollama_version"]))
    except Exception:
        if staging.exists():
            shutil.rmtree(staging)
        raise
    return "CHANGED runtime installed"


def restore_runtime(pins: dict[str, Any]) -> str:
    link = current_link(pins)
    previous_path = previous_file(pins)
    previous = previous_path.read_text(encoding="utf-8").strip() if previous_path.is_file() else ""
    models = pathlib.Path(str(pins["ollama_models_dir"]))
    if previous:
        candidate = runtime_root(pins) / previous
        if not candidate.is_dir():
            raise OllamaError("Previous runtime version is missing")
        temp_link = runtime_root(pins) / ".current-rollback"
        if temp_link.exists() or temp_link.is_symlink():
            temp_link.unlink()
        temp_link.symlink_to(previous, target_is_directory=True)
        os.replace(temp_link, link)
        if hasattr(os, "geteuid") and os.geteuid() == 0 and hasattr(os, "lchown"):
            os.lchown(link, 0, 0)
        return f"CHANGED runtime restored to {previous}"
    if link.is_symlink() or link.exists():
        link.unlink()
    if not models.exists():
        return "CHANGED initial runtime deactivated"
    return "CHANGED initial runtime deactivated; existing models preserved"


def rollback_runtime(pins: dict[str, Any], expected: pathlib.Path) -> str:
    require_storage(expected)
    if os.geteuid() != 0:
        raise OllamaError("Runtime rollback requires root")
    return restore_runtime(pins)


def fetch_registry_manifest(pins: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    model = pins["ollama_model"]
    url = (
        f"{model['registry'].rstrip('/')}/v2/{model['repository']}/manifests/{model['reference']}"
    )
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/vnd.docker.distribution.manifest.v2+json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            payload = response.read()
    except urllib.error.URLError as exc:
        raise OllamaError(f"Unable to read the official model manifest: {exc}") from exc
    digest = sha256_bytes(payload)
    if digest != model["manifest_sha256"]:
        raise OllamaError("Published model manifest does not match the approved digest")
    loaded = json.loads(payload.decode("utf-8"))
    if not isinstance(loaded, dict):
        raise OllamaError("Published model manifest is malformed")
    layers = {item.get("digest"): item for item in loaded.get("layers") or [] if isinstance(item, dict)}
    weight = layers.get(f"sha256:{model['weight_sha256']}")
    projector = layers.get(f"sha256:{model['projector_sha256']}")
    if weight is None or int(weight.get("size") or 0) != int(model["weight_size"]):
        raise OllamaError("Published weight blob identity does not match the approved model")
    if projector is None:
        raise OllamaError("Published projector blob identity does not match the approved model")
    return payload, loaded


def blob_path(pins: dict[str, Any], digest: str) -> pathlib.Path:
    return pathlib.Path(str(pins["ollama_models_dir"])) / "blobs" / f"sha256-{digest}"


def manifest_path(pins: dict[str, Any]) -> pathlib.Path:
    model = pins["ollama_model"]
    return (
        pathlib.Path(str(pins["ollama_models_dir"]))
        / "manifests"
        / "registry.ollama.ai"
        / model["repository"]
        / model["reference"]
    )


def installed_model_matches(pins: dict[str, Any]) -> bool:
    model = pins["ollama_model"]
    manifest = manifest_path(pins)
    registry_manifest = blob_path(pins, str(model["manifest_sha256"]))
    weight = blob_path(pins, str(model["weight_sha256"]))
    projector = blob_path(pins, str(model["projector_sha256"]))
    if not manifest.is_file() or not registry_manifest.is_file() or not weight.is_file() or not projector.is_file():
        return False
    if sha256_file(registry_manifest) != model["manifest_sha256"]:
        return False
    try:
        local = json.loads(manifest.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False
    layers = {item.get("digest"): item for item in local.get("layers") or [] if isinstance(item, dict)}
    if f"sha256:{model['weight_sha256']}" not in layers:
        return False
    if f"sha256:{model['projector_sha256']}" not in layers:
        return False
    if weight.stat().st_size != int(model["weight_size"]):
        return False
    if sha256_file(weight) != model["weight_sha256"]:
        return False
    if sha256_file(projector) != model["projector_sha256"]:
        return False
    return True


def approved_model_files_present(pins: dict[str, Any]) -> bool:
    model = pins["ollama_model"]
    return any(
        path.is_file()
        for path in (
            manifest_path(pins),
            blob_path(pins, str(model["manifest_sha256"])),
            blob_path(pins, str(model["weight_sha256"])),
            blob_path(pins, str(model["projector_sha256"])),
        )
    )


def ollama_env(pins: dict[str, Any]) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(pins["ollama_cache_dir"])
    env["OLLAMA_HOST"] = str(pins["ollama_host"])
    env["OLLAMA_MODELS"] = str(pins["ollama_models_dir"])
    env["OLLAMA_NO_CLOUD"] = "1"
    env["OLLAMA_VULKAN"] = "0"
    return env


def pull_model(pins: dict[str, Any]) -> None:
    binary = current_link(pins) / "bin" / "ollama"
    if not binary.exists():
        raise OllamaError("Ollama runtime is not active")
    argv = [
        "runuser",
        "-u",
        str(pins["ollama_user"]),
        "--",
        str(binary),
        "pull",
        str(pins["ollama_model"]["tag"]),
    ]
    result = subprocess.run(argv, check=False, env=ollama_env(pins))
    if result.returncode != 0:
        raise OllamaError("Model acquisition failed")


def acquire_model(pins: dict[str, Any], expected: pathlib.Path, check: bool) -> str:
    require_storage(expected)
    fetch_registry_manifest(pins)
    models = pathlib.Path(str(pins["ollama_models_dir"]))
    if not str(pins["ollama_models_dir"]).startswith("/srv/ai/"):
        raise OllamaError("Model store is outside /srv/ai")
    if installed_model_matches(pins):
        return "OK approved model already present"
    if approved_model_files_present(pins):
        raise OllamaError("Approved model is present but failed integrity validation")
    if check:
        return "CHANGED approved model acquisition required"
    if os.geteuid() != 0:
        raise OllamaError("Model acquisition requires root to run as the service account")
    models.mkdir(parents=True, exist_ok=True)
    pull_model(pins)
    if not installed_model_matches(pins):
        raise OllamaError("Installed model does not match the approved digests")
    return "CHANGED approved model acquired"


def validate_service(pins: dict[str, Any]) -> list[str]:
    messages: list[str] = []
    binary = current_link(pins) / "bin" / "ollama"
    if not runtime_complete(pins) or not current_points_to_pin(pins):
        raise OllamaError("Pinned runtime is not active")
    version = run([str(binary), "--version"])
    output = (version.stdout + version.stderr).strip()
    if pins["ollama_version"] not in output:
        raise OllamaError(output or "Active runtime version does not match the pin")
    messages.append(f"Runtime version: {pins['ollama_version']}")
    rocm = find_rocm_dir(version_dir(pins) / "lib" / "ollama")
    if rocm is None:
        raise OllamaError("Bundled ROCm libraries are missing")
    messages.append("Bundled ROCm libraries present")
    vulkan_lib = find_vulkan_lib(version_dir(pins) / "lib" / "ollama")
    if vulkan_lib is None:
        raise OllamaError("Bundled Vulkan library is missing")
    messages.append("Bundled Vulkan library present")
    wait_for_loopback_listener()
    messages.append("Listener bound to 127.0.0.1:11434")
    return messages


def wait_for_loopback_listener(timeout_s: float = 60) -> None:
    deadline = time.monotonic() + timeout_s
    last_error = "Ollama is not listening on the loopback address"
    loopback = "127.0.0.1:11434"
    while time.monotonic() < deadline:
        listeners = run(["ss", "-ltn"])
        if listeners.returncode != 0:
            raise OllamaError("Unable to inspect listeners")
        if loopback in listeners.stdout:
            for forbidden in ("0.0.0.0:11434", "[::]:11434", "*:11434"):
                if forbidden in listeners.stdout:
                    raise OllamaError("Ollama has a non-loopback listener")
            return
        time.sleep(0.5)
    raise OllamaError(last_error)


ROCM_DISCOVERY_RE = platform_health.ROCM_DISCOVERY_RE
VULKAN_DISCOVERY_RE = platform_health.VULKAN_DISCOVERY_RE
CPU_COMPUTE_RE = platform_health.CPU_COMPUTE_RE
FORCED_LLM_LIBRARY_RE = re.compile(r"OLLAMA_LLM_LIBRARY:([^\s\]]*)")
OFFLOAD_RE = re.compile(r"offloaded\s+(\d+)/(\d+)\s+layers", re.I)
ENV_ASSIGN_RE = re.compile(r"(?:^|\s)([A-Z0-9_]+)=([^\s]*)")


def classify_discovery(journal: str) -> str:
    return platform_health.classify_discovery(journal)


def forced_llm_library(journal: str) -> str:
    match = FORCED_LLM_LIBRARY_RE.search(journal)
    if match is None:
        return ""
    return match.group(1).strip()


def loaded_model_memory(ps_payload: dict[str, Any], tag: str) -> tuple[int, int]:
    for model in ps_payload.get("models") or []:
        if not isinstance(model, dict):
            continue
        names = {str(model.get("name") or ""), str(model.get("model") or "")}
        if tag in names:
            return int(model.get("size") or 0), int(model.get("size_vram") or 0)
    raise OllamaError("Approved model is not loaded")


def qualification_generated(payload: dict[str, Any]) -> bool:
    if not payload.get("done"):
        return False
    if int(payload.get("eval_count") or 0) > 0:
        return True
    return bool(str(payload.get("response") or "").strip() or str(payload.get("thinking") or "").strip())


def classify_inference(size: int, size_vram: int) -> str:
    if size_vram <= 0:
        return "cpu"
    if size > 0 and size_vram < int(size * 0.9):
        return "partial"
    return "gpu"


def parse_environment(environment: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for match in ENV_ASSIGN_RE.finditer(environment):
        values[match.group(1)] = match.group(2)
    return values


def require_profile_name(profile: str) -> str:
    if profile not in ALLOWED_PROFILES:
        raise OllamaError(f"Unsupported Ollama backend profile: {profile}")
    return profile


def read_active_profile(path: pathlib.Path | None = None) -> str:
    profile_path = path or PROFILE_PATH
    if not profile_path.is_file():
        return PROFILE_ROCM
    value = profile_path.read_text(encoding="utf-8").strip()
    return require_profile_name(value)


def parse_vulkaninfo_summary(text: str) -> list[dict[str, str]]:
    devices: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        header = re.match(r"GPU(\d+):$", line)
        if header:
            if current is not None:
                devices.append(current)
            current = {"index": header.group(1)}
            continue
        if current is None or "=" not in line:
            continue
        key, value = [part.strip() for part in line.split("=", 1)]
        current[key] = value
    if current is not None:
        devices.append(current)
    return devices


def classify_vulkan_device(device: dict[str, str]) -> str:
    blob = " ".join(str(value) for value in device.values())
    driver = str(device.get("driverName") or device.get("driverID") or "")
    device_type = str(device.get("deviceType") or "")
    if SOFTWARE_VULKAN_RE.search(blob) or "CPU" in device_type:
        return "software"
    if AMD_VULKAN_RE.search(blob) and ("radv" in driver.lower() or "RADV" in blob or "8060S" in blob):
        return "amd-hardware"
    if "PHYSICAL_DEVICE_TYPE" in device_type or device.get("deviceName"):
        return "other-hardware"
    return "unknown"


def select_amd_vulkan_device(devices: list[dict[str, str]]) -> dict[str, str]:
    hardware = [device for device in devices if classify_vulkan_device(device) == "amd-hardware"]
    named = [device for device in hardware if "8060S" in " ".join(device.values())]
    chosen = named or hardware
    if not chosen:
        software = [device for device in devices if classify_vulkan_device(device) == "software"]
        if software and not hardware:
            raise OllamaError("Vulkan discovery found only a software device")
        raise OllamaError("Vulkan discovery did not find the physical AMD Radeon 8060S")
    if len(chosen) > 1 and not named:
        raise OllamaError("Vulkan discovery found multiple AMD devices without a unique 8060S match")
    return chosen[0]


def package_versions(names: tuple[str, ...] = VULKAN_PACKAGES) -> dict[str, str]:
    versions: dict[str, str] = {}
    for name in names:
        result = run(["dpkg-query", "-W", "-f=${Package} ${Version} ${Status}", name])
        if result.returncode != 0 or "install ok installed" not in result.stdout:
            raise OllamaError(f"Required Vulkan package is not installed: {name}")
        versions[name] = result.stdout.split()[1]
    return versions


def vulkaninfo_summary(user: str | None = None) -> str:
    argv = ["vulkaninfo", "--summary"]
    if user:
        argv = ["runuser", "-u", user, "--", *argv]
    result = run(argv)
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0 and "GPU0:" not in output:
        raise OllamaError(output.strip() or "vulkaninfo --summary failed")
    if "GPU0:" not in output:
        raise OllamaError("vulkaninfo --summary did not report a Vulkan device")
    return output


def validate_vulkan_environment(pins: dict[str, Any]) -> list[str]:
    messages: list[str] = []
    versions = package_versions()
    for name, version in versions.items():
        messages.append(f"Package {name}: {version}")
    libraries = version_dir(pins) / "lib" / "ollama"
    vulkan_lib = find_vulkan_lib(libraries)
    if vulkan_lib is None:
        raise OllamaError("Bundled Vulkan library is missing")
    messages.append(f"Bundled Vulkan library: {vulkan_lib.name}")
    loader = run(["ldconfig", "-p"])
    if "libvulkan.so.1" not in (loader.stdout or ""):
        raise OllamaError("Vulkan loader libvulkan.so.1 is unavailable")
    messages.append("Vulkan loader is available")
    ldd_env = os.environ.copy()
    ldd_env["LD_LIBRARY_PATH"] = runtime_library_path(libraries, vulkan_lib)
    linked = run(["ldd", str(vulkan_lib)], env=ldd_env)
    linked_text = (linked.stdout or "") + (linked.stderr or "")
    if "libvulkan.so.1" not in linked_text:
        raise OllamaError("Bundled Vulkan library is not linked to the system Vulkan loader")
    missing = unresolved_shared_libraries(linked_text)
    if missing:
        raise OllamaError(
            "Bundled Vulkan library has unresolved shared-library dependencies: " + ", ".join(missing)
        )
    messages.append("Bundled Vulkan library dependencies resolved")
    icd_dir = pathlib.Path("/usr/share/vulkan/icd.d")
    icd_files = list(icd_dir.glob("*")) if icd_dir.is_dir() else []
    radv = [path.name for path in icd_files if "radeon" in path.name.lower() or "amd" in path.name.lower()]
    if not radv:
        raise OllamaError("AMD RADV Vulkan ICD is unavailable")
    messages.append("AMD RADV ICD present")
    summary = vulkaninfo_summary(str(pins["ollama_user"]))
    devices = parse_vulkaninfo_summary(summary)
    classified = [(device, classify_vulkan_device(device)) for device in devices]
    hardware = [device for device, kind in classified if kind == "amd-hardware"]
    software = [device for device, kind in classified if kind == "software"]
    if software:
        messages.append("Software Vulkan device present and excluded from acceptance")
    selected = select_amd_vulkan_device(devices)
    messages.append(
        "Physical Vulkan device: "
        + str(selected.get("deviceName") or "AMD")
        + f" index {selected.get('index')}"
    )
    if not hardware:
        raise OllamaError("Physical AMD Vulkan hardware was not detected")
    try:
        platform_health.wait_for_devices(0, require_access=False)
        compute = platform_health.identify_amd_compute_devices()
    except platform_health.HealthError as exc:
        raise OllamaError(str(exc)) from exc
    renders = [device["render_node"] for device in compute if device.get("render_node")]
    if not renders:
        raise OllamaError("No matching AMD render device is available")
    for render in renders:
        access = run(["runuser", "-u", str(pins["ollama_user"]), "--", "test", "-r", str(render)])
        if access.returncode != 0:
            raise OllamaError("Ollama service identity cannot read the render device")
    messages.append("Ollama service identity can access the render device")
    return messages


def select_vulkan_device(pins: dict[str, Any]) -> str:
    summary = vulkaninfo_summary(str(pins["ollama_user"]))
    selected = select_amd_vulkan_device(parse_vulkaninfo_summary(summary))
    index = str(selected.get("index") or "")
    if not index.isdigit():
        raise OllamaError("Selected Vulkan device index is invalid")
    return index


def validate_profile_environment(profile: str, environment: str) -> list[str]:
    require_profile_name(profile)
    values = parse_environment(environment)
    messages: list[str] = []
    if values.get("OLLAMA_HOST") != "127.0.0.1:11434":
        raise OllamaError("Ollama listener must remain loopback-only")
    if values.get("OLLAMA_NO_CLOUD") != "1":
        raise OllamaError("Ollama cloud functionality must remain disabled")
    if values.get("OLLAMA_MAX_LOADED_MODELS") != "1" or values.get("OLLAMA_NUM_PARALLEL") != "1":
        raise OllamaError("Ollama must keep one loaded model and one parallel request")
    if "OLLAMA_LLM_LIBRARY" in values:
        raise OllamaError("Ollama service forces OLLAMA_LLM_LIBRARY")
    if profile == PROFILE_ROCM:
        if values.get("OLLAMA_VULKAN") != "0":
            raise OllamaError("ROCm profile must disable Vulkan discovery")
        if values.get("ROCR_VISIBLE_DEVICES") == "-1":
            raise OllamaError("ROCm profile must not hide AMD ROCm devices")
        messages.append("ROCm profile environment is active")
        return messages
    if values.get("OLLAMA_VULKAN") != "1":
        raise OllamaError("Vulkan profile must enable Vulkan discovery")
    if values.get("OLLAMA_IGPU_ENABLE") != "1":
        raise OllamaError("Vulkan profile must enable the integrated GPU")
    if values.get("ROCR_VISIBLE_DEVICES") != "-1":
        raise OllamaError("Vulkan profile must hide ROCm devices so HIP cannot override Vulkan")
    visible = values.get("GGML_VK_VISIBLE_DEVICES")
    if visible is None or not visible.isdigit():
        raise OllamaError("Vulkan profile must select the AMD Vulkan device explicitly")
    messages.append(f"Vulkan profile environment is active on device {visible}")
    return messages


def journal_identifies_amd_vulkan(journal: str) -> bool:
    return bool(VULKAN_DISCOVERY_RE.search(journal) and AMD_VULKAN_RE.search(journal))


def journal_identifies_software_vulkan(journal: str) -> bool:
    return bool(SOFTWARE_VULKAN_RE.search(journal))


def offloaded_layers(journal: str) -> tuple[int, int] | None:
    match = OFFLOAD_RE.search(journal)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def runner_maps() -> str:
    pid = service_main_pid()
    children = run(["pgrep", "-P", pid])
    pids = [pid] + [item for item in (children.stdout or "").split() if item]
    texts: list[str] = []
    for item in pids:
        maps = pathlib.Path(f"/proc/{item}/maps")
        if maps.is_file():
            texts.append(maps.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(texts)


def classify_loaded_backend(maps: str) -> str:
    has_vulkan = "libggml-vulkan.so" in maps or "libvulkan.so" in maps
    has_rocm = "libggml-hip.so" in maps or "libamdhip" in maps
    if has_vulkan and has_rocm:
        return "mixed"
    if has_vulkan:
        return "vulkan"
    if has_rocm:
        return "rocm"
    return "unknown"


def read_int_file(path: pathlib.Path) -> int | None:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def drm_card_device() -> pathlib.Path | None:
    drm = pathlib.Path("/sys/class/drm")
    if not drm.is_dir():
        return None
    for card in sorted(drm.glob("card[0-9]")):
        device = card / "device"
        if (device / "gpu_busy_percent").is_file() or (device / "mem_info_vram_used").is_file():
            return device
    return None


def sample_telemetry() -> dict[str, int | None]:
    sample: dict[str, int | None] = {
        "gpu_busy_percent": None,
        "vram_used_bytes": None,
        "gtt_used_bytes": None,
        "mem_available_kib": None,
        "swap_used_kib": None,
        "gpu_temp_millicelsius": None,
        "gpu_power_microwatts": None,
    }
    device = drm_card_device()
    if device is not None:
        sample["gpu_busy_percent"] = read_int_file(device / "gpu_busy_percent")
        sample["vram_used_bytes"] = read_int_file(device / "mem_info_vram_used")
        sample["gtt_used_bytes"] = read_int_file(device / "mem_info_gtt_used")
        hwmon = device / "hwmon"
        if hwmon.is_dir():
            for node in sorted(hwmon.glob("hwmon*")):
                temp = read_int_file(node / "temp1_input")
                power = read_int_file(node / "power1_average")
                if temp is not None:
                    sample["gpu_temp_millicelsius"] = temp
                if power is not None:
                    sample["gpu_power_microwatts"] = power
                if temp is not None or power is not None:
                    break
    meminfo = pathlib.Path("/proc/meminfo")
    if meminfo.is_file():
        values = {}
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                try:
                    values[parts[0][:-1]] = int(parts[1])
                except ValueError:
                    continue
        sample["mem_available_kib"] = values.get("MemAvailable")
        swap_total = values.get("SwapTotal")
        swap_free = values.get("SwapFree")
        if swap_total is not None and swap_free is not None:
            sample["swap_used_kib"] = swap_total - swap_free
    return sample


class TelemetrySampler:
    def __init__(self) -> None:
        self.samples: list[dict[str, int | None]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.samples.append(sample_telemetry())
            self._stop.wait(0.5)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> dict[str, int | None]:
        self._stop.set()
        self._thread.join(timeout=2)
        summary: dict[str, int | None] = {
            "peak_gpu_busy_percent": None,
            "peak_vram_used_bytes": None,
            "peak_gtt_used_bytes": None,
            "min_mem_available_kib": None,
            "peak_swap_used_kib": None,
            "peak_gpu_temp_millicelsius": None,
            "peak_gpu_power_microwatts": None,
        }
        mapping = {
            "peak_gpu_busy_percent": ("gpu_busy_percent", max),
            "peak_vram_used_bytes": ("vram_used_bytes", max),
            "peak_gtt_used_bytes": ("gtt_used_bytes", max),
            "min_mem_available_kib": ("mem_available_kib", min),
            "peak_swap_used_kib": ("swap_used_kib", max),
            "peak_gpu_temp_millicelsius": ("gpu_temp_millicelsius", max),
            "peak_gpu_power_microwatts": ("gpu_power_microwatts", max),
        }
        for dest, (source, reducer) in mapping.items():
            values = [sample[source] for sample in self.samples if sample.get(source) is not None]
            if values:
                summary[dest] = reducer(values)  # type: ignore[arg-type]
        return summary


def classify_execution(
    profile: str,
    journal: str,
    size: int,
    size_vram: int,
    maps: str,
    telemetry: dict[str, int | None],
) -> str:
    discovery = classify_discovery(journal)
    backend = classify_loaded_backend(maps)
    busy = telemetry.get("peak_gpu_busy_percent") or 0
    layers = offloaded_layers(journal)
    if journal_identifies_software_vulkan(journal):
        return "software-vulkan"
    if profile == PROFILE_VULKAN:
        if discovery == "rocm" or backend == "rocm":
            return "rocm-fallback"
        if discovery == "cpu" or (size_vram <= 0 and busy <= 0 and backend != "vulkan"):
            return "cpu-fallback"
        if discovery != "vulkan" or not journal_identifies_amd_vulkan(journal):
            return "unverified"
        if layers is not None and layers[0] == layers[1] and layers[1] > 0:
            return "full-vulkan-gpu-offload"
        if size > 0 and size_vram >= int(size * 0.9):
            return "full-vulkan-gpu-offload"
        if busy > 0 and backend == "vulkan":
            if layers is not None and layers[0] < layers[1]:
                return "partial-vulkan-gpu-offload"
            return "full-vulkan-gpu-offload" if layers is None or layers[0] == layers[1] else "partial-vulkan-gpu-offload"
        if size_vram > 0:
            return "partial-vulkan-gpu-offload"
        return "unverified"
    inference = classify_inference(size, size_vram)
    if discovery == "cpu" or inference == "cpu":
        return "cpu-fallback"
    if discovery != "rocm":
        return "unverified"
    if inference == "partial":
        return "partial-rocm-gpu-offload"
    return "full-rocm-gpu-offload"


def service_main_pid() -> str:
    result = run(["systemctl", "show", "-p", "MainPID", "--value", "ollama"])
    pid = (result.stdout or "").strip()
    if result.returncode != 0 or not pid or pid == "0":
        raise OllamaError("Ollama service PID is unavailable")
    return pid


def service_invocation_id() -> str:
    result = run(["systemctl", "show", "-p", "InvocationID", "--value", "ollama"])
    invocation = (result.stdout or "").strip()
    if result.returncode != 0 or not invocation:
        raise OllamaError("Ollama service invocation identity is unavailable")
    return invocation


def service_environment() -> str:
    result = run(["systemctl", "show", "ollama", "--property=Environment", "--value"])
    if result.returncode != 0:
        raise OllamaError("Unable to inspect the Ollama service environment")
    return result.stdout.strip()


def service_journal(pid: str | None = None, invocation_id: str | None = None) -> str:
    current_pid = pid or service_main_pid()
    current_invocation = invocation_id or service_invocation_id()
    try:
        journal = platform_health.invocation_journal("ollama", current_invocation)
    except platform_health.HealthError as exc:
        raise OllamaError(str(exc)) from exc
    if service_main_pid() != current_pid or service_invocation_id() != current_invocation:
        raise OllamaError("Ollama service identity changed while reading discovery evidence")
    return journal


def wait_for_version(pins: dict[str, Any], timeout_s: float = 60) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last_error = "Local Ollama API did not become ready"
    while time.monotonic() < deadline:
        try:
            return api_json(pins, "/api/version", timeout=5)
        except OllamaError as exc:
            last_error = str(exc)
            time.sleep(0.5)
    raise OllamaError(last_error)


def wait_for_discovery(timeout_s: float = 60) -> tuple[str, str]:
    deadline = time.monotonic() + timeout_s
    last_journal = ""
    last_discovery = "unknown"
    while time.monotonic() < deadline:
        try:
            last_journal = service_journal(service_main_pid(), service_invocation_id())
            last_discovery = classify_discovery(last_journal)
            if last_discovery != "unknown":
                return last_journal, last_discovery
        except OllamaError:
            pass
        time.sleep(0.5)
    return last_journal, last_discovery


def api_json(pins: dict[str, Any], path: str, payload: dict[str, Any] | None = None, timeout: int = 30) -> dict[str, Any]:
    url = f"http://{pins['ollama_host']}{path}"
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="GET" if payload is None else "POST")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            loaded = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise OllamaError(f"Local Ollama API request failed: {exc}") from exc
    if not isinstance(loaded, dict):
        raise OllamaError("Local Ollama API returned a malformed response")
    return loaded


def validate_discovery(pins: dict[str, Any], profile: str | None = None) -> list[str]:
    selected = require_profile_name(profile or read_active_profile())
    messages = validate_service(pins)
    version = wait_for_version(pins)
    if pins["ollama_version"] not in str(version.get("version") or ""):
        raise OllamaError("Local Ollama API did not report the pinned version")
    messages.append("HTTP service is healthy")
    environment = service_environment()
    messages.extend(validate_profile_environment(selected, environment))
    journal, discovery = wait_for_discovery()
    forced = forced_llm_library(journal)
    if forced:
        raise OllamaError(
            f"Ollama reported OLLAMA_LLM_LIBRARY={forced}; backend selection must remain automatic"
        )
    if selected == PROFILE_ROCM:
        if discovery == "cpu":
            raise OllamaError("ROCm profile fell back to CPU-only GPU discovery")
        if discovery != "rocm":
            raise OllamaError("Ollama did not report ROCm GPU discovery")
        messages.append("ROCm GPU discovery succeeded")
        return messages
    if discovery == "rocm":
        raise OllamaError("Vulkan qualification selected ROCm instead of Vulkan")
    if discovery == "cpu":
        raise OllamaError("Vulkan profile fell back to CPU-only GPU discovery")
    if discovery == "mixed":
        raise OllamaError("Vulkan profile discovered both ROCm and Vulkan devices")
    if journal_identifies_software_vulkan(journal):
        raise OllamaError("Vulkan profile selected a software Vulkan device")
    if discovery != "vulkan" or not journal_identifies_amd_vulkan(journal):
        raise OllamaError("Ollama did not report physical AMD Vulkan GPU discovery")
    messages.append("Vulkan GPU discovery succeeded")
    return messages


def answer_text(payload: dict[str, Any]) -> str:
    return str(payload.get("response") or "").strip()


def generated_text(response: str, thinking: str) -> str:
    return "\n".join(part for part in (thinking, response) if part)


def meaningful_cpp_output(response: str, thinking: str) -> bool:
    text = generated_text(response, thinking)
    lowered = text.lower()
    has_cpp = any(
        marker in text
        for marker in ("#include", "UCLASS", "UFUNCTION", "GENERATED_BODY", "int32", "::")
    ) or ("{" in text and "}" in text and ("class " in lowered or "struct " in lowered))
    has_topic = any(token in lowered for token in ("inventory", "resource", "transfer", "capacity"))
    return bool(text.strip()) and has_cpp and has_topic


def qualify_runtime(pins: dict[str, Any], expected: pathlib.Path, profile: str | None = None) -> list[str]:
    require_storage(expected)
    selected = require_profile_name(profile or read_active_profile())
    if read_active_profile() != selected:
        raise OllamaError("Active Ollama profile does not match the requested qualification profile")
    messages = validate_discovery(pins, selected)
    fetch_registry_manifest(pins)
    if not installed_model_matches(pins):
        raise OllamaError("Installed model does not match the approved digests")
    tag = str(pins["ollama_model"]["tag"])
    print("OWNED_MODEL_LOAD_STARTED", flush=True)
    sampler = TelemetrySampler()
    sampler.start()
    generated = api_json(
        pins,
        "/api/generate",
        {
            "model": tag,
            "prompt": TEST_A_PROMPT,
            "stream": False,
            "think": "high",
            "options": {"num_predict": 256, "temperature": 0},
        },
        timeout=300,
    )
    telemetry = sampler.stop()
    if not qualification_generated(generated):
        raise OllamaError("Runtime qualification produced an empty response")
    if answer_text(generated) != "4":
        raise OllamaError("Runtime qualification did not return the expected basic answer")
    size, size_vram = loaded_model_memory(api_json(pins, "/api/ps"), tag)
    journal = service_journal(service_main_pid())
    maps = runner_maps()
    placement = classify_execution(selected, journal, size, size_vram, maps, telemetry)
    if selected == PROFILE_ROCM:
        if placement == "cpu-fallback":
            raise OllamaError("ROCm profile fell back entirely to CPU execution")
        if placement != "full-rocm-gpu-offload":
            raise OllamaError("Runtime qualification did not keep the approved model resident on the GPU")
        messages.append("GPU inference succeeded")
        messages.append(f"Loaded model VRAM bytes: {size_vram}")
        messages.append(f"Placement: {placement}")
        return messages
    if placement == "rocm-fallback":
        raise OllamaError("Vulkan qualification executed on ROCm")
    if placement == "cpu-fallback":
        raise OllamaError("Vulkan profile fell back entirely to CPU execution")
    if placement == "software-vulkan":
        raise OllamaError("Vulkan qualification executed on a software Vulkan device")
    if placement not in {"full-vulkan-gpu-offload", "partial-vulkan-gpu-offload"}:
        raise OllamaError("Vulkan execution on the physical AMD GPU was not verified")
    messages.append("Vulkan inference succeeded")
    messages.append(f"Placement: {placement}")
    messages.append(f"Loaded model VRAM bytes: {size_vram}")
    if telemetry.get("peak_gpu_busy_percent") is not None:
        messages.append(f"Peak GPU busy percent: {telemetry['peak_gpu_busy_percent']}")
    layers = offloaded_layers(journal)
    if layers is not None:
        messages.append(f"Offloaded layers: {layers[0]}/{layers[1]}")
    if size_vram <= 0:
        messages.append("Vulkan memory reporting is approximate without additional capabilities")
    return messages


def unload_model(pins: dict[str, Any], tag: str) -> None:
    api_json(
        pins,
        "/api/generate",
        {"model": tag, "prompt": "", "stream": False, "keep_alive": 0},
        timeout=120,
    )
    deadline = time.monotonic() + 60
    last_error = "Approved model remained loaded after the unload request"
    probed = False
    while time.monotonic() < deadline:
        try:
            payload = api_json(pins, "/api/ps")
        except OllamaError as exc:
            last_error = str(exc)
            time.sleep(1)
            continue
        probed = True
        names = []
        for model in payload.get("models") or []:
            if isinstance(model, dict):
                names.extend([str(model.get("name") or ""), str(model.get("model") or "")])
        if tag not in names:
            return
        last_error = "Approved model remained loaded after the unload request"
        time.sleep(1)
    if not probed:
        raise OllamaError(last_error)
    raise OllamaError("Approved model remained loaded after the unload request")


def api_stream(pins: dict[str, Any], path: str, payload: dict[str, Any], timeout: int) -> Any:
    url = f"http://{pins['ollama_host']}{path}"
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST")
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            for raw in response:
                line = raw.decode("utf-8").strip()
                if line:
                    loaded = json.loads(line)
                    if isinstance(loaded, dict):
                        yield loaded
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise OllamaError(f"Local Ollama streaming request failed: {exc}") from exc


def observe_request(pins: dict[str, Any], tag: str) -> dict[str, Any]:
    started = time.monotonic()
    first_token = None
    first_visible = None
    final: dict[str, Any] = {}
    visible = []
    thinking = []
    sampler = TelemetrySampler()
    sampler.start()
    for chunk in api_stream(
        pins,
        "/api/generate",
        {
            "model": tag,
            "prompt": TEST_B_PROMPT,
            "stream": True,
            "think": "high",
            "options": OBSERVE_OPTIONS,
        },
        timeout=7200,
    ):
        now = time.monotonic()
        if first_token is None and (str(chunk.get("response") or "") or str(chunk.get("thinking") or "")):
            first_token = now
        if str(chunk.get("thinking") or ""):
            thinking.append(str(chunk.get("thinking")))
        if str(chunk.get("response") or ""):
            if first_visible is None:
                first_visible = now
            visible.append(str(chunk.get("response")))
        if chunk.get("done"):
            final = chunk
    telemetry = sampler.stop()
    elapsed = time.monotonic() - started
    if not final.get("done"):
        raise OllamaError("Observation request did not complete")
    response = "".join(visible)
    thinking_text = "".join(thinking)
    meaningful = meaningful_cpp_output(response, thinking_text)
    prompt_eval_count = int(final.get("prompt_eval_count") or 0)
    prompt_eval_duration = int(final.get("prompt_eval_duration") or 0)
    eval_count = int(final.get("eval_count") or 0)
    eval_duration = int(final.get("eval_duration") or 0)
    load_duration = int(final.get("load_duration") or 0)
    return {
        "load_duration_ns": load_duration,
        "ttft_s": None if first_token is None else round(first_token - started, 3),
        "first_visible_s": None if first_visible is None else round(first_visible - started, 3),
        "prompt_tokens": prompt_eval_count,
        "prompt_tokens_per_s": None
        if prompt_eval_duration <= 0
        else round(prompt_eval_count / (prompt_eval_duration / 1_000_000_000), 3),
        "generated_tokens": eval_count,
        "generation_tokens_per_s": None
        if eval_duration <= 0
        else round(eval_count / (eval_duration / 1_000_000_000), 3),
        "elapsed_s": round(elapsed, 3),
        "done_reason": str(final.get("done_reason") or ""),
        "visible_chars": len(response),
        "thinking_chars": len(thinking_text),
        "meaningful_cpp": meaningful,
        "truncated": str(final.get("done_reason") or "") == "length",
        "telemetry": telemetry,
        "response_sha256": sha256_bytes(response.encode("utf-8")),
    }


def median_or_none(values: list[float | None]) -> float | None:
    present = [value for value in values if value is not None]
    if not present:
        return None
    return float(statistics.median(present))


def observe_backend(pins: dict[str, Any], expected: pathlib.Path, profile: str) -> list[str]:
    require_storage(expected)
    selected = require_profile_name(profile)
    messages = qualify_runtime(pins, expected, selected)
    tag = str(pins["ollama_model"]["tag"])
    unload_model(pins, tag)
    observations = []
    for label in ("cold", "warm-1", "warm-2"):
        if label != "cold":
            loaded = api_json(pins, "/api/ps")
            names = []
            for model in loaded.get("models") or []:
                if isinstance(model, dict):
                    names.extend([str(model.get("name") or ""), str(model.get("model") or "")])
            if tag not in names:
                raise OllamaError("Warm observation did not reuse the loaded model")
        result = observe_request(pins, tag)
        result["label"] = label
        observations.append(result)
        if not result["meaningful_cpp"]:
            raise OllamaError(
                "Observation did not produce meaningful C++ output: "
                f"label={label} visible_chars={result['visible_chars']} "
                f"thinking_chars={result['thinking_chars']} "
                f"generated_tokens={result['generated_tokens']} "
                f"done_reason={result['done_reason'] or 'unknown'}"
            )
    warm = [item for item in observations if str(item["label"]).startswith("warm")]
    summary = {
        "profile": selected,
        "model": tag,
        "observations": [
            {key: value for key, value in item.items() if key != "telemetry"} | {"telemetry": item["telemetry"]}
            for item in observations
        ],
        "warm_median_generation_tokens_per_s": median_or_none(
            [item.get("generation_tokens_per_s") for item in warm]
        ),
        "warm_median_elapsed_s": median_or_none([item.get("elapsed_s") for item in warm]),
        "prompt_cache_effect": any(
            (observations[0].get("prompt_tokens_per_s") or 0) * 1.2
            < (item.get("prompt_tokens_per_s") or 0)
            for item in warm
        ),
    }
    messages.append(json.dumps(summary, indent=2))
    return messages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pinned Ollama runtime and backend profile operations")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("pins")
    install = sub.add_parser("install")
    install.add_argument("--expected", required=True)
    install.add_argument("--check", action="store_true")
    acquire = sub.add_parser("acquire-model")
    acquire.add_argument("--expected", required=True)
    acquire.add_argument("--check", action="store_true")
    rollback = sub.add_parser("rollback")
    rollback.add_argument("--expected", required=True)
    sub.add_parser("wait-listener")
    validate = sub.add_parser("validate-runtime")
    validate.add_argument("--expected", required=True)
    discovery = sub.add_parser("validate-discovery")
    discovery.add_argument("--expected", required=True)
    discovery.add_argument("--profile", choices=ALLOWED_PROFILES)
    qualify = sub.add_parser("qualify-runtime")
    qualify.add_argument("--expected", required=True)
    qualify.add_argument("--profile", choices=ALLOWED_PROFILES)
    sub.add_parser("unload-model")
    observe = sub.add_parser("observe-backend")
    observe.add_argument("--expected", required=True)
    observe.add_argument("--profile", required=True, choices=ALLOWED_PROFILES)
    vulkan_env = sub.add_parser("validate-vulkan-env")
    vulkan_env.add_argument("--expected", required=True)
    sub.add_parser("select-vulkan-device")
    sub.add_parser("active-profile")
    verify_model = sub.add_parser("verify-model")
    args = parser.parse_args(argv)
    try:
        reject_test_overrides()
        pins = load_pins()
        if args.command == "pins":
            json.dump(
                {
                    "version": pins["ollama_version"],
                    "artifacts": pins["ollama_artifacts"],
                    "model": pins["ollama_model"]["tag"],
                    "manifest_sha256": pins["ollama_model"]["manifest_sha256"],
                    "default_profile": pins["ollama_default_profile"],
                },
                sys.stdout,
                indent=2,
            )
            sys.stdout.write("\n")
            return 0
        if args.command == "install":
            print(install_runtime(pins, pathlib.Path(args.expected), args.check))
            return 0
        if args.command == "acquire-model":
            print(acquire_model(pins, pathlib.Path(args.expected), args.check))
            return 0
        if args.command == "rollback":
            print(rollback_runtime(pins, pathlib.Path(args.expected)))
            return 0
        if args.command == "wait-listener":
            wait_for_loopback_listener()
            print("Ollama loopback listener is ready")
            return 0
        if args.command == "validate-runtime":
            require_storage(pathlib.Path(args.expected))
            for message in validate_service(pins):
                print(message)
            print("Ollama runtime validation passed")
            return 0
        if args.command == "validate-discovery":
            require_storage(pathlib.Path(args.expected))
            profile = args.profile or read_active_profile()
            for message in validate_discovery(pins, profile):
                print(message)
            print(f"Ollama {profile} discovery validation passed")
            return 0
        if args.command == "qualify-runtime":
            profile = args.profile or read_active_profile()
            for message in qualify_runtime(pins, pathlib.Path(args.expected), profile):
                print(message)
            print(f"Ollama {profile} runtime qualification passed")
            return 0
        if args.command == "unload-model":
            unload_model(pins, str(pins["ollama_model"]["tag"]))
            print("Approved Ollama model unloaded")
            return 0
        if args.command == "observe-backend":
            for message in observe_backend(pins, pathlib.Path(args.expected), args.profile):
                print(message)
            print(f"Ollama {args.profile} matched observation passed")
            return 0
        if args.command == "validate-vulkan-env":
            require_storage(pathlib.Path(args.expected))
            for message in validate_vulkan_environment(pins):
                print(message)
            print("Vulkan environment validation passed")
            return 0
        if args.command == "select-vulkan-device":
            print(select_vulkan_device(pins))
            return 0
        if args.command == "active-profile":
            print(read_active_profile())
            return 0
        fetch_registry_manifest(pins)
        if not installed_model_matches(pins):
            raise OllamaError("Installed model does not match the approved digests")
        print("Approved model verification passed")
        return 0
    except (OllamaError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
