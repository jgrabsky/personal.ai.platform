#!/usr/bin/env python3
"""Pinned standalone llama.cpp HIP and Vulkan runtime helpers.

Ordinary deployment installs the runtime and keeps Ollama ROCm active.
Standalone qualification is an explicit operator action.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
PINS_FILE = ROOT / "config" / "llamacpp.example.yml"
OLLAMA_PINS_FILE = ROOT / "config" / "ollama.example.yml"
STORAGE_HELPER = ROOT / "ops" / "platform_storage.py"
TEST_OVERRIDE_VARS = (
    "PLATFORM_LLAMACPP_ROOT",
    "PLATFORM_LLAMACPP_PINS",
    "PLATFORM_STORAGE_FIXTURE",
    "PLATFORM_SYSROOT",
)
GITHUB_PREFIX = "https://github.com/ggml-org/llama.cpp/releases/download/"
MARKER_NAME = ".platform-install.json"
PROFILE_OLLAMA_ROCM = "ollama-rocm"
PROFILE_OLLAMA_VULKAN = "ollama-vulkan"
PROFILE_HIP = "llamacpp-hip"
PROFILE_VULKAN = "llamacpp-vulkan"
ALLOWED_PROFILES = (
    PROFILE_OLLAMA_ROCM,
    PROFILE_OLLAMA_VULKAN,
    PROFILE_HIP,
    PROFILE_VULKAN,
)
STANDALONE_PROFILES = (PROFILE_HIP, PROFILE_VULKAN)
PROFILE_PATH = pathlib.Path("/srv/platform/controller/managed/inference-profile")
OLLAMA_PROFILE_PATH = pathlib.Path("/srv/platform/controller/managed/ollama-profile")
SOFTWARE_VULKAN_RE = re.compile(r"llvmpipe|lavapipe|swiftshader|software rasterizer", re.I)
AMD_DEVICE_RE = re.compile(r"8060S|RADV|AMD Radeon|gfx1151", re.I)
OFFLOAD_RE = re.compile(r"offloaded\s+(\d+)/(\d+)\s+layers", re.I)
GFX_RE = re.compile(r"gfx1151", re.I)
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
GGUF_VALUE_SIZES = {
    0: 1,
    1: 1,
    2: 2,
    3: 2,
    4: 4,
    5: 4,
    6: 4,
    7: 1,
    10: 8,
    11: 8,
    12: 8,
}


class LlamaCppError(Exception):
    """Raised when standalone llama.cpp operations fail closed."""


def reject_test_overrides() -> None:
    present = [name for name in TEST_OVERRIDE_VARS if os.environ.get(name)]
    if present:
        raise LlamaCppError(
            "Production llama.cpp commands refuse test or alternate-path overrides: "
            + ", ".join(present)
        )


def load_yaml(path: pathlib.Path) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as exc:
        raise LlamaCppError("PyYAML is required to read llama.cpp pins") from exc
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise LlamaCppError(f"Pins are malformed: {path.name}")
    return loaded


def load_pins(path: pathlib.Path | None = None) -> dict[str, Any]:
    pins = load_yaml(path or PINS_FILE)
    validate_pins(pins)
    return pins


def load_ollama_pins() -> dict[str, Any]:
    return load_yaml(OLLAMA_PINS_FILE)


def validate_pins(pins: dict[str, Any]) -> None:
    version = str(pins.get("llamacpp_version") or "")
    release = str(pins.get("llamacpp_release") or "")
    if not version or version.lower() == "latest" or release.lower() == "latest":
        raise LlamaCppError("llama.cpp version pin is missing or floating")
    if release != version:
        raise LlamaCppError("llama.cpp release tag does not match the pinned version")
    artifacts = pins.get("llamacpp_artifacts")
    if not isinstance(artifacts, list) or len(artifacts) != 2:
        raise LlamaCppError("Both pinned llama.cpp artifacts are required")
    expected = {
        "llama-b13368-bin-ubuntu-vulkan-x64.tar.gz": "vulkan",
        "llama-b13368-bin-ubuntu-rocm-10.0-x64.tar.gz": "hip",
    }
    seen: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise LlamaCppError("llama.cpp artifact pin is malformed")
        name = str(artifact.get("name") or "")
        url = str(artifact.get("url") or "")
        digest = str(artifact.get("sha256") or "")
        backend = str(artifact.get("backend") or "")
        if name not in expected or backend != expected[name]:
            raise LlamaCppError(f"Unexpected llama.cpp artifact {name}")
        if "latest" in url or f"/{release}/{name}" not in url:
            raise LlamaCppError(f"Artifact URL is not the official version-specific GitHub release: {name}")
        if not url.startswith(GITHUB_PREFIX):
            raise LlamaCppError(f"Artifact URL is not an official GitHub release URL: {name}")
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise LlamaCppError(f"Artifact SHA256 is missing or invalid: {name}")
        seen.add(name)
    if seen != set(expected):
        raise LlamaCppError("Pinned llama.cpp artifacts are incomplete")
    if str(pins.get("llamacpp_host") or "") != "127.0.0.1":
        raise LlamaCppError("llama.cpp listener must remain loopback-only")
    if int(pins.get("llamacpp_port") or 0) != 11435:
        raise LlamaCppError("llama.cpp listener port must remain 11435")
    for path in (
        str(pins.get("llamacpp_runtime_root") or ""),
        str(pins.get("llamacpp_cache_dir") or ""),
        str(pins.get("llamacpp_model_dir") or ""),
        str(pins.get("llamacpp_model_link") or ""),
    ):
        if not path.startswith("/srv/ai/"):
            raise LlamaCppError("llama.cpp paths must stay beneath /srv/ai")
    if "/mnt/models" in json.dumps(pins):
        raise LlamaCppError("This increment must not use the shared NTFS model store")
    if str(pins.get("llamacpp_default_profile") or "") != PROFILE_OLLAMA_ROCM:
        raise LlamaCppError("Ordinary deployment must keep the Ollama ROCm profile as the default")
    profiles = pins.get("llamacpp_profiles")
    if not isinstance(profiles, list) or tuple(profiles) != ALLOWED_PROFILES:
        raise LlamaCppError("Inference profiles must include Ollama and standalone llama.cpp")
    rocm = pins.get("llamacpp_rocm")
    if not isinstance(rocm, dict):
        raise LlamaCppError("Private ROCm pins are missing")
    if str(rocm.get("version") or "") != "10.0.0":
        raise LlamaCppError("Private ROCm version must match the pinned llama.cpp HIP archive")
    if "latest" in str(rocm.get("requirement") or "") or "10.0.0" not in str(rocm.get("requirement") or ""):
        raise LlamaCppError("Private ROCm requirement is missing or floating")
    if str(rocm.get("index_url") or "") != "https://stable.repo.amd.com/rocm/whl-next/":
        raise LlamaCppError("Private ROCm packages must come from the official AMD wheel index")
    if str(pins.get("llamacpp_gpu_target") or "") != "gfx1151":
        raise LlamaCppError("GPU target pin must remain gfx1151")
    model = pins.get("llamacpp_model")
    if not isinstance(model, dict) or model.get("architecture") != "qwen4exp":
        raise LlamaCppError("Approved Qwen4 architecture pin is missing")


def sha256_file(path: pathlib.Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(argv: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=False, capture_output=True, text=True, env=env)


def require_storage(expected: pathlib.Path) -> None:
    result = run([sys.executable, str(STORAGE_HELPER), "validate", "--expected", str(expected)])
    if result.returncode != 0:
        raise LlamaCppError(result.stderr.strip() or "Storage validation failed")
    mount = run(["findmnt", "--mountpoint", "/srv/ai", "--noheadings", "--output", "FSTYPE,TARGET"])
    if mount.returncode != 0 or "/srv/ai" not in mount.stdout:
        raise LlamaCppError("/srv/ai is not a verified mountpoint")
    if "ext4" not in mount.stdout:
        raise LlamaCppError("/srv/ai is not the native ext4 AI filesystem")


def runtime_root(pins: dict[str, Any]) -> pathlib.Path:
    return pathlib.Path(str(pins["llamacpp_runtime_root"]))


def version_dir(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / str(pins["llamacpp_version"])


def backend_dir(pins: dict[str, Any], backend: str) -> pathlib.Path:
    return version_dir(pins) / backend


def rocm_dir(pins: dict[str, Any]) -> pathlib.Path:
    return version_dir(pins) / "rocm"


def artifact_dir(pins: dict[str, Any]) -> pathlib.Path:
    return runtime_root(pins) / ".artifacts"


def staging_dir(pins: dict[str, Any], backend: str) -> pathlib.Path:
    return runtime_root(pins) / f".staging-{pins['llamacpp_version']}-{backend}"


def marker_path(directory: pathlib.Path) -> pathlib.Path:
    return directory / MARKER_NAME


def artifact_for(pins: dict[str, Any], backend: str) -> dict[str, Any]:
    for artifact in pins["llamacpp_artifacts"]:
        if artifact["backend"] == backend:
            return artifact
    raise LlamaCppError(f"No pinned artifact for backend {backend}")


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
        raise LlamaCppError(result.stderr.strip() or f"Download failed for {destination.name}")
    partial.replace(destination)


def ensure_artifact(artifact: dict[str, Any], directory: pathlib.Path, allow_download: bool) -> pathlib.Path:
    path = directory / str(artifact["name"])
    expected = str(artifact["sha256"])
    if path.is_file() and sha256_file(path) == expected:
        return path
    if path.is_file():
        path.unlink()
    if not allow_download:
        raise LlamaCppError(f"Verified artifact is absent: {artifact['name']}")
    download_artifact(str(artifact["url"]), path)
    actual = sha256_file(path)
    if actual != expected:
        path.unlink(missing_ok=True)
        raise LlamaCppError(f"Checksum mismatch for {artifact['name']}")
    return path


def assert_safe_archive(archive: pathlib.Path) -> None:
    try:
        with tarfile.open(archive, "r:gz") as handle:
            members = handle.getmembers()
    except tarfile.TarError as exc:
        raise LlamaCppError(f"Unable to list {archive.name}") from exc
    if not members:
        raise LlamaCppError(f"Archive {archive.name} is empty")
    for member in members:
        name = member.name
        path = pathlib.PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts:
            raise LlamaCppError(f"Archive {archive.name} contains an unsafe path")
        if member.issym() or member.islnk():
            target = pathlib.PurePosixPath(member.linkname)
            if target.is_absolute() or ".." in target.parts:
                raise LlamaCppError(f"Archive {archive.name} contains an unsafe link")


def extract_archive(archive: pathlib.Path, destination: pathlib.Path) -> None:
    assert_safe_archive(archive)
    destination.mkdir(parents=True, exist_ok=True)
    extracted = run(["tar", "-xzf", str(archive), "-C", str(destination)])
    if extracted.returncode != 0:
        raise LlamaCppError(extracted.stderr.strip() or f"Extraction failed for {archive.name}")


def find_binary(directory: pathlib.Path, name: str) -> pathlib.Path | None:
    direct = directory / name
    if direct.is_file():
        return direct
    matches = sorted(path for path in directory.rglob(name) if path.is_file())
    return matches[0] if matches else None


def find_backend_library(directory: pathlib.Path, backend: str) -> pathlib.Path | None:
    needle = "libggml-hip.so" if backend == "hip" else "libggml-vulkan.so"
    matches = sorted(directory.rglob(needle + "*"))
    files = [path for path in matches if path.is_file() or path.is_symlink()]
    return files[0] if files else None


def flatten_runtime(directory: pathlib.Path) -> None:
    binary = find_binary(directory, "llama-server")
    if binary is None:
        raise LlamaCppError("Extracted runtime is missing llama-server")
    source = binary.parent
    if source == directory:
        return
    for item in source.iterdir():
        target = directory / item.name
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        item.rename(target)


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


def validate_extracted_runtime(directory: pathlib.Path, backend: str, version: str) -> None:
    binary = find_binary(directory, "llama-server")
    if binary is None or not os.access(binary, os.X_OK):
        raise LlamaCppError("Extracted runtime is missing llama-server")
    library = find_backend_library(directory, backend)
    if library is None:
        raise LlamaCppError(f"Extracted runtime is missing the {backend} backend library")
    probe = run([str(binary), "--version"])
    output = (probe.stdout + probe.stderr).strip()
    if probe.returncode != 0 or version.lstrip("b") not in output.replace(".", ""):
        if version not in output and version.lstrip("b") not in output:
            raise LlamaCppError(output or "Extracted llama-server did not report the pinned version")


def write_marker(directory: pathlib.Path, pins: dict[str, Any], backend: str) -> None:
    artifact = artifact_for(pins, backend)
    payload = {
        "version": pins["llamacpp_version"],
        "backend": backend,
        "artifact": artifact["name"],
        "sha256": artifact["sha256"],
    }
    marker_path(directory).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chown(marker_path(directory), 0, 0)
    os.chmod(marker_path(directory), 0o644)


def runtime_complete(pins: dict[str, Any], backend: str) -> bool:
    directory = backend_dir(pins, backend)
    marker = marker_path(directory)
    if not marker.is_file():
        return False
    try:
        loaded = json.loads(marker.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False
    artifact = artifact_for(pins, backend)
    if loaded.get("version") != pins["llamacpp_version"] or loaded.get("sha256") != artifact["sha256"]:
        return False
    return find_binary(directory, "llama-server") is not None and find_backend_library(directory, backend) is not None


def install_backend(pins: dict[str, Any], backend: str, allow_download: bool) -> str:
    if runtime_complete(pins, backend):
        return f"OK {backend} runtime already installed"
    artifacts = artifact_dir(pins)
    artifacts.mkdir(parents=True, exist_ok=True)
    os.chown(artifacts, 0, 0)
    os.chmod(artifacts, 0o750)
    archive = ensure_artifact(artifact_for(pins, backend), artifacts, allow_download=allow_download)
    staging = staging_dir(pins, backend)
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        extract_archive(archive, staging)
        flatten_runtime(staging)
        validate_extracted_runtime(staging, backend, str(pins["llamacpp_version"]))
        protect_runtime_tree(staging)
        write_marker(staging, pins, backend)
        target = backend_dir(pins, backend)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.rmtree(target)
        staging.rename(target)
        validate_extracted_runtime(target, backend, str(pins["llamacpp_version"]))
    except Exception:
        if staging.exists():
            shutil.rmtree(staging)
        raise
    return f"CHANGED {backend} runtime installed"


def python_site_packages(venv: pathlib.Path) -> pathlib.Path:
    lib = venv / "lib"
    matches = sorted(lib.glob("python*/site-packages"))
    if not matches:
        raise LlamaCppError("Private ROCm environment is missing site-packages")
    return matches[0]


def rocm_library_dirs(pins: dict[str, Any]) -> list[pathlib.Path]:
    site = python_site_packages(rocm_dir(pins))
    dirs = [
        site / "_rocm_sdk_core" / "lib",
        site / "_rocm_sdk_libraries" / "lib",
    ]
    missing = [str(path) for path in dirs if not path.is_dir()]
    if missing:
        raise LlamaCppError("Private ROCm library directories are missing: " + ", ".join(missing))
    return dirs


def hip_library_path(pins: dict[str, Any]) -> str:
    runtime = backend_dir(pins, "hip")
    binary = find_binary(runtime, "llama-server")
    parts = []
    if binary is not None:
        parts.append(str(binary.parent))
    parts.extend(str(path) for path in rocm_library_dirs(pins))
    return ":".join(parts)


def vulkan_library_path(pins: dict[str, Any]) -> str:
    runtime = backend_dir(pins, "vulkan")
    binary = find_binary(runtime, "llama-server")
    library = find_backend_library(runtime, "vulkan")
    parts = []
    if library is not None:
        parts.append(str(library.parent))
    if binary is not None:
        parts.append(str(binary.parent))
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


def rocm_complete(pins: dict[str, Any]) -> bool:
    marker = marker_path(rocm_dir(pins))
    if not marker.is_file():
        return False
    try:
        loaded = json.loads(marker.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False
    if loaded.get("version") != pins["llamacpp_rocm"]["version"]:
        return False
    try:
        rocm_library_dirs(pins)
    except LlamaCppError:
        return False
    return True


def install_rocm(pins: dict[str, Any]) -> str:
    if rocm_complete(pins):
        return "OK private ROCm runtime already installed"
    target = rocm_dir(pins)
    staging = runtime_root(pins) / f".staging-rocm-{pins['llamacpp_rocm']['version']}"
    if staging.exists():
        shutil.rmtree(staging)
    created = run([sys.executable, "-m", "venv", str(staging)])
    if created.returncode != 0:
        raise LlamaCppError(created.stderr.strip() or "Unable to create the private ROCm environment")
    pip = staging / "bin" / "pip"
    requirement = str(pins["llamacpp_rocm"]["requirement"])
    index = str(pins["llamacpp_rocm"]["index_url"])
    installed = run(
        [
            str(pip),
            "install",
            "--disable-pip-version-check",
            "--index-url",
            index,
            requirement,
        ]
    )
    if installed.returncode != 0:
        shutil.rmtree(staging, ignore_errors=True)
        raise LlamaCppError(installed.stderr.strip() or "Private ROCm package installation failed")
    freeze = run([str(staging / "bin" / "pip"), "freeze"])
    packages = {
        line.split("==")[0].lower(): line.split("==")[1]
        for line in freeze.stdout.splitlines()
        if "==" in line
    }
    for pin in pins["llamacpp_rocm"]["packages"]:
        name, version = pin.split("==")
        if packages.get(name.lower()) != version:
            shutil.rmtree(staging, ignore_errors=True)
            raise LlamaCppError(f"Private ROCm package {name} is not pinned to {version}")
    site = python_site_packages(staging)
    gfx_hits = list(site.rglob("*gfx1151*"))
    if not gfx_hits:
        shutil.rmtree(staging, ignore_errors=True)
        raise LlamaCppError("Private ROCm runtime does not contain gfx1151 device files")
    payload = {
        "version": pins["llamacpp_rocm"]["version"],
        "requirement": requirement,
        "index_url": index,
        "packages": packages,
    }
    marker_path(staging).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    protect_runtime_tree(staging)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        shutil.rmtree(target)
    staging.rename(target)
    return "CHANGED private ROCm runtime installed"


def install_runtime(pins: dict[str, Any], expected: pathlib.Path, check: bool) -> str:
    require_storage(expected)
    complete = runtime_complete(pins, "hip") and runtime_complete(pins, "vulkan") and rocm_complete(pins)
    if complete:
        return "OK runtime already installed"
    if check:
        return "CHANGED runtime installation required"
    if os.geteuid() != 0:
        raise LlamaCppError("Runtime installation requires root")
    root = runtime_root(pins)
    root.mkdir(parents=True, exist_ok=True)
    os.chown(root, 0, 0)
    os.chmod(root, 0o755)
    messages = [
        install_backend(pins, "vulkan", allow_download=True),
        install_backend(pins, "hip", allow_download=True),
        install_rocm(pins),
    ]
    return "CHANGED " + "; ".join(messages)


def restore_runtime(pins: dict[str, Any]) -> str:
    root = runtime_root(pins)
    current = version_dir(pins)
    if current.exists():
        deactivated = runtime_root(pins) / f".deactivated-{pins['llamacpp_version']}"
        if deactivated.exists():
            shutil.rmtree(deactivated)
        current.rename(deactivated)
        return "CHANGED standalone runtime deactivated; Ollama models preserved"
    if root.exists():
        return "OK standalone runtime already inactive"
    return "OK standalone runtime is absent"


def rollback_runtime(pins: dict[str, Any], expected: pathlib.Path) -> str:
    require_storage(expected)
    if os.geteuid() != 0:
        raise LlamaCppError("Runtime rollback requires root")
    return restore_runtime(pins)


def ollama_blob_path(digest: str) -> pathlib.Path:
    ollama = load_ollama_pins()
    return pathlib.Path(str(ollama["ollama_models_dir"])) / "blobs" / f"sha256-{digest}"


def read_gguf_metadata(path: pathlib.Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        magic = handle.read(4)
        if magic != b"GGUF":
            raise LlamaCppError("Model file is not a GGUF blob")
        version = struct.unpack("<I", handle.read(4))[0]
        tensor_count = struct.unpack("<Q", handle.read(8))[0]
        kv_count = struct.unpack("<Q", handle.read(8))[0]
        metadata: dict[str, Any] = {"gguf_version": version, "tensor_count": tensor_count}
        for _ in range(kv_count):
            key = read_gguf_string(handle)
            value_type = struct.unpack("<I", handle.read(4))[0]
            metadata[key] = read_gguf_value(handle, value_type)
    return metadata


def read_gguf_string(handle: Any) -> str:
    length = struct.unpack("<Q", handle.read(8))[0]
    return handle.read(length).decode("utf-8", errors="replace")


def read_gguf_value(handle: Any, value_type: int) -> Any:
    if value_type == 8:
        return read_gguf_string(handle)
    if value_type == 9:
        array_type = struct.unpack("<I", handle.read(4))[0]
        count = struct.unpack("<Q", handle.read(8))[0]
        return [read_gguf_value(handle, array_type) for _ in range(count)]
    size = GGUF_VALUE_SIZES.get(value_type)
    if size is None:
        raise LlamaCppError(f"Unsupported GGUF metadata type {value_type}")
    raw = handle.read(size)
    if value_type == 7:
        return bool(raw[0])
    if value_type in {0, 2, 4, 10}:
        return int.from_bytes(raw, "little", signed=False)
    if value_type in {1, 3, 5, 11}:
        return int.from_bytes(raw, "little", signed=True)
    return raw


def verify_model(pins: dict[str, Any]) -> dict[str, Any]:
    model = pins["llamacpp_model"]
    weight = ollama_blob_path(str(model["weight_sha256"]))
    if not weight.is_file():
        raise LlamaCppError("Approved Qwen4 weight blob is missing")
    if weight.stat().st_size != int(model["weight_size"]):
        raise LlamaCppError("Approved Qwen4 weight blob size does not match the pin")
    if sha256_file(weight) != model["weight_sha256"]:
        raise LlamaCppError("Approved Qwen4 weight blob digest does not match the pin")
    metadata = read_gguf_metadata(weight)
    architecture = str(metadata.get("general.architecture") or "")
    if architecture != model["architecture"]:
        raise LlamaCppError(f"GGUF architecture {architecture or 'missing'} does not match qwen4exp")
    template = metadata.get("tokenizer.chat_template")
    if not template:
        raise LlamaCppError("GGUF metadata does not include a chat template")
    return {
        "architecture": architecture,
        "chat_template_present": True,
        "chat_template_chars": len(str(template)),
        "quantization": model["quantization"],
        "weight_sha256": model["weight_sha256"],
        "projector_required": False,
    }


def llamacpp_group_id(pins: dict[str, Any]) -> int:
    import grp

    try:
        return grp.getgrnam(str(pins["llamacpp_group"])).gr_gid
    except KeyError as exc:
        raise LlamaCppError("llama.cpp group is missing") from exc


def require_acl(path: pathlib.Path, spec: str) -> None:
    result = run(["setfacl", "-m", spec, str(path)])
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise LlamaCppError(detail or f"Unable to set ACL {spec} on {path}")


def require_default_acl(path: pathlib.Path, spec: str) -> None:
    result = run(["setfacl", "-d", "-m", spec, str(path)])
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise LlamaCppError(detail or f"Unable to set default ACL {spec} on {path}")


def restrict_ollama_store(store: pathlib.Path, weight: pathlib.Path) -> None:
    manifests = store / "manifests"
    blobs = weight.parent
    if not manifests.is_dir():
        raise LlamaCppError("Ollama manifests directory is missing")
    os.chmod(store, 0o750)
    os.chmod(manifests, 0o750)
    os.chmod(blobs, 0o750)
    require_default_acl(blobs, "u::rw,g::r,o::---")
    for entry in blobs.iterdir():
        if entry.is_file() and not entry.is_symlink():
            os.chmod(entry, 0o640)
    os.chmod(weight, 0o640)


def llamacpp_can_list(user: str, path: pathlib.Path) -> bool:
    listing = run(["runuser", "-u", user, "--", "ls", str(path)])
    return listing.returncode == 0


def llamacpp_can_read(user: str, path: pathlib.Path) -> bool:
    access = run(["runuser", "-u", user, "--", "test", "-r", str(path)])
    return access.returncode == 0


def mode_bits(path: pathlib.Path) -> int:
    return path.stat().st_mode & 0o777


def default_acl_closed(path: pathlib.Path) -> bool:
    result = run(["getfacl", "-d", "-p", str(path)])
    return result.returncode == 0 and "other::---" in result.stdout


def exposure_matches(
    pins: dict[str, Any],
    weight: pathlib.Path,
    model_dir: pathlib.Path,
    link: pathlib.Path,
    store: pathlib.Path,
) -> bool:
    user = str(pins["llamacpp_user"])
    if not model_dir.is_dir() or model_dir.stat().st_uid != 0:
        return False
    if model_dir.stat().st_gid != llamacpp_group_id(pins) or mode_bits(model_dir) != 0o750:
        return False
    if not link.is_symlink() or pathlib.Path(os.readlink(link)) != weight:
        return False
    manifests = store / "manifests"
    blobs = weight.parent
    if mode_bits(store) != 0o750 or mode_bits(manifests) != 0o750 or mode_bits(blobs) != 0o750:
        return False
    if not default_acl_closed(blobs):
        return False
    for entry in blobs.iterdir():
        if entry.is_file() and not entry.is_symlink() and mode_bits(entry) != 0o640:
            return False
    if not llamacpp_can_read(user, link):
        return False
    if any(llamacpp_can_list(user, path) for path in (store, manifests, blobs)):
        return False
    projector = ollama_blob_path(str(pins["llamacpp_model"]["projector_sha256"]))
    if projector.is_file() and llamacpp_can_read(user, projector):
        return False
    for entry in blobs.iterdir():
        if entry.is_file() and not entry.is_symlink() and entry != weight and llamacpp_can_read(user, entry):
            return False
    return True


def expose_model(pins: dict[str, Any]) -> str:
    verify_model(pins)
    model = pins["llamacpp_model"]
    weight = ollama_blob_path(str(model["weight_sha256"]))
    model_dir = pathlib.Path(str(pins["llamacpp_model_dir"]))
    link = pathlib.Path(str(pins["llamacpp_model_link"]))
    store = pathlib.Path(str(load_ollama_pins()["ollama_models_dir"]))
    model_dir.mkdir(parents=True, exist_ok=True)
    already = exposure_matches(pins, weight, model_dir, link, store)
    os.chown(model_dir, 0, llamacpp_group_id(pins))
    os.chmod(model_dir, 0o750)
    for parent in (
        pathlib.Path("/srv/ai/models"),
        model_dir,
        store,
        weight.parent,
    ):
        require_acl(parent, f"u:{pins['llamacpp_user']}:x")
    require_acl(weight, f"u:{pins['llamacpp_user']}:r")
    restrict_ollama_store(store, weight)
    require_acl(weight, f"u:{pins['llamacpp_user']}:r")
    if not (link.is_symlink() and pathlib.Path(os.readlink(link)) == weight):
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(weight)
    os.lchown(link, 0, 0)
    access = run(["runuser", "-u", str(pins["llamacpp_user"]), "--", "test", "-r", str(link)])
    if access.returncode != 0:
        raise LlamaCppError("llama.cpp service identity cannot read the approved GGUF")
    user = str(pins["llamacpp_user"])
    if any(
        llamacpp_can_list(user, path)
        for path in (store, store / "manifests", weight.parent)
    ):
        raise LlamaCppError("llama.cpp identity has unrestricted access to the Ollama model store")
    projector = ollama_blob_path(str(model["projector_sha256"]))
    if projector.is_file() and llamacpp_can_read(user, projector):
        raise LlamaCppError("llama.cpp identity can read the projector blob")
    for entry in weight.parent.iterdir():
        if entry.is_file() and not entry.is_symlink() and entry != weight and llamacpp_can_read(user, entry):
            raise LlamaCppError("llama.cpp identity can read an unapproved Ollama blob")
    if already:
        return "OK approved GGUF already exposed read-only"
    return "CHANGED approved GGUF exposed read-only"


def require_profile_name(profile: str) -> str:
    if profile not in ALLOWED_PROFILES:
        raise LlamaCppError(f"Unsupported inference profile: {profile}")
    return profile


def read_active_profile(path: pathlib.Path | None = None) -> str:
    profile_path = path or PROFILE_PATH
    if not profile_path.is_file():
        return PROFILE_OLLAMA_ROCM
    value = profile_path.read_text(encoding="utf-8").strip()
    return require_profile_name(value)


def service_active(name: str) -> bool:
    result = run(["systemctl", "is-active", name])
    return result.returncode == 0 and result.stdout.strip() == "active"


def listeners() -> str:
    result = run(["ss", "-ltn"])
    if result.returncode != 0:
        raise LlamaCppError("Unable to inspect listeners")
    return result.stdout


def require_loopback(port: int) -> None:
    text = listeners()
    loopback = f"127.0.0.1:{port}"
    if loopback not in text:
        raise LlamaCppError(f"Service is not listening on {loopback}")
    for forbidden in (f"0.0.0.0:{port}", f"[::]:{port}", f"*:{port}"):
        if forbidden in text:
            raise LlamaCppError("Service has a non-loopback listener")


def concurrent_runtimes() -> bool:
    return service_active("ollama") and service_active("llamacpp")


def ollama_busy() -> bool:
    try:
        request = urllib.request.Request("http://127.0.0.1:11434/api/ps")
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return False
    models = payload.get("models") if isinstance(payload, dict) else None
    return bool(models)


def llamacpp_busy(pins: dict[str, Any]) -> bool:
    try:
        payload = api_json(pins, "/slots")
    except LlamaCppError:
        return False
    if isinstance(payload, list):
        return any(isinstance(slot, dict) and slot.get("is_processing") for slot in payload)
    return False


def api_json(pins: dict[str, Any], path: str, payload: dict[str, Any] | None = None, timeout: int = 30) -> Any:
    url = f"http://{pins['llamacpp_host']}:{pins['llamacpp_port']}{path}"
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="GET" if payload is None else "POST")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            loaded = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise LlamaCppError(f"Local llama.cpp API request failed: {exc}") from exc
    return loaded


def inspect_cli(pins: dict[str, Any], backend: str) -> dict[str, str]:
    binary = find_binary(backend_dir(pins, backend), "llama-server")
    if binary is None:
        raise LlamaCppError("llama-server is not installed")
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = hip_library_path(pins) if backend == "hip" else vulkan_library_path(pins)
    help_text = run([str(binary), "--help"], env=env)
    output = (help_text.stdout or "") + (help_text.stderr or "")
    required = [
        "--list-devices",
        "--device",
        "--n-gpu-layers",
        "--ctx-size",
        "--parallel",
        "--jinja",
        "--host",
        "--port",
        "--metrics",
        "-lv",
    ]
    missing = [flag for flag in required if flag not in output]
    if missing:
        raise LlamaCppError("Pinned llama-server is missing required arguments: " + ", ".join(missing))
    reasoning = "--reasoning" if "--reasoning" in output else ""
    reasoning_effort = "--reasoning-effort" if "--reasoning-effort" in output else ""
    version = run([str(binary), "--version"], env=env)
    version_text = ((version.stdout or "") + (version.stderr or "")).strip()
    devices = run([str(binary), "--list-devices"], env=env)
    device_text = ((devices.stdout or "") + (devices.stderr or "")).strip()
    return {
        "help": output,
        "version": version_text,
        "devices": device_text,
        "reasoning": reasoning,
        "reasoning_effort": reasoning_effort,
    }


def select_device(pins: dict[str, Any], backend: str) -> str:
    inspected = inspect_cli(pins, backend)
    devices = inspected["devices"]
    if backend == "hip":
        if "ROCm" not in devices and "HIP" not in devices:
            raise LlamaCppError("HIP device enumeration did not report a ROCm device")
        if not AMD_DEVICE_RE.search(devices):
            raise LlamaCppError("HIP device enumeration did not report the Radeon 8060S")
        match = re.search(r"(ROCm\d+|HIP\d+)", devices)
        if match is None:
            raise LlamaCppError("HIP device name is unavailable")
        return match.group(1)
    if SOFTWARE_VULKAN_RE.search(devices) and not AMD_DEVICE_RE.search(devices):
        raise LlamaCppError("Vulkan device enumeration found only a software device")
    if not AMD_DEVICE_RE.search(devices):
        raise LlamaCppError("Vulkan device enumeration did not report the physical AMD GPU")
    match = re.search(r"(Vulkan\d+)", devices)
    if match is None:
        raise LlamaCppError("Vulkan device name is unavailable")
    return match.group(1)


def validate_libraries(pins: dict[str, Any], backend: str) -> list[str]:
    messages: list[str] = []
    runtime = backend_dir(pins, backend)
    library = find_backend_library(runtime, backend)
    binary = find_binary(runtime, "llama-server")
    if library is None or binary is None:
        raise LlamaCppError(f"{backend} runtime files are missing")
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = hip_library_path(pins) if backend == "hip" else vulkan_library_path(pins)
    linked = run(["ldd", str(binary)], env=env)
    text = (linked.stdout or "") + (linked.stderr or "")
    missing = unresolved_shared_libraries(text)
    if missing:
        raise LlamaCppError("Runtime has unresolved shared-library dependencies: " + ", ".join(missing))
    if backend == "hip":
        backend_linked = run(["ldd", str(library)], env=env)
        hip_text = (backend_linked.stdout or "") + (backend_linked.stderr or "")
        hip_missing = unresolved_shared_libraries(hip_text)
        if hip_missing:
            raise LlamaCppError(
                "HIP backend has unresolved shared-library dependencies: " + ", ".join(hip_missing)
            )
        if "ollama" in hip_text.lower() and "/srv/ai/runtimes/ollama" in hip_text:
            raise LlamaCppError("HIP runtime resolved Ollama bundled ROCm libraries")
        private = [str(path) for path in rocm_library_dirs(pins)]
        resolved_private = any(path in hip_text for path in private)
        if not resolved_private:
            raise LlamaCppError("HIP runtime libraries did not resolve to the private ROCm paths")
        messages.append("HIP libraries resolved to the private ROCm runtime")
        gfx = False
        for directory in rocm_library_dirs(pins):
            if any(GFX_RE.search(path.name) for path in directory.rglob("*") if path.is_file()):
                gfx = True
                break
        if not gfx:
            site = python_site_packages(rocm_dir(pins))
            gfx = any(site.rglob("*gfx1151*"))
        if not gfx:
            raise LlamaCppError("Private ROCm runtime does not provide gfx1151 support")
        messages.append("Private ROCm runtime includes gfx1151")
    else:
        if "libvulkan.so.1" not in text and "libggml-vulkan" not in library.name:
            pass
        loader = run(["ldconfig", "-p"])
        if "libvulkan.so.1" not in (loader.stdout or ""):
            raise LlamaCppError("Vulkan loader libvulkan.so.1 is unavailable")
        messages.append("Vulkan loader is available")
    messages.append(f"{backend} shared libraries resolved")
    return messages


def validate_install(pins: dict[str, Any], expected: pathlib.Path) -> list[str]:
    require_storage(expected)
    messages: list[str] = []
    if not runtime_complete(pins, "vulkan") or not runtime_complete(pins, "hip"):
        raise LlamaCppError("Pinned llama.cpp backends are not installed")
    if not rocm_complete(pins):
        raise LlamaCppError("Private ROCm runtime is not installed")
    messages.append(f"Runtime version: {pins['llamacpp_version']}")
    messages.extend(validate_libraries(pins, "vulkan"))
    messages.extend(validate_libraries(pins, "hip"))
    model = verify_model(pins)
    messages.append(f"GGUF architecture: {model['architecture']}")
    messages.append("Chat template present")
    if concurrent_runtimes():
        raise LlamaCppError("Ollama and llama.cpp inference services are both active")
    profile = read_active_profile()
    if profile in STANDALONE_PROFILES:
        require_loopback(int(pins["llamacpp_port"]))
        messages.append("Standalone listener bound to 127.0.0.1:11435")
    else:
        if service_active("llamacpp"):
            raise LlamaCppError("Ordinary deployment requires the standalone runtime to be stopped")
        messages.append("Standalone runtime is installed and inactive")
    return messages


def service_journal(unit: str) -> str:
    result = run(["journalctl", "-u", unit, "-b", "--no-pager", "--output=cat"])
    if result.returncode != 0:
        raise LlamaCppError(result.stderr.strip() or f"Unable to read the {unit} journal")
    return result.stdout


def runner_maps(unit: str) -> str:
    result = run(["systemctl", "show", "-p", "MainPID", "--value", unit])
    pid = (result.stdout or "").strip()
    if result.returncode != 0 or not pid or pid == "0":
        raise LlamaCppError(f"{unit} service PID is unavailable")
    maps = pathlib.Path(f"/proc/{pid}/maps")
    return maps.read_text(encoding="utf-8", errors="replace") if maps.is_file() else ""


def classify_backend_maps(maps: str, profile: str) -> str:
    has_vulkan = "libggml-vulkan.so" in maps or "libvulkan.so" in maps
    has_hip = "libggml-hip.so" in maps or "libamdhip" in maps
    if profile == PROFILE_VULKAN:
        if has_hip:
            return "hip-fallback"
        if has_vulkan:
            return "vulkan"
        return "cpu"
    if profile == PROFILE_HIP:
        if has_vulkan and not has_hip:
            return "vulkan-fallback"
        if has_hip:
            return "hip"
        return "cpu"
    return "unknown"


def sample_telemetry() -> dict[str, int | None]:
    from platform_ollama import sample_telemetry as ollama_sample

    return ollama_sample()


class TelemetrySampler:
    def __init__(self) -> None:
        from platform_ollama import TelemetrySampler as Sampler

        self._sampler = Sampler()

    def start(self) -> None:
        self._sampler.start()

    def stop(self) -> dict[str, int | None]:
        return self._sampler.stop()


def visible_answer(payload: dict[str, Any]) -> str:
    choices = payload.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return ""
    message = choices[0].get("message") or {}
    return str(message.get("content") or "").strip()


def reasoning_length(payload: dict[str, Any]) -> int:
    choices = payload.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return 0
    message = choices[0].get("message") or {}
    return len(str(message.get("reasoning_content") or message.get("reasoning") or ""))


def finish_reason(payload: dict[str, Any]) -> str:
    choices = payload.get("choices") or []
    if choices and isinstance(choices[0], dict):
        return str(choices[0].get("finish_reason") or "")
    return str(payload.get("finish_reason") or "")


def classify_completion(payload: dict[str, Any], max_tokens: int) -> dict[str, Any]:
    visible = visible_answer(payload)
    reason = finish_reason(payload)
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    generated = int(usage.get("completion_tokens") or 0)
    truncated = reason == "length" or (max_tokens > 0 and generated >= max_tokens)
    thinking_only = not visible and reasoning_length(payload) > 0
    return {
        "visible_chars": len(visible),
        "reasoning_chars": reasoning_length(payload),
        "finish_reason": reason,
        "truncated": truncated,
        "thinking_only": thinking_only,
        "usable_final_answer": bool(visible) and not truncated and not thinking_only,
        "generated_tokens": generated,
        "prompt_tokens": int(usage.get("prompt_tokens") or 0),
    }


def meaningful_cpp_output(visible: str) -> bool:
    lowered = visible.lower()
    has_cpp = any(
        marker in visible
        for marker in ("#include", "UCLASS", "UFUNCTION", "GENERATED_BODY", "int32", "::")
    ) or ("{" in visible and "}" in visible and ("class " in lowered or "struct " in lowered))
    has_topic = any(token in lowered for token in ("inventory", "resource", "transfer", "capacity"))
    return bool(visible.strip()) and has_cpp and has_topic


def chat_payload(prompt: str, max_tokens: int, temperature: float, reasoning: str | None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": "qwen4",
        "messages": [{"role": "user", "content": prompt}],
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    if reasoning is not None:
        payload["reasoning_effort"] = reasoning
    return payload


def qualify_runtime(pins: dict[str, Any], expected: pathlib.Path, profile: str) -> list[str]:
    require_storage(expected)
    selected = require_profile_name(profile)
    if selected not in STANDALONE_PROFILES:
        raise LlamaCppError("Standalone qualification requires a llama.cpp profile")
    if read_active_profile() != selected:
        raise LlamaCppError("Active inference profile does not match the requested qualification profile")
    if concurrent_runtimes():
        raise LlamaCppError("Ollama and llama.cpp inference services are both active")
    backend = "hip" if selected == PROFILE_HIP else "vulkan"
    messages = validate_install(pins, expected)
    require_loopback(int(pins["llamacpp_port"]))
    health = api_json(pins, "/health")
    if not isinstance(health, dict) or str(health.get("status") or "ok") not in {"ok", "healthy"}:
        if health != {"status": "ok"} and "ok" not in json.dumps(health):
            raise LlamaCppError("llama.cpp health check failed")
    messages.append("Runtime health check passed")
    inspected = inspect_cli(pins, backend)
    messages.append(f"Binary version: {inspected['version'].splitlines()[0] if inspected['version'] else 'unknown'}")
    device = select_device(pins, backend)
    messages.append(f"Selected device: {device}")
    journal = service_journal("llamacpp")
    maps = runner_maps("llamacpp")
    loaded = classify_backend_maps(maps, selected)
    if selected == PROFILE_HIP:
        if loaded != "hip":
            raise LlamaCppError("HIP qualification did not load the HIP backend")
        if "gfx1151" not in journal and "8060S" not in journal and "ROCm" not in journal:
            raise LlamaCppError("HIP qualification did not report physical GPU discovery")
        if "Vulkan0" in journal and "ROCm" not in journal:
            raise LlamaCppError("HIP qualification fell back to Vulkan")
    else:
        if loaded == "hip-fallback":
            raise LlamaCppError("Vulkan qualification executed on HIP")
        if loaded != "vulkan":
            raise LlamaCppError("Vulkan qualification did not load the Vulkan backend")
        if SOFTWARE_VULKAN_RE.search(journal):
            raise LlamaCppError("Vulkan qualification selected a software renderer")
        if not AMD_DEVICE_RE.search(journal):
            raise LlamaCppError("Vulkan qualification did not report the physical AMD GPU")
    layers = OFFLOAD_RE.search(journal)
    if layers is None:
        raise LlamaCppError("Runtime did not report GPU layer offload")
    offloaded, total = int(layers.group(1)), int(layers.group(2))
    if offloaded <= 0:
        raise LlamaCppError("Runtime fell back to CPU-only execution")
    messages.append(f"Offloaded layers: {offloaded}/{total}")
    sampler = TelemetrySampler()
    sampler.start()
    generated = api_json(
        pins,
        "/v1/chat/completions",
        chat_payload(TEST_A_PROMPT, 256, 0, None),
        timeout=300,
    )
    telemetry = sampler.stop()
    if not isinstance(generated, dict):
        raise LlamaCppError("Basic inference returned a malformed response")
    classification = classify_completion(generated, 256)
    answer = visible_answer(generated)
    if classification["thinking_only"]:
        raise LlamaCppError("Basic inference produced thinking-only output")
    if answer != "4":
        raise LlamaCppError("Basic inference did not return the expected final answer")
    busy = telemetry.get("peak_gpu_busy_percent") or 0
    if busy <= 0 and (telemetry.get("peak_vram_used_bytes") or 0) <= 0:
        raise LlamaCppError("GPU telemetry did not corroborate physical execution")
    messages.append("GPU inference succeeded")
    messages.append(f"Placement: full-{backend}-gpu-offload")
    if telemetry.get("peak_gpu_busy_percent") is not None:
        messages.append(f"Peak GPU busy percent: {telemetry['peak_gpu_busy_percent']}")
    messages.append(json.dumps({"basic_inference": classification, "telemetry": telemetry}, indent=2))
    return messages


def api_stream(pins: dict[str, Any], payload: dict[str, Any], timeout: int) -> Any:
    url = f"http://{pins['llamacpp_host']}:{pins['llamacpp_port']}/v1/chat/completions"
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST")
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            for raw in response:
                line = raw.decode("utf-8").strip()
                if not line or line == "data: [DONE]":
                    continue
                if line.startswith("data: "):
                    line = line[6:]
                loaded = json.loads(line)
                if isinstance(loaded, dict):
                    yield loaded
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise LlamaCppError(f"Local llama.cpp streaming request failed: {exc}") from exc


def observe_request(pins: dict[str, Any], reasoning: str | None) -> dict[str, Any]:
    started = time.monotonic()
    first_token = None
    first_visible = None
    visible: list[str] = []
    reasoning_chars = 0
    final: dict[str, Any] = {}
    sampler = TelemetrySampler()
    sampler.start()
    payload = chat_payload(TEST_B_PROMPT, int(pins["llamacpp_n_predict"]), 0, reasoning)
    payload["stream"] = True
    for chunk in api_stream(pins, payload, timeout=7200):
        now = time.monotonic()
        choices = chunk.get("choices") or []
        delta = {}
        if choices and isinstance(choices[0], dict):
            delta = choices[0].get("delta") or choices[0].get("message") or {}
        content = str(delta.get("content") or "")
        thought = str(delta.get("reasoning_content") or delta.get("reasoning") or "")
        if first_token is None and (content or thought):
            first_token = now
        if thought:
            reasoning_chars += len(thought)
        if content:
            if first_visible is None:
                first_visible = now
            visible.append(content)
        if chunk.get("usage") or (choices and choices[0].get("finish_reason")):
            final = chunk
    telemetry = sampler.stop()
    elapsed = time.monotonic() - started
    response = "".join(visible)
    usage = final.get("usage") if isinstance(final.get("usage"), dict) else {}
    timings = final.get("timings") if isinstance(final.get("timings"), dict) else {}
    generated = int(usage.get("completion_tokens") or timings.get("predicted_n") or 0)
    prompt_tokens = int(usage.get("prompt_tokens") or timings.get("prompt_n") or 0)
    reason = ""
    choices = final.get("choices") or []
    if choices and isinstance(choices[0], dict):
        reason = str(choices[0].get("finish_reason") or "")
    truncated = reason == "length" or generated >= int(pins["llamacpp_n_predict"])
    thinking_only = not response.strip() and reasoning_chars > 0
    prompt_tps = timings.get("prompt_per_second")
    gen_tps = timings.get("predicted_per_second")
    return {
        "ttft_s": None if first_token is None else round(first_token - started, 3),
        "first_visible_s": None if first_visible is None else round(first_visible - started, 3),
        "prompt_tokens": prompt_tokens,
        "prompt_tokens_per_s": None if prompt_tps is None else round(float(prompt_tps), 3),
        "generated_tokens": generated,
        "generation_tokens_per_s": None if gen_tps is None else round(float(gen_tps), 3),
        "elapsed_s": round(elapsed, 3),
        "finish_reason": reason,
        "visible_chars": len(response),
        "reasoning_chars": reasoning_chars,
        "usable_final_answer": bool(response.strip()) and not truncated and not thinking_only,
        "meaningful_cpp": meaningful_cpp_output(response) and not truncated,
        "thinking_only": thinking_only,
        "truncated": truncated,
        "cache_n": timings.get("cache_n"),
        "telemetry": telemetry,
    }


def median_or_none(values: list[float | None]) -> float | None:
    present = [value for value in values if value is not None]
    if not present:
        return None
    present.sort()
    mid = len(present) // 2
    if len(present) % 2:
        return float(present[mid])
    return float((present[mid - 1] + present[mid]) / 2)


def observe_backend(pins: dict[str, Any], expected: pathlib.Path, profile: str) -> list[str]:
    require_storage(expected)
    selected = require_profile_name(profile)
    messages = qualify_runtime(pins, expected, selected)
    backend = "hip" if selected == PROFILE_HIP else "vulkan"
    inspected = inspect_cli(pins, backend)
    reasoning = "high" if inspected.get("reasoning_effort") else None
    unmatched = []
    if reasoning is None:
        unmatched.append("Ollama think=high has no matching llama.cpp reasoning-effort flag")
    observations = []
    for label in ("cold", "warm-1", "warm-2"):
        result = observe_request(pins, reasoning)
        result["label"] = label
        observations.append(result)
    warm = [item for item in observations if str(item["label"]).startswith("warm")]
    completed = [item for item in observations if not item["truncated"]]
    summary = {
        "profile": selected,
        "model": pins["llamacpp_model"]["tag"],
        "reasoning_setting": reasoning or "template-default",
        "unmatched_generation_settings": unmatched,
        "observations": observations,
        "warm_median_generation_tokens_per_s": median_or_none(
            [item.get("generation_tokens_per_s") for item in warm if not item.get("truncated")]
        ),
        "warm_median_elapsed_s": median_or_none([item.get("elapsed_s") for item in warm if not item.get("truncated")]),
        "completed_requests": len(completed),
        "truncated_requests": sum(1 for item in observations if item["truncated"]),
        "prompt_cache_effect": any((item.get("cache_n") or 0) > 0 for item in warm),
    }
    messages.append(json.dumps(summary, indent=2))
    if any(item["truncated"] for item in observations) and inspected.get("reasoning"):
        diagnostic = observe_request(pins, "none" if "none" in inspected.get("help", "") else None)
        diagnostic["label"] = "reasoning-reduced-diagnostic"
        messages.append(json.dumps({"diagnostic": diagnostic}, indent=2))
    return messages


def validate_profile_switch(target: str) -> list[str]:
    require_profile_name(target)
    messages = [f"Requested profile: {target}"]
    if concurrent_runtimes():
        raise LlamaCppError("Refusing to switch while both inference services are active")
    if ollama_busy():
        raise LlamaCppError("Refusing to interrupt an active Ollama inference request")
    messages.append("No active Ollama request is blocking the switch")
    return messages


def disk_usage(pins: dict[str, Any]) -> dict[str, int]:
    def size(path: pathlib.Path) -> int:
        if not path.exists():
            return 0
        total = 0
        for current, _, filenames in os.walk(path):
            for name in filenames:
                file_path = pathlib.Path(current) / name
                try:
                    total += file_path.stat().st_size
                except OSError:
                    continue
        return total

    return {
        "runtime_bytes": size(runtime_root(pins)),
        "cache_bytes": size(pathlib.Path(str(pins["llamacpp_cache_dir"]))),
        "model_exposure_bytes": size(pathlib.Path(str(pins["llamacpp_model_dir"]))),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pinned standalone llama.cpp runtime operations")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("pins")
    install = sub.add_parser("install")
    install.add_argument("--expected", required=True)
    install.add_argument("--check", action="store_true")
    rollback = sub.add_parser("rollback")
    rollback.add_argument("--expected", required=True)
    expose = sub.add_parser("expose-model")
    expose.add_argument("--expected", required=True)
    validate = sub.add_parser("validate-runtime")
    validate.add_argument("--expected", required=True)
    qualify = sub.add_parser("qualify-runtime")
    qualify.add_argument("--expected", required=True)
    qualify.add_argument("--profile", required=True, choices=STANDALONE_PROFILES)
    observe = sub.add_parser("observe-backend")
    observe.add_argument("--expected", required=True)
    observe.add_argument("--profile", required=True, choices=STANDALONE_PROFILES)
    switch = sub.add_parser("validate-switch")
    switch.add_argument("--profile", required=True, choices=ALLOWED_PROFILES)
    inspect = sub.add_parser("inspect-cli")
    inspect.add_argument("--backend", required=True, choices=("hip", "vulkan"))
    select = sub.add_parser("select-device")
    select.add_argument("--backend", required=True, choices=("hip", "vulkan"))
    sub.add_parser("active-profile")
    sub.add_parser("verify-model")
    sub.add_parser("disk-usage")
    args = parser.parse_args(argv)
    try:
        reject_test_overrides()
        pins = load_pins()
        if args.command == "pins":
            json.dump(
                {
                    "version": pins["llamacpp_version"],
                    "artifacts": pins["llamacpp_artifacts"],
                    "rocm": pins["llamacpp_rocm"]["version"],
                    "default_profile": pins["llamacpp_default_profile"],
                },
                sys.stdout,
                indent=2,
            )
            sys.stdout.write("\n")
            return 0
        if args.command == "install":
            print(install_runtime(pins, pathlib.Path(args.expected), args.check))
            return 0
        if args.command == "rollback":
            print(rollback_runtime(pins, pathlib.Path(args.expected)))
            return 0
        if args.command == "expose-model":
            require_storage(pathlib.Path(args.expected))
            print(expose_model(pins))
            return 0
        if args.command == "validate-runtime":
            for message in validate_install(pins, pathlib.Path(args.expected)):
                print(message)
            print("llama.cpp runtime validation passed")
            return 0
        if args.command == "qualify-runtime":
            for message in qualify_runtime(pins, pathlib.Path(args.expected), args.profile):
                print(message)
            print(f"llama.cpp {args.profile} runtime qualification passed")
            return 0
        if args.command == "observe-backend":
            for message in observe_backend(pins, pathlib.Path(args.expected), args.profile):
                print(message)
            print(f"llama.cpp {args.profile} observation completed")
            return 0
        if args.command == "validate-switch":
            for message in validate_profile_switch(args.profile):
                print(message)
            return 0
        if args.command == "inspect-cli":
            json.dump(inspect_cli(pins, args.backend), sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        if args.command == "select-device":
            print(select_device(pins, args.backend))
            return 0
        if args.command == "active-profile":
            print(read_active_profile())
            return 0
        if args.command == "disk-usage":
            json.dump(disk_usage(pins), sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        json.dump(verify_model(pins), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    except (LlamaCppError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
