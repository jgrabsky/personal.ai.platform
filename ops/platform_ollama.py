#!/usr/bin/env python3
"""Pinned Ollama ROCm runtime and model acquisition helpers.

Production commands inspect live storage and refuse test path overrides.
Model acquisition is a separate command from ordinary runtime installation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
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
    if not str(models).startswith("/srv/ai/"):
        raise OllamaError("Model store is outside /srv/ai")
    if installed_model_matches(pins):
        return "OK approved model already present"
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
    listeners = run(["ss", "-ltn"])
    if listeners.returncode != 0:
        raise OllamaError("Unable to inspect listeners")
    loopback = f"127.0.0.1:11434"
    if loopback not in listeners.stdout:
        raise OllamaError("Ollama is not listening on the loopback address")
    for forbidden in ("0.0.0.0:11434", "[::]:11434", "*:11434"):
        if forbidden in listeners.stdout:
            raise OllamaError("Ollama has a non-loopback listener")
    messages.append("Listener bound to 127.0.0.1:11434")
    return messages


ROCM_DISCOVERY_RE = re.compile(r"library=ROCm\b")
CPU_COMPUTE_RE = re.compile(r"library=cpu\b")
FORCED_LLM_LIBRARY_RE = re.compile(r"OLLAMA_LLM_LIBRARY:([^\s\]]*)")


def classify_discovery(journal: str) -> str:
    if ROCM_DISCOVERY_RE.search(journal):
        return "rocm"
    if CPU_COMPUTE_RE.search(journal):
        return "cpu"
    return "unknown"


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


def service_main_pid() -> str:
    result = run(["systemctl", "show", "-p", "MainPID", "--value", "ollama"])
    pid = (result.stdout or "").strip()
    if result.returncode != 0 or not pid or pid == "0":
        raise OllamaError("Ollama service PID is unavailable")
    return pid


def service_environment() -> str:
    result = run(["systemctl", "show", "ollama", "--property=Environment", "--value"])
    if result.returncode != 0:
        raise OllamaError("Unable to inspect the Ollama service environment")
    return result.stdout.strip()


def service_journal(pid: str) -> str:
    result = run(["journalctl", "-u", "ollama", f"_PID={pid}", "--no-pager", "--output=cat"])
    if result.returncode != 0:
        raise OllamaError(result.stderr.strip() or "Unable to read the Ollama service journal")
    return result.stdout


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


def validate_discovery(pins: dict[str, Any]) -> list[str]:
    messages = validate_service(pins)
    version = api_json(pins, "/api/version")
    if pins["ollama_version"] not in str(version.get("version") or ""):
        raise OllamaError("Local Ollama API did not report the pinned version")
    messages.append("HTTP service is healthy")
    environment = service_environment()
    if re.search(r"(^|\s)OLLAMA_LLM_LIBRARY=\S+", environment):
        raise OllamaError("Ollama service forces OLLAMA_LLM_LIBRARY and can skip the bundled ROCm libraries")
    messages.append("Service environment does not force OLLAMA_LLM_LIBRARY")
    journal = service_journal(service_main_pid())
    forced = forced_llm_library(journal)
    discovery = classify_discovery(journal)
    if forced:
        raise OllamaError(
            f"Ollama reported OLLAMA_LLM_LIBRARY={forced}; the pinned ROCm profile must leave library selection automatic"
        )
    if discovery == "cpu":
        raise OllamaError("ROCm profile fell back to CPU-only GPU discovery")
    if discovery != "rocm":
        raise OllamaError("Ollama did not report ROCm GPU discovery")
    messages.append("ROCm GPU discovery succeeded")
    return messages


def qualify_runtime(pins: dict[str, Any], expected: pathlib.Path) -> list[str]:
    require_storage(expected)
    messages = validate_discovery(pins)
    fetch_registry_manifest(pins)
    if not installed_model_matches(pins):
        raise OllamaError("Installed model does not match the approved digests")
    tag = str(pins["ollama_model"]["tag"])
    generated = api_json(
        pins,
        "/api/generate",
        {
            "model": tag,
            "prompt": "Reply with the single digit 4.",
            "stream": False,
            "options": {"num_predict": 8},
        },
        timeout=180,
    )
    if not qualification_generated(generated):
        raise OllamaError("Runtime qualification produced an empty response")
    size, size_vram = loaded_model_memory(api_json(pins, "/api/ps"), tag)
    inference = classify_inference(size, size_vram)
    if inference == "cpu":
        raise OllamaError("ROCm profile fell back entirely to CPU execution")
    if inference != "gpu":
        raise OllamaError("Runtime qualification did not keep the approved model resident on the GPU")
    messages.append("GPU inference succeeded")
    messages.append(f"Loaded model VRAM bytes: {size_vram}")
    return messages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pinned Ollama ROCm operations")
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
    validate = sub.add_parser("validate-runtime")
    validate.add_argument("--expected", required=True)
    discovery = sub.add_parser("validate-discovery")
    discovery.add_argument("--expected", required=True)
    qualify = sub.add_parser("qualify-runtime")
    qualify.add_argument("--expected", required=True)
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
        if args.command == "validate-runtime":
            require_storage(pathlib.Path(args.expected))
            for message in validate_service(pins):
                print(message)
            print("Ollama runtime validation passed")
            return 0
        if args.command == "validate-discovery":
            require_storage(pathlib.Path(args.expected))
            for message in validate_discovery(pins):
                print(message)
            print("Ollama ROCm discovery validation passed")
            return 0
        if args.command == "qualify-runtime":
            for message in qualify_runtime(pins, pathlib.Path(args.expected)):
                print(message)
            print("Ollama ROCm runtime qualification passed")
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
