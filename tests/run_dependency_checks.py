#!/usr/bin/env python3
"""Bounded checks that approved controller pins exist and resolve together."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import ci_support

PYPI_INDEX = "https://pypi.org/pypi"
RETRY_COUNT = 2


class DependencyCheckError(Exception):
    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.message = message


def classify_exception(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError) or isinstance(exc, socket.timeout):
        return "timeout"
    if isinstance(exc, ssl.SSLError):
        return "tls_or_certificate_failure"
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 404:
            return "missing_dependency_version"
        if exc.code >= 500:
            return "remote_service_failure"
        return "unknown_failure"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, socket.timeout) or isinstance(reason, TimeoutError):
            return "timeout"
        if isinstance(reason, ssl.SSLError):
            return "tls_or_certificate_failure"
        return "dns_or_connection_failure"
    if isinstance(exc, (socket.gaierror, ConnectionError, OSError)):
        return "dns_or_connection_failure"
    return "unknown_failure"


HASH_RE_PREFIX = "--hash=sha256:"


def parse_requirements(path: pathlib.Path) -> tuple[list[tuple[str, str]], dict[str, set[str]]]:
    pins: list[tuple[str, str]] = []
    hashes: dict[str, set[str]] = {}
    current: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            line = line[:-1].strip()
        if line.startswith("--hash="):
            if current is None:
                raise DependencyCheckError("invalid_dependency_specification", f"Hash without pin: {line}")
            if not line.startswith(HASH_RE_PREFIX):
                raise DependencyCheckError("invalid_dependency_specification", f"Unsupported hash: {line}")
            digest = line[len(HASH_RE_PREFIX) :]
            if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                raise DependencyCheckError("invalid_dependency_specification", f"Invalid sha256 hash for {current}")
            hashes[current].add(digest)
            continue
        if "==" not in line or line.count("==") != 1:
            raise DependencyCheckError("invalid_dependency_specification", f"Invalid pin: {line}")
        name, version = (part.strip() for part in line.split("=="))
        if not name or not version or any(char in version for char in " <>!~"):
            raise DependencyCheckError("invalid_dependency_specification", f"Invalid pin: {line}")
        pins.append((name, version))
        hashes[name] = set()
        current = name
    if len(pins) < 8:
        raise DependencyCheckError("invalid_dependency_specification", "Expected at least eight pinned dependencies")
    for name, _version in pins:
        if not hashes.get(name):
            raise DependencyCheckError("invalid_dependency_specification", f"Missing artifact hashes for {name}")
    return pins, hashes


def parse_offline_requirements(path: pathlib.Path) -> tuple[list[tuple[str, str]], dict[str, set[str]]]:
    pins: list[tuple[str, str]] = []
    hashes: dict[str, set[str]] = {}
    current: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            line = line[:-1].strip()
        if line.startswith("--hash="):
            if current is None:
                raise DependencyCheckError("invalid_dependency_specification", f"Hash without pin: {line}")
            if not line.startswith(HASH_RE_PREFIX):
                raise DependencyCheckError("invalid_dependency_specification", f"Unsupported hash: {line}")
            digest = line[len(HASH_RE_PREFIX) :]
            if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                raise DependencyCheckError("invalid_dependency_specification", f"Invalid sha256 hash for {current}")
            hashes[current].add(digest)
            continue
        if "==" not in line or line.count("==") != 1:
            raise DependencyCheckError("invalid_dependency_specification", f"Invalid pin: {line}")
        name, version = (part.strip() for part in line.split("=="))
        if not name or not version or any(char in version for char in " <>!~"):
            raise DependencyCheckError("invalid_dependency_specification", f"Invalid pin: {line}")
        pins.append((name, version))
        hashes[name] = set()
        current = name
    if pins != [("PyYAML", "6.0.5")] or not hashes.get("PyYAML"):
        raise DependencyCheckError("invalid_dependency_specification", "Offline requirements must pin hashed PyYAML==6.0.5")
    return pins, hashes


def fetch_pypi(name: str, version: str, timeout_s: float) -> dict:
    url = f"{PYPI_INDEX}/{name}/{version}/json"
    last_error: DependencyCheckError | None = None
    for attempt in range(RETRY_COUNT + 1):
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=timeout_s) as response:
                payload = json.loads(response.read().decode("utf-8"))
            if not isinstance(payload, dict) or "info" not in payload:
                raise DependencyCheckError("unknown_failure", f"Malformed PyPI payload for {name}=={version}")
            return payload
        except DependencyCheckError:
            raise
        except Exception as exc:  # noqa: BLE001 - classified into documented categories
            category = classify_exception(exc)
            last_error = DependencyCheckError(category, f"{name}=={version}: {category}")
            if category == "missing_dependency_version" or attempt >= RETRY_COUNT:
                raise last_error from exc
            time.sleep(1)
    raise last_error or DependencyCheckError("unknown_failure", f"{name}=={version}: unknown failure")


def published_sha256s(payload: dict) -> set[str]:
    digests: set[str] = set()
    for item in payload.get("urls") or []:
        if item.get("yanked"):
            continue
        digest = str(((item.get("digests") or {}).get("sha256")) or "")
        if digest:
            digests.add(digest)
    return digests


def check_pins(pins: list[tuple[str, str]], hashes: dict[str, set[str]], started: float) -> None:
    for name, version in pins:
        ci_support.remaining_deadline(started, ci_support.DEPENDENCY_JOB_DEADLINE_S)
        payload = fetch_pypi(name, version, ci_support.PYPI_TIMEOUT_S)
        info = payload.get("info") or {}
        reported = str(info.get("version") or "")
        if reported != version:
            raise DependencyCheckError(
                "missing_dependency_version",
                f"{name} reported version {reported or 'missing'}, expected {version}",
            )
        requires_python = str(info.get("requires_python") or "")
        if requires_python and ">=3.13" in requires_python.replace(" ", ""):
            raise DependencyCheckError(
                "unsupported_platform_or_python",
                f"{name}=={version} requires {requires_python}, which excludes platform Python 3.12",
            )
        published = published_sha256s(payload)
        recorded = hashes.get(name) or set()
        if not published:
            raise DependencyCheckError("unknown_failure", f"{name}=={version} published no artifact hashes")
        if recorded != published:
            raise DependencyCheckError(
                "invalid_dependency_specification",
                f"{name}=={version} artifact hashes do not match the published PyPI files",
            )
        print(f"OK pin {name}=={version}")


def classify_pip_output(output: str) -> str:
    lowered = output.lower()
    if "no matching distribution" in lowered or "could not find a version" in lowered:
        return "missing_dependency_version"
    if "conflict" in lowered or "resolutionimpossible" in lowered:
        return "dependency_resolution_conflict"
    if "timed out" in lowered or "timeout" in lowered:
        return "timeout"
    if "ssl" in lowered or "certificate" in lowered:
        return "tls_or_certificate_failure"
    if "connection" in lowered or "name or service not known" in lowered:
        return "dns_or_connection_failure"
    return "unknown_failure"


def resolve_pins(requirements: pathlib.Path, started: float) -> None:
    with tempfile.TemporaryDirectory(prefix="platform-depcheck-") as temp:
        venv_dir = pathlib.Path(temp) / "venv"
        venv_timeout = min(60.0, ci_support.remaining_deadline(started, ci_support.DEPENDENCY_JOB_DEADLINE_S))
        try:
            created = ci_support.run_bounded(
                [sys.executable, "-m", "venv", str(venv_dir)],
                timeout_s=venv_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise DependencyCheckError("timeout", "Isolated virtual environment creation exceeded its deadline") from exc
        if created.returncode != 0:
            raise DependencyCheckError("unknown_failure", "Unable to create the isolated dependency-check environment")
        timeout_s = min(
            ci_support.PIP_TIMEOUT_S,
            ci_support.remaining_deadline(started, ci_support.DEPENDENCY_JOB_DEADLINE_S),
        )
        python = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        env = os.environ.copy()
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        env["PIP_NO_INPUT"] = "1"
        env.pop("PIP_INDEX_URL", None)
        env.pop("PIP_EXTRA_INDEX_URL", None)
        argv = [
            str(python),
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--disable-pip-version-check",
            "--no-input",
            "--timeout",
            str(ci_support.PYPI_TIMEOUT_S),
            "--retries",
            str(RETRY_COUNT),
            "--index-url",
            "https://pypi.org/simple",
            "--require-hashes",
            "--requirement",
            str(requirements),
        ]
        try:
            result = ci_support.run_bounded(argv, timeout_s=timeout_s, env=env)
        except subprocess.TimeoutExpired as exc:
            raise DependencyCheckError("timeout", "pip resolution exceeded its deadline") from exc
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            raise DependencyCheckError(classify_pip_output(output), "Pinned dependencies did not resolve together")
        print("OK pinned dependencies resolve together")


def main() -> int:
    started = time.monotonic()
    requirements = ROOT / "ansible" / "requirements.txt"
    try:
        pins, hashes = parse_requirements(requirements)
        offline_pins, offline_hashes = parse_offline_requirements(ROOT / "ansible" / "requirements-offline.txt")
        if offline_pins != [("PyYAML", "6.0.5")] or offline_hashes.get("PyYAML") != hashes.get("PyYAML"):
            raise DependencyCheckError(
                "invalid_dependency_specification",
                "Offline PyYAML hashes must match the pinned controller requirements",
            )
        check_pins(pins, hashes, started)
        resolve_pins(requirements, started)
    except TimeoutError as exc:
        print(f"DEPENDENCY_CHECK timeout: {exc}", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"DEPENDENCY_CHECK timeout: {exc}", file=sys.stderr)
        return 1
    except DependencyCheckError as exc:
        print(f"DEPENDENCY_CHECK {exc.category}: {exc.message}", file=sys.stderr)
        return 1
    elapsed = time.monotonic() - started
    print(f"Dependency checks passed in {elapsed:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
