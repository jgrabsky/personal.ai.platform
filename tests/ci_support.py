"""Shared helpers for offline CI, hygiene boundaries and bounded subprocesses."""

from __future__ import annotations

import os
import pathlib
import shutil
import signal
import socket
import subprocess
import time
import urllib.request
from typing import Iterable


ROOT = pathlib.Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {
    ".md",
    ".yml",
    ".yaml",
    ".json",
    ".txt",
    ".cfg",
    ".sh",
    ".py",
    ".ps1",
    ".j2",
    ".service",
}
SKIP_DIR_NAMES = {".git", ".venv", "__pycache__"}
REQUIRED_POSIX_TESTS = (
    "test_ollama.RecoveryTest.test_initial_rollback_preserves_models",
    "test_ollama.RecoveryTest.test_previous_runtime_can_be_restored",
    "test_platform.DeployAndBootstrapTest.test_failed_activation_restores_previous_selection",
    "test_llamacpp_lifecycle.ModelLifecycleTest.test_disappeared_model_reports_regression",
    "test_llamacpp_lifecycle.ProfileMarkerIdempotenceTest.test_wrong_mode_is_corrected_on_posix",
    "test_hygiene_boundary.HygieneBoundaryTest.test_symlink_outside_repository_is_rejected",
    "test_verification_infra.SystemdAndIacStaticTest.test_readiness_accepts_installed_current_symlink",
    "test_verification_infra.SystemdAndIacStaticTest.test_install_reuses_valid_revision_and_rejects_mismatch",
    "test_signer_policy.SignerPolicySemanticsTest.test_symlink_policy_is_rejected_on_posix",
    "test_signer_policy.SignerPolicySemanticsTest.test_fixture_policy_fails_closed_without_root_control_on_posix",
    "test_provenance.TrustRootCacheTest.test_interrupted_replacement_preserves_previous_generation",
    "test_provenance.TrustRootCacheTest.test_independent_acquisition_does_not_require_replay_or_signer_policy",
    "test_replay_state.ReplayStateProtectionTest.test_symlink_and_missing_state_fail_closed",
    "test_replay_state.ReplayStateProtectionTest.test_fixture_state_fails_closed_without_root_control_on_posix",
)
OFFLINE_SUITE_DEADLINE_S = 480
DEPENDENCY_JOB_DEADLINE_S = 300
PYPI_TIMEOUT_S = 15
PIP_TIMEOUT_S = 120
SUBPROCESS_TIMEOUT_S = 30


class OfflineNetworkError(RuntimeError):
    """Raised when the offline suite attempts a network operation."""


def find_bash() -> str | None:
    candidates = [pathlib.Path("/usr/bin/bash"), pathlib.Path("/bin/bash")]
    git_exe = shutil.which("git")
    if git_exe:
        git_root = pathlib.Path(git_exe).resolve().parent.parent
        candidates.extend(
            [
                git_root / "bin" / "bash.exe",
                git_root / "usr" / "bin" / "bash.exe",
                git_root / "bin" / "bash",
            ]
        )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("bash")
    if found and "system32" not in found.lower() and "windowsapps" not in found.lower():
        return found
    return None


def git(repo: pathlib.Path, *args: str, timeout_s: float = SUBPROCESS_TIMEOUT_S) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )


def _split_nul(payload: str) -> list[str]:
    return [item for item in payload.split("\0") if item]


def git_listed_files(repo: pathlib.Path) -> list[pathlib.Path]:
    tracked = git(repo, "ls-files", "-z")
    if tracked.returncode != 0:
        raise RuntimeError(tracked.stderr.strip() or "Unable to list tracked files")
    untracked = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    if untracked.returncode != 0:
        raise RuntimeError(untracked.stderr.strip() or "Unable to list untracked source files")
    relative = _split_nul(tracked.stdout) + _split_nul(untracked.stdout)
    files: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()
    repo_root = repo.resolve()
    for item in relative:
        path = repo / item
        if path in seen:
            continue
        try:
            resolved = path.resolve()
            resolved.relative_to(repo_root)
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"Policy path resolves outside the repository: {item}") from exc
        if not path.is_file() and not path.is_symlink():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        seen.add(path)
        files.append(path)
    return files


def is_policy_text_file(path: pathlib.Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES or path.name == ".gitattributes"


def policy_text_files(repo: pathlib.Path) -> list[pathlib.Path]:
    return [path for path in git_listed_files(repo) if is_policy_text_file(path)]


def install_offline_network_guard() -> None:
    def blocked(*_args: object, **_kwargs: object) -> None:
        raise OfflineNetworkError("Offline suite blocked a network operation")

    socket.create_connection = blocked  # type: ignore[assignment]
    socket.socket.connect = blocked  # type: ignore[assignment]
    urllib.request.urlopen = blocked  # type: ignore[assignment]


def kill_process_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def run_bounded(
    argv: list[str],
    *,
    timeout_s: float,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    popen_kwargs: dict[str, object] = {
        "cwd": None if cwd is None else str(cwd),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True
    process = subprocess.Popen(argv, **popen_kwargs)  # type: ignore[arg-type]
    try:
        stdout, stderr = process.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        kill_process_tree(process.pid)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            kill_process_tree(process.pid)
            try:
                process.kill()
            except OSError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("Timed-out process tree did not terminate") from exc
        if process.poll() is None:
            raise RuntimeError("Timed-out process tree did not terminate")
        raise subprocess.TimeoutExpired(argv, timeout_s, output=stdout, stderr=stderr)
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def remaining_deadline(started: float, deadline_s: float) -> float:
    remaining = deadline_s - (time.monotonic() - started)
    if remaining <= 0:
        raise TimeoutError("Overall deadline exceeded")
    return remaining


def python_files(repo: pathlib.Path) -> Iterable[pathlib.Path]:
    for path in git_listed_files(repo):
        if path.suffix.lower() == ".py":
            yield path
