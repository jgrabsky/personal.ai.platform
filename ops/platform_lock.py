#!/usr/bin/env python3
"""Host-local exclusive lock for conflicting platform mutations.

The lock lives on the platform host so concurrent operator workstations
cannot interleave deployment, switching, acquisition or rollback.
Read-only validation does not take this lock.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

DEFAULT_LOCK_DIR = pathlib.Path("/run/personal-ai-platform")
DEFAULT_LOCK_NAME = "mutation.lock"
DEFAULT_TIMEOUT_S = 15


class LockError(Exception):
    """Raised when the mutation lock cannot be acquired or released."""


def lock_paths(lock_dir: pathlib.Path | None = None) -> tuple[pathlib.Path, pathlib.Path]:
    directory = lock_dir or DEFAULT_LOCK_DIR
    return directory, directory / DEFAULT_LOCK_NAME


def windows_pid_alive(pid: int) -> bool:
    """Return whether a Windows PID is running without sending a console event.

    On Windows, signal 0 is CTRL_C_EVENT, so os.kill(pid, 0) is not a liveness
    probe. Query the process handle instead.
    """
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    process_query_limited_information = 0x1000
    still_active = 259
    error_access_denied = 5
    handle = kernel32.OpenProcess(process_query_limited_information, False, int(pid))
    if not handle:
        return ctypes.get_last_error() == error_access_denied
    try:
        exit_code = wintypes.DWORD()
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
            return False
        return int(exit_code.value) == still_active
    finally:
        kernel32.CloseHandle(handle)


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        return windows_pid_alive(pid)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def pid_starttime(pid: int) -> str:
    stat_path = pathlib.Path(f"/proc/{pid}/stat")
    if not stat_path.is_file():
        return ""
    try:
        text = stat_path.read_text(encoding="utf-8")
    except OSError:
        return ""
    close = text.rfind(")")
    if close < 0:
        return ""
    fields = text[close + 2 :].split()
    return fields[19] if len(fields) > 19 else ""


def owner_alive(pid: int, starttime: str) -> bool:
    if not pid_alive(pid):
        return False
    if not starttime:
        return True
    current = pid_starttime(pid)
    return not current or current == starttime


def read_lock(path: pathlib.Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = path.read_text(encoding="utf-8")
        if not raw.strip():
            return {"owner_pid": 0, "holder_pid": 0, "token": "", "incomplete": True}
        loaded = json.loads(raw)
    except OSError:
        return {"owner_pid": 0, "holder_pid": 0, "token": "", "incomplete": True}
    except json.JSONDecodeError:
        return {"owner_pid": 0, "holder_pid": 0, "token": "", "incomplete": True}
    if not isinstance(loaded, dict):
        return {"owner_pid": 0, "holder_pid": 0, "token": "", "incomplete": True}
    return loaded


def ensure_lock_dir(directory: pathlib.Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(directory, 0o700)
        try:
            os.chown(directory, 0, 0)
        except OSError:
            pass


def write_lock(path: pathlib.Path, payload: dict[str, Any]) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(temporary, 0o644)
        try:
            os.chown(temporary, 0, 0)
        except OSError:
            pass
    temporary.replace(path)


def process_command(pid: int) -> str:
    cmdline = pathlib.Path(f"/proc/{pid}/cmdline")
    if not cmdline.is_file():
        return ""
    try:
        return cmdline.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
    except OSError:
        return ""


def parent_pid(pid: int) -> int:
    stat_path = pathlib.Path(f"/proc/{pid}/stat")
    if not stat_path.is_file():
        return 0
    try:
        text = stat_path.read_text(encoding="utf-8")
    except OSError:
        return 0
    close = text.rfind(")")
    if close < 0:
        return 0
    fields = text[close + 2 :].split()
    return int(fields[1]) if len(fields) > 1 else 0


def current_owner_pid() -> int:
    pid = os.getppid() if os.getppid() > 1 else os.getpid()
    seen: set[int] = set()
    found = 0
    while pid > 1 and pid not in seen:
        seen.add(pid)
        command = process_command(pid)
        if "ansible-playbook" in command:
            found = pid
        pid = parent_pid(pid)
    if found:
        return found
    return os.getppid() if os.getppid() > 1 else os.getpid()


@contextmanager
def mutation_guard(directory: pathlib.Path, timeout_s: float) -> Iterator[None]:
    if os.name == "nt":
        yield
        return
    import fcntl

    guard = directory / "mutation.guard"
    fd = os.open(str(guard), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(guard, 0o600)
        os.chown(guard, 0, 0)
    except OSError:
        pass
    deadline = time.monotonic() + max(timeout_s, 0)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise LockError("Platform mutation lock guardian is busy")
                time.sleep(0.05)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def reclaim_stale_lock(path: pathlib.Path, directory: pathlib.Path, expected: dict[str, Any]) -> None:
    stale = directory / f"mutation.stale.{os.getpid()}.{threading.get_ident()}.{time.monotonic_ns()}"
    try:
        path.rename(stale)
    except FileNotFoundError:
        return
    except OSError:
        return
    stolen = read_lock(stale)
    if stolen != expected:
        if not path.exists():
            try:
                stale.rename(path)
            except OSError:
                pass
        return
    try:
        stale.unlink()
    except FileNotFoundError:
        pass


def acquire_lock(
    *,
    token: str,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    lock_dir: pathlib.Path | None = None,
    owner_pid: int | None = None,
) -> dict[str, Any]:
    directory, path = lock_paths(lock_dir)
    ensure_lock_dir(directory)
    owner = owner_pid or current_owner_pid()
    deadline = time.monotonic() + max(timeout_s, 0)
    last_holder = "none"
    while True:
        with mutation_guard(directory, max(0.1, deadline - time.monotonic())):
            existing = read_lock(path)
            if existing:
                if existing.get("incomplete"):
                    age_s = time.time() - path.stat().st_mtime if path.exists() else 0
                    if age_s < 5:
                        last_holder = "incomplete lock publication"
                    else:
                        reclaim_stale_lock(path, directory, existing)
                        continue
                else:
                    holder_pid = int(existing.get("holder_pid") or 0)
                    existing_owner = int(existing.get("owner_pid") or 0)
                    existing_token = str(existing.get("token") or "")
                    alive = owner_alive(existing_owner, str(existing.get("owner_starttime") or ""))
                    if alive and existing_owner == owner:
                        return existing
                    if alive:
                        last_holder = (
                            f"token={existing_token or 'unknown'} "
                            f"owner_pid={existing_owner} holder_pid={holder_pid}"
                        )
                    else:
                        confirmed = read_lock(path)
                        if confirmed == existing:
                            reclaim_stale_lock(path, directory, existing)
                        continue
            else:
                payload = {
                    "token": token,
                    "owner_pid": owner,
                    "owner_starttime": pid_starttime(owner),
                    "holder_pid": os.getpid(),
                    "acquired_monotonic": time.monotonic(),
                }
                temporary = directory / f"mutation.{os.getpid()}.{threading.get_ident()}.{time.monotonic_ns()}.publish"
                temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(temporary, 0o644)
                try:
                    os.link(str(temporary), str(path))
                except FileExistsError:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
                    last_holder = "lock published by another operation"
                except OSError:
                    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
                    try:
                        fd = os.open(str(path), flags, 0o644)
                    except FileExistsError:
                        try:
                            temporary.unlink()
                        except FileNotFoundError:
                            pass
                        last_holder = "lock published by another operation"
                    else:
                        with os.fdopen(fd, "w", encoding="utf-8") as handle:
                            json.dump(payload, handle, indent=2)
                            handle.write("\n")
                        try:
                            temporary.unlink()
                        except FileNotFoundError:
                            pass
                        if os.name != "nt":
                            try:
                                os.chown(path, 0, 0)
                            except OSError:
                                pass
                        return payload
                else:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
                    if os.name != "nt":
                        try:
                            os.chown(path, 0, 0)
                        except OSError:
                            pass
                    return payload
        if time.monotonic() >= deadline:
            raise LockError("Platform mutation lock is held by another operation: " + last_holder)
        time.sleep(0.1)


def release_lock(
    *,
    token: str,
    lock_dir: pathlib.Path | None = None,
    owner_pid: int | None = None,
) -> str:
    directory, path = lock_paths(lock_dir)
    with mutation_guard(directory, DEFAULT_TIMEOUT_S):
        existing = read_lock(path)
        if existing is None:
            return "OK mutation lock already released"
        owner = owner_pid or current_owner_pid()
        existing_token = str(existing.get("token") or "")
        existing_owner = int(existing.get("owner_pid") or 0)
        if existing_owner != owner:
            raise LockError("Refusing to release a mutation lock owned by another operation")
        if existing_token != token:
            return "OK nested mutation lock remains held by the outer operation"
        try:
            path.unlink()
        except FileNotFoundError:
            return "OK mutation lock already released"
        return "CHANGED mutation lock released"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Host-local platform mutation lock")
    sub = parser.add_subparsers(dest="command", required=True)
    acquire = sub.add_parser("acquire")
    acquire.add_argument("--token", required=True)
    acquire.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    acquire.add_argument("--lock-dir")
    acquire.add_argument("--owner-pid", type=int)
    release = sub.add_parser("release")
    release.add_argument("--token", required=True)
    release.add_argument("--lock-dir")
    release.add_argument("--owner-pid", type=int)
    status = sub.add_parser("status")
    status.add_argument("--lock-dir")
    args = parser.parse_args(argv)
    try:
        lock_dir = pathlib.Path(args.lock_dir) if getattr(args, "lock_dir", None) else None
        if args.command == "acquire":
            payload = acquire_lock(
                token=args.token,
                timeout_s=args.timeout,
                lock_dir=lock_dir,
                owner_pid=args.owner_pid,
            )
            print("OK mutation lock acquired")
            print(json.dumps(payload))
            return 0
        if args.command == "release":
            print(release_lock(token=args.token, lock_dir=lock_dir, owner_pid=args.owner_pid))
            return 0
        _, path = lock_paths(lock_dir)
        payload = read_lock(path)
        json.dump(payload or {"held": False}, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    except (LockError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
