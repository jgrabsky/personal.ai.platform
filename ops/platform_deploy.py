#!/usr/bin/env python3
"""Verify an immutable deployment checkout without discarding local changes."""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys


class DeployError(Exception):
    """Raised when a deployment checkout is not the approved clean revision."""


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
    )


def require_full_sha(revision: str) -> None:
    if len(revision) != 40 or any(char not in "0123456789abcdef" for char in revision):
        raise DeployError("Revision must be an approved full 40-character Git commit SHA")


def verify_checkout(repo: pathlib.Path, revision: str) -> None:
    require_full_sha(revision)
    if not (repo / ".git").exists():
        raise DeployError(f"Deployment checkout is missing: {repo}")
    head = git(repo, "rev-parse", "HEAD")
    if head.returncode != 0:
        raise DeployError(head.stderr.strip() or "Unable to read deployment HEAD")
    actual = head.stdout.strip()
    if actual != revision:
        raise DeployError(f"Checked out {actual}, expected {revision}")
    status = git(repo, "status", "--porcelain=v1", "--untracked-files=all")
    if status.returncode != 0:
        raise DeployError(status.stderr.strip() or "Unable to inspect deployment checkout")
    if status.stdout.strip():
        raise DeployError(
            "Deployment checkout has tracked, staged or untracked modifications. "
            "Refusing to discard operator changes."
        )
    executable_bits = git(repo, "ls-files", "-s")
    if executable_bits.returncode != 0:
        raise DeployError("Unable to inspect tracked file modes")


def fetch_revision(repo: pathlib.Path, revision: str, bundle: str | None, offline: bool) -> None:
    require_full_sha(revision)
    if offline:
        present = git(repo, "cat-file", "-e", f"{revision}^{{commit}}")
        if present.returncode != 0:
            raise DeployError("Offline deployment requires the approved commit to be present locally")
        return
    if bundle:
        fetched = git(repo, "fetch", bundle, revision)
        if fetched.returncode != 0:
            raise DeployError(fetched.stderr.strip() or "Git bundle fetch failed")
        return
    fetched = git(repo, "fetch", "--tags", "origin")
    if fetched.returncode != 0:
        raise DeployError(fetched.stderr.strip() or "Git fetch failed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Immutable deployment checkout checks")
    parser.add_argument("repo")
    parser.add_argument("revision")
    parser.add_argument("--bundle")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args(argv)
    try:
        repo = pathlib.Path(args.repo)
        if args.fetch:
            fetch_revision(repo, args.revision, args.bundle, args.offline)
            print(f"Fetched approved revision {args.revision}")
            return 0
        verify_checkout(repo, args.revision)
        print(f"Clean deployment checkout at {args.revision}")
        return 0
    except DeployError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
