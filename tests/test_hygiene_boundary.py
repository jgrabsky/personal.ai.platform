#!/usr/bin/env python3
"""Regression tests for repository hygiene file boundaries."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import ci_support


def init_repo(directory: pathlib.Path) -> None:
    subprocess.run(["git", "init"], cwd=directory, check=True, capture_output=True, timeout=30)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"],
        cwd=directory,
        check=True,
        capture_output=True,
        timeout=30,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=directory,
        check=True,
        capture_output=True,
        timeout=30,
    )


class HygieneBoundaryTest(unittest.TestCase):
    def test_tracked_lf_file_is_in_policy_set(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp)
            init_repo(repo)
            tracked = repo / "notes.md"
            tracked.write_bytes(b"ok\n")
            subprocess.run(["git", "add", "notes.md"], cwd=repo, check=True, capture_output=True, timeout=30)
            listed = {path.name for path in ci_support.policy_text_files(repo)}
            self.assertIn("notes.md", listed)
            self.assertNotIn(b"\r\n", tracked.read_bytes())

    def test_tracked_crlf_file_is_visible_to_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp)
            init_repo(repo)
            tracked = repo / "notes.md"
            tracked.write_bytes(b"bad\r\n")
            subprocess.run(["git", "add", "notes.md"], cwd=repo, check=True, capture_output=True, timeout=30)
            listed = ci_support.policy_text_files(repo)
            self.assertTrue(any(path.name == "notes.md" and b"\r\n" in path.read_bytes() for path in listed))

    def test_untracked_source_file_is_included(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp)
            init_repo(repo)
            (repo / "README.md").write_bytes(b"tracked\n")
            subprocess.run(["git", "add", "README.md"], cwd=repo, check=True, capture_output=True, timeout=30)
            extra = repo / "draft.md"
            extra.write_bytes(b"untracked\r\n")
            listed = {path.name for path in ci_support.policy_text_files(repo)}
            self.assertIn("draft.md", listed)

    def test_symlink_outside_repository_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            outside = pathlib.Path(temp) / "outside.md"
            repo.mkdir()
            init_repo(repo)
            outside.write_bytes(b"outside\n")
            link = repo / "escape.md"
            try:
                link.symlink_to(outside)
            except OSError:
                self.skipTest("file symlinks are required for escape-path hygiene tests")
            subprocess.run(["git", "add", "escape.md"], cwd=repo, check=True, capture_output=True, timeout=30)
            with self.assertRaises(RuntimeError) as raised:
                ci_support.policy_text_files(repo)
            self.assertIn("outside the repository", str(raised.exception))

    def test_ignored_generated_file_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp)
            init_repo(repo)
            (repo / ".gitignore").write_bytes(b"generated.md\nprivate/\n")
            subprocess.run(["git", "add", ".gitignore"], cwd=repo, check=True, capture_output=True, timeout=30)
            ignored = repo / "generated.md"
            ignored.write_bytes(b"ignored\r\n")
            private = repo / "private"
            private.mkdir()
            (private / "secret.md").write_bytes(b"private\r\n")
            listed = {path.name for path in ci_support.policy_text_files(repo)}
            self.assertNotIn("generated.md", listed)
            self.assertNotIn("secret.md", listed)

    def _commit_policy_files(self, repo: pathlib.Path, attributes: bytes) -> None:
        init_repo(repo)
        (repo / ".gitattributes").write_bytes(attributes)
        (repo / ".gitignore").write_bytes(b"generated.md\n")
        subprocess.run(
            ["git", "add", ".gitattributes", ".gitignore"],
            cwd=repo,
            check=True,
            capture_output=True,
            timeout=30,
        )
        subprocess.run(
            ["git", "commit", "-m", "policy"],
            cwd=repo,
            check=True,
            capture_output=True,
            timeout=30,
        )

    def _clone_with_autocrlf(self, source: pathlib.Path, destination: pathlib.Path) -> None:
        subprocess.run(
            ["git", "clone", str(source), str(destination)],
            check=True,
            capture_output=True,
            timeout=30,
        )
        subprocess.run(
            ["git", "config", "core.autocrlf", "true"],
            cwd=destination,
            check=True,
            capture_output=True,
            timeout=30,
        )
        subprocess.run(
            ["git", "checkout", "-f", "HEAD"],
            cwd=destination,
            check=True,
            capture_output=True,
            timeout=30,
        )

    def test_autocrlf_checkout_keeps_explicit_lf_policy_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = pathlib.Path(temp) / "source"
            clone = pathlib.Path(temp) / "clone"
            source.mkdir()
            self._commit_policy_files(
                source,
                b"* text=auto\n.gitattributes text eol=lf\n.gitignore text eol=lf\n",
            )
            self._clone_with_autocrlf(source, clone)
            self.assertNotIn(b"\r\n", (clone / ".gitattributes").read_bytes())
            self.assertNotIn(b"\r\n", (clone / ".gitignore").read_bytes())

    def test_autocrlf_checkout_without_eol_lf_can_rewrite_policy_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = pathlib.Path(temp) / "source"
            clone = pathlib.Path(temp) / "clone"
            source.mkdir()
            self._commit_policy_files(source, b"* text=auto\n")
            self._clone_with_autocrlf(source, clone)
            attributes = (clone / ".gitattributes").read_bytes()
            if os.name == "nt":
                self.assertIn(b"\r\n", attributes)
            else:
                self.assertTrue(attributes.endswith(b"\n"))


if __name__ == "__main__":
    unittest.main()
