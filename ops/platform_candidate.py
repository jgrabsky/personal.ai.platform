#!/usr/bin/env python3
"""Package and validate a self-contained Git release candidate.

A generated candidate is staging evidence only. It does not authorize production
deployment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from typing import Any, Mapping


EXPECTED_REPOSITORY = "jgrabsky/personal.ai.platform"
EXPECTED_REF = "refs/heads/main"
EXPECTED_WORKFLOW_NAME = "ci"
EXPECTED_WORKFLOW_PATH = ".github/workflows/ci.yml"
EXPECTED_WORKFLOW_REF = "jgrabsky/personal.ai.platform/.github/workflows/ci.yml@refs/heads/main"
EXPECTED_SIGNER_WORKFLOW = "jgrabsky/personal.ai.platform/.github/workflows/ci.yml"
EXPECTED_EVENT = "push"
LOCAL_EVENT = "local"
LOCAL_RUN_ID = "local"
BUNDLE_REF = "refs/heads/main"
MANIFEST_SCHEMA_VERSION = 1
ARTIFACT_FORMAT = "git-bundle"
ARTIFACT_FORMAT_VERSION = 1
REQUIRED_PREREQUISITES = (
    "windows-offline",
    "linux-offline",
    "dependency-integration",
)
REQUIRED_BOOTSTRAP_PATHS = (
    "ops/bootstrap-controller.sh",
    "ops/platform_deploy.py",
    "ops/platform_venv.py",
    "ops/check-host.sh",
)
REQUIRED_EXECUTABLES = ("ops/check-host.sh",)
CURRENT_FORBIDDEN_PATHS = (
    "ansible/inventory/localhost.yml",
    "ansible/inventory/hosts",
    "config/expected.yml",
    "config/host.json",
)
HISTORY_FORBIDDEN_PATHS = (
    "ansible/inventory/localhost.yml",
    "ansible/inventory/hosts",
    "config/expected.yml",
)
REVIEWED_HISTORICAL_BLOBS = {
    "config/host.json": "1648677dcc0a7354061be51f53d3b130df75b398",
}
SECRET_NAME_RE = re.compile(
    r"(^|/)(\.env($|\.)|id_rsa$|id_ed25519$|.*\.(pem|key)$)",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
PRIVATE_NET_RE = re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")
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
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*$")
PEM_RE = re.compile(r"BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY")
GIT_TIMEOUT_S = 60
_HOOKS_DIR: pathlib.Path | None = None
NETWORK_TIMEOUT_S = 30
PUBLIC_REMOTE = "https://github.com/jgrabsky/personal.ai.platform.git"


class CandidateError(Exception):
    """Raised when candidate generation or validation fails closed."""


def require_full_sha(value: str, label: str = "revision") -> str:
    if not SHA_RE.fullmatch(value):
        raise CandidateError(f"{label} must be a full 40-character Git commit SHA")
    return value


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _hooks_dir() -> str:
    global _HOOKS_DIR
    if _HOOKS_DIR is None or not _HOOKS_DIR.is_dir():
        _HOOKS_DIR = pathlib.Path(tempfile.mkdtemp(prefix="platform-candidate-hooks-"))
        (_HOOKS_DIR / "empty.gitconfig").write_text("", encoding="utf-8")
    return str(_HOOKS_DIR)


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = str(pathlib.Path(_hooks_dir()) / "empty.gitconfig")
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    return env


def git(
    repo: pathlib.Path | None,
    *args: str,
    timeout_s: float = GIT_TIMEOUT_S,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    argv = [
        "git",
        "-c",
        f"core.hooksPath={_hooks_dir()}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.eol=lf",
        "-c",
        "core.attributesFile=",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.clean=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "diff.external=",
    ]
    if repo is not None:
        argv.extend(["-C", str(repo)])
    argv.extend(args)
    result = subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=_git_env(),
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip() or "git command failed"
        raise CandidateError(detail)
    return result


def bundle_filename(commit: str) -> str:
    return f"personal.ai.platform-{require_full_sha(commit, 'source commit')}.bundle"


def manifest_filename(commit: str) -> str:
    return f"personal.ai.platform-{require_full_sha(commit, 'source commit')}.manifest.json"


def artifact_name(commit: str) -> str:
    return f"release-candidate-{require_full_sha(commit, 'source commit')}"


def evaluate_eligibility(context: Mapping[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    repository = str(context.get("repository") or "")
    event_name = str(context.get("event_name") or "")
    ref = str(context.get("ref") or "")
    source_sha = str(context.get("source_sha") or "")
    checkout_sha = str(context.get("checkout_sha") or "")
    live_main_sha = str(context.get("live_main_sha") or "")
    cancelled = bool(context.get("cancelled"))
    mode = str(context.get("mode") or "")
    workflow_path = context.get("workflow_path")
    run_id = context.get("workflow_run_id")
    run_attempt = context.get("workflow_run_attempt")
    prerequisites = context.get("prerequisites") or {}

    if repository != EXPECTED_REPOSITORY:
        reasons.append("repository is not the trusted repository")
    if event_name != EXPECTED_EVENT:
        reasons.append("event is not a trusted push")
    if ref != EXPECTED_REF:
        reasons.append("ref is not refs/heads/main")
    if mode not in {"local", "ci"}:
        reasons.append("eligibility mode is missing or unsupported")
    if not workflow_path:
        reasons.append("workflow identity is missing")
    elif mode == "local":
        if workflow_path != EXPECTED_WORKFLOW_PATH:
            reasons.append("workflow identity is not the approved local workflow path")
    elif mode == "ci":
        if workflow_path != EXPECTED_WORKFLOW_REF:
            reasons.append("workflow identity is not the approved CI workflow reference")
        if not isinstance(run_id, str) or not POSITIVE_INT_RE.fullmatch(run_id):
            reasons.append("workflow run ID is missing or invalid")
        if not isinstance(run_attempt, str) or not POSITIVE_INT_RE.fullmatch(run_attempt):
            reasons.append("workflow run attempt is missing or invalid")
    if cancelled:
        reasons.append("workflow was cancelled")
    try:
        require_full_sha(source_sha, "source SHA")
    except CandidateError:
        reasons.append("source SHA is invalid")
    try:
        require_full_sha(checkout_sha, "checkout SHA")
    except CandidateError:
        reasons.append("checkout SHA is invalid")
    if SHA_RE.fullmatch(source_sha) and SHA_RE.fullmatch(checkout_sha) and source_sha != checkout_sha:
        reasons.append("checkout does not resolve to the event SHA")
    if live_main_sha:
        try:
            require_full_sha(live_main_sha, "live main SHA")
        except CandidateError:
            reasons.append("live main SHA is invalid")
        else:
            if SHA_RE.fullmatch(source_sha) and live_main_sha != source_sha:
                reasons.append("eligible revision has been superseded")
    else:
        reasons.append("live main SHA is missing")

    if not isinstance(prerequisites, Mapping):
        reasons.append("prerequisite results are missing")
        prerequisites = {}
    for name in REQUIRED_PREREQUISITES:
        result = str(prerequisites.get(name) or "")
        if result != "success":
            reasons.append(f"prerequisite {name} concluded {result or 'incomplete'}")

    eligible = not reasons
    return {
        "eligible": eligible,
        "reasons": reasons,
        "repository": repository,
        "event_name": event_name,
        "ref": ref,
        "source_sha": source_sha,
    }


def resolve_checkout_sha(repo: pathlib.Path) -> str:
    result = git(repo, "rev-parse", "HEAD", check=True)
    return require_full_sha(result.stdout.strip(), "checkout SHA")


def resolve_tree(repo: pathlib.Path, commit: str) -> str:
    result = git(repo, "rev-parse", f"{require_full_sha(commit)}^{{tree}}", check=True)
    return require_full_sha(result.stdout.strip(), "tree SHA")


def live_main_sha(remote: str = PUBLIC_REMOTE) -> str:
    result = git(None, "ls-remote", "--exit-code", remote, EXPECTED_REF, timeout_s=NETWORK_TIMEOUT_S)
    if result.returncode != 0:
        raise CandidateError("Unable to resolve live main identity")
    line = result.stdout.strip().splitlines()[0] if result.stdout.strip() else ""
    sha = line.split()[0] if line else ""
    return require_full_sha(sha, "live main SHA")


def _copy_isolated_bare(source_repo: pathlib.Path, destination: pathlib.Path) -> None:
    cloned = git(
        None,
        "clone",
        "--bare",
        "--no-local",
        str(source_repo),
        str(destination),
        timeout_s=GIT_TIMEOUT_S,
    )
    if cloned.returncode != 0:
        raise CandidateError(cloned.stderr.strip() or "Unable to create isolated Git context")


def _retain_only_main(bare_repo: pathlib.Path, commit: str) -> None:
    present = git(bare_repo, "cat-file", "-e", f"{commit}^{{commit}}")
    if present.returncode != 0:
        raise CandidateError("Eligible commit is not present in the isolated Git context")
    refs = git(bare_repo, "for-each-ref", "--format=%(refname)", check=True)
    for ref in [item for item in refs.stdout.splitlines() if item]:
        deleted = git(bare_repo, "update-ref", "-d", ref)
        if deleted.returncode != 0:
            raise CandidateError("Unable to isolate the release reference")
    updated = git(bare_repo, "update-ref", BUNDLE_REF, commit)
    if updated.returncode != 0:
        raise CandidateError("Unable to create the named main reference")
    symbolic = git(bare_repo, "symbolic-ref", "HEAD", BUNDLE_REF)
    if symbolic.returncode != 0:
        raise CandidateError("Unable to point isolated HEAD at main")


def create_bundle(source_repo: pathlib.Path, commit: str, output_path: pathlib.Path) -> dict[str, str]:
    commit = require_full_sha(commit, "source commit")
    source_repo = source_repo.resolve()
    if not (source_repo / ".git").exists() and not (source_repo / "HEAD").exists():
        raise CandidateError("Source repository is not a Git checkout")
    shallow = git(source_repo, "rev-parse", "--is-shallow-repository")
    if shallow.returncode == 0 and shallow.stdout.strip() == "true":
        raise CandidateError("Source repository is shallow; full reachable history is required")
    checkout_sha = resolve_checkout_sha(source_repo) if (source_repo / ".git").exists() else commit
    if (source_repo / ".git").exists() and checkout_sha != commit:
        # Detached HEAD or branch checkout must still resolve to the eligible commit.
        raise CandidateError("Source checkout does not resolve to the eligible commit")
    tree = resolve_tree(source_repo, commit)
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        raise CandidateError("Refusing to overwrite an existing bundle")

    with tempfile.TemporaryDirectory(prefix="platform-candidate-") as temp:
        bare = pathlib.Path(temp) / "source.git"
        _copy_isolated_bare(source_repo, bare)
        _retain_only_main(bare, commit)
        created = git(bare, "bundle", "create", str(output_path), BUNDLE_REF)
        if created.returncode != 0:
            raise CandidateError(created.stderr.strip() or "Git bundle creation failed")
        isolated_tree = resolve_tree(bare, commit)
        if isolated_tree != tree:
            raise CandidateError("Isolated Git context changed the source tree identity")

    if not output_path.is_file():
        raise CandidateError("Git bundle was not created")
    return {"commit": commit, "tree": tree, "bundle": str(output_path)}


def list_bundle_heads(bundle_path: pathlib.Path) -> list[tuple[str, str]]:
    listed = git(None, "bundle", "list-heads", str(bundle_path))
    if listed.returncode != 0:
        raise CandidateError(listed.stderr.strip() or "Unable to list bundle references")
    heads: list[tuple[str, str]] = []
    for line in listed.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            heads.append((parts[0], parts[1]))
    return heads


def verify_bundle_format(bundle_path: pathlib.Path) -> None:
    if not bundle_path.is_file():
        raise CandidateError("Bundle file is missing")
    header = bundle_path.read_bytes()[:16]
    if not header.startswith(b"# v2 git bundle") and not header.startswith(b"# v3 git bundle"):
        raise CandidateError("File is not a Git bundle")
    verified = git(None, "bundle", "verify", str(bundle_path))
    combined = f"{verified.stdout}\n{verified.stderr}"
    if verified.returncode != 0:
        raise CandidateError(verified.stderr.strip() or "Git bundle verification failed")
    if re.search(r"requires these \d+ refs", combined, re.IGNORECASE) or "prerequisite" in combined.lower():
        if "The bundle uses this hash" not in combined and "The bundle records a complete history" not in combined:
            # Git reports prerequisites when the bundle is incomplete.
            if "requires these" in combined.lower():
                raise CandidateError("Bundle depends on prerequisite objects")
    heads = list_bundle_heads(bundle_path)
    advertised = {name for _sha, name in heads}
    if BUNDLE_REF not in advertised and "refs/heads/main" not in advertised and "main" not in advertised:
        # list-heads prints the ref name as stored; accept the named main ref only.
        names = {name for _sha, name in heads}
        if not any(name.endswith("main") for name in names):
            raise CandidateError("Bundle is missing the required main reference")
    unexpected = []
    for _sha, name in heads:
        normalized = name if name.startswith("refs/") else f"refs/heads/{name}"
        if normalized != BUNDLE_REF:
            unexpected.append(name)
    if unexpected:
        raise CandidateError("Bundle advertises unexpected references")
    if len(heads) != 1:
        raise CandidateError("Bundle must advertise exactly one named main reference")


def _is_text_path(posix: str) -> bool:
    name = pathlib.PurePosixPath(posix).name
    suffix = pathlib.PurePosixPath(posix).suffix.lower()
    return suffix in TEXT_SUFFIXES or name in {".gitattributes", ".gitignore"}


def _screen_text_blob(data: bytes) -> None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CandidateError("Candidate text object is not valid UTF-8") from exc
    if UUID_RE.search(text) or PRIVATE_NET_RE.search(text) or PEM_RE.search(text):
        raise CandidateError("Candidate history contains prohibited content")
    if b"\r\n" in data:
        raise CandidateError("Candidate tree violates LF line-ending requirements")


def _blob_bytes(clone_repo: pathlib.Path, blob: str) -> bytes:
    result = subprocess.run(
        [
            "git",
            "-c",
            f"core.hooksPath={_hooks_dir()}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.eol=lf",
            "-C",
            str(clone_repo),
            "cat-file",
            "-p",
            blob,
        ],
        check=False,
        capture_output=True,
        timeout=GIT_TIMEOUT_S,
        env=_git_env(),
    )
    if result.returncode != 0:
        raise CandidateError("Unable to read candidate Git object")
    return result.stdout


def _screen_current_tree(clone_repo: pathlib.Path, commit: str) -> None:
    listed = git(clone_repo, "ls-tree", "-r", "--full-tree", commit, check=True)
    for line in listed.stdout.splitlines():
        if "\t" not in line:
            continue
        meta, relative = line.split("\t", 1)
        parts = meta.split()
        if len(parts) < 3 or parts[1] != "blob":
            continue
        posix = relative.replace("\\", "/")
        if posix in CURRENT_FORBIDDEN_PATHS:
            raise CandidateError("Candidate tree contains prohibited runtime material")
        if SECRET_NAME_RE.search(posix):
            raise CandidateError("Candidate tree contains a prohibited credential path")
        if not _is_text_path(posix):
            continue
        _screen_text_blob(_blob_bytes(clone_repo, parts[2]))


def _screen_history(clone_repo: pathlib.Path, commit: str) -> None:
    commits = git(clone_repo, "rev-list", commit, check=True)
    text_blobs: set[str] = set()
    for revision in [item for item in commits.stdout.splitlines() if item]:
        tree = git(clone_repo, "ls-tree", "-r", "--full-tree", revision, check=True)
        for line in tree.stdout.splitlines():
            if "\t" not in line:
                continue
            meta, path = line.split("\t", 1)
            parts = meta.split()
            if len(parts) < 3 or parts[1] != "blob":
                continue
            blob = parts[2]
            posix = path.replace("\\", "/")
            if posix in HISTORY_FORBIDDEN_PATHS:
                raise CandidateError("Candidate history contains prohibited runtime material")
            if posix in REVIEWED_HISTORICAL_BLOBS:
                expected = REVIEWED_HISTORICAL_BLOBS[posix]
                if blob != expected:
                    raise CandidateError("Candidate history contains unreviewed host material")
            elif posix == "config/host.json":
                raise CandidateError("Candidate history contains unreviewed host material")
            if SECRET_NAME_RE.search(posix):
                raise CandidateError("Candidate history contains a prohibited credential path")
            if _is_text_path(posix):
                text_blobs.add(blob)
    for blob in sorted(text_blobs):
        _screen_text_blob(_blob_bytes(clone_repo, blob))


def _verify_executable_modes(clone_repo: pathlib.Path, commit: str) -> None:
    listed = git(clone_repo, "ls-tree", "-r", "--full-tree", commit, check=True)
    modes = {}
    for line in listed.stdout.splitlines():
        if "\t" not in line:
            continue
        meta, relative = line.split("\t", 1)
        parts = meta.split()
        if len(parts) >= 3:
            modes[relative.replace("\\", "/")] = parts[0]
    for relative in REQUIRED_EXECUTABLES:
        if modes.get(relative) != "100755":
            raise CandidateError("Required executable mode is missing")


def clone_bundle(bundle_path: pathlib.Path, destination: pathlib.Path, commit: str) -> None:
    cloned = git(
        None,
        "clone",
        "--no-checkout",
        str(bundle_path),
        str(destination),
    )
    if cloned.returncode != 0:
        raise CandidateError(cloned.stderr.strip() or "Unable to clone Git bundle")
    fetched = git(destination, "fetch", str(bundle_path), commit)
    if fetched.returncode != 0:
        # clone of a bundle with a named ref usually already contains the commit
        present = git(destination, "cat-file", "-e", f"{commit}^{{commit}}")
        if present.returncode != 0:
            raise CandidateError("Cloned bundle does not contain the approved commit")
    checked = git(destination, "checkout", "--detach", commit)
    if checked.returncode != 0:
        raise CandidateError(checked.stderr.strip() or "Unable to check out the approved commit")


def validate_bundle(
    bundle_path: pathlib.Path,
    *,
    expected_commit: str,
    expected_tree: str | None = None,
) -> dict[str, str]:
    expected_commit = require_full_sha(expected_commit, "expected commit")
    original_digest = sha256_file(bundle_path)
    original_size = bundle_path.stat().st_size
    verify_bundle_format(bundle_path)
    heads = list_bundle_heads(bundle_path)
    advertised_sha = heads[0][0]
    if advertised_sha != expected_commit:
        raise CandidateError("Bundle main reference does not match the expected commit")

    with tempfile.TemporaryDirectory(prefix="platform-candidate-validate-") as temp:
        bare_dir = pathlib.Path(temp) / "bundle.git"
        cloned = git(None, "clone", "--bare", str(bundle_path), str(bare_dir))
        if cloned.returncode != 0:
            raise CandidateError(cloned.stderr.strip() or "Unable to clone Git bundle")
        present = git(bare_dir, "cat-file", "-e", f"{expected_commit}^{{commit}}")
        if present.returncode != 0:
            raise CandidateError("Cloned bundle does not contain the approved commit")
        actual_commit = require_full_sha(
            git(bare_dir, "rev-parse", BUNDLE_REF, check=True).stdout.strip(),
            "cloned commit",
        )
        if actual_commit != expected_commit:
            raise CandidateError("Cloned commit does not match the expected source revision")
        actual_tree = resolve_tree(bare_dir, actual_commit)
        if expected_tree and actual_tree != expected_tree:
            raise CandidateError("Cloned tree does not match the expected tree identity")
        for relative in REQUIRED_BOOTSTRAP_PATHS:
            listed = git(bare_dir, "cat-file", "-e", f"{actual_commit}:{relative}")
            if listed.returncode != 0:
                raise CandidateError("Cloned bundle is missing a required bootstrap entry point")
        _verify_executable_modes(bare_dir, actual_commit)
        _screen_current_tree(bare_dir, actual_commit)
        _screen_history(bare_dir, actual_commit)
        fsck = git(bare_dir, "fsck", "--full")
        if fsck.returncode != 0:
            raise CandidateError("Cloned Git objects failed integrity verification")

    if sha256_file(bundle_path) != original_digest or bundle_path.stat().st_size != original_size:
        raise CandidateError("Validation modified candidate bytes")
    return {
        "commit": expected_commit,
        "tree": actual_tree,
        "sha256": original_digest,
        "byte_size": str(original_size),
    }


def build_manifest(
    *,
    repository: str,
    source_commit: str,
    source_tree: str,
    source_ref: str,
    workflow_path: str,
    event_name: str,
    workflow_run_id: str,
    workflow_run_attempt: str,
    bundle_path: pathlib.Path,
) -> dict[str, Any]:
    source_commit = require_full_sha(source_commit, "source commit")
    source_tree = require_full_sha(source_tree, "source tree")
    filename = bundle_path.name
    if filename != bundle_filename(source_commit):
        raise CandidateError("Bundle filename does not match the source identity")
    if source_ref != EXPECTED_REF:
        raise CandidateError("Source ref is not the approved main reference")
    if event_name == EXPECTED_EVENT:
        if workflow_path != EXPECTED_WORKFLOW_REF:
            raise CandidateError("Workflow identity is not the approved CI workflow reference")
        if not POSITIVE_INT_RE.fullmatch(str(workflow_run_id)):
            raise CandidateError("Workflow run ID is missing or invalid")
        if not POSITIVE_INT_RE.fullmatch(str(workflow_run_attempt)):
            raise CandidateError("Workflow run attempt is missing or invalid")
    elif event_name == LOCAL_EVENT:
        if workflow_path != EXPECTED_WORKFLOW_PATH:
            raise CandidateError("Workflow identity is not the approved local workflow path")
        if str(workflow_run_id) != LOCAL_RUN_ID or str(workflow_run_attempt) != "1":
            raise CandidateError("Local packaging run identity is invalid")
    else:
        raise CandidateError("Event is not an approved packaging context")
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "repository": repository,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "source_ref": source_ref,
        "workflow_name": EXPECTED_WORKFLOW_NAME,
        "workflow_path": workflow_path,
        "event_name": event_name,
        "workflow_run_id": str(workflow_run_id),
        "workflow_run_attempt": str(workflow_run_attempt),
        "artifact_format": ARTIFACT_FORMAT,
        "artifact_format_version": ARTIFACT_FORMAT_VERSION,
        "bundle_filename": filename,
        "bundle_byte_size": bundle_path.stat().st_size,
        "bundle_sha256": sha256_file(bundle_path),
        "provenance": {
            "mechanism": "github-artifact-attestation",
            "subjects": ["bundle", "manifest"],
            "binding": "The attestation covers the bundle bytes and the manifest bytes. Attestation identifiers are issued after this manifest is written and are not embedded here.",
        },
    }


def write_manifest(path: pathlib.Path, manifest: Mapping[str, Any]) -> None:
    if path.exists():
        raise CandidateError("Refusing to overwrite an existing manifest")
    path.write_bytes(canonical_json_bytes(manifest))


def load_manifest(path: pathlib.Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CandidateError("Manifest is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise CandidateError("Manifest structure is invalid")
    return payload


def _require_manifest_types(manifest: Mapping[str, Any]) -> None:
    expected_types = {
        "schema_version": int,
        "repository": str,
        "source_commit": str,
        "source_tree": str,
        "source_ref": str,
        "workflow_name": str,
        "workflow_path": str,
        "event_name": str,
        "workflow_run_id": str,
        "workflow_run_attempt": str,
        "artifact_format": str,
        "artifact_format_version": int,
        "bundle_filename": str,
        "bundle_byte_size": int,
        "bundle_sha256": str,
        "provenance": dict,
    }
    for key, expected in expected_types.items():
        if key not in manifest:
            raise CandidateError("Manifest structure is invalid")
        if not isinstance(manifest[key], expected):
            raise CandidateError("Manifest field types are invalid")


def validate_manifest(
    manifest_path: pathlib.Path,
    bundle_path: pathlib.Path,
    *,
    expected_commit: str,
    expected_tree: str | None = None,
    expected_repository: str = EXPECTED_REPOSITORY,
    context: str = "hosted",
) -> dict[str, Any]:
    if context not in {"local", "hosted"}:
        raise CandidateError("Manifest validation context is unsupported")
    manifest = load_manifest(manifest_path)
    _require_manifest_types(manifest)
    if manifest["schema_version"] != MANIFEST_SCHEMA_VERSION:
        raise CandidateError("Manifest schema version is unsupported")
    if manifest["artifact_format"] != ARTIFACT_FORMAT:
        raise CandidateError("Manifest artifact format is incorrect")
    if manifest["artifact_format_version"] != ARTIFACT_FORMAT_VERSION:
        raise CandidateError("Manifest artifact format version is incorrect")
    if manifest["repository"] != expected_repository:
        raise CandidateError("Manifest repository identity is incorrect")
    if manifest["workflow_name"] != EXPECTED_WORKFLOW_NAME:
        raise CandidateError("Manifest workflow name is incorrect")
    source_commit = require_full_sha(str(manifest["source_commit"]), "manifest source commit")
    source_tree = require_full_sha(str(manifest["source_tree"]), "manifest source tree")
    if source_commit != expected_commit:
        raise CandidateError("Manifest source commit is incorrect")
    if expected_tree and source_tree != expected_tree:
        raise CandidateError("Manifest source tree is incorrect")
    if manifest["source_ref"] != EXPECTED_REF:
        raise CandidateError("Manifest source ref is incorrect")
    if context == "hosted":
        if manifest["workflow_path"] != EXPECTED_WORKFLOW_REF:
            raise CandidateError("Manifest workflow identity is incorrect")
        if manifest["event_name"] != EXPECTED_EVENT:
            raise CandidateError("Manifest event is incorrect")
        if not POSITIVE_INT_RE.fullmatch(manifest["workflow_run_id"]):
            raise CandidateError("Manifest workflow run ID is invalid")
        if not POSITIVE_INT_RE.fullmatch(manifest["workflow_run_attempt"]):
            raise CandidateError("Manifest workflow run attempt is invalid")
    else:
        if manifest["workflow_path"] != EXPECTED_WORKFLOW_PATH:
            raise CandidateError("Manifest workflow identity is incorrect")
        if manifest["event_name"] != LOCAL_EVENT:
            raise CandidateError("Manifest event is incorrect")
        if manifest["workflow_run_id"] != LOCAL_RUN_ID:
            raise CandidateError("Manifest workflow run ID is invalid")
        if manifest["workflow_run_attempt"] != "1":
            raise CandidateError("Manifest workflow run attempt is invalid")
    if manifest["bundle_filename"] != bundle_path.name:
        raise CandidateError("Manifest filename does not match the bundle")
    if manifest["bundle_filename"] != bundle_filename(expected_commit):
        raise CandidateError("Manifest filename is incorrect")
    if not SHA256_RE.fullmatch(manifest["bundle_sha256"]):
        raise CandidateError("Manifest SHA-256 is invalid")
    actual_size = bundle_path.stat().st_size
    actual_digest = sha256_file(bundle_path)
    if manifest["bundle_byte_size"] != actual_size:
        raise CandidateError("Manifest byte size does not match the bundle")
    if manifest["bundle_sha256"] != actual_digest:
        raise CandidateError("Manifest SHA-256 does not match the bundle")
    provenance = manifest["provenance"]
    subjects = provenance.get("subjects")
    if provenance.get("mechanism") != "github-artifact-attestation":
        raise CandidateError("Manifest provenance linkage is invalid")
    if subjects != ["bundle", "manifest"]:
        raise CandidateError("Manifest provenance subjects are invalid")
    return manifest


def validate_independent_artifact(
    bundle_path: pathlib.Path,
    manifest_path: pathlib.Path,
    *,
    expected_commit: str,
    expected_tree: str | None = None,
    expected_repository: str = EXPECTED_REPOSITORY,
    context: str = "hosted",
) -> dict[str, str]:
    expected_commit = require_full_sha(expected_commit, "expected commit")
    manifest = validate_manifest(
        manifest_path,
        bundle_path,
        expected_commit=expected_commit,
        expected_tree=expected_tree,
        expected_repository=expected_repository,
        context=context,
    )
    validated = validate_bundle(
        bundle_path,
        expected_commit=expected_commit,
        expected_tree=str(manifest["source_tree"]),
    )
    if validated["sha256"] != manifest["bundle_sha256"] or int(validated["byte_size"]) != manifest["bundle_byte_size"]:
        raise CandidateError("Validated bundle identity does not match the manifest")
    return validated


def smoke_trusted_source(source_repo: pathlib.Path, commit: str) -> None:
    commit = require_full_sha(commit, "source commit")
    with tempfile.TemporaryDirectory(prefix="platform-candidate-smoke-") as temp:
        trusted = pathlib.Path(temp) / "trusted"
        cloned = git(None, "clone", "--no-local", str(source_repo), str(trusted))
        if cloned.returncode != 0:
            raise CandidateError("Unable to create a trusted source checkout for smoke testing")
        checked = git(trusted, "checkout", "--detach", commit)
        if checked.returncode != 0:
            raise CandidateError("Unable to check out the trusted source revision for smoke testing")
        deploy = trusted / "ops" / "platform_deploy.py"
        if not deploy.is_file():
            raise CandidateError("Trusted source is missing the bootstrap compatibility entry point")
        result = subprocess.run(
            [sys.executable, str(deploy), str(trusted), commit],
            check=False,
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_S,
        )
        if result.returncode != 0:
            raise CandidateError("Trusted source bootstrap compatibility check failed")


def generate_candidate(
    source_repo: pathlib.Path,
    output_dir: pathlib.Path,
    *,
    commit: str,
    repository: str,
    source_ref: str,
    workflow_path: str,
    event_name: str,
    workflow_run_id: str,
    workflow_run_attempt: str,
) -> dict[str, pathlib.Path]:
    commit = require_full_sha(commit, "source commit")
    output_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = output_dir / bundle_filename(commit)
    manifest_path = output_dir / manifest_filename(commit)
    created = create_bundle(source_repo, commit, bundle_path)
    smoke_trusted_source(source_repo, commit)
    validated = validate_bundle(bundle_path, expected_commit=commit, expected_tree=created["tree"])
    manifest = build_manifest(
        repository=repository,
        source_commit=commit,
        source_tree=validated["tree"],
        source_ref=source_ref,
        workflow_path=workflow_path,
        event_name=event_name,
        workflow_run_id=workflow_run_id,
        workflow_run_attempt=workflow_run_attempt,
        bundle_path=bundle_path,
    )
    write_manifest(manifest_path, manifest)
    context = "hosted" if event_name == EXPECTED_EVENT else "local"
    validate_manifest(
        manifest_path,
        bundle_path,
        expected_commit=commit,
        expected_tree=validated["tree"],
        expected_repository=repository,
        context=context,
    )
    return {"bundle": bundle_path, "manifest": manifest_path}


def github_api(url: str, token: str) -> Any:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "personal-ai-platform-candidate",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=NETWORK_TIMEOUT_S) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise CandidateError("GitHub artifact discovery failed") from exc
    except urllib.error.URLError as exc:
        raise CandidateError("GitHub artifact discovery failed") from exc


def existing_candidate_artifact(repository: str, run_id: str, commit: str, token: str) -> bool:
    url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/artifacts?per_page=100"
    payload = github_api(url, token)
    artifacts = payload.get("artifacts") if isinstance(payload, dict) else None
    if not isinstance(artifacts, list):
        raise CandidateError("GitHub artifact discovery returned an unexpected payload")
    expected = artifact_name(commit)
    for item in artifacts:
        if isinstance(item, dict) and item.get("name") == expected:
            return True
    return False


def eligibility_from_environ(environ: Mapping[str, str], live_sha: str, checkout_sha: str) -> dict[str, Any]:
    prerequisites = {
        "windows-offline": environ.get("CANDIDATE_WINDOWS_OFFLINE", ""),
        "linux-offline": environ.get("CANDIDATE_LINUX_OFFLINE", ""),
        "dependency-integration": environ.get("CANDIDATE_DEPENDENCY_INTEGRATION", ""),
    }
    cancelled = environ.get("CANDIDATE_CANCELLED", "").lower() in {"1", "true", "yes"}
    return evaluate_eligibility(
        {
            "repository": environ.get("CANDIDATE_REPOSITORY", ""),
            "event_name": environ.get("CANDIDATE_EVENT_NAME", ""),
            "ref": environ.get("CANDIDATE_REF", ""),
            "source_sha": environ.get("CANDIDATE_SHA", ""),
            "checkout_sha": checkout_sha,
            "live_main_sha": live_sha,
            "cancelled": cancelled,
            "mode": "ci",
            "workflow_path": environ.get("CANDIDATE_WORKFLOW_PATH"),
            "workflow_run_id": environ.get("CANDIDATE_RUN_ID"),
            "workflow_run_attempt": environ.get("CANDIDATE_RUN_ATTEMPT"),
            "prerequisites": prerequisites,
        }
    )


def ci_recheck(repo: pathlib.Path, environ: Mapping[str, str]) -> dict[str, Any]:
    checkout_sha = resolve_checkout_sha(repo)
    live_sha = live_main_sha()
    decision = eligibility_from_environ(environ, live_sha, checkout_sha)
    if not decision["eligible"]:
        raise CandidateError("Candidate retention is ineligible: " + "; ".join(decision["reasons"]))
    return decision


def ci_generate(repo: pathlib.Path, output_dir: pathlib.Path, environ: Mapping[str, str]) -> dict[str, pathlib.Path]:
    checkout_sha = resolve_checkout_sha(repo)
    live_sha = live_main_sha()
    decision = eligibility_from_environ(environ, live_sha, checkout_sha)
    if not decision["eligible"]:
        raise CandidateError("Candidate generation is ineligible: " + "; ".join(decision["reasons"]))
    token = environ.get("GITHUB_TOKEN", "")
    run_id = environ.get("CANDIDATE_RUN_ID", "")
    repository = environ.get("CANDIDATE_REPOSITORY", "")
    commit = require_full_sha(environ.get("CANDIDATE_SHA", ""), "source SHA")
    if token and run_id:
        if existing_candidate_artifact(repository, run_id, commit, token):
            raise CandidateError(
                "A candidate artifact already exists for this workflow run; refusing to overwrite previous evidence"
            )
    generated = generate_candidate(
        repo,
        output_dir,
        commit=commit,
        repository=repository,
        source_ref=environ.get("CANDIDATE_REF") or "",
        workflow_path=environ.get("CANDIDATE_WORKFLOW_PATH") or "",
        event_name=environ.get("CANDIDATE_EVENT_NAME") or "",
        workflow_run_id=run_id,
        workflow_run_attempt=environ.get("CANDIDATE_RUN_ATTEMPT") or "",
    )
    live_after = live_main_sha()
    if live_after != commit:
        raise CandidateError("Eligible revision was superseded before retention")
    return generated


def _print_json(payload: Mapping[str, Any]) -> None:
    sys.stdout.write(canonical_json_bytes(payload).decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or validate a Git release candidate")
    sub = parser.add_subparsers(dest="command", required=True)

    eligibility = sub.add_parser("eligibility")
    eligibility.add_argument("--repository", required=True)
    eligibility.add_argument("--event-name", required=True)
    eligibility.add_argument("--ref", required=True)
    eligibility.add_argument("--source-sha", required=True)
    eligibility.add_argument("--checkout-sha", required=True)
    eligibility.add_argument("--live-main-sha", required=True)
    eligibility.add_argument("--windows-offline", required=True)
    eligibility.add_argument("--linux-offline", required=True)
    eligibility.add_argument("--dependency-integration", required=True)
    eligibility.add_argument("--cancelled", action="store_true")
    eligibility.add_argument("--workflow-path", required=True)
    eligibility.add_argument("--mode", choices=("local", "ci"), required=True)
    eligibility.add_argument("--run-id", default="")
    eligibility.add_argument("--run-attempt", default="")

    generate = sub.add_parser("generate")
    generate.add_argument("--repo", default=".")
    generate.add_argument("--output-dir", required=True)
    generate.add_argument("--commit", required=True)
    generate.add_argument("--repository", default=EXPECTED_REPOSITORY)
    generate.add_argument("--source-ref", default=EXPECTED_REF)
    generate.add_argument("--workflow-path", default=EXPECTED_WORKFLOW_PATH)
    generate.add_argument("--event-name", default="local")
    generate.add_argument("--run-id", default="local")
    generate.add_argument("--run-attempt", default="1")

    validate = sub.add_parser("validate")
    validate.add_argument("--bundle", required=True)
    validate.add_argument("--manifest", required=True)
    validate.add_argument("--commit", required=True)
    validate.add_argument("--tree")
    validate.add_argument("--repository", default=EXPECTED_REPOSITORY)
    validate.add_argument("--context", choices=("local", "hosted"), default="hosted")

    ci = sub.add_parser("ci-generate")
    ci.add_argument("--repo", default=".")
    ci.add_argument("--output-dir", required=True)

    recheck = sub.add_parser("ci-recheck")
    recheck.add_argument("--repo", default=".")

    stage = sub.add_parser("stage-attestation")
    stage.add_argument("--source", required=True)
    stage.add_argument("--output-dir", required=True)

    assets = sub.add_parser("require-assets")
    assets.add_argument("--output-dir", required=True)
    assets.add_argument("--commit", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "eligibility":
            decision = evaluate_eligibility(
                {
                    "repository": args.repository,
                    "event_name": args.event_name,
                    "ref": args.ref,
                    "source_sha": args.source_sha,
                    "checkout_sha": args.checkout_sha,
                    "live_main_sha": args.live_main_sha,
                    "cancelled": args.cancelled,
                    "workflow_path": args.workflow_path,
                    "mode": args.mode,
                    "workflow_run_id": args.run_id,
                    "workflow_run_attempt": args.run_attempt,
                    "prerequisites": {
                        "windows-offline": args.windows_offline,
                        "linux-offline": args.linux_offline,
                        "dependency-integration": args.dependency_integration,
                    },
                }
            )
            _print_json(decision)
            return 0 if decision["eligible"] else 2
        if args.command == "generate":
            generated = generate_candidate(
                pathlib.Path(args.repo),
                pathlib.Path(args.output_dir),
                commit=args.commit,
                repository=args.repository,
                source_ref=args.source_ref,
                workflow_path=args.workflow_path,
                event_name=args.event_name,
                workflow_run_id=args.run_id,
                workflow_run_attempt=args.run_attempt,
            )
            _print_json({key: str(path) for key, path in generated.items()})
            return 0
        if args.command == "validate":
            validated = validate_independent_artifact(
                pathlib.Path(args.bundle),
                pathlib.Path(args.manifest),
                expected_commit=args.commit,
                expected_tree=args.tree,
                expected_repository=args.repository,
                context=args.context,
            )
            _print_json(validated)
            return 0
        if args.command == "ci-generate":
            generated = ci_generate(pathlib.Path(args.repo), pathlib.Path(args.output_dir), os.environ)
            _print_json({key: str(path) for key, path in generated.items()})
            return 0
        if args.command == "ci-recheck":
            decision = ci_recheck(pathlib.Path(args.repo), os.environ)
            _print_json(decision)
            return 0
        if args.command == "stage-attestation":
            source = pathlib.Path(args.source)
            if not source.is_file():
                raise CandidateError("Attestation bundle is missing")
            destination = pathlib.Path(args.output_dir) / "attestation.sigstore.json"
            destination.write_bytes(source.read_bytes())
            return 0
        if args.command == "require-assets":
            commit = require_full_sha(args.commit, "source commit")
            root = pathlib.Path(args.output_dir)
            required = [
                root / bundle_filename(commit),
                root / manifest_filename(commit),
                root / "attestation.sigstore.json",
            ]
            missing = [path.name for path in required if not path.is_file()]
            if missing:
                raise CandidateError("Required candidate assets are missing")
            return 0
        raise CandidateError("Unknown command")
    except CandidateError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("Candidate operation timed out", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
