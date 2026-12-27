#!/usr/bin/env python3
"""Operator-facing release preparation, approval planning and dry-run publication.

This module does not sign production approvals or publish releases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Protocol

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_candidate
import platform_promotion
import platform_provenance


HISTORICAL_COMMIT = "ceb696971a5f22d4d49b76bf00fdd5de2d8c4637"
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
GH_TIMEOUT_S = 60
MAX_API_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_EXTRACTED_BYTES = 8 * 1024 * 1024
WORKFLOW_FILE = "ci.yml"
REQUIRED_JOBS = platform_candidate.REQUIRED_PREREQUISITES + ("release-candidate",)
PUBLICATION_STEPS = (
    "Verify repository identity",
    "Verify effective release immutability",
    "Verify authorized candidate eligibility",
    "Verify current main",
    "Confirm release and tag availability",
    "Prepare a draft release",
    "Stage exact verified assets",
    "Re-download and compare draft assets",
    "Revalidate the complete approval and asset inventory",
    "Recheck current main immediately before publication",
    "Publish the immutable release",
    "Verify published tag, commit, immutable status, asset inventory and exact asset bytes",
    "Record a safe final outcome",
)


class ReleaseError(Exception):
    """Raised when release preparation or planning fails closed."""


class GitHubReader(Protocol):
    def get_json(self, path: str) -> Any: ...

    def get_bytes(self, path: str) -> bytes: ...


class GhApiClient:
    """Read-only GitHub CLI API client."""

    def __init__(self, gh_executable: str, timeout_s: float = GH_TIMEOUT_S) -> None:
        self.gh_executable = platform_provenance.resolve_gh(gh_executable)
        self.timeout_s = timeout_s

    def _run(self, path: str) -> bytes:
        env = os.environ.copy()
        env["GH_PAGER"] = "cat"
        env["GH_PROMPT_DISABLED"] = "1"
        try:
            result = subprocess.run(
                [self.gh_executable, "api", path],
                check=False,
                capture_output=True,
                timeout=self.timeout_s,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise ReleaseError("GitHub metadata request timed out") from exc
        except OSError as exc:
            raise ReleaseError("GitHub metadata is unavailable") from exc
        if result.returncode != 0:
            stderr = (result.stderr or b"").decode("utf-8", "replace").lower()
            if "rate limit" in stderr or "403" in stderr:
                raise ReleaseError("GitHub metadata request was rate limited")
            raise ReleaseError("GitHub metadata is unavailable")
        payload = result.stdout or b""
        if len(payload) > MAX_API_BYTES and not path.endswith("/zip"):
            raise ReleaseError("GitHub metadata response is excessive")
        return payload

    def get_json(self, path: str) -> Any:
        try:
            return json.loads(self._run(path).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleaseError("GitHub metadata response is invalid") from exc

    def get_bytes(self, path: str) -> bytes:
        payload = self._run(path)
        if len(payload) > MAX_ARCHIVE_BYTES:
            raise ReleaseError("Candidate archive is excessive")
        return payload


def sanitize_display(value: object) -> str:
    text = CONTROL_CHARS_RE.sub("", str(value))
    return text.replace("\r", " ").replace("\n", " ")


def utc_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def discover_candidate(
    reader: GitHubReader,
    *,
    historical: bool = False,
    clock: platform_authorization.TrustedClock | None = None,
) -> dict[str, Any]:
    repo = reader.get_json(f"repos/{platform_authorization.EXPECTED_REPOSITORY}")
    if not isinstance(repo, dict):
        raise ReleaseError("Repository identity is incomplete")
    if repo.get("full_name") != platform_authorization.EXPECTED_REPOSITORY:
        raise ReleaseError("Repository identity is not trusted")
    if repo.get("id") != platform_authorization.EXPECTED_REPOSITORY_ID:
        raise ReleaseError("Repository ID is not trusted")
    main = reader.get_json(f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/main")
    if not isinstance(main, dict) or not platform_candidate.SHA_RE.fullmatch(str(main.get("sha") or "")):
        raise ReleaseError("Current main identity is unavailable")
    current_main = str(main["sha"])
    target = HISTORICAL_COMMIT if historical else current_main
    if target == current_main:
        selected_commit = main
    else:
        selected_commit = reader.get_json(
            f"repos/{platform_authorization.EXPECTED_REPOSITORY}/commits/{target}"
        )
        if not isinstance(selected_commit, dict) or str(selected_commit.get("sha") or "") != target:
            raise ReleaseError("Selected commit identity is unavailable")
    source_tree = str((selected_commit.get("commit") or {}).get("tree", {}).get("sha") or "")
    if not platform_candidate.SHA_RE.fullmatch(source_tree):
        raise ReleaseError("Selected source tree is unavailable")
    runs_payload = reader.get_json(
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/workflows/{WORKFLOW_FILE}/runs"
        f"?branch=main&event=push&per_page=20"
    )
    if not isinstance(runs_payload, dict) or not isinstance(runs_payload.get("workflow_runs"), list):
        raise ReleaseError("Workflow run metadata is incomplete")
    matching = []
    for run in runs_payload["workflow_runs"]:
        if not isinstance(run, dict):
            continue
        if str(run.get("head_sha") or "") != target:
            continue
        if run.get("event") != "push" or run.get("head_branch") != "main":
            continue
        matching.append(run)
    successful = [
        run
        for run in matching
        if run.get("status") == "completed" and run.get("conclusion") == "success"
    ]
    if not successful:
        raise ReleaseError("No successful trusted workflow run matches the selected commit")
    successful.sort(key=lambda item: int(item.get("id") or 0), reverse=True)
    selected = successful[0]
    run_id = str(selected.get("id") or "")
    attempt = str(selected.get("run_attempt") or "")
    if not platform_candidate.POSITIVE_INT_RE.fullmatch(run_id) or not platform_candidate.POSITIVE_INT_RE.fullmatch(attempt):
        raise ReleaseError("Workflow run identity is incomplete")
    run_details = reader.get_json(
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/{run_id}"
    )
    if not isinstance(run_details, dict):
        raise ReleaseError("Workflow run metadata is incomplete")
    workflow_path = str(run_details.get("path") or selected.get("path") or "")
    if workflow_path != platform_candidate.EXPECTED_WORKFLOW_PATH:
        raise ReleaseError("Workflow identity is not trusted")
    if str(run_details.get("head_sha") or "") != target:
        raise ReleaseError("Workflow run commit does not match the selected commit")
    if str(run_details.get("run_attempt") or "") != attempt:
        attempt = str(run_details.get("run_attempt") or attempt)
    jobs_payload = reader.get_json(
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}/jobs"
    )
    jobs = jobs_payload.get("jobs") if isinstance(jobs_payload, dict) else None
    if not isinstance(jobs, list):
        raise ReleaseError("Workflow job metadata is incomplete")
    conclusions = {
        str(job.get("name")): str(job.get("conclusion") or "")
        for job in jobs
        if isinstance(job, dict)
    }
    missing_jobs = [name for name in REQUIRED_JOBS if conclusions.get(name) != "success"]
    if missing_jobs:
        raise ReleaseError("Required workflow jobs are incomplete")
    artifacts_payload = reader.get_json(
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/runs/{run_id}/artifacts?per_page=100"
    )
    artifacts = artifacts_payload.get("artifacts") if isinstance(artifacts_payload, dict) else None
    if not isinstance(artifacts, list):
        raise ReleaseError("Candidate artifact metadata is incomplete")
    expected_name = platform_candidate.artifact_name(target)
    matches = [item for item in artifacts if isinstance(item, dict) and item.get("name") == expected_name]
    if not matches:
        raise ReleaseError("Candidate artifact is missing")
    if len(matches) != 1:
        raise ReleaseError("Candidate artifact identity is ambiguous")
    artifact = matches[0]
    if artifact.get("expired") is True:
        raise ReleaseError("Candidate artifact has expired")
    expires_at = str(artifact.get("expires_at") or "")
    if clock is not None:
        if not clock.reliable:
            raise ReleaseError("Trusted clock is unreliable")
        expiry = platform_authorization.parse_utc_timestamp(expires_at, "expires_at")
        if clock.now.astimezone(timezone.utc) >= expiry:
            raise ReleaseError("Candidate artifact has expired")
    digest = str(artifact.get("digest") or "")
    if digest.startswith("sha256:"):
        digest = digest.split(":", 1)[1]
    return {
        "repository": platform_authorization.EXPECTED_REPOSITORY,
        "repository_id": platform_authorization.EXPECTED_REPOSITORY_ID,
        "current_main": current_main,
        "source_commit": target,
        "source_tree": source_tree,
        "workflow_run_id": run_id,
        "workflow_run_attempt": attempt,
        "workflow_path": platform_authorization.EXPECTED_WORKFLOW_REF,
        "event_name": "push",
        "source_ref": platform_authorization.EXPECTED_REF,
        "artifact_id": str(artifact.get("id") or ""),
        "artifact_name": expected_name,
        "artifact_size": int(artifact.get("size_in_bytes") or 0),
        "artifact_digest": digest,
        "artifact_expires_at": expires_at,
        "prerequisites": {name: conclusions.get(name, "") for name in platform_candidate.REQUIRED_PREREQUISITES},
        "candidate_generation": conclusions.get("release-candidate", ""),
        "historical": historical or target == HISTORICAL_COMMIT,
        "current_main_match": current_main == target,
        "download_authorized": True,
    }


def retrieve_candidate_archive(
    reader: GitHubReader,
    discovery: Mapping[str, Any],
    destination: pathlib.Path,
) -> dict[str, Any]:
    if not discovery.get("download_authorized"):
        raise ReleaseError("Candidate download is not authorized for this commit")
    payload = reader.get_bytes(
        f"repos/{platform_authorization.EXPECTED_REPOSITORY}/actions/artifacts/{discovery['artifact_id']}/zip"
    )
    digest = hashlib.sha256(payload).hexdigest()
    if discovery.get("artifact_digest") and digest != discovery["artifact_digest"]:
        raise ReleaseError("Candidate archive digest does not match GitHub metadata")
    if discovery.get("artifact_size") and len(payload) != int(discovery["artifact_size"]):
        raise ReleaseError("Candidate archive size does not match GitHub metadata")
    destination.write_bytes(payload)
    return {"archive_sha256": digest, "archive_size": len(payload)}


def extract_candidate_archive(archive_path: pathlib.Path, output_dir: pathlib.Path, commit: str) -> dict[str, pathlib.Path]:
    expected = {
        platform_candidate.bundle_filename(commit),
        platform_candidate.manifest_filename(commit),
        platform_authorization.ATTESTATION_FILENAME,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path) as archive:
        infos = archive.infolist()
        names: list[str] = []
        total = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            parts = pathlib.PurePosixPath(name).parts
            if name.startswith("/") or ".." in parts or info.is_dir():
                raise ReleaseError("Candidate archive contains an unsafe member")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ReleaseError("Candidate archive contains a link")
            names.append(pathlib.Path(name).name)
            total += info.file_size
        if sorted(names) != sorted(expected) or len(names) != len(set(names)):
            raise ReleaseError("Candidate archive inventory is invalid")
        if total <= 0 or total > MAX_EXTRACTED_BYTES:
            raise ReleaseError("Candidate archive extraction size is invalid")
        extracted: dict[str, pathlib.Path] = {}
        for info in infos:
            target = output_dir / pathlib.Path(info.filename).name
            with archive.open(info) as source, open(target, "wb") as dest:
                shutil.copyfileobj(source, dest)
            extracted[target.name] = target
    return extracted


def validate_retrieved_candidate(
    files: Mapping[str, pathlib.Path],
    discovery: Mapping[str, Any],
) -> dict[str, Any]:
    commit = str(discovery["source_commit"])
    bundle = files[platform_candidate.bundle_filename(commit)]
    manifest = files[platform_candidate.manifest_filename(commit)]
    attestation = files[platform_authorization.ATTESTATION_FILENAME]
    validated = platform_candidate.validate_independent_artifact(
        bundle,
        manifest,
        expected_commit=commit,
        expected_tree=str(discovery.get("source_tree") or "") or None,
        context="hosted",
    )
    loaded = platform_candidate.load_manifest(manifest)
    if loaded["workflow_run_id"] != discovery["workflow_run_id"]:
        raise ReleaseError("Manifest workflow run does not match discovery")
    if loaded["workflow_run_attempt"] != discovery["workflow_run_attempt"]:
        raise ReleaseError("Manifest workflow attempt does not match discovery")
    return {
        "bundle_path": bundle,
        "manifest_path": manifest,
        "attestation_path": attestation,
        "bundle_sha256": platform_candidate.sha256_file(bundle),
        "manifest_sha256": platform_candidate.sha256_file(manifest),
        "attestation_sha256": platform_candidate.sha256_file(attestation),
        "bundle_byte_size": bundle.stat().st_size,
        "source_tree": str(validated["tree"]),
        "structural_validity": "accepted",
    }


def allocate_sequence(
    history: Mapping[str, Any] | None,
    *,
    bootstrap: bool = False,
    requested: int | None = None,
) -> int:
    if history is None:
        if not bootstrap:
            raise ReleaseError("Trusted authorization history is missing")
        highest = 0
    else:
        if history.get("initialized") is not True:
            if not bootstrap:
                raise ReleaseError("Trusted authorization history is uninitialized")
            highest = 0
        else:
            highest = history.get("highest_published_sequence")
            if isinstance(highest, bool) or not isinstance(highest, int) or highest < 0:
                raise ReleaseError("Trusted authorization history is corrupted")
            pending = history.get("pending_sequence")
            if pending is not None:
                if isinstance(pending, bool) or not isinstance(pending, int) or pending <= highest:
                    raise ReleaseError("Trusted authorization history is corrupted")
                return pending
    proposed = highest + 1 if requested is None else requested
    if isinstance(proposed, bool) or not isinstance(proposed, int) or proposed <= highest:
        raise ReleaseError("Authorization sequence is invalid")
    return proposed


def prepare_unsigned_approval(
    *,
    candidate: Mapping[str, Any],
    provenance: Any,
    sequence: int,
    signer_key_id: str,
    clock: platform_authorization.TrustedClock,
    action: str = "deploy",
    previous_bundle_sha256: str | None = None,
    lifetime: timedelta = platform_authorization.MAX_AUTHORIZATION_LIFETIME,
) -> dict[str, Any]:
    verified = platform_authorization.require_verified_provenance(provenance)
    if candidate.get("historical") and candidate.get("source_commit") == HISTORICAL_COMMIT:
        raise ReleaseError("Historical candidate cannot receive a production approval")
    if not clock.reliable:
        raise ReleaseError("Trusted clock is unreliable")
    issued = clock.now.astimezone(timezone.utc).replace(microsecond=0)
    expires = issued + min(lifetime, platform_authorization.MAX_AUTHORIZATION_LIFETIME)
    approval = platform_authorization.build_approval(
        source_commit=verified.source_commit,
        source_tree=verified.source_tree,
        workflow_run_id=verified.workflow_run_id,
        workflow_run_attempt=verified.workflow_run_attempt,
        bundle_path=pathlib.Path(str(candidate["bundle_path"])),
        manifest_path=pathlib.Path(str(candidate["manifest_path"])),
        attestation_path=pathlib.Path(str(candidate["attestation_path"])),
        sequence=sequence,
        approval_id=secrets.token_hex(16),
        issued_at=utc_timestamp(issued),
        expires_at=utc_timestamp(expires),
        signer_key_id=signer_key_id,
        action=action,
        previous_bundle_sha256=previous_bundle_sha256,
    )
    if approval["bundle_sha256"] != verified.bundle_sha256:
        raise ReleaseError("Approval bundle digest does not match verified provenance")
    return approval


def sign_reviewed_approval(
    *,
    approval_path: pathlib.Path,
    reviewed_digest: str,
    key_path: pathlib.Path,
    signature_path: pathlib.Path,
    namespace: str = platform_authorization.PRODUCTION_NAMESPACE,
    production: bool = True,
) -> pathlib.Path:
    if production:
        raise ReleaseError("Production signing is disabled")
    if not key_path.is_file() or key_path.is_symlink():
        raise ReleaseError("Signing key path is missing")
    current = platform_authorization.sha256_file(approval_path)
    if current != reviewed_digest:
        raise ReleaseError("Reviewed approval bytes changed before signing")
    platform_authorization.load_canonical_approval(approval_path)
    if signature_path.exists():
        signature_path.unlink()
    with tempfile.TemporaryDirectory(prefix="platform-sign-") as signing_dir:
        signing_path = pathlib.Path(signing_dir) / platform_authorization.APPROVAL_FILENAME
        signing_path.write_bytes(approval_path.read_bytes())
        if platform_authorization.sha256_file(signing_path) != reviewed_digest:
            raise ReleaseError("Reviewed approval bytes changed before signing")
        produced = pathlib.Path(str(signing_path) + ".sig")
        result = platform_authorization._run_ssh_keygen(
            [
                platform_authorization.resolve_ssh_keygen(),
                "-Y",
                "sign",
                "-f",
                str(key_path),
                "-n",
                namespace,
                str(signing_path),
            ],
            timeout_s=platform_authorization.SSH_KEYGEN_TIMEOUT_S,
        )
        if result.returncode != 0 or not produced.is_file():
            raise ReleaseError("Approval signing failed")
        signature_path.write_bytes(produced.read_bytes())
    if platform_authorization.sha256_file(approval_path) != reviewed_digest:
        raise ReleaseError("Approval bytes changed during signing")
    return signature_path


def stage_release_assets(
    staging_dir: pathlib.Path,
    *,
    bundle_path: pathlib.Path,
    manifest_path: pathlib.Path,
    attestation_path: pathlib.Path,
    approval_path: pathlib.Path,
    signature_path: pathlib.Path,
) -> dict[str, str]:
    staging_dir.mkdir(parents=True, exist_ok=True)
    sources = {
        bundle_path.name: bundle_path,
        manifest_path.name: manifest_path,
        attestation_path.name: attestation_path,
        platform_authorization.APPROVAL_FILENAME: approval_path,
        platform_authorization.APPROVAL_SIGNATURE_FILENAME: signature_path,
    }
    expected = platform_promotion.expected_production_assets(
        platform_authorization.load_canonical_approval(approval_path)["source_commit"]
    )
    if tuple(sources) != expected and set(sources) != set(expected):
        raise ReleaseError("Release asset inventory is invalid")
    digests: dict[str, str] = {}
    for name in expected:
        source = sources[name]
        if not source.is_file() or source.is_symlink():
            raise ReleaseError("Release asset is missing or unsafe")
        destination = staging_dir / name
        destination.write_bytes(source.read_bytes())
        if destination.is_symlink() or not destination.is_file():
            raise ReleaseError("Staged release asset is unsafe")
        digests[name] = platform_authorization.sha256_file(destination)
        if digests[name] != platform_authorization.sha256_file(source):
            raise ReleaseError("Staged release asset digest changed")
    extras = [path.name for path in staging_dir.iterdir() if path.name not in expected]
    if extras:
        raise ReleaseError("Staging directory contains unexpected assets")
    return digests


def build_publication_plan(
    *,
    discovery: Mapping[str, Any],
    candidate: Mapping[str, Any],
    approval: Mapping[str, Any] | None,
    staged_digests: Mapping[str, str] | None,
    immutability_enabled: bool | None,
    existing_release: bool,
    existing_tag: bool,
    github_available: bool = True,
    publication_outcome: str | None = None,
) -> dict[str, Any]:
    verified: list[str] = []
    blocked: list[str] = []
    future: list[str] = []
    unauthorized = [
        "Prepare a draft release",
        "Stage exact verified assets",
        "Publish the immutable release",
    ]
    if not github_available:
        blocked.append("GitHub metadata is unavailable")
    if discovery.get("repository_id") == platform_authorization.EXPECTED_REPOSITORY_ID:
        verified.append("Repository identity")
    else:
        blocked.append("Repository identity is not trusted")
    if immutability_enabled is True:
        verified.append("Release immutability")
    elif immutability_enabled is False:
        blocked.append("Release immutability is disabled")
    else:
        blocked.append("Release immutability is unknown")
    if candidate.get("structural_validity") == "accepted" and candidate.get("provenance") == "verified":
        verified.append("Candidate structure and provenance")
    else:
        blocked.append("Candidate is not independently verified")
    if discovery.get("current_main") == discovery.get("source_commit"):
        verified.append("Current main freshness")
    else:
        blocked.append("Candidate commit is not current main")
    if existing_release or existing_tag:
        blocked.append("Release or tag identity already exists")
    else:
        verified.append("Release and tag names are unused in supplied metadata")
    if approval is None:
        blocked.append("Independent production authorization is missing")
    else:
        verified.append("Canonical approval prepared")
    if staged_digests:
        verified.append("Staged asset inventory recorded")
    else:
        future.append("Stage exact verified assets")
    future.extend(
        [
            "Re-download and compare draft assets",
            "Recheck current main immediately before publication",
            "Verify published tag, commit, immutable status, asset inventory and exact asset bytes",
        ]
    )
    if publication_outcome == "unknown":
        blocked.append("Publication outcome is interrupted or uncertain")
    steps = []
    for index, title in enumerate(PUBLICATION_STEPS, start=1):
        status = "planned"
        if title in unauthorized:
            status = "not-authorized"
        elif title in verified or title.replace("Verify ", "") in verified:
            status = "verified"
        steps.append({"step": index, "title": title, "status": status, "occurred": False})
    return {
        "steps": steps,
        "verified": verified,
        "blocked": blocked,
        "future_live_checks": future,
        "unauthorized_operations": unauthorized,
        "github_write_authorized": False,
        "publication_authorized": False,
        "publication_performed": False,
        "atomicity_claimed": False,
        "status": "Publication blocked" if blocked else "Dry-run plan validated",
    }


def format_operator_summary(payload: Mapping[str, Any]) -> str:
    lines = [
        f"Repository: {sanitize_display(payload.get('repository'))}",
        f"Channel: {sanitize_display(payload.get('channel', 'production'))}",
        f"Action: {sanitize_display(payload.get('action', 'deploy'))}",
        f"Source commit: {sanitize_display(payload.get('source_commit'))}",
        f"Source tree: {sanitize_display(payload.get('source_tree'))}",
        f"Workflow run: {sanitize_display(payload.get('workflow_run_id'))} attempt {sanitize_display(payload.get('workflow_run_attempt'))}",
        f"Candidate: {sanitize_display(payload.get('candidate_status'))}",
        f"Provenance: {sanitize_display(payload.get('provenance_status'))}",
        f"Bundle SHA-256: {sanitize_display(payload.get('bundle_sha256'))}",
        f"Release tag: {sanitize_display(payload.get('release_tag', 'unassigned'))}",
        f"Sequence: {sanitize_display(payload.get('sequence', 'unassigned'))}",
        f"Approval expiration: {sanitize_display(payload.get('expires_at', 'none'))}",
        f"Current main: {sanitize_display(payload.get('current_main_status'))}",
        f"Immutability: {sanitize_display(payload.get('immutability_status'))}",
        f"Authorization: {sanitize_display(payload.get('authorization_status'))}",
        f"Publication: {sanitize_display(payload.get('publication_status'))}",
        f"Status: {sanitize_display(payload.get('status'))}",
    ]
    blockers = payload.get("blockers") or []
    if blockers:
        lines.append("Blockers:")
        for item in blockers:
            lines.append(f"- {sanitize_display(item)}")
    return "\n".join(lines) + "\n"


def inspect_live_candidate(
    *,
    historical: bool,
    work_dir: pathlib.Path,
    reader: GitHubReader | None = None,
    clock: platform_authorization.TrustedClock | None = None,
    provenance_verifier: Any = None,
) -> dict[str, Any]:
    clock = clock or platform_authorization.TrustedClock(now=datetime.now(timezone.utc), reliable=True)
    reader = reader or GhApiClient(platform_provenance.resolve_gh())
    work_dir.mkdir(parents=True, exist_ok=True)
    discovery = discover_candidate(reader, historical=historical, clock=clock)
    immutability = reader.get_json(f"repos/{platform_authorization.EXPECTED_REPOSITORY}/immutable-releases")
    enabled = immutability.get("enabled") if isinstance(immutability, dict) else None
    blockers = []
    candidate: dict[str, Any] = {"structural_validity": "not-retrieved", "provenance": "not-verified"}
    if not discovery["download_authorized"]:
        blockers.append("Candidate download is not authorized for this commit")
    else:
        archive = work_dir / "candidate.zip"
        retrieve_candidate_archive(reader, discovery, archive)
        files = extract_candidate_archive(archive, work_dir / "extracted", str(discovery["source_commit"]))
        candidate = validate_retrieved_candidate(files, discovery)
        policy = platform_provenance.LiveProvenancePolicy(
            gh_executable=platform_provenance.resolve_gh() if provenance_verifier is None else "gh",
            source_commit=str(discovery["source_commit"]),
            source_tree=str(candidate["source_tree"]),
            clock=clock,
            workflow_run_id=str(discovery["workflow_run_id"]),
            workflow_run_attempt=str(discovery["workflow_run_attempt"]),
            portable_bundle_path=candidate["attestation_path"],
        )
        if provenance_verifier is None:
            cache = platform_provenance.evaluate_trusted_root_cache(work_dir / "trust", policy)
            policy = platform_provenance.LiveProvenancePolicy(
                gh_executable=policy.gh_executable,
                source_commit=policy.source_commit,
                source_tree=policy.source_tree,
                clock=clock,
                workflow_run_id=policy.workflow_run_id,
                workflow_run_attempt=policy.workflow_run_attempt,
                portable_bundle_path=candidate["attestation_path"],
                trusted_root_path=cache["path"],
                trusted_root_retrieved_at=cache["retrieved_at"],
            )
        verifier = provenance_verifier or platform_authorization.verify_live_github_provenance
        provenance = verifier(
            candidate["bundle_path"],
            candidate["manifest_path"],
            candidate["attestation_path"],
            policy,
        )
        candidate["provenance"] = "verified"
        candidate["verified"] = provenance
    if discovery["historical"]:
        blockers.append("Historical candidate has no production authorization")
    if not discovery["current_main_match"]:
        blockers.append("Candidate commit is not current main")
    if enabled is False:
        blockers.append("Release immutability is disabled")
    elif enabled is not True:
        blockers.append("Release immutability is unknown")
    blockers.append("Publication is not authorized")
    unsigned = platform_promotion.evaluate_unsigned_candidate_eligibility(
        {
            "repository": discovery["repository"],
            "workflow_path": discovery["workflow_path"],
            "event_name": discovery["event_name"],
            "source_ref": discovery["source_ref"],
            "source_commit": discovery["source_commit"],
            "current_main": discovery["current_main"],
            "prerequisites": discovery["prerequisites"],
            "workflow_run_id": discovery["workflow_run_id"],
            "workflow_run_attempt": discovery["workflow_run_attempt"],
            "artifact_name": discovery["artifact_name"],
            "artifact_available": True,
            "artifact_expired": False,
            "structural_validity": candidate.get("structural_validity"),
            "provenance": candidate.get("verified"),
            "verification_dependency_available": True,
            "outage_or_timeout": False,
        }
    )
    status = "Candidate verified" if candidate.get("provenance") == "verified" else "Candidate ineligible"
    if blockers:
        status = "Publication blocked"
    summary = {
        "repository": discovery["repository"],
        "channel": "production",
        "action": "deploy",
        "source_commit": discovery["source_commit"],
        "source_tree": candidate.get("source_tree") or discovery.get("source_tree"),
        "workflow_run_id": discovery["workflow_run_id"],
        "workflow_run_attempt": discovery["workflow_run_attempt"],
        "candidate_status": "verified" if candidate.get("structural_validity") == "accepted" else candidate.get("structural_validity"),
        "provenance_status": candidate.get("provenance"),
        "bundle_sha256": candidate.get("bundle_sha256", "unavailable"),
        "release_tag": "unassigned",
        "sequence": "unassigned",
        "expires_at": "none",
        "current_main_status": "match" if discovery["current_main_match"] else "drift",
        "immutability_status": "enabled" if enabled is True else "disabled" if enabled is False else "unknown",
        "authorization_status": "absent",
        "publication_status": "not authorized",
        "status": status,
        "blockers": blockers,
        "unsigned_eligible": unsigned["eligible"],
        "github_write_authorized": False,
        "publication_authorized": False,
        "discovery": discovery,
        "candidate": {key: value for key, value in candidate.items() if key != "verified"},
    }
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read-only production release preparation")
    sub = parser.add_subparsers(dest="command", required=True)
    inspect = sub.add_parser("inspect", help="Discover and inspect an eligible candidate")
    inspect.add_argument("--historical", action="store_true", help="Inspect the accepted historical candidate")
    inspect.add_argument("--work-dir", help="Temporary working directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "inspect":
        raise ReleaseError("Unsupported command")
    created = args.work_dir is None
    work_dir = pathlib.Path(args.work_dir) if args.work_dir else pathlib.Path(tempfile.mkdtemp(prefix="platform-release-"))
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        summary = inspect_live_candidate(historical=bool(args.historical), work_dir=work_dir)
        sys.stdout.write(format_operator_summary(summary))
        return 0
    except (ReleaseError, platform_authorization.AuthorizationError, platform_candidate.CandidateError) as exc:
        sys.stderr.write(f"Release preparation failed: {exc}\n")
        return 1
    finally:
        if created:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
