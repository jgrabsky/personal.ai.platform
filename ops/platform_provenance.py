#!/usr/bin/env python3
"""Official GitHub CLI attestation verification for candidate provenance.

Successful provenance verification is not production authorization.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_candidate


SLSA_PREDICATE_V1 = "https://slsa.dev/provenance/v1"
GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_GH_TIMEOUT_S = 60
MAX_VERIFY_OUTPUT_BYTES = 1024 * 1024
MAX_TRUST_ROOT_BYTES = 256 * 1024
DEFAULT_TRUST_ROOT_MAX_AGE = timedelta(days=7)
TRUST_ROOT_REFRESH_INTERVAL = timedelta(hours=24)
TRUST_ROOT_META_FILENAME = "trusted_root.meta.json"
RUN_INVOCATION_RE = re.compile(
    r"^https://github\.com/(?P<repo>[^/]+/[^/]+)/actions/runs/(?P<run>[1-9][0-9]*)/attempts/(?P<attempt>[1-9][0-9]*)$"
)
AUTH_ENV_KEYS = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
)
Runner = Callable[..., subprocess.CompletedProcess[bytes]]


class ProvenanceError(platform_authorization.AuthorizationError):
    """Raised when live provenance verification fails closed."""


@dataclass(frozen=True)
class LiveProvenancePolicy:
    """Independently supplied verification policy. Never loaded from a candidate."""

    gh_executable: str
    source_commit: str
    source_tree: str
    clock: platform_authorization.TrustedClock
    repository: str = platform_authorization.EXPECTED_REPOSITORY
    repository_id: int = platform_authorization.EXPECTED_REPOSITORY_ID
    signer_workflow: str = platform_authorization.EXPECTED_SIGNER_WORKFLOW
    workflow_path: str = platform_authorization.EXPECTED_WORKFLOW_REF
    source_ref: str = platform_authorization.EXPECTED_REF
    event_name: str = platform_authorization.EXPECTED_EVENT
    workflow_run_id: str | None = None
    workflow_run_attempt: str | None = None
    require_github_hosted_runner: bool = True
    portable_bundle_path: pathlib.Path | None = None
    trusted_root_path: pathlib.Path | None = None
    trusted_root_retrieved_at: datetime | None = None
    max_trusted_root_age: timedelta = DEFAULT_TRUST_ROOT_MAX_AGE
    credential_free: bool = False
    isolated_gh_config_dir: pathlib.Path | None = None
    timeout_s: float = DEFAULT_GH_TIMEOUT_S
    runner: Runner | None = None
    require_integrity: bool = False
    gh_pin: str | None = None


def resolve_gh(explicit: str | None = None) -> str:
    candidate = explicit or shutil.which("gh")
    if not candidate:
        raise ProvenanceError("Verification tool is unavailable")
    path = pathlib.Path(candidate)
    if not path.is_file():
        raise ProvenanceError("Verification tool is unavailable")
    return str(path)


def resolve_policy_gh(policy: LiveProvenancePolicy) -> str:
    if policy.require_integrity:
        import platform_gh_integrity

        try:
            return platform_gh_integrity.require_protected_gh(
                policy.gh_executable,
                policy.gh_pin or str(platform_gh_integrity.OPERATIONAL_PIN),
            )
        except platform_gh_integrity.GhIntegrityError as exc:
            raise ProvenanceError(str(exc)) from exc
    return resolve_gh(policy.gh_executable)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for key, value in pairs:
        if key in payload:
            raise ProvenanceError("Verification output contains duplicate keys")
        payload[key] = value
    return payload


def _require_regular_file(path: pathlib.Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise ProvenanceError(f"{label} is missing")


def _gh_env(policy: LiveProvenancePolicy) -> dict[str, str]:
    env = os.environ.copy()
    env["GH_PAGER"] = "cat"
    env["PAGER"] = "cat"
    env["GH_PROMPT_DISABLED"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if policy.credential_free:
        for key in AUTH_ENV_KEYS:
            env.pop(key, None)
        if policy.isolated_gh_config_dir is None:
            raise ProvenanceError("Credential-free verification requires an isolated CLI configuration")
        env["GH_CONFIG_DIR"] = str(policy.isolated_gh_config_dir)
        env["GH_NO_UPDATE_NOTIFIER"] = "1"
    return env


def _run_gh(
    argv: list[str],
    *,
    policy: LiveProvenancePolicy,
) -> subprocess.CompletedProcess[bytes]:
    runner = policy.runner or subprocess.run
    if policy.require_integrity:
        tool = resolve_policy_gh(policy)
        if not argv or argv[0] != tool:
            argv = [tool, *argv[1:]]
    try:
        return runner(
            argv,
            check=False,
            capture_output=True,
            timeout=policy.timeout_s,
            env=_gh_env(policy),
        )
    except FileNotFoundError as exc:
        raise ProvenanceError("Verification tool is unavailable") from exc
    except subprocess.TimeoutExpired as exc:
        raise ProvenanceError("Provenance verification timed out") from exc
    except OSError as exc:
        raise ProvenanceError("Provenance verification failed") from exc


def validate_trusted_root(
    path: pathlib.Path,
    *,
    retrieved_at: datetime | None,
    clock: platform_authorization.TrustedClock,
    max_age: timedelta,
) -> None:
    _require_regular_file(path, "Trusted root")
    size = path.stat().st_size
    if size <= 0 or size > MAX_TRUST_ROOT_BYTES:
        raise ProvenanceError("Trusted root material is missing or invalid")
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
        raise ProvenanceError("Trusted root material is missing or invalid")
    lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
    if not lines:
        raise ProvenanceError("Trusted root material is missing or invalid")
    for line in lines:
        try:
            loaded = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError, ProvenanceError) as exc:
            raise ProvenanceError("Trusted root material is missing or invalid") from exc
        if not isinstance(loaded, dict) or "mediaType" not in loaded:
            raise ProvenanceError("Trusted root material is missing or invalid")
    if not clock.reliable or clock.now.tzinfo is None:
        raise ProvenanceError("Trusted clock is unreliable")
    if retrieved_at is None or retrieved_at.tzinfo is None:
        raise ProvenanceError("Trusted root freshness cannot be established")
    age = clock.now.astimezone(timezone.utc) - retrieved_at.astimezone(timezone.utc)
    if age < timedelta(0) or age >= max_age:
        raise ProvenanceError("Trusted root material is stale")


def fetch_trusted_root(
    destination: pathlib.Path,
    policy: LiveProvenancePolicy,
) -> datetime:
    tool = resolve_policy_gh(policy)
    result = _run_gh([tool, "attestation", "trusted-root"], policy=policy)
    if result.returncode != 0:
        raise ProvenanceError("Trusted root refresh is unavailable")
    payload = result.stdout or b""
    if not payload or len(payload) > MAX_TRUST_ROOT_BYTES:
        raise ProvenanceError("Trusted root refresh is unavailable")
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.write_bytes(payload)
    retrieved_at = policy.clock.now.astimezone(timezone.utc)
    try:
        validate_trusted_root(
            temporary,
            retrieved_at=retrieved_at,
            clock=policy.clock,
            max_age=policy.max_trusted_root_age,
        )
        temporary.replace(destination)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise
    return retrieved_at


def _root_digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_trusted_root_metadata(
    cache_dir: pathlib.Path,
    *,
    retrieved_at: datetime,
    digest: str,
    source: str,
) -> None:
    payload = {
        "digest": digest,
        "retrieved_at": retrieved_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
    }
    (cache_dir / TRUST_ROOT_META_FILENAME).write_bytes(platform_candidate.canonical_json_bytes(payload))


def load_trusted_root_cache(
    cache_dir: pathlib.Path,
    clock: platform_authorization.TrustedClock,
) -> dict[str, Any]:
    root_path = cache_dir / "trusted_root.jsonl"
    meta_path = cache_dir / TRUST_ROOT_META_FILENAME
    if not root_path.is_file() or root_path.is_symlink() or not meta_path.is_file() or meta_path.is_symlink():
        raise ProvenanceError("Trusted root cache is missing")
    try:
        metadata = json.loads(meta_path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ProvenanceError) as exc:
        raise ProvenanceError("Trusted root cache metadata is invalid") from exc
    if not isinstance(metadata, dict) or set(metadata) != {"digest", "retrieved_at", "source"}:
        raise ProvenanceError("Trusted root cache metadata is invalid")
    if metadata.get("source") != "gh-attestation-trusted-root":
        raise ProvenanceError("Trusted root source is not trusted")
    retrieved_at = platform_authorization.parse_utc_timestamp(str(metadata["retrieved_at"]), "retrieved_at")
    digest = str(metadata["digest"])
    if digest != _root_digest(root_path):
        raise ProvenanceError("Trusted root cache digest does not match metadata")
    validate_trusted_root(
        root_path,
        retrieved_at=retrieved_at,
        clock=clock,
        max_age=DEFAULT_TRUST_ROOT_MAX_AGE,
    )
    return {
        "path": root_path,
        "retrieved_at": retrieved_at,
        "digest": digest,
        "source": metadata["source"],
    }


def evaluate_trusted_root_cache(
    cache_dir: pathlib.Path,
    policy: LiveProvenancePolicy,
    *,
    refresh: bool = True,
) -> dict[str, Any]:
    if not policy.clock.reliable or policy.clock.now.tzinfo is None:
        raise ProvenanceError("Trusted clock is unreliable")
    cache: dict[str, Any] | None
    try:
        cache = load_trusted_root_cache(cache_dir, policy.clock)
    except ProvenanceError:
        cache = None
    now = policy.clock.now.astimezone(timezone.utc)
    refresh_due = cache is None or (now - cache["retrieved_at"]) >= TRUST_ROOT_REFRESH_INTERVAL
    if cache is not None and not refresh_due:
        return {**cache, "refresh": "not-due", "usable": True}
    if not refresh:
        if cache is None:
            raise ProvenanceError("Trusted root cache is missing")
        return {**cache, "refresh": "due", "usable": True}
    cache_dir.mkdir(parents=True, exist_ok=True)
    staging = cache_dir / "trusted_root.refresh.jsonl"
    try:
        retrieved_at = fetch_trusted_root(staging, policy)
        digest = _root_digest(staging)
        staging.replace(cache_dir / "trusted_root.jsonl")
        write_trusted_root_metadata(
            cache_dir,
            retrieved_at=retrieved_at,
            digest=digest,
            source="gh-attestation-trusted-root",
        )
        loaded = load_trusted_root_cache(cache_dir, policy.clock)
        return {**loaded, "refresh": "replaced", "usable": True}
    except Exception as exc:
        if staging.exists():
            staging.unlink()
        if cache is None:
            raise ProvenanceError("Trusted root refresh is unavailable") from exc
        age = now - cache["retrieved_at"]
        if age >= DEFAULT_TRUST_ROOT_MAX_AGE:
            raise ProvenanceError("Trusted root material is stale") from exc
        return {**cache, "refresh": "failed-cache-retained", "usable": True}


def _parse_verify_output(payload: bytes) -> dict[str, Any]:
    if not payload:
        raise ProvenanceError("Verification result is empty")
    if len(payload) > MAX_VERIFY_OUTPUT_BYTES:
        raise ProvenanceError("Verification output is excessive")
    try:
        loaded = json.loads(payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except ProvenanceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProvenanceError("Verification output is malformed") from exc
    if not isinstance(loaded, list) or not loaded:
        raise ProvenanceError("Verification result is empty")
    if len(loaded) != 1:
        raise ProvenanceError("Verification result is ambiguous")
    item = loaded[0]
    if not isinstance(item, dict) or "verificationResult" not in item:
        raise ProvenanceError("Verification result structure is unexpected")
    result = item["verificationResult"]
    if not isinstance(result, dict):
        raise ProvenanceError("Verification result structure is unexpected")
    return result


def _certificate(result: Mapping[str, Any]) -> dict[str, Any]:
    signature = result.get("signature")
    if not isinstance(signature, dict):
        raise ProvenanceError("Verified certificate claims are missing")
    certificate = signature.get("certificate")
    if not isinstance(certificate, dict):
        raise ProvenanceError("Verified certificate claims are missing")
    timestamps = result.get("verifiedTimestamps")
    if not isinstance(timestamps, list) or not timestamps:
        raise ProvenanceError("Verified timestamps are missing")
    return certificate


def _require_cert_str(certificate: Mapping[str, Any], key: str) -> str:
    value = certificate.get(key)
    if not isinstance(value, str) or not value:
        raise ProvenanceError("Required verified claims are missing")
    return value


def _parse_run_invocation(uri: str, repository: str) -> tuple[str, str]:
    match = RUN_INVOCATION_RE.fullmatch(uri)
    if match is None or match.group("repo") != repository:
        raise ProvenanceError("Verified workflow run identity is invalid")
    return match.group("run"), match.group("attempt")


def _statement_subjects(result: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    statement = result.get("statement")
    if not isinstance(statement, dict):
        raise ProvenanceError("Verified statement is missing")
    if statement.get("predicateType") != SLSA_PREDICATE_V1:
        raise ProvenanceError("Verified predicate type is not trusted")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 2:
        raise ProvenanceError("Verified statement subjects are incomplete")
    parsed: list[tuple[str, str]] = []
    for subject in subjects:
        if not isinstance(subject, dict):
            raise ProvenanceError("Verified statement subjects are incomplete")
        name = subject.get("name")
        digest = subject.get("digest")
        if not isinstance(name, str) or not name or not isinstance(digest, dict):
            raise ProvenanceError("Verified statement subjects are incomplete")
        sha256 = digest.get("sha256")
        if not isinstance(sha256, str) or not platform_candidate.SHA256_RE.fullmatch(sha256):
            raise ProvenanceError("Verified subject digest is invalid")
        parsed.append((name, sha256))
    names = [item[0] for item in parsed]
    if len(set(names)) != 2:
        raise ProvenanceError("Verified statement subjects are ambiguous")
    return tuple(parsed)


def _statement_identity(result: Mapping[str, Any]) -> str:
    statement = result.get("statement")
    encoded = json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _verify_subject(
    artifact_path: pathlib.Path,
    policy: LiveProvenancePolicy,
) -> dict[str, Any]:
    tool = resolve_policy_gh(policy)
    argv = [
        tool,
        "attestation",
        "verify",
        str(artifact_path),
        "--repo",
        policy.repository,
        "--signer-workflow",
        policy.signer_workflow,
        "--source-digest",
        policy.source_commit,
        "--source-ref",
        policy.source_ref,
        "--predicate-type",
        SLSA_PREDICATE_V1,
        "--format",
        "json",
    ]
    if policy.require_github_hosted_runner:
        argv.append("--deny-self-hosted-runners")
    if policy.portable_bundle_path is not None:
        argv.extend(["--bundle", str(policy.portable_bundle_path)])
    if policy.trusted_root_path is not None:
        argv.extend(["--custom-trusted-root", str(policy.trusted_root_path)])
    result = _run_gh(argv, policy=policy)
    if result.returncode != 0:
        raise ProvenanceError("GitHub attestation verification failed")
    return _parse_verify_output(result.stdout or b"")


def _reconcile_certificate(
    certificate: Mapping[str, Any],
    policy: LiveProvenancePolicy,
) -> dict[str, str]:
    repository = _require_cert_str(certificate, "githubWorkflowRepository")
    source_uri = _require_cert_str(certificate, "sourceRepositoryURI")
    repository_id = _require_cert_str(certificate, "sourceRepositoryIdentifier")
    source_commit = _require_cert_str(certificate, "sourceRepositoryDigest")
    source_ref = _require_cert_str(certificate, "sourceRepositoryRef")
    event_name = _require_cert_str(certificate, "githubWorkflowTrigger")
    runner = _require_cert_str(certificate, "runnerEnvironment")
    issuer = _require_cert_str(certificate, "issuer")
    san = _require_cert_str(certificate, "subjectAlternativeName")
    signer_uri = _require_cert_str(certificate, "buildSignerURI")
    invocation = _require_cert_str(certificate, "runInvocationURI")
    expected_san = f"https://github.com/{policy.signer_workflow}@{policy.source_ref}"
    if repository != policy.repository or source_uri != f"https://github.com/{policy.repository}":
        raise ProvenanceError("Verified repository identity does not match")
    if repository_id != str(policy.repository_id):
        raise ProvenanceError("Verified repository ID does not match")
    if source_commit != policy.source_commit:
        raise ProvenanceError("Verified source commit does not match")
    if source_ref != policy.source_ref:
        raise ProvenanceError("Verified source ref is not trusted")
    if event_name != policy.event_name:
        raise ProvenanceError("Verified event is not a trusted push")
    if policy.require_github_hosted_runner and runner != "github-hosted":
        raise ProvenanceError("Verified runner is not GitHub-hosted")
    if issuer != GITHUB_OIDC_ISSUER:
        raise ProvenanceError("Verified certificate issuer is not trusted")
    if san != expected_san or signer_uri != expected_san:
        raise ProvenanceError("Verified signer workflow is not trusted")
    verified_workflow_path = san.removeprefix("https://github.com/")
    if verified_workflow_path != policy.workflow_path:
        raise ProvenanceError("Verified workflow identity does not match")
    run_id, attempt = _parse_run_invocation(invocation, policy.repository)
    if policy.workflow_run_id is not None and run_id != policy.workflow_run_id:
        raise ProvenanceError("Verified workflow run ID does not match")
    if policy.workflow_run_attempt is not None and attempt != policy.workflow_run_attempt:
        raise ProvenanceError("Verified workflow run attempt does not match")
    return {
        "repository": repository,
        "repository_id": repository_id,
        "source_commit": source_commit,
        "source_ref": source_ref,
        "event_name": event_name,
        "runner_environment": runner,
        "workflow_run_id": run_id,
        "workflow_run_attempt": attempt,
        "workflow_path": verified_workflow_path,
        "signer_workflow": policy.signer_workflow,
    }


def verify_live_github_provenance(
    bundle_path: pathlib.Path | None = None,
    manifest_path: pathlib.Path | None = None,
    attestation_path: pathlib.Path | None = None,
    policy: LiveProvenancePolicy | None = None,
    **_ignored: Any,
) -> platform_authorization.VerifiedProvenance:
    if bundle_path is None or manifest_path is None or policy is None:
        raise ProvenanceError("Live GitHub provenance verification inputs are incomplete")
    if not isinstance(policy, LiveProvenancePolicy):
        raise ProvenanceError("Provenance claims are not independently verified")
    _require_regular_file(bundle_path, "Candidate bundle")
    _require_regular_file(manifest_path, "Candidate manifest")
    if policy.portable_bundle_path is not None:
        _require_regular_file(policy.portable_bundle_path, "Portable attestation")
        if attestation_path is not None and attestation_path.resolve() != policy.portable_bundle_path.resolve():
            raise ProvenanceError("Portable attestation path does not match trusted policy")
    elif attestation_path is not None:
        raise ProvenanceError("Portable attestation was supplied without trusted policy")
    if policy.trusted_root_path is not None:
        validate_trusted_root(
            policy.trusted_root_path,
            retrieved_at=policy.trusted_root_retrieved_at,
            clock=policy.clock,
            max_age=policy.max_trusted_root_age,
        )
    elif policy.credential_free:
        raise ProvenanceError("Trusted root material is missing or invalid")

    bundle_digest = platform_candidate.sha256_file(bundle_path)
    manifest_digest = platform_candidate.sha256_file(manifest_path)
    bundle_result = _verify_subject(bundle_path, policy)
    manifest_result = _verify_subject(manifest_path, policy)
    bundle_subjects = _statement_subjects(bundle_result)
    manifest_subjects = _statement_subjects(manifest_result)
    if bundle_subjects != manifest_subjects:
        raise ProvenanceError("Bundle and manifest provenance statements are unrelated")
    if _statement_identity(bundle_result) != _statement_identity(manifest_result):
        raise ProvenanceError("Bundle and manifest provenance statements are unrelated")
    expected_subjects = {
        bundle_path.name: bundle_digest,
        manifest_path.name: manifest_digest,
    }
    observed = dict(bundle_subjects)
    if observed != expected_subjects:
        raise ProvenanceError("Verified attestation subjects do not match candidate bytes")

    bundle_claims = _reconcile_certificate(_certificate(bundle_result), policy)
    manifest_claims = _reconcile_certificate(_certificate(manifest_result), policy)
    if bundle_claims != manifest_claims:
        raise ProvenanceError("Bundle and manifest certificate claims conflict")

    try:
        validated = platform_candidate.validate_independent_artifact(
            bundle_path,
            manifest_path,
            expected_commit=policy.source_commit,
            expected_tree=policy.source_tree,
            expected_repository=policy.repository,
            context="hosted",
        )
        manifest = platform_candidate.load_manifest(manifest_path)
    except platform_candidate.CandidateError as exc:
        raise ProvenanceError("Candidate structure is invalid") from exc
    verified_tree = str(validated["tree"])
    if verified_tree != policy.source_tree or manifest["source_tree"] != verified_tree:
        raise ProvenanceError("Verified source tree does not match")
    if manifest["workflow_run_id"] != bundle_claims["workflow_run_id"]:
        raise ProvenanceError("Manifest workflow run ID does not match verified provenance")
    if manifest["workflow_run_attempt"] != bundle_claims["workflow_run_attempt"]:
        raise ProvenanceError("Manifest workflow run attempt does not match verified provenance")
    if manifest["event_name"] != bundle_claims["event_name"]:
        raise ProvenanceError("Manifest event does not match verified provenance")
    if manifest["source_ref"] != bundle_claims["source_ref"]:
        raise ProvenanceError("Manifest source ref does not match verified provenance")
    if manifest["workflow_path"] != policy.workflow_path:
        raise ProvenanceError("Manifest workflow identity does not match trusted policy")

    return platform_authorization.VerifiedProvenance(
        seal=platform_authorization._PROVENANCE_SEAL,
        repository=bundle_claims["repository"],
        repository_id=int(bundle_claims["repository_id"]),
        workflow_path=bundle_claims["workflow_path"],
        signer_workflow=bundle_claims["signer_workflow"],
        source_commit=bundle_claims["source_commit"],
        source_tree=verified_tree,
        source_ref=bundle_claims["source_ref"],
        event_name=bundle_claims["event_name"],
        workflow_run_id=bundle_claims["workflow_run_id"],
        workflow_run_attempt=bundle_claims["workflow_run_attempt"],
        runner_environment=bundle_claims["runner_environment"],
        bundle_sha256=bundle_digest,
        manifest_sha256=manifest_digest,
        subjects=("bundle", "manifest"),
    )
