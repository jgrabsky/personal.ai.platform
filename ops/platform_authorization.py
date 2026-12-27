#!/usr/bin/env python3
"""Independent production authorization contract and signature verification.

A verified signature is not deployment execution. Live GitHub CLI attestation
verification establishes provenance only.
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
from typing import Any, Mapping

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_candidate


AUTHORIZATION_SCHEMA_VERSION = 1
AUTHORIZATION_KIND = "production-approval"
PRODUCTION_CHANNEL = "production"
PRODUCTION_NAMESPACE = "production-approval@personal.ai.platform"
EXPECTED_REPOSITORY = platform_candidate.EXPECTED_REPOSITORY
EXPECTED_REPOSITORY_ID = 1506332042
EXPECTED_REF = platform_candidate.EXPECTED_REF
EXPECTED_WORKFLOW_REF = platform_candidate.EXPECTED_WORKFLOW_REF
EXPECTED_SIGNER_WORKFLOW = platform_candidate.EXPECTED_SIGNER_WORKFLOW
EXPECTED_EVENT = platform_candidate.EXPECTED_EVENT
ATTESTATION_FILENAME = "attestation.sigstore.json"
APPROVAL_FILENAME = "approval.json"
APPROVAL_SIGNATURE_FILENAME = "approval.json.sig"
MAX_APPROVAL_BYTES = 16 * 1024
MAX_SIGNATURE_BYTES = 8 * 1024
MAX_TRUST_FILE_BYTES = 64 * 1024
KRL_MAGIC = b"SSHKRL\n\x00"
MAX_AUTHORIZATION_LIFETIME = timedelta(days=7)
MAX_CLOCK_SKEW = timedelta(minutes=5)
SSH_KEYGEN_TIMEOUT_S = 15
ALLOWED_ACTIONS = ("deploy", "rollback")
APPROVAL_ID_RE = re.compile(r"^[0-9a-f]{32}$")
UTC_TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
SHA_RE = platform_candidate.SHA_RE
SHA256_RE = platform_candidate.SHA256_RE
POSITIVE_INT_RE = platform_candidate.POSITIVE_INT_RE
REQUIRED_APPROVAL_FIELDS = {
    "schema_version": int,
    "kind": str,
    "repository": str,
    "repository_id": int,
    "channel": str,
    "release_tag": str,
    "action": str,
    "source_commit": str,
    "source_tree": str,
    "source_ref": str,
    "workflow_path": str,
    "workflow_run_id": str,
    "workflow_run_attempt": str,
    "bundle_filename": str,
    "bundle_byte_size": int,
    "bundle_sha256": str,
    "manifest_filename": str,
    "manifest_sha256": str,
    "attestation_filename": str,
    "attestation_sha256": str,
    "sequence": int,
    "approval_id": str,
    "issued_at": str,
    "expires_at": str,
    "signer_key_id": str,
    "previous_bundle_sha256": (str, type(None)),
}
_PROVENANCE_SEAL = object()


class AuthorizationError(Exception):
    """Raised when authorization, signature or provenance checks fail closed."""


@dataclass(frozen=True)
class TrustedClock:
    """Independently supplied UTC clock. Unreliable clocks fail closed."""

    now: datetime
    reliable: bool = True


@dataclass(frozen=True)
class TrustPolicy:
    """Independently provisioned verification policy. Never loaded from a candidate."""

    signer_identity: str
    namespace: str
    allowed_signers_path: pathlib.Path
    revoked_signers_path: pathlib.Path | None
    ssh_keygen: str
    repository: str = EXPECTED_REPOSITORY
    repository_id: int = EXPECTED_REPOSITORY_ID
    channel: str = PRODUCTION_CHANNEL
    workflow_path: str = EXPECTED_WORKFLOW_REF
    source_ref: str = EXPECTED_REF
    event_name: str = EXPECTED_EVENT
    require_github_hosted_runner: bool = True


@dataclass(frozen=True)
class VerifiedProvenance:
    """Cryptographically verified provenance claims from a trusted adapter."""

    seal: object
    repository: str
    repository_id: int
    workflow_path: str
    signer_workflow: str
    source_commit: str
    source_tree: str
    source_ref: str
    event_name: str
    workflow_run_id: str
    workflow_run_attempt: str
    runner_environment: str
    bundle_sha256: str
    manifest_sha256: str
    subjects: tuple[str, str]


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return platform_candidate.canonical_json_bytes(payload)


def sha256_file(path: pathlib.Path) -> str:
    return platform_candidate.sha256_file(path)


def release_tag_for_sequence(sequence: int) -> str:
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise AuthorizationError("Authorization sequence is invalid")
    return f"prod-{sequence}"


def parse_utc_timestamp(value: str, label: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIMESTAMP_RE.fullmatch(value):
        raise AuthorizationError(f"{label} is not a canonical UTC timestamp")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise AuthorizationError(f"{label} is not a valid UTC timestamp") from exc
    return parsed


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for key, value in pairs:
        if key in payload:
            raise AuthorizationError("Authorization JSON contains duplicate keys")
        payload[key] = value
    return payload


def _require_exact_type(value: Any, expected: Any, label: str) -> None:
    if expected == (str, type(None)):
        if value is not None and not isinstance(value, str):
            raise AuthorizationError(f"{label} has an invalid type")
        return
    if expected is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise AuthorizationError(f"{label} has an invalid type")
        return
    if not isinstance(value, expected):
        raise AuthorizationError(f"{label} has an invalid type")


def load_canonical_approval_bytes(payload: bytes) -> dict[str, Any]:
    if not isinstance(payload, (bytes, bytearray)):
        raise AuthorizationError("Authorization bytes are missing")
    if len(payload) == 0 or len(payload) > MAX_APPROVAL_BYTES:
        raise AuthorizationError("Authorization input size is invalid")
    if payload.startswith(b"\xef\xbb\xbf") or b"\r" in payload:
        raise AuthorizationError("Authorization encoding is invalid")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuthorizationError("Authorization encoding is invalid") from exc
    try:
        loaded = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except AuthorizationError:
        raise
    except json.JSONDecodeError as exc:
        raise AuthorizationError("Authorization JSON is invalid") from exc
    if not isinstance(loaded, dict):
        raise AuthorizationError("Authorization structure is invalid")
    unexpected = sorted(set(loaded) - set(REQUIRED_APPROVAL_FIELDS))
    missing = sorted(set(REQUIRED_APPROVAL_FIELDS) - set(loaded))
    if unexpected:
        raise AuthorizationError("Authorization contains unexpected fields")
    if missing:
        raise AuthorizationError("Authorization is missing required fields")
    for key, expected in REQUIRED_APPROVAL_FIELDS.items():
        _require_exact_type(loaded[key], expected, key)
    validate_approval_fields(loaded)
    canonical = canonical_json_bytes(loaded)
    if canonical != payload:
        raise AuthorizationError("Authorization bytes are not canonical")
    return loaded


def load_canonical_approval(path: pathlib.Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise AuthorizationError("Authorization file is missing")
    size = path.stat().st_size
    if size <= 0 or size > MAX_APPROVAL_BYTES:
        raise AuthorizationError("Authorization input size is invalid")
    return load_canonical_approval_bytes(path.read_bytes())


def validate_approval_fields(approval: Mapping[str, Any]) -> None:
    if approval["schema_version"] != AUTHORIZATION_SCHEMA_VERSION:
        raise AuthorizationError("Authorization schema version is unsupported")
    if approval["kind"] != AUTHORIZATION_KIND:
        raise AuthorizationError("Authorization kind is invalid")
    if approval["repository"] != EXPECTED_REPOSITORY:
        raise AuthorizationError("Authorization repository identity is invalid")
    if approval["repository_id"] != EXPECTED_REPOSITORY_ID:
        raise AuthorizationError("Authorization repository ID is invalid")
    if approval["channel"] != PRODUCTION_CHANNEL:
        raise AuthorizationError("Authorization channel is invalid")
    if approval["action"] not in ALLOWED_ACTIONS:
        raise AuthorizationError("Authorization action is invalid")
    if approval["sequence"] < 1:
        raise AuthorizationError("Authorization sequence is invalid")
    if approval["release_tag"] != release_tag_for_sequence(approval["sequence"]):
        raise AuthorizationError("Authorization release identity is invalid")
    if not SHA_RE.fullmatch(approval["source_commit"]):
        raise AuthorizationError("Authorization source commit is invalid")
    if not SHA_RE.fullmatch(approval["source_tree"]):
        raise AuthorizationError("Authorization source tree is invalid")
    if approval["source_ref"] != EXPECTED_REF:
        raise AuthorizationError("Authorization source ref is invalid")
    if approval["workflow_path"] != EXPECTED_WORKFLOW_REF:
        raise AuthorizationError("Authorization workflow identity is invalid")
    if not POSITIVE_INT_RE.fullmatch(approval["workflow_run_id"]):
        raise AuthorizationError("Authorization workflow run ID is invalid")
    if not POSITIVE_INT_RE.fullmatch(approval["workflow_run_attempt"]):
        raise AuthorizationError("Authorization workflow run attempt is invalid")
    if approval["bundle_filename"] != platform_candidate.bundle_filename(approval["source_commit"]):
        raise AuthorizationError("Authorization bundle filename is invalid")
    if approval["manifest_filename"] != platform_candidate.manifest_filename(approval["source_commit"]):
        raise AuthorizationError("Authorization manifest filename is invalid")
    if approval["attestation_filename"] != ATTESTATION_FILENAME:
        raise AuthorizationError("Authorization attestation filename is invalid")
    if approval["bundle_byte_size"] < 1:
        raise AuthorizationError("Authorization bundle size is invalid")
    for digest_field in (
        "bundle_sha256",
        "manifest_sha256",
        "attestation_sha256",
        "signer_key_id",
    ):
        if not SHA256_RE.fullmatch(approval[digest_field]):
            raise AuthorizationError("Authorization digest is invalid")
    if not APPROVAL_ID_RE.fullmatch(approval["approval_id"]):
        raise AuthorizationError("Authorization identity is invalid")
    issued_at = parse_utc_timestamp(approval["issued_at"], "issued_at")
    expires_at = parse_utc_timestamp(approval["expires_at"], "expires_at")
    if expires_at <= issued_at:
        raise AuthorizationError("Authorization expiration is invalid")
    if expires_at - issued_at > MAX_AUTHORIZATION_LIFETIME:
        raise AuthorizationError("Authorization lifetime exceeds seven days")
    previous = approval["previous_bundle_sha256"]
    if approval["action"] == "deploy":
        if previous is not None:
            raise AuthorizationError("Deploy authorization cannot declare rollback preconditions")
    else:
        if not isinstance(previous, str) or not SHA256_RE.fullmatch(previous):
            raise AuthorizationError("Rollback authorization is missing a valid prior bundle digest")
        if previous == approval["bundle_sha256"]:
            raise AuthorizationError("Rollback authorization must name a different prior bundle")


def build_approval(
    *,
    source_commit: str,
    source_tree: str,
    workflow_run_id: str,
    workflow_run_attempt: str,
    bundle_path: pathlib.Path,
    manifest_path: pathlib.Path,
    attestation_path: pathlib.Path,
    sequence: int,
    approval_id: str,
    issued_at: str,
    expires_at: str,
    signer_key_id: str,
    action: str = "deploy",
    previous_bundle_sha256: str | None = None,
) -> dict[str, Any]:
    approval = {
        "schema_version": AUTHORIZATION_SCHEMA_VERSION,
        "kind": AUTHORIZATION_KIND,
        "repository": EXPECTED_REPOSITORY,
        "repository_id": EXPECTED_REPOSITORY_ID,
        "channel": PRODUCTION_CHANNEL,
        "release_tag": release_tag_for_sequence(sequence),
        "action": action,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "source_ref": EXPECTED_REF,
        "workflow_path": EXPECTED_WORKFLOW_REF,
        "workflow_run_id": str(workflow_run_id),
        "workflow_run_attempt": str(workflow_run_attempt),
        "bundle_filename": bundle_path.name,
        "bundle_byte_size": bundle_path.stat().st_size,
        "bundle_sha256": sha256_file(bundle_path),
        "manifest_filename": manifest_path.name,
        "manifest_sha256": sha256_file(manifest_path),
        "attestation_filename": attestation_path.name,
        "attestation_sha256": sha256_file(attestation_path),
        "sequence": sequence,
        "approval_id": approval_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "signer_key_id": signer_key_id,
        "previous_bundle_sha256": previous_bundle_sha256,
    }
    validate_approval_fields(approval)
    return approval


def resolve_ssh_keygen(explicit: str | None = None) -> str:
    candidate = explicit or shutil.which("ssh-keygen")
    if not candidate:
        raise AuthorizationError("Verification tool is unavailable")
    path = pathlib.Path(candidate)
    if not path.is_file():
        raise AuthorizationError("Verification tool is unavailable")
    return str(path)


def _ssh_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("SSH_AUTH_SOCK", None)
    env.pop("SSH_AGENT_PID", None)
    env["SSH_AUTH_SOCK"] = ""
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _read_trust_file(path: pathlib.Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise AuthorizationError(f"{label} is missing or invalid")
    size = path.stat().st_size
    if size <= 0 or size > MAX_TRUST_FILE_BYTES:
        raise AuthorizationError(f"{label} is missing or invalid")


def _run_ssh_keygen(
    argv: list[str],
    *,
    timeout_s: float,
    stdin: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            argv,
            input=stdin,
            check=False,
            capture_output=True,
            timeout=timeout_s,
            env=_ssh_env(),
        )
    except FileNotFoundError as exc:
        raise AuthorizationError("Verification tool is unavailable") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuthorizationError("Signature verification timed out") from exc
    except OSError as exc:
        raise AuthorizationError("Signature verification failed") from exc


def signer_key_id_from_public_key_line(public_key_line: str) -> str:
    parts = public_key_line.strip().split()
    try:
        index = parts.index("ssh-ed25519")
    except ValueError as exc:
        raise AuthorizationError("Trusted public key is invalid") from exc
    if index + 1 >= len(parts):
        raise AuthorizationError("Trusted public key is invalid")
    return hashlib.sha256(f"ssh-ed25519 {parts[index + 1]}".encode("ascii")).hexdigest()


def _allowed_signer_identities(line: str) -> list[str]:
    parts = line.strip().split()
    if not parts or parts[0].startswith("#"):
        return []
    principals = parts[0]
    if "=" in principals:
        for part in parts:
            if part.startswith("namespaces=") or "=" in part:
                continue
            principals = part
            break
    return [item for item in principals.split(",") if item]


def verify_approval_signature(
    approval_bytes: bytes,
    signature_path: pathlib.Path,
    policy: TrustPolicy,
    *,
    timeout_s: float = SSH_KEYGEN_TIMEOUT_S,
) -> None:
    if policy.namespace != PRODUCTION_NAMESPACE:
        raise AuthorizationError("Authorization namespace is invalid")
    if not policy.signer_identity or any(ch.isspace() for ch in policy.signer_identity):
        raise AuthorizationError("Trusted signer identity is invalid")
    _read_trust_file(policy.allowed_signers_path, "Trusted signer policy")
    if policy.revoked_signers_path is not None:
        _read_trust_file(policy.revoked_signers_path, "Revocation policy")
        magic = policy.revoked_signers_path.read_bytes()[: len(KRL_MAGIC)]
        if magic != KRL_MAGIC:
            raise AuthorizationError("Revocation policy is missing or invalid")
    if not signature_path.is_file() or signature_path.is_symlink():
        raise AuthorizationError("Authorization signature is missing")
    signature_size = signature_path.stat().st_size
    if signature_size <= 0 or signature_size > MAX_SIGNATURE_BYTES:
        raise AuthorizationError("Authorization signature size is invalid")
    if len(approval_bytes) == 0 or len(approval_bytes) > MAX_APPROVAL_BYTES:
        raise AuthorizationError("Authorization input size is invalid")
    tool = resolve_ssh_keygen(policy.ssh_keygen)
    argv = [
        tool,
        "-Y",
        "verify",
        "-f",
        str(policy.allowed_signers_path),
        "-I",
        policy.signer_identity,
        "-n",
        policy.namespace,
        "-s",
        str(signature_path),
    ]
    if policy.revoked_signers_path is not None:
        argv.extend(["-r", str(policy.revoked_signers_path)])
    result = _run_ssh_keygen(argv, timeout_s=timeout_s, stdin=approval_bytes)
    if result.returncode != 0:
        raise AuthorizationError("Authorization signature verification failed")


def verify_signed_approval(
    approval_path: pathlib.Path,
    signature_path: pathlib.Path,
    policy: TrustPolicy,
    *,
    timeout_s: float = SSH_KEYGEN_TIMEOUT_S,
) -> dict[str, Any]:
    approval = load_canonical_approval(approval_path)
    verify_approval_signature(
        approval_path.read_bytes(),
        signature_path,
        policy,
        timeout_s=timeout_s,
    )
    allowed = policy.allowed_signers_path.read_text(encoding="utf-8")
    matched = False
    for line in allowed.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if policy.signer_identity not in _allowed_signer_identities(stripped):
            continue
        key_id = signer_key_id_from_public_key_line(stripped)
        if key_id == approval["signer_key_id"]:
            matched = True
            break
    if not matched:
        raise AuthorizationError("Authorization signer key identity does not match trusted policy")
    return approval


def require_verified_provenance(provenance: Any) -> VerifiedProvenance:
    """Accept provenance only from the trusted verifier process boundary.

    The seal marks an object constructed inside this process. It does not isolate
    arbitrary code already executing in the trusted verifier. Production paths
    must obtain provenance from independent GitHub CLI verification. Incomplete
    inputs fail closed.
    """

    if not isinstance(provenance, VerifiedProvenance) or provenance.seal is not _PROVENANCE_SEAL:
        raise AuthorizationError("Provenance claims are not independently verified")
    return provenance


def verify_live_github_provenance(*args: Any, **kwargs: Any) -> VerifiedProvenance:
    """Verify candidate provenance with the official GitHub CLI adapter."""

    import platform_provenance

    return platform_provenance.verify_live_github_provenance(*args, **kwargs)


def _require_regular_file(path: pathlib.Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise AuthorizationError(f"{label} is missing")


def reconcile_candidate_authorization(
    *,
    approval: Mapping[str, Any],
    bundle_path: pathlib.Path,
    manifest_path: pathlib.Path,
    attestation_path: pathlib.Path,
    provenance: Any,
    policy: TrustPolicy,
) -> dict[str, str]:
    verified = require_verified_provenance(provenance)
    _require_regular_file(bundle_path, "Candidate bundle")
    _require_regular_file(manifest_path, "Candidate manifest")
    _require_regular_file(attestation_path, "Portable attestation")
    if bundle_path.name != approval["bundle_filename"]:
        raise AuthorizationError("Candidate bundle filename does not match the authorization")
    if manifest_path.name != approval["manifest_filename"]:
        raise AuthorizationError("Candidate manifest filename does not match the authorization")
    if attestation_path.name != approval["attestation_filename"]:
        raise AuthorizationError("Portable attestation filename does not match the authorization")
    bundle_digest = sha256_file(bundle_path)
    manifest_digest = sha256_file(manifest_path)
    attestation_digest = sha256_file(attestation_path)
    if bundle_digest != approval["bundle_sha256"]:
        raise AuthorizationError("Candidate bundle digest does not match the authorization")
    if bundle_path.stat().st_size != approval["bundle_byte_size"]:
        raise AuthorizationError("Candidate bundle size does not match the authorization")
    if manifest_digest != approval["manifest_sha256"]:
        raise AuthorizationError("Candidate manifest digest does not match the authorization")
    if attestation_digest != approval["attestation_sha256"]:
        raise AuthorizationError("Portable attestation digest does not match the authorization")
    try:
        platform_candidate.validate_independent_artifact(
            bundle_path,
            manifest_path,
            expected_commit=approval["source_commit"],
            expected_tree=approval["source_tree"],
            expected_repository=policy.repository,
            context="hosted",
        )
        manifest = platform_candidate.load_manifest(manifest_path)
    except platform_candidate.CandidateError as exc:
        raise AuthorizationError("Candidate structure is invalid") from exc
    if manifest["source_commit"] != approval["source_commit"]:
        raise AuthorizationError("Manifest source commit does not match the authorization")
    if manifest["source_tree"] != approval["source_tree"]:
        raise AuthorizationError("Manifest source tree does not match the authorization")
    if manifest["workflow_path"] != approval["workflow_path"]:
        raise AuthorizationError("Manifest workflow identity does not match the authorization")
    if manifest["workflow_run_id"] != approval["workflow_run_id"]:
        raise AuthorizationError("Manifest workflow run ID does not match the authorization")
    if manifest["workflow_run_attempt"] != approval["workflow_run_attempt"]:
        raise AuthorizationError("Manifest workflow run attempt does not match the authorization")
    if manifest["event_name"] != policy.event_name:
        raise AuthorizationError("Manifest event is not a trusted push")
    if manifest["source_ref"] != policy.source_ref:
        raise AuthorizationError("Manifest source ref is not trusted")
    if verified.repository != policy.repository or verified.repository != approval["repository"]:
        raise AuthorizationError("Verified repository identity does not match")
    if verified.repository_id != policy.repository_id or verified.repository_id != approval["repository_id"]:
        raise AuthorizationError("Verified repository ID does not match")
    if verified.workflow_path != policy.workflow_path or verified.workflow_path != approval["workflow_path"]:
        raise AuthorizationError("Verified workflow identity does not match")
    if verified.signer_workflow != EXPECTED_SIGNER_WORKFLOW:
        raise AuthorizationError("Verified signer workflow is not trusted")
    if verified.source_commit != approval["source_commit"] or verified.source_tree != approval["source_tree"]:
        raise AuthorizationError("Verified source identity does not match the authorization")
    if verified.source_ref != policy.source_ref or verified.event_name != policy.event_name:
        raise AuthorizationError("Verified source ref or event is not trusted")
    if verified.workflow_run_id != approval["workflow_run_id"]:
        raise AuthorizationError("Verified workflow run ID does not match the authorization")
    if verified.workflow_run_attempt != approval["workflow_run_attempt"]:
        raise AuthorizationError("Verified workflow run attempt does not match the authorization")
    if policy.require_github_hosted_runner and verified.runner_environment != "github-hosted":
        raise AuthorizationError("Verified runner is not GitHub-hosted")
    if verified.bundle_sha256 != bundle_digest or verified.manifest_sha256 != manifest_digest:
        raise AuthorizationError("Verified attestation subjects do not match candidate bytes")
    if verified.subjects != ("bundle", "manifest"):
        raise AuthorizationError("Verified attestation subjects are incomplete")
    return {
        "source_commit": approval["source_commit"],
        "bundle_sha256": bundle_digest,
        "manifest_sha256": manifest_digest,
        "attestation_sha256": attestation_digest,
        "structural_validity": "accepted",
        "provenance": "verified",
        "authorization": "reconciled",
    }


def evaluate_authorization_time(approval: Mapping[str, Any], clock: TrustedClock) -> None:
    if not clock.reliable:
        raise AuthorizationError("Trusted clock is unreliable")
    if clock.now.tzinfo is None:
        raise AuthorizationError("Trusted clock is unreliable")
    now = clock.now.astimezone(timezone.utc)
    issued_at = parse_utc_timestamp(str(approval["issued_at"]), "issued_at")
    expires_at = parse_utc_timestamp(str(approval["expires_at"]), "expires_at")
    if issued_at - now > MAX_CLOCK_SKEW:
        raise AuthorizationError("Authorization issue time is outside permitted clock skew")
    if now - expires_at > MAX_CLOCK_SKEW:
        raise AuthorizationError("Authorization has expired")
