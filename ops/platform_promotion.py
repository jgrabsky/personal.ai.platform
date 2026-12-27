#!/usr/bin/env python3
"""Authorization sequence policy and read-only promotion preflight.

This module evaluates eligibility only. It does not publish releases, mutate
hosts or authorize GitHub writes.
"""

from __future__ import annotations

import json
import pathlib
import sys
from dataclasses import dataclass
from typing import Any, Mapping

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_candidate


STATE_SCHEMA_VERSION = 1
MAX_STATE_BYTES = 16 * 1024
PRODUCTION_ASSET_NAMES = (
    platform_authorization.APPROVAL_FILENAME,
    platform_authorization.APPROVAL_SIGNATURE_FILENAME,
)
REQUIRED_PREREQUISITES = platform_candidate.REQUIRED_PREREQUISITES
OUTCOME_NEW = "new-valid-authorization"
OUTCOME_IDEMPOTENT_PENDING = "idempotent-pending-retry"
OUTCOME_ALREADY_COMPLETED = "already-completed"
OUTCOME_REPLAY = "replayed-authorization"
OUTCOME_CONFLICT = "conflicting-sequence"
OUTCOME_DOWNGRADE = "unauthorized-downgrade"
OUTCOME_ROLLBACK = "authorized-rollback"
OUTCOME_BOOTSTRAP = "explicit-bootstrap"
OUTCOME_REJECTED = "rejected"


class PromotionError(Exception):
    """Raised when promotion preflight or trusted state fails closed."""


@dataclass(frozen=True)
class ReleasePointer:
    sequence: int
    approval_id: str
    bundle_sha256: str
    source_commit: str
    release_tag: str


@dataclass(frozen=True)
class TrustedAuthorizationState:
    schema_version: int
    initialized: bool
    highest_accepted_sequence: int
    pending: ReleasePointer | None
    currently_deployed: ReleasePointer | None
    last_known_good: ReleasePointer | None
    completed_approval_ids: tuple[str, ...]


def _reject_duplicate_state_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for key, value in pairs:
        if key in payload:
            raise PromotionError("Trusted authorization state is corrupted")
        payload[key] = value
    return payload


def empty_uninitialized_state() -> TrustedAuthorizationState:
    return TrustedAuthorizationState(
        schema_version=STATE_SCHEMA_VERSION,
        initialized=False,
        highest_accepted_sequence=0,
        pending=None,
        currently_deployed=None,
        last_known_good=None,
        completed_approval_ids=(),
    )


def bootstrap_state() -> TrustedAuthorizationState:
    return TrustedAuthorizationState(
        schema_version=STATE_SCHEMA_VERSION,
        initialized=True,
        highest_accepted_sequence=0,
        pending=None,
        currently_deployed=None,
        last_known_good=None,
        completed_approval_ids=(),
    )


def _pointer_from_mapping(payload: Any, label: str) -> ReleasePointer | None:
    if payload is None:
        return None
    if not isinstance(payload, dict):
        raise PromotionError(f"{label} is corrupted")
    required = ("sequence", "approval_id", "bundle_sha256", "source_commit", "release_tag")
    if set(payload) != set(required):
        raise PromotionError(f"{label} is corrupted")
    sequence = payload["sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise PromotionError(f"{label} is corrupted")
    for key in ("approval_id", "bundle_sha256", "source_commit", "release_tag"):
        if not isinstance(payload[key], str) or not payload[key]:
            raise PromotionError(f"{label} is corrupted")
    return ReleasePointer(
        sequence=sequence,
        approval_id=payload["approval_id"],
        bundle_sha256=payload["bundle_sha256"],
        source_commit=payload["source_commit"],
        release_tag=payload["release_tag"],
    )


def _pointer_to_mapping(pointer: ReleasePointer | None) -> dict[str, Any] | None:
    if pointer is None:
        return None
    return {
        "sequence": pointer.sequence,
        "approval_id": pointer.approval_id,
        "bundle_sha256": pointer.bundle_sha256,
        "source_commit": pointer.source_commit,
        "release_tag": pointer.release_tag,
    }


def serialize_state(state: TrustedAuthorizationState) -> bytes:
    payload = {
        "schema_version": state.schema_version,
        "initialized": state.initialized,
        "highest_accepted_sequence": state.highest_accepted_sequence,
        "pending": _pointer_to_mapping(state.pending),
        "currently_deployed": _pointer_to_mapping(state.currently_deployed),
        "last_known_good": _pointer_to_mapping(state.last_known_good),
        "completed_approval_ids": list(state.completed_approval_ids),
    }
    return platform_authorization.canonical_json_bytes(payload)


def load_state_bytes(payload: bytes) -> TrustedAuthorizationState:
    if len(payload) == 0 or len(payload) > MAX_STATE_BYTES:
        raise PromotionError("Trusted authorization state is corrupted")
    try:
        loaded = json.loads(payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_state_keys)
    except PromotionError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PromotionError("Trusted authorization state is corrupted") from exc
    if not isinstance(loaded, dict):
        raise PromotionError("Trusted authorization state is corrupted")
    required = {
        "schema_version",
        "initialized",
        "highest_accepted_sequence",
        "pending",
        "currently_deployed",
        "last_known_good",
        "completed_approval_ids",
    }
    if set(loaded) != required:
        raise PromotionError("Trusted authorization state is corrupted")
    if loaded["schema_version"] != STATE_SCHEMA_VERSION:
        raise PromotionError("Trusted authorization state is corrupted")
    if not isinstance(loaded["initialized"], bool):
        raise PromotionError("Trusted authorization state is corrupted")
    sequence = loaded["highest_accepted_sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise PromotionError("Trusted authorization state is corrupted")
    completed = loaded["completed_approval_ids"]
    if not isinstance(completed, list) or any(not isinstance(item, str) for item in completed):
        raise PromotionError("Trusted authorization state is corrupted")
    if platform_authorization.canonical_json_bytes(loaded) != payload:
        raise PromotionError("Trusted authorization state is corrupted")
    return TrustedAuthorizationState(
        schema_version=STATE_SCHEMA_VERSION,
        initialized=loaded["initialized"],
        highest_accepted_sequence=sequence,
        pending=_pointer_from_mapping(loaded["pending"], "pending authorization"),
        currently_deployed=_pointer_from_mapping(loaded["currently_deployed"], "deployed release"),
        last_known_good=_pointer_from_mapping(loaded["last_known_good"], "last known-good release"),
        completed_approval_ids=tuple(completed),
    )


def load_state_file(path: pathlib.Path | None, *, bootstrap: bool) -> TrustedAuthorizationState:
    if path is None or not path.exists():
        if bootstrap:
            return bootstrap_state()
        raise PromotionError("Trusted authorization state is missing")
    if not path.is_file() or path.is_symlink():
        raise PromotionError("Trusted authorization state is corrupted")
    return load_state_bytes(path.read_bytes())


def write_state_atomic(path: pathlib.Path, state: TrustedAuthorizationState) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(serialize_state(state))
    temporary.replace(path)


def pointer_from_approval(approval: Mapping[str, Any]) -> ReleasePointer:
    return ReleasePointer(
        sequence=int(approval["sequence"]),
        approval_id=str(approval["approval_id"]),
        bundle_sha256=str(approval["bundle_sha256"]),
        source_commit=str(approval["source_commit"]),
        release_tag=str(approval["release_tag"]),
    )


def _same_authorization(pointer: ReleasePointer | None, approval: Mapping[str, Any]) -> bool:
    if pointer is None:
        return False
    current = pointer_from_approval(approval)
    return pointer == current


def evaluate_authorization_policy(
    approval: Mapping[str, Any],
    state: TrustedAuthorizationState | None,
    clock: platform_authorization.TrustedClock,
    *,
    bootstrap: bool = False,
) -> dict[str, Any]:
    """Evaluate an already authenticated approval against trusted host state.

    Sequence values in an unverified document are untrusted claims and must not
    be supplied here. A valid sequence only needs to exceed the high-water mark.
    """

    try:
        platform_authorization.validate_approval_fields(approval)
    except platform_authorization.AuthorizationError as exc:
        return {"outcome": OUTCOME_REJECTED, "accepted": False, "reason": str(exc), "state": state}

    if state is None:
        if not bootstrap:
            return {
                "outcome": OUTCOME_REJECTED,
                "accepted": False,
                "reason": "Trusted authorization state is missing",
                "state": None,
            }
        state = bootstrap_state()
        bootstrapped = True
    else:
        bootstrapped = False
        if not state.initialized:
            if not bootstrap:
                return {
                    "outcome": OUTCOME_REJECTED,
                    "accepted": False,
                    "reason": "Trusted authorization state is uninitialized",
                    "state": state,
                }
            state = bootstrap_state()
            bootstrapped = True

    if approval["approval_id"] in state.completed_approval_ids:
        if _same_authorization(state.currently_deployed, approval) or _same_authorization(
            state.last_known_good, approval
        ):
            return {
                "outcome": OUTCOME_ALREADY_COMPLETED,
                "accepted": True,
                "reason": "Authorization is already completed",
                "state": state,
            }
        return {
            "outcome": OUTCOME_REPLAY,
            "accepted": False,
            "reason": "Authorization identity was already consumed",
            "state": state,
        }

    try:
        platform_authorization.evaluate_authorization_time(approval, clock)
    except platform_authorization.AuthorizationError as exc:
        return {"outcome": OUTCOME_REJECTED, "accepted": False, "reason": str(exc), "state": state}

    if _same_authorization(state.pending, approval):
        return {
            "outcome": OUTCOME_IDEMPOTENT_PENDING,
            "accepted": True,
            "reason": "Exact pending authorization retry",
            "state": state,
        }

    sequence = int(approval["sequence"])
    if sequence == state.highest_accepted_sequence:
        return {
            "outcome": OUTCOME_CONFLICT,
            "accepted": False,
            "reason": "Authorization sequence conflicts with accepted state",
            "state": state,
        }
    if sequence < state.highest_accepted_sequence:
        return {
            "outcome": OUTCOME_DOWNGRADE,
            "accepted": False,
            "reason": "Authorization sequence is an unauthorized downgrade",
            "state": state,
        }

    if approval["action"] == "rollback":
        deployed = state.currently_deployed or state.last_known_good
        if deployed is None:
            return {
                "outcome": OUTCOME_REJECTED,
                "accepted": False,
                "reason": "Rollback requires a currently deployed release",
                "state": state,
            }
        if approval["previous_bundle_sha256"] != deployed.bundle_sha256:
            return {
                "outcome": OUTCOME_REJECTED,
                "accepted": False,
                "reason": "Rollback precondition does not match the deployed release",
                "state": state,
            }
        outcome = OUTCOME_ROLLBACK
    else:
        if (
            state.currently_deployed is not None
            and approval["bundle_sha256"] != state.currently_deployed.bundle_sha256
            and sequence <= state.currently_deployed.sequence
        ):
            return {
                "outcome": OUTCOME_DOWNGRADE,
                "accepted": False,
                "reason": "Deploy authorization would downgrade the deployed release",
                "state": state,
            }
        outcome = OUTCOME_BOOTSTRAP if bootstrapped else OUTCOME_NEW

    updated = TrustedAuthorizationState(
        schema_version=STATE_SCHEMA_VERSION,
        initialized=True,
        highest_accepted_sequence=sequence,
        pending=pointer_from_approval(approval),
        currently_deployed=state.currently_deployed,
        last_known_good=state.last_known_good,
        completed_approval_ids=state.completed_approval_ids,
    )
    return {
        "outcome": outcome,
        "accepted": True,
        "reason": "Authorization accepted as pending",
        "state": updated,
    }


def record_successful_deployment(
    state: TrustedAuthorizationState,
    approval: Mapping[str, Any],
) -> TrustedAuthorizationState:
    pointer = pointer_from_approval(approval)
    if state.pending is None or state.pending != pointer:
        raise PromotionError("Successful deployment requires the matching pending authorization")
    completed = tuple(dict.fromkeys([*state.completed_approval_ids, pointer.approval_id]))
    return TrustedAuthorizationState(
        schema_version=STATE_SCHEMA_VERSION,
        initialized=True,
        highest_accepted_sequence=max(state.highest_accepted_sequence, pointer.sequence),
        pending=None,
        currently_deployed=pointer,
        last_known_good=pointer,
        completed_approval_ids=completed,
    )


def record_failed_deployment(state: TrustedAuthorizationState) -> TrustedAuthorizationState:
    return TrustedAuthorizationState(
        schema_version=STATE_SCHEMA_VERSION,
        initialized=state.initialized,
        highest_accepted_sequence=state.highest_accepted_sequence,
        pending=state.pending,
        currently_deployed=state.currently_deployed,
        last_known_good=state.last_known_good,
        completed_approval_ids=state.completed_approval_ids,
    )


def expected_candidate_assets(commit: str) -> tuple[str, str, str]:
    return (
        platform_candidate.bundle_filename(commit),
        platform_candidate.manifest_filename(commit),
        platform_authorization.ATTESTATION_FILENAME,
    )


def expected_production_assets(commit: str) -> tuple[str, ...]:
    return expected_candidate_assets(commit) + PRODUCTION_ASSET_NAMES


def _inventory_names_and_digests(
    assets: Mapping[str, str] | list[object] | tuple[object, ...] | None,
) -> tuple[list[str], dict[str, str]]:
    names: list[str] = []
    digests: dict[str, str] = {}
    if isinstance(assets, Mapping):
        for name, digest in assets.items():
            names.append(str(name))
            digests[str(name)] = str(digest)
        return names, digests
    if isinstance(assets, (list, tuple)):
        for item in assets:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, (list, tuple)) and item:
                names.append(str(item[0]))
                if len(item) > 1:
                    digests[str(item[0])] = str(item[1])
            else:
                names.append("")
        return names, digests
    return names, digests


def _inventory_reasons(
    assets: Mapping[str, str] | list[object] | tuple[object, ...] | None,
    expected: tuple[str, ...],
) -> list[str]:
    reasons: list[str] = []
    if assets is None:
        return ["Release asset inventory is missing"]
    names, _digests = _inventory_names_and_digests(assets)
    if not names and not isinstance(assets, (Mapping, list, tuple)):
        return ["Release asset inventory is missing"]
    if len(names) != len(set(names)):
        reasons.append("Release asset inventory contains duplicate names")
    unexpected = sorted(set(names) - set(expected))
    missing = sorted(set(expected) - set(names))
    if missing:
        reasons.append("Release asset inventory is incomplete")
    if unexpected:
        reasons.append("Release asset inventory contains unexpected assets")
    if len(names) != len(expected) and not missing and not unexpected:
        reasons.append("Release asset inventory is ambiguous")
    return reasons


def evaluate_unsigned_candidate_eligibility(inputs: Mapping[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    if inputs.get("repository") != platform_authorization.EXPECTED_REPOSITORY:
        reasons.append("Repository identity is not trusted")
    if inputs.get("workflow_path") != platform_authorization.EXPECTED_WORKFLOW_REF:
        reasons.append("Workflow identity is not trusted")
    if inputs.get("event_name") != platform_authorization.EXPECTED_EVENT:
        reasons.append("Event is not a trusted push")
    if inputs.get("source_ref") != platform_authorization.EXPECTED_REF:
        reasons.append("Source ref is not trusted")
    source_commit = str(inputs.get("source_commit") or "")
    current_main = str(inputs.get("current_main") or "")
    if not platform_candidate.SHA_RE.fullmatch(source_commit):
        reasons.append("Source commit is invalid")
    if current_main != source_commit:
        reasons.append("Candidate commit is not current main")
    prerequisites = inputs.get("prerequisites")
    if not isinstance(prerequisites, Mapping):
        reasons.append("Prerequisite evidence is missing")
        prerequisites = {}
    for name in REQUIRED_PREREQUISITES:
        if str(prerequisites.get(name) or "") != "success":
            reasons.append(f"Prerequisite {name} is not successful")
    run_id = str(inputs.get("workflow_run_id") or "")
    run_attempt = str(inputs.get("workflow_run_attempt") or "")
    if not platform_candidate.POSITIVE_INT_RE.fullmatch(run_id):
        reasons.append("Workflow run ID is invalid")
    if not platform_candidate.POSITIVE_INT_RE.fullmatch(run_attempt):
        reasons.append("Workflow run attempt is invalid")
    if inputs.get("ambiguous_attempt"):
        reasons.append("Workflow attempt is ambiguous")
    artifact_name = str(inputs.get("artifact_name") or "")
    if source_commit and artifact_name != platform_candidate.artifact_name(source_commit):
        reasons.append("Candidate artifact identity is invalid")
    if inputs.get("artifact_available") is not True:
        reasons.append("Candidate artifact is unavailable")
    if inputs.get("artifact_expired") is True:
        reasons.append("Candidate artifact has expired")
    if inputs.get("structural_validity") != "accepted":
        reasons.append("Candidate structure is not independently accepted")
    provenance = inputs.get("provenance")
    try:
        verified = platform_authorization.require_verified_provenance(provenance)
        if verified.repository != platform_authorization.EXPECTED_REPOSITORY:
            reasons.append("Verified repository identity does not match")
        if verified.repository_id != platform_authorization.EXPECTED_REPOSITORY_ID:
            reasons.append("Verified repository ID does not match")
        if verified.workflow_path != platform_authorization.EXPECTED_WORKFLOW_REF:
            reasons.append("Verified workflow identity does not match")
        if verified.source_commit != source_commit:
            reasons.append("Verified source commit does not match the candidate")
        if verified.source_ref != platform_authorization.EXPECTED_REF:
            reasons.append("Verified source ref is not trusted")
        if verified.event_name != platform_authorization.EXPECTED_EVENT:
            reasons.append("Verified event is not a trusted push")
        if verified.workflow_run_id != run_id:
            reasons.append("Verified workflow run does not match the candidate")
        if verified.workflow_run_attempt != run_attempt:
            reasons.append("Verified workflow attempt does not match the candidate")
        if verified.runner_environment != "github-hosted":
            reasons.append("Verified runner is not GitHub-hosted")
        if verified.subjects != ("bundle", "manifest"):
            reasons.append("Verified attestation subjects are incomplete")
    except platform_authorization.AuthorizationError:
        reasons.append("Verified provenance is missing")
    if inputs.get("verification_dependency_available") is False:
        reasons.append("Verification dependency is unavailable")
    if inputs.get("outage_or_timeout") is True:
        reasons.append("Promotion preflight encountered an outage or timeout")
    eligible = not reasons
    return {
        "eligible": eligible,
        "stage": "unsigned-candidate",
        "reasons": reasons,
        "github_write_authorized": False,
        "publication_authorized": False,
    }


def evaluate_signed_publication_eligibility(inputs: Mapping[str, Any]) -> dict[str, Any]:
    unsigned = evaluate_unsigned_candidate_eligibility(inputs)
    reasons = list(unsigned["reasons"])
    approval: Mapping[str, Any] = {}
    approval_path = inputs.get("approval_path")
    signature_path = inputs.get("signature_path")
    policy = inputs.get("trust_policy")
    if (
        not isinstance(approval_path, pathlib.Path)
        or not isinstance(signature_path, pathlib.Path)
        or not isinstance(policy, platform_authorization.TrustPolicy)
    ):
        reasons.append("Independent production authorization is missing")
    else:
        try:
            approval = platform_authorization.verify_signed_approval(
                approval_path,
                signature_path,
                policy,
            )
            clock = inputs.get("clock")
            if not isinstance(clock, platform_authorization.TrustedClock):
                reasons.append("Trusted clock is missing")
            else:
                platform_authorization.evaluate_authorization_time(approval, clock)
        except platform_authorization.AuthorizationError as exc:
            reasons.append(str(exc))
            approval = {}
        source_commit = str(inputs.get("source_commit") or "")
        if approval:
            if approval.get("source_commit") != source_commit:
                reasons.append("Authorization source commit does not match the candidate")
            if approval.get("workflow_run_id") != str(inputs.get("workflow_run_id") or ""):
                reasons.append("Authorization workflow run does not match the candidate")
            if approval.get("workflow_run_attempt") != str(inputs.get("workflow_run_attempt") or ""):
                reasons.append("Authorization workflow attempt does not match the candidate")
            if inputs.get("release_tag") != approval.get("release_tag"):
                reasons.append("Release identity does not match the authorization")
            provenance = inputs.get("provenance")
            try:
                verified = platform_authorization.require_verified_provenance(provenance)
                platform_authorization.reconcile_candidate_authorization(
                    approval=approval,
                    bundle_path=pathlib.Path(str(inputs.get("bundle_path") or "")),
                    manifest_path=pathlib.Path(str(inputs.get("manifest_path") or "")),
                    attestation_path=pathlib.Path(str(inputs.get("attestation_path") or "")),
                    provenance=verified,
                    policy=policy,
                )
            except (platform_authorization.AuthorizationError, OSError, TypeError, ValueError):
                reasons.append("Authorized candidate bytes are not independently reconciled")
    if inputs.get("immutability_enabled") is not True:
        reasons.append("Required immutable-release policy is unknown or disabled")
    if inputs.get("duplicate_release_identity") is True:
        reasons.append("Release identity already exists")
    if inputs.get("draft_assets_mutated") is True:
        reasons.append("Draft assets changed after authorization")
    if inputs.get("publication_outcome_uncertain") is True:
        reasons.append("Publication outcome is interrupted or uncertain")
    commit = str(inputs.get("source_commit") or ("0" * 40))
    try:
        expected = expected_production_assets(commit)
    except platform_candidate.CandidateError:
        expected = ()
        reasons.append("Release identity cannot be derived")
    reasons.extend(_inventory_reasons(inputs.get("release_assets"), expected))
    expected_digests = inputs.get("expected_asset_digests")
    _names, asset_digests = _inventory_names_and_digests(inputs.get("release_assets"))
    if isinstance(expected_digests, Mapping) and asset_digests:
        for name, digest in expected_digests.items():
            if asset_digests.get(name) != digest:
                reasons.append("Draft asset digest does not match authorized bytes")
                break
    elif inputs.get("release_assets") is not None:
        reasons.append("Authorized asset digests are missing")
    eligible = not reasons
    return {
        "eligible": eligible,
        "stage": "signed-publication",
        "reasons": reasons,
        "unsigned_candidate_eligible": unsigned["eligible"],
        "github_write_authorized": False,
        "publication_authorized": False,
        "requires_main_recheck_before_publish": True,
        "requires_published_state_verification": True,
        "atomicity_claimed": False,
    }
