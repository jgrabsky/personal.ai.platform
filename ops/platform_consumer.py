#!/usr/bin/env python3
"""Anonymous production release discovery and independent verification.

This module verifies a published release. It does not deploy, poll continuously
or advance host deployment state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Protocol

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_candidate
import platform_lock
import platform_promotion
import platform_provenance


POLL_INTERVAL = timedelta(minutes=5)
API_ROOT = "https://api.github.com"
API_VERSION = "2022-11-28"
USER_AGENT = "personal-ai-platform-consumer"
DEFAULT_TIMEOUT_S = 30
MAX_PAGES = 5
PER_PAGE = 30
MAX_REQUESTS_PER_CYCLE = 20
MAX_TAG_DEREF = 2
RATE_LIMIT_RESERVE = 6
SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"
MAX_REDIRECTS = 5
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_APPROVAL_BYTES = platform_authorization.MAX_APPROVAL_BYTES
MAX_SIGNATURE_BYTES = platform_authorization.MAX_SIGNATURE_BYTES
MAX_MANIFEST_BYTES = 64 * 1024
MAX_ATTESTATION_BYTES = 256 * 1024
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024
RELEASE_TAG_RE = re.compile(r"^prod-[1-9][0-9]*$")
SAFE_ASSET_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ALLOWED_API_HOSTS = frozenset({"api.github.com"})
ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    }
)
AUTH_ENV_KEYS = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
)
_HANDOFF_SEAL = object()
ASSET_LIMITS = {
    platform_authorization.APPROVAL_FILENAME: MAX_APPROVAL_BYTES,
    platform_authorization.APPROVAL_SIGNATURE_FILENAME: MAX_SIGNATURE_BYTES,
    platform_authorization.ATTESTATION_FILENAME: MAX_ATTESTATION_BYTES,
}


class ConsumerError(Exception):
    """Raised when discovery or verification fails closed."""


class ReleaseTransport(Protocol):
    def get_json(self, url: str, *, etag: str | None = None) -> dict[str, Any]: ...

    def get_bytes(self, url: str, *, max_bytes: int) -> bytes: ...


@dataclass(frozen=True)
class VerifiedDeploymentHandoff:
    """Verified release ready for later deployment evaluation. Not a deployment."""

    repository: str
    channel: str
    approval_id: str
    sequence: int
    action: str
    release_tag: str
    source_commit: str
    source_tree: str
    bundle_sha256: str
    manifest_sha256: str
    attestation_sha256: str
    provenance_bundle_sha256: str
    expires_at: str
    previous_bundle_sha256: str | None
    staging_dir: str
    staged_digests: tuple[tuple[str, str], ...]
    seal: object


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _certificate_not_after(pem: str) -> datetime:
    handle, raw_path = tempfile.mkstemp(suffix=".pem")
    os.close(handle)
    path = pathlib.Path(raw_path)
    try:
        path.write_text(pem, encoding="ascii")
        parsed = ssl._ssl._test_decode_cert(str(path))  # type: ignore[attr-defined]
        return datetime.strptime(str(parsed["notAfter"]), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    finally:
        if path.exists():
            path.unlink()


def ssl_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    loaded = 0
    if os.name == "nt" and hasattr(ssl, "enum_certificates"):
        now = utc_now()
        for cert, encoding, trust in ssl.enum_certificates("ROOT"):
            if encoding != "x509_asn":
                continue
            if trust is not True and SERVER_AUTH_OID not in set(trust or []):
                continue
            pem = ssl.DER_cert_to_PEM_cert(cert)
            try:
                if _certificate_not_after(pem) <= now:
                    continue
                context.load_verify_locations(cadata=pem)
                loaded += 1
            except (KeyError, ValueError, ssl.SSLError, OSError):
                continue
        if loaded:
            return context
    context.load_default_certs()
    return context


def anonymous_environment() -> dict[str, str]:
    env = os.environ.copy()
    for key in AUTH_ENV_KEYS:
        env.pop(key, None)
    return env


def _validate_https_url(url: str, allowed_hosts: frozenset[str]) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts or parsed.username or parsed.password:
        raise ConsumerError("Release URL is not a trusted HTTPS destination")
    if parsed.fragment:
        raise ConsumerError("Release URL is not a trusted HTTPS destination")
    return parsed


class AnonymousGitHubTransport:
    """Credential-free GitHub HTTPS transport with bounded redirects."""

    def __init__(self, timeout_s: float = DEFAULT_TIMEOUT_S) -> None:
        self.timeout_s = timeout_s
        self.request_count = 0
        self.last_status: int | None = None
        self.last_etag: str | None = None
        self.rate_limit_remaining: str | None = None
        self.rate_limit_reset: str | None = None
        self.retry_after: str | None = None
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl_context()))

    def _headers(self, *, etag: str | None = None, accept: str) -> dict[str, str]:
        headers = {
            "Accept": accept,
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": API_VERSION,
        }
        if etag:
            headers["If-None-Match"] = etag
        return headers

    def _request(self, url: str, *, etag: str | None, accept: str, max_bytes: int, allowed_hosts: frozenset[str]) -> tuple[int, dict[str, str], bytes]:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            _validate_https_url(current, allowed_hosts if current == url else ALLOWED_DOWNLOAD_HOSTS | ALLOWED_API_HOSTS)
            if self.request_count >= MAX_REQUESTS_PER_CYCLE:
                raise ConsumerError("Discovery request budget is exhausted")
            request = urllib.request.Request(current, headers=self._headers(etag=etag if current == url else None, accept=accept), method="GET")
            self.request_count += 1
            try:
                with self._opener.open(request, timeout=self.timeout_s) as response:
                    status = int(response.status)
                    headers = {str(key).lower(): str(value) for key, value in response.headers.items()}
                    payload = response.read(max_bytes + 1)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                headers = {str(key).lower(): str(value) for key, value in exc.headers.items()} if exc.headers else {}
                payload = exc.read(max_bytes + 1) if exc.fp is not None else b""
                if status in {301, 302, 303, 307, 308}:
                    location = headers.get("location")
                    if not location:
                        raise ConsumerError("Release redirect is invalid") from exc
                    current = urllib.parse.urljoin(current, location)
                    etag = None
                    continue
                self.last_status = status
                self.rate_limit_remaining = headers.get("x-ratelimit-remaining")
                self.rate_limit_reset = headers.get("x-ratelimit-reset")
                self.retry_after = headers.get("retry-after")
                if status == 304:
                    return status, headers, b""
                if status in {403, 429}:
                    raise ConsumerError("GitHub rate limit or access restriction") from exc
                if status == 404:
                    raise ConsumerError("GitHub resource is missing") from exc
                if status == 401:
                    raise ConsumerError("GitHub resource requires authentication") from exc
                raise ConsumerError("GitHub metadata is unavailable") from exc
            except TimeoutError as exc:
                raise ConsumerError("GitHub request timed out") from exc
            except urllib.error.URLError as exc:
                reason = str(getattr(exc, "reason", exc))
                if "CERTIFICATE" in reason.upper() or "SSL" in reason.upper():
                    raise ConsumerError("GitHub TLS verification failed") from exc
                raise ConsumerError("GitHub network request failed") from exc
            if len(payload) > max_bytes:
                raise ConsumerError("GitHub response is excessive")
            self.last_status = status
            self.last_etag = headers.get("etag")
            self.rate_limit_remaining = headers.get("x-ratelimit-remaining")
            self.rate_limit_reset = headers.get("x-ratelimit-reset")
            self.retry_after = headers.get("retry-after")
            return status, headers, payload
        raise ConsumerError("Release redirect limit exceeded")

    def get_json(self, url: str, *, etag: str | None = None) -> dict[str, Any]:
        status, headers, payload = self._request(
            url,
            etag=etag,
            accept="application/vnd.github+json",
            max_bytes=MAX_JSON_BYTES,
            allowed_hosts=ALLOWED_API_HOSTS,
        )
        if status == 304:
            return {"status": 304, "etag": headers.get("etag") or etag, "payload": None, "link": headers.get("link")}
        try:
            loaded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConsumerError("GitHub metadata response is invalid") from exc
        return {"status": status, "etag": headers.get("etag"), "payload": loaded, "link": headers.get("link")}

    def get_bytes(self, url: str, *, max_bytes: int) -> bytes:
        status, headers, payload = self._request(
            url,
            etag=None,
            accept="application/octet-stream",
            max_bytes=max_bytes,
            allowed_hosts=ALLOWED_DOWNLOAD_HOSTS | ALLOWED_API_HOSTS,
        )
        if status != 200:
            raise ConsumerError("Release asset download failed")
        length = headers.get("content-length")
        if length is not None and length.isdigit() and int(length) != len(payload):
            raise ConsumerError("Release asset download is truncated")
        return payload


def next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        section = part.strip()
        if 'rel="next"' in section:
            start = section.find("<")
            end = section.find(">")
            if start >= 0 and end > start:
                return section[start + 1 : end]
    return None


def discover_public_releases(
    transport: ReleaseTransport,
    *,
    cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cache = cache or {}
    url = f"{API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page={PER_PAGE}&page=1"
    releases: list[dict[str, Any]] = []
    pages = 0
    etag = cache.get("etag") if cache.get("url") == url else None
    complete = True
    latest_etag = etag
    while url:
        pages += 1
        if pages > MAX_PAGES:
            complete = False
            break
        if pages > 1:
            remaining = remaining_quota(transport)
            if remaining is not None and remaining <= RATE_LIMIT_RESERVE:
                complete = False
                break
        response = transport.get_json(url, etag=etag if pages == 1 else None)
        if response.get("status") == 304:
            cached = cache.get("releases")
            if not isinstance(cached, list) or cache.get("complete") is not True:
                raise ConsumerError("Cached discovery metadata is incomplete")
            return {
                "releases": cached,
                "complete": True,
                "etag": response.get("etag") or etag,
                "not_modified": True,
                "pages": cache.get("pages", 1),
            }
        payload = response.get("payload")
        if not isinstance(payload, list):
            raise ConsumerError("Release inventory is incomplete")
        for item in payload:
            if isinstance(item, dict):
                releases.append(item)
        latest_etag = response.get("etag") or latest_etag
        url = next_link(response.get("link") if isinstance(response.get("link"), str) else None)
        etag = None
    if url:
        complete = False
    return {
        "releases": releases,
        "complete": complete,
        "etag": latest_etag,
        "not_modified": False,
        "pages": pages,
    }


def discover_repository(transport: ReleaseTransport) -> dict[str, Any]:
    repo = transport.get_json(f"{API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}")
    payload = repo.get("payload")
    if not isinstance(payload, dict):
        raise ConsumerError("Repository identity is incomplete")
    if payload.get("full_name") != platform_authorization.EXPECTED_REPOSITORY:
        raise ConsumerError("Repository identity is not trusted")
    if payload.get("id") != platform_authorization.EXPECTED_REPOSITORY_ID:
        raise ConsumerError("Repository ID is not trusted")
    return {"repository": payload, "repository_verified": True}


def release_immutability(release: Mapping[str, Any]) -> bool:
    if "immutable" not in release:
        raise ConsumerError("Release immutability cannot be established")
    value = release.get("immutable")
    if not isinstance(value, bool):
        raise ConsumerError("Release immutability is malformed")
    if value is not True:
        raise ConsumerError("Published release is not immutable")
    return True


def _asset_map(release: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise ConsumerError("Release asset inventory is missing")
    mapped: dict[str, dict[str, Any]] = {}
    lowered: set[str] = set()
    for asset in assets:
        if not isinstance(asset, dict):
            raise ConsumerError("Release asset inventory is invalid")
        name = str(asset.get("name") or "")
        if not SAFE_ASSET_RE.fullmatch(name) or name in {".", ".."} or "/" in name or "\\" in name:
            raise ConsumerError("Release asset name is unsafe")
        if name.lower() in lowered:
            raise ConsumerError("Release asset inventory contains ambiguous names")
        lowered.add(name.lower())
        mapped[name] = asset
    return mapped


def eligible_release_hints(releases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hints: list[dict[str, Any]] = []
    seen_tags: set[str] = set()
    seen_ids: set[int] = set()
    for release in releases:
        if release.get("draft") is True or release.get("prerelease") is True:
            continue
        tag = str(release.get("tag_name") or "")
        if not RELEASE_TAG_RE.fullmatch(tag):
            continue
        release_id = release.get("id")
        if not isinstance(release_id, int) or isinstance(release_id, bool):
            raise ConsumerError("Release identity is incomplete")
        if tag in seen_tags or release_id in seen_ids:
            raise ConsumerError("Release identity is duplicated")
        seen_tags.add(tag)
        seen_ids.add(release_id)
        hints.append(release)
    return hints


def resolve_tag_commit(transport: ReleaseTransport, release: Mapping[str, Any]) -> str:
    tag = str(release.get("tag_name") or "")
    if not RELEASE_TAG_RE.fullmatch(tag):
        raise ConsumerError("Release tag is invalid")
    ref = transport.get_json(f"{API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/ref/tags/{tag}")
    payload = ref.get("payload")
    if not isinstance(payload, dict) or not isinstance(payload.get("object"), dict):
        raise ConsumerError("Release tag resolution is invalid")
    obj = payload["object"]
    depth = 0
    while str(obj.get("type") or "") == "tag":
        depth += 1
        if depth > MAX_TAG_DEREF:
            raise ConsumerError("Release tag dereferencing exceeded the allowed bound")
        sha = str(obj.get("sha") or "")
        if not platform_candidate.SHA_RE.fullmatch(sha):
            raise ConsumerError("Release tag resolution is invalid")
        annotated = transport.get_json(f"{API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/git/tags/{sha}")
        annotated_payload = annotated.get("payload")
        if not isinstance(annotated_payload, dict) or not isinstance(annotated_payload.get("object"), dict):
            raise ConsumerError("Release tag resolution is invalid")
        obj = annotated_payload["object"]
    if str(obj.get("type") or "") != "commit":
        raise ConsumerError("Release tag does not resolve to a commit")
    commit = str(obj.get("sha") or "")
    if not platform_candidate.SHA_RE.fullmatch(commit):
        raise ConsumerError("Release tag resolution is invalid")
    target = str(release.get("target_commitish") or "")
    if platform_candidate.SHA_RE.fullmatch(target) and target != commit:
        raise ConsumerError("Release tag target does not match the approved source commit")
    return commit


def expected_assets_for_hint(release: Mapping[str, Any]) -> tuple[str, ...]:
    tag = str(release.get("tag_name") or "")
    assets = _asset_map(release)
    bundles = [name for name in assets if name.startswith("personal.ai.platform-") and name.endswith(".bundle")]
    if len(bundles) != 1:
        raise ConsumerError("Release asset inventory is incomplete")
    commit = bundles[0][len("personal.ai.platform-") : -len(".bundle")]
    expected = platform_promotion.expected_production_assets(commit)
    if set(assets) != set(expected):
        raise ConsumerError("Release asset inventory is invalid")
    if tag not in {platform_authorization.release_tag_for_sequence(int(tag.split("-", 1)[1]))}:
        raise ConsumerError("Release tag is invalid")
    return expected


def _asset_url(asset: Mapping[str, Any]) -> str:
    url = str(asset.get("url") or "")
    browser = str(asset.get("browser_download_url") or "")
    chosen = url or browser
    if not chosen:
        raise ConsumerError("Release asset URL is missing")
    return chosen


def _copy_staged_approval_assets(source_dir: pathlib.Path, staging_dir: pathlib.Path) -> None:
    limits = {
        platform_authorization.APPROVAL_FILENAME: MAX_APPROVAL_BYTES,
        platform_authorization.APPROVAL_SIGNATURE_FILENAME: MAX_SIGNATURE_BYTES,
    }
    for name, limit in limits.items():
        source = source_dir / name
        if not source.is_file() or source.is_symlink():
            raise ConsumerError("Staged release asset is unsafe")
        payload = source.read_bytes()
        if len(payload) == 0 or len(payload) > limit:
            raise ConsumerError("Release asset download is excessive")
        destination = staging_dir / name
        destination.write_bytes(payload)
        if destination.is_symlink() or not destination.is_file():
            raise ConsumerError("Staged release asset is unsafe")


def retrieve_named_asset(
    transport: ReleaseTransport,
    asset: Mapping[str, Any],
    destination: pathlib.Path,
    *,
    max_bytes: int,
) -> str:
    payload = transport.get_bytes(_asset_url(asset), max_bytes=max_bytes)
    size = asset.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size != len(payload):
        raise ConsumerError("Release asset size does not match metadata")
    destination.write_bytes(payload)
    if destination.is_symlink() or not destination.is_file():
        raise ConsumerError("Staged release asset is unsafe")
    return hashlib.sha256(payload).hexdigest()


def select_authenticated_release(
    verified: list[dict[str, Any]],
    state: platform_promotion.TrustedAuthorizationState | None,
    clock: platform_authorization.TrustedClock,
    *,
    bootstrap: bool,
) -> dict[str, Any]:
    if not verified:
        return {"outcome": "no-eligible-release", "accepted": False, "selected": None, "policy": None}
    sequences = [int(item["approval"]["sequence"]) for item in verified]
    if len(sequences) != len(set(sequences)):
        return {"outcome": "conflicting-sequence", "accepted": False, "selected": None, "policy": None}
    verified.sort(key=lambda item: int(item["approval"]["sequence"]), reverse=True)
    newest = verified[0]
    policy = platform_promotion.evaluate_authorization_policy(
        newest["approval"],
        state,
        clock,
        bootstrap=bootstrap,
    )
    if not policy["accepted"]:
        return {
            "outcome": policy["outcome"],
            "accepted": False,
            "selected": newest,
            "policy": policy,
            "reason": policy["reason"],
        }
    return {"outcome": policy["outcome"], "accepted": True, "selected": newest, "policy": policy}


def require_handoff(handoff: Any) -> VerifiedDeploymentHandoff:
    if not isinstance(handoff, VerifiedDeploymentHandoff) or handoff.seal is not _HANDOFF_SEAL:
        raise ConsumerError("Deployment handoff is not independently verified")
    staging = pathlib.Path(handoff.staging_dir)
    for name, digest in handoff.staged_digests:
        path = staging / name
        if not path.is_file() or path.is_symlink():
            raise ConsumerError("Verified staging bytes are missing")
        if platform_authorization.sha256_file(path) != digest:
            raise ConsumerError("Verified staging bytes have changed")
    return handoff


def verify_published_release(
    *,
    transport: ReleaseTransport,
    release: Mapping[str, Any],
    trust_policy: platform_authorization.TrustPolicy,
    provenance_policy: platform_provenance.LiveProvenancePolicy,
    staging_dir: pathlib.Path,
    clock: platform_authorization.TrustedClock,
    state: platform_promotion.TrustedAuthorizationState | None,
    bootstrap: bool = False,
    provenance_verifier: Callable[..., Any] | None = None,
    tag_commit: str | None = None,
    approval_source_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    if provenance_policy.trusted_root_path is None:
        raise ConsumerError("Trusted root material is missing or invalid")
    platform_provenance.validate_trusted_root(
        provenance_policy.trusted_root_path,
        retrieved_at=provenance_policy.trusted_root_retrieved_at,
        clock=clock,
        max_age=platform_provenance.DEFAULT_TRUST_ROOT_MAX_AGE,
    )
    expected = expected_assets_for_hint(release)
    assets = _asset_map(release)
    staging_dir.mkdir(parents=True, exist_ok=True)
    approval_name = platform_authorization.APPROVAL_FILENAME
    signature_name = platform_authorization.APPROVAL_SIGNATURE_FILENAME
    if approval_source_dir is None:
        retrieve_named_asset(transport, assets[approval_name], staging_dir / approval_name, max_bytes=MAX_APPROVAL_BYTES)
        retrieve_named_asset(transport, assets[signature_name], staging_dir / signature_name, max_bytes=MAX_SIGNATURE_BYTES)
    else:
        _copy_staged_approval_assets(approval_source_dir, staging_dir)
    approval = platform_authorization.verify_signed_approval(
        staging_dir / approval_name,
        staging_dir / signature_name,
        trust_policy,
    )
    platform_authorization.evaluate_authorization_time(approval, clock)
    if approval["release_tag"] != release.get("tag_name"):
        raise ConsumerError("Release tag does not match the authorization")
    if tag_commit is None or tag_commit != approval["source_commit"]:
        raise ConsumerError("Release tag target does not match the approved source commit")
    selection = select_authenticated_release(
        [{"release": release, "approval": approval}],
        state,
        clock,
        bootstrap=bootstrap,
    )
    if not selection["accepted"]:
        return {
            "outcome": selection["outcome"],
            "accepted": False,
            "reason": selection.get("reason") or selection["outcome"],
            "handoff": None,
            "state_advanced": False,
            "deployment_authorized": False,
        }
    remaining = [name for name in expected if name not in {approval_name, signature_name}]
    total = (staging_dir / approval_name).stat().st_size + (staging_dir / signature_name).stat().st_size
    for name in remaining:
        limit = ASSET_LIMITS.get(name)
        if name.endswith(".manifest.json"):
            limit = MAX_MANIFEST_BYTES
        elif name.endswith(".bundle"):
            limit = MAX_BUNDLE_BYTES
        if limit is None:
            raise ConsumerError("Release asset inventory is invalid")
        retrieve_named_asset(transport, assets[name], staging_dir / name, max_bytes=limit)
        total += (staging_dir / name).stat().st_size
        if total > MAX_TOTAL_BYTES:
            raise ConsumerError("Release asset download is excessive")
    bundle = staging_dir / approval["bundle_filename"]
    manifest = staging_dir / approval["manifest_filename"]
    attestation = staging_dir / approval["attestation_filename"]
    bound_policy = platform_provenance.LiveProvenancePolicy(
        gh_executable=provenance_policy.gh_executable,
        source_commit=str(approval["source_commit"]),
        source_tree=str(approval["source_tree"]),
        clock=clock,
        repository=provenance_policy.repository,
        repository_id=provenance_policy.repository_id,
        signer_workflow=provenance_policy.signer_workflow,
        workflow_path=provenance_policy.workflow_path,
        source_ref=provenance_policy.source_ref,
        event_name=provenance_policy.event_name,
        workflow_run_id=str(approval["workflow_run_id"]),
        workflow_run_attempt=str(approval["workflow_run_attempt"]),
        require_github_hosted_runner=provenance_policy.require_github_hosted_runner,
        portable_bundle_path=attestation,
        trusted_root_path=provenance_policy.trusted_root_path,
        trusted_root_retrieved_at=provenance_policy.trusted_root_retrieved_at,
        max_trusted_root_age=provenance_policy.max_trusted_root_age,
        credential_free=True,
        isolated_gh_config_dir=provenance_policy.isolated_gh_config_dir,
        timeout_s=provenance_policy.timeout_s,
        runner=provenance_policy.runner,
    )
    verifier = provenance_verifier or platform_authorization.verify_live_github_provenance
    provenance = verifier(bundle, manifest, attestation, bound_policy)
    platform_authorization.reconcile_candidate_authorization(
        approval=approval,
        bundle_path=bundle,
        manifest_path=manifest,
        attestation_path=attestation,
        provenance=provenance,
        policy=trust_policy,
    )
    platform_authorization.evaluate_authorization_time(approval, clock)
    digests = tuple((name, platform_authorization.sha256_file(staging_dir / name)) for name in expected)
    verified = platform_authorization.require_verified_provenance(provenance)
    handoff = VerifiedDeploymentHandoff(
        repository=approval["repository"],
        channel=approval["channel"],
        approval_id=approval["approval_id"],
        sequence=int(approval["sequence"]),
        action=str(approval["action"]),
        release_tag=str(approval["release_tag"]),
        source_commit=str(approval["source_commit"]),
        source_tree=str(approval["source_tree"]),
        bundle_sha256=str(approval["bundle_sha256"]),
        manifest_sha256=str(approval["manifest_sha256"]),
        attestation_sha256=str(approval["attestation_sha256"]),
        provenance_bundle_sha256=verified.bundle_sha256,
        expires_at=str(approval["expires_at"]),
        previous_bundle_sha256=approval["previous_bundle_sha256"],
        staging_dir=str(staging_dir),
        staged_digests=digests,
        seal=_HANDOFF_SEAL,
    )
    return {
        "outcome": selection["outcome"],
        "accepted": True,
        "reason": "Verified release handoff created",
        "handoff": handoff,
        "approval": approval,
        "state_advanced": False,
        "deployment_authorized": False,
        "requires_revalidation_before_apply": True,
    }


def _stale_discovery_lock(lock_path: pathlib.Path) -> bool:
    try:
        loaded = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(loaded, dict):
        return False
    pid = loaded.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    return not platform_lock.pid_alive(pid)


def _acquire_discovery_lock(lock_path: pathlib.Path) -> None:
    payload = json.dumps({"pid": os.getpid()}, separators=(",", ":")) + "\n"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except FileExistsError:
        if not _stale_discovery_lock(lock_path):
            raise ConsumerError("Concurrent discovery is already running")
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass
        try:
            fd = os.open(str(lock_path), flags, 0o600)
        except FileExistsError as exc:
            raise ConsumerError("Concurrent discovery is already running") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)


def run_discovery_cycle(
    *,
    transport: ReleaseTransport,
    trust_policy: platform_authorization.TrustPolicy | None,
    provenance_policy: platform_provenance.LiveProvenancePolicy | None,
    staging_dir: pathlib.Path,
    clock: platform_authorization.TrustedClock,
    state: platform_promotion.TrustedAuthorizationState | None,
    bootstrap: bool = False,
    cache: dict[str, Any] | None = None,
    provenance_verifier: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    lock_path = staging_dir / "discovery.lock"
    staging_dir.mkdir(parents=True, exist_ok=True)
    _acquire_discovery_lock(lock_path)
    try:
        return _run_discovery_cycle_locked(
            transport=transport,
            trust_policy=trust_policy,
            provenance_policy=provenance_policy,
            staging_dir=staging_dir,
            clock=clock,
            state=state,
            bootstrap=bootstrap,
            cache=cache,
            provenance_verifier=provenance_verifier,
        )
    finally:
        if lock_path.exists():
            lock_path.unlink()


def _run_discovery_cycle_locked(
    *,
    transport: ReleaseTransport,
    trust_policy: platform_authorization.TrustPolicy | None,
    provenance_policy: platform_provenance.LiveProvenancePolicy | None,
    staging_dir: pathlib.Path,
    clock: platform_authorization.TrustedClock,
    state: platform_promotion.TrustedAuthorizationState | None,
    bootstrap: bool = False,
    cache: dict[str, Any] | None = None,
    provenance_verifier: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    cache = dict(cache or {})
    remaining = remaining_quota(transport)
    if remaining is not None and remaining <= 0:
        failures = int(cache.get("consecutive_failures") or 0) + 1
        return {
            "outcome": "rate-limited",
            "accepted": False,
            "reason": "Anonymous GitHub quota is exhausted",
            "handoff": None,
            "state_advanced": False,
            "deployment_preserved": True,
            "cache": cache,
            "retry": recommended_retry(
                ConsumerError("Anonymous GitHub quota is exhausted"),
                retry_after=getattr(transport, "retry_after", None),
                reset_at=getattr(transport, "rate_limit_reset", None),
                clock=clock,
                failures=failures,
            ),
        }
    if cache.get("repository_verified") is not True:
        discover_repository(transport)
        cache["repository_verified"] = True
    inventory = discover_public_releases(transport, cache=cache)
    cache.update(
        {
            "url": f"{API_ROOT}/repos/{platform_authorization.EXPECTED_REPOSITORY}/releases?per_page={PER_PAGE}&page=1",
            "etag": inventory.get("etag"),
            "releases": inventory.get("releases"),
            "complete": inventory.get("complete"),
            "pages": inventory.get("pages"),
            "repository_verified": True,
        }
    )
    if not inventory["complete"]:
        return {
            "outcome": "incomplete-discovery",
            "accepted": False,
            "reason": "Release discovery is incomplete",
            "handoff": None,
            "state_advanced": False,
            "deployment_preserved": True,
            "cache": cache,
        }
    hints = eligible_release_hints(inventory["releases"])
    if not hints:
        return {
            "outcome": "no-published-release",
            "accepted": False,
            "reason": "No published production release is available",
            "handoff": None,
            "state_advanced": False,
            "deployment_preserved": True,
            "cache": cache,
        }
    immutable_hints: list[dict[str, Any]] = []
    blocked_immutability = False
    for release in hints:
        try:
            release_immutability(release)
        except ConsumerError:
            blocked_immutability = True
            continue
        immutable_hints.append(release)
    if not immutable_hints:
        return {
            "outcome": "immutability-blocked",
            "accepted": False,
            "reason": "Published release immutability is missing, malformed or disabled",
            "handoff": None,
            "state_advanced": False,
            "deployment_preserved": True,
            "cache": cache,
        }
    if blocked_immutability:
        newest_hint = max(hints, key=lambda item: int(str(item.get("tag_name") or "prod-0").split("-", 1)[1]))
        try:
            release_immutability(newest_hint)
        except ConsumerError:
            return {
                "outcome": "immutability-blocked",
                "accepted": False,
                "reason": "Newest published release immutability cannot be established",
                "handoff": None,
                "state_advanced": False,
                "deployment_preserved": True,
                "cache": cache,
            }
    hints = immutable_hints
    if (
        inventory.get("not_modified")
        and cache.get("verified_release_id")
        and cache.get("verified_handoff") is not None
    ):
        try:
            handoff = require_handoff(cache["verified_handoff"])
            platform_authorization.evaluate_authorization_time(
                {"issued_at": cache.get("verified_issued_at"), "expires_at": cache.get("verified_expires_at")},
                clock,
            )
            return {
                "outcome": "already-verified",
                "accepted": True,
                "reason": "Unchanged immutable release remains verified",
                "handoff": handoff,
                "state_advanced": False,
                "deployment_authorized": False,
                "deployment_preserved": True,
                "cache": cache,
            }
        except (ConsumerError, platform_authorization.AuthorizationError, KeyError, TypeError):
            pass
    remaining = remaining_quota(transport)
    if remaining is not None and remaining < RATE_LIMIT_RESERVE:
        failures = int(cache.get("consecutive_failures") or 0) + 1
        return {
            "outcome": "rate-limited",
            "accepted": False,
            "reason": "Anonymous GitHub quota reserve is too low for asset retrieval",
            "handoff": None,
            "state_advanced": False,
            "deployment_preserved": True,
            "cache": cache,
            "retry": recommended_retry(
                ConsumerError("Anonymous GitHub quota reserve is too low for asset retrieval"),
                retry_after=getattr(transport, "retry_after", None),
                reset_at=getattr(transport, "rate_limit_reset", None),
                clock=clock,
                failures=failures,
            ),
        }
    if trust_policy is None or provenance_policy is None:
        raise ConsumerError("Independent trust material is missing")
    verified: list[dict[str, Any]] = []
    try:
        for release in hints:
            expected_assets_for_hint(release)
            assets = _asset_map(release)
            approval_dir = staging_dir / f"hint-{release['id']}"
            approval_dir.mkdir(parents=True, exist_ok=True)
            retrieve_named_asset(
                transport,
                assets[platform_authorization.APPROVAL_FILENAME],
                approval_dir / platform_authorization.APPROVAL_FILENAME,
                max_bytes=MAX_APPROVAL_BYTES,
            )
            retrieve_named_asset(
                transport,
                assets[platform_authorization.APPROVAL_SIGNATURE_FILENAME],
                approval_dir / platform_authorization.APPROVAL_SIGNATURE_FILENAME,
                max_bytes=MAX_SIGNATURE_BYTES,
            )
            try:
                approval = platform_authorization.verify_signed_approval(
                    approval_dir / platform_authorization.APPROVAL_FILENAME,
                    approval_dir / platform_authorization.APPROVAL_SIGNATURE_FILENAME,
                    trust_policy,
                )
            except platform_authorization.AuthorizationError:
                continue
            verified.append({"release": release, "approval": approval, "staging_dir": approval_dir})
        selection = select_authenticated_release(verified, state, clock, bootstrap=bootstrap)
        if not selection["accepted"] or selection["selected"] is None:
            return {
                "outcome": selection["outcome"],
                "accepted": False,
                "reason": selection.get("reason") or selection["outcome"],
                "handoff": None,
                "state_advanced": False,
                "deployment_preserved": True,
                "cache": cache,
            }
        selected = selection["selected"]
        tag_commit = resolve_tag_commit(transport, selected["release"])
        result = verify_published_release(
            transport=transport,
            release=selected["release"],
            trust_policy=trust_policy,
            provenance_policy=provenance_policy,
            staging_dir=staging_dir / "verified",
            clock=clock,
            state=state,
            bootstrap=bootstrap,
            provenance_verifier=provenance_verifier,
            tag_commit=tag_commit,
            approval_source_dir=pathlib.Path(str(selected["staging_dir"])),
        )
        cache["verified_release_id"] = selected["release"].get("id")
        cache["verified_handoff"] = result.get("handoff")
        cache["verified_issued_at"] = selected["approval"].get("issued_at")
        cache["verified_expires_at"] = selected["approval"].get("expires_at")
        cache["verified_tag_commit"] = tag_commit
        cache["consecutive_failures"] = 0
        result["cache"] = cache
        result["deployment_preserved"] = True
        return result
    except (ConsumerError, platform_authorization.AuthorizationError, platform_candidate.CandidateError) as exc:
        failures = int(cache.get("consecutive_failures") or 0) + 1
        cache["consecutive_failures"] = failures
        return {
            "outcome": "verification-failed",
            "accepted": False,
            "reason": str(exc),
            "handoff": None,
            "state_advanced": False,
            "deployment_preserved": True,
            "cache": cache,
            "retry": recommended_retry(
                exc,
                retry_after=getattr(transport, "retry_after", None),
                reset_at=getattr(transport, "rate_limit_reset", None),
                clock=clock,
                failures=failures,
            ),
        }


def remaining_quota(transport: ReleaseTransport) -> int | None:
    value = getattr(transport, "rate_limit_remaining", None)
    if isinstance(value, str) and value.isdigit():
        return int(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


MIN_RETRY_S = 60
MAX_LOCAL_RETRY_S = 3600
SERVER_RETRY_NONE = "none"
SERVER_RETRY_VALID = "valid"
SERVER_RETRY_UNSAFE = "unsafe"


def local_retry_delay_seconds(failures: int) -> int:
    return min(MIN_RETRY_S * (2 ** max(failures - 1, 0)), MAX_LOCAL_RETRY_S)


def representable_retry_delay_seconds(now: datetime, seconds: int) -> int | None:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0:
        return None
    try:
        eligible = now + timedelta(seconds=seconds)
    except (OverflowError, OSError, ValueError):
        return None
    if eligible.tzinfo is None:
        eligible = eligible.replace(tzinfo=timezone.utc)
    eligible = eligible.astimezone(timezone.utc)
    if eligible.year < 1 or eligible.year > 9999:
        return None
    return max(seconds, MIN_RETRY_S)


def classify_server_retry(
    *,
    retry_after: str | None,
    reset_at: str | None,
    clock: platform_authorization.TrustedClock | None,
) -> tuple[str, int | None]:
    now = clock.now if clock is not None else datetime.now(timezone.utc)
    if retry_after and retry_after.isdigit():
        delay = representable_retry_delay_seconds(now, int(retry_after))
        if delay is None:
            return SERVER_RETRY_UNSAFE, None
        return SERVER_RETRY_VALID, delay
    if reset_at and reset_at.isdigit() and clock is not None and clock.reliable:
        remaining = int(reset_at) - int(clock.now.timestamp())
        if remaining < 0:
            return SERVER_RETRY_VALID, MIN_RETRY_S
        delay = representable_retry_delay_seconds(clock.now, remaining)
        if delay is None:
            return SERVER_RETRY_UNSAFE, None
        return SERVER_RETRY_VALID, delay
    return SERVER_RETRY_NONE, None


def server_retry_delay_seconds(
    *,
    retry_after: str | None,
    reset_at: str | None,
    clock: platform_authorization.TrustedClock | None,
) -> int | None:
    status, delay = classify_server_retry(retry_after=retry_after, reset_at=reset_at, clock=clock)
    if status == SERVER_RETRY_VALID:
        return delay
    return None


def bounded_retry_delay_seconds(
    *,
    retry_after: str | None,
    reset_at: str | None,
    clock: platform_authorization.TrustedClock | None,
    failures: int,
) -> int:
    status, delay = classify_server_retry(retry_after=retry_after, reset_at=reset_at, clock=clock)
    if status == SERVER_RETRY_VALID and delay is not None:
        return delay
    return local_retry_delay_seconds(failures)


def recommended_retry(
    error: Exception,
    *,
    retry_after: str | None = None,
    reset_at: str | None = None,
    clock: platform_authorization.TrustedClock | None = None,
    failures: int = 1,
) -> dict[str, Any]:
    delay = bounded_retry_delay_seconds(
        retry_after=retry_after,
        reset_at=reset_at,
        clock=clock,
        failures=failures,
    )
    return {
        "retry": True,
        "delay_s": delay,
        "backoff": "bounded-exponential",
        "reason": str(error),
        "deployment_preserved": True,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Anonymous production release discovery and verification")
    parser.add_argument("--discover-only", action="store_true", help="Inspect public release metadata only")
    parser.add_argument("--allowed-signers")
    parser.add_argument("--signer-identity")
    parser.add_argument("--revoked-signers")
    parser.add_argument("--trusted-root")
    parser.add_argument("--trusted-root-retrieved-at")
    parser.add_argument("--gh")
    parser.add_argument("--state-file")
    parser.add_argument("--bootstrap", action="store_true")
    parser.add_argument("--staging-dir")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    transport = AnonymousGitHubTransport()
    clock = platform_authorization.TrustedClock(now=utc_now(), reliable=True)
    try:
        if args.discover_only:
            identity = discover_repository(transport)
            inventory = discover_public_releases(transport)
            print(f"repository={identity['repository'].get('full_name')}")
            print(f"repository_id={identity['repository'].get('id')}")
            print(f"release_count={len(inventory['releases'])}")
            print(f"discovery_complete={inventory['complete']}")
            print(f"http_status={transport.last_status}")
            print(f"request_count={transport.request_count}")
            print(f"rate_limit_remaining={transport.rate_limit_remaining}")
            print("administrative_immutability_requested=false")
            print("authorization=absent")
            print("deployment_authorized=false")
            return 0
        if not args.allowed_signers or not args.signer_identity or not args.trusted_root or not args.staging_dir:
            raise ConsumerError("Independent trust material is missing")
        retrieved = None
        if args.trusted_root_retrieved_at:
            retrieved = platform_authorization.parse_utc_timestamp(args.trusted_root_retrieved_at, "retrieved_at")
        trust = platform_authorization.TrustPolicy(
            signer_identity=args.signer_identity,
            namespace=platform_authorization.PRODUCTION_NAMESPACE,
            allowed_signers_path=pathlib.Path(args.allowed_signers),
            revoked_signers_path=pathlib.Path(args.revoked_signers) if args.revoked_signers else None,
            ssh_keygen=platform_authorization.resolve_ssh_keygen(),
        )
        state = None
        if args.state_file:
            state = platform_promotion.load_state_file(pathlib.Path(args.state_file), bootstrap=args.bootstrap)
        provenance = platform_provenance.LiveProvenancePolicy(
            gh_executable=platform_provenance.resolve_gh(args.gh),
            source_commit="0" * 40,
            source_tree="0" * 40,
            clock=clock,
            trusted_root_path=pathlib.Path(args.trusted_root),
            trusted_root_retrieved_at=retrieved,
            credential_free=True,
            isolated_gh_config_dir=pathlib.Path(args.staging_dir) / "gh-config",
        )
        pathlib.Path(provenance.isolated_gh_config_dir).mkdir(parents=True, exist_ok=True)
        result = run_discovery_cycle(
            transport=transport,
            trust_policy=trust,
            provenance_policy=provenance,
            staging_dir=pathlib.Path(args.staging_dir),
            clock=clock,
            state=state,
            bootstrap=args.bootstrap,
        )
        print(f"outcome={result['outcome']}")
        print(f"accepted={result['accepted']}")
        print("deployment_authorized=false")
        return 0 if result["outcome"] == "no-published-release" or result["accepted"] else 1
    except (ConsumerError, platform_authorization.AuthorizationError, platform_promotion.PromotionError) as exc:
        print(f"Discovery failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
