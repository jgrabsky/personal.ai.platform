#!/usr/bin/env python3
"""Workstation side of operator-initiated push deployment.

Selects the CI candidate for current main, verifies its provenance and hands
it to the host orchestrator over SSH. CI success alone authorizes nothing;
the operator confirms here, main is checked once more, and the operator
then authenticates with sudo on the host.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import pathlib
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Callable

OPS_DIR = pathlib.Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import platform_authorization
import platform_candidate
import platform_promotion
import platform_provenance
import platform_push_host as host
import platform_release

REPOSITORY = platform_authorization.EXPECTED_REPOSITORY
ORCHESTRATOR = "ops/platform_push_host.py"
DEPLOY_JOBS = ("windows-offline", "linux-infra", "linux-offline", "dependency-integration", "release-candidate")
SSH_OPTIONS = ("-o", "StrictHostKeyChecking=yes", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=20",
               "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes")
GUIDANCE = {
    "expired": "Candidates are kept for 90 days. Merge a new change to main so CI produces a fresh candidate.",
    "missing": "Wait for CI on main to finish, or merge a new change to main to produce a fresh candidate.",
    "ambiguous": "Inspect the workflow run's artifacts on GitHub and resolve the duplicate.",
    "No successful": "Wait for CI on main to succeed, or fix the failing run.",
    "unavailable": "Check network access and 'gh auth status'. -Status and -Rollback still work.",
    "timed out": "Check network access and retry. -Status and -Rollback still work.",
}

# Remote helpers travel base64-encoded so no shell quoting is involved.
_COMMON = r"""
import hashlib, io, os, pathlib, re, shutil, signal, stat, subprocess, sys, tarfile, time
os.umask(0o077)
base = pathlib.Path.home() / '.platform-deploy-staging'
stage = base / sys.argv[1]
def fail(text):
    print(text, file=sys.stderr); sys.exit(2)
def private(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        fail('Unsafe staging directory')
def orchestrator(digest):
    path = stage / 'orchestrator.py'
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        fail('Staged orchestrator was altered')
    return [sys.executable, '-I', '-B', str(path)]
"""
UPLOAD = _COMMON + r"""
data = sys.stdin.buffer.read(20000000)
if hashlib.sha256(data).hexdigest() != sys.argv[2]:
    fail('Upload was incomplete or altered')
def reclaim(old):
    # Only an abandoned directory of this exact shape is removed, file by file.
    try:
        info = old.lstat()
        if (not re.fullmatch('[0-9a-f]{16}', old.name) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or time.time() - info.st_mtime < 86400):
            return
        files = list(old.iterdir())
        if all(f.name in ('orchestrator.py', 'candidate.bundle') and stat.S_ISREG(f.lstat().st_mode) for f in files):
            for f in files:
                f.unlink()
            old.rmdir()
    except OSError:
        pass
base.mkdir(mode=0o700, exist_ok=True)
private(base)
for old in base.iterdir():
    reclaim(old)
stage.mkdir(mode=0o700)
try:
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if member.name not in ('orchestrator.py', 'candidate.bundle') or not member.isreg():
                fail('Unexpected upload member')
            fd = os.open(stage / member.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as out:
                out.write(archive.extractfile(member).read())
except BaseException:
    shutil.rmtree(stage, ignore_errors=True)
    raise
"""
PROPOSE = UPLOAD + r"""
keep = False
signal.signal(signal.SIGHUP, lambda *_: sys.exit(2))
try:
    done = subprocess.run([*orchestrator(sys.argv[3]), 'propose', sys.argv[4], str(stage), sys.argv[3]],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, errors='replace')
    keep = done.returncode == 0 and any(line.startswith('PLATFORM-PROPOSAL ') and line != 'PLATFORM-PROPOSAL unchanged'
                                        for line in done.stdout.splitlines())
    sys.stdout.write(done.stdout)
finally:
    if not keep:
        shutil.rmtree(stage, ignore_errors=True)
sys.exit(done.returncode if done.returncode >= 0 else 2)
"""
SESSION = _COMMON + r"""
private(base); private(stage)
signal.signal(signal.SIGHUP, lambda *_: sys.exit(4))
try:
    command = sys.argv[4] if len(sys.argv) > 4 else 'session'
    child = subprocess.Popen([*orchestrator(sys.argv[2]), command, sys.argv[3], str(stage), sys.argv[2]])
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    code = child.wait()
finally:
    shutil.rmtree(stage, ignore_errors=True)
sys.exit(code if code >= 0 else 4)
"""


def remote_command(script: str, *args: str) -> str:
    encoded = base64.b64encode(script.encode()).decode()
    for arg in args:
        if not arg or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=" for ch in arg):
            raise host.Refused("Unsafe value for a remote command")
    return " ".join(["/usr/bin/python3", "-I", "-B", "-c",
                     shlex.quote(f"import base64;exec(base64.b64decode('{encoded}'))"), *args])


class SshTransport:
    def _env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE")}
        env["SSH_ASKPASS_REQUIRE"] = "never"
        return env

    def upload(self, target: str, command: str, payload: bytes) -> int:
        return subprocess.run(["ssh", "-T", *SSH_OPTIONS, "--", target, command], input=payload, env=self._env()).returncode

    def propose(self, target: str, command: str, payload: bytes) -> tuple[int, str]:
        result = subprocess.run(["ssh", "-T", *SSH_OPTIONS, "--", target, command], input=payload,
                                stdout=subprocess.PIPE, env=self._env())
        return result.returncode, result.stdout.decode("utf-8", "replace")

    def session(self, target: str, command: str, interactive: bool) -> int:
        return subprocess.run(["ssh", "-t" if interactive else "-T", *SSH_OPTIONS, "--", target, command],
                              env=self._env()).returncode


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=60)


def launcher_source(repo: pathlib.Path) -> tuple[str, bytes]:
    """Return the launcher commit and its committed orchestrator."""
    status = git(repo, "status", "--porcelain=v1", "--untracked-files=all")
    if status.returncode != 0:
        raise host.Refused("Unable to inspect the launcher checkout")
    if status.stdout.strip():
        raise host.Refused("The launcher checkout has modifications. Commit, stash or remove them first.")
    head = host.need(host.SHA_RE, git(repo, "rev-parse", "HEAD").stdout.decode().strip(), "launcher commit")
    if git(repo, "merge-base", "--is-ancestor", head, "refs/remotes/origin/main").returncode != 0:
        raise host.Refused("The launcher checkout is not on accepted main. Switch to main and update it.")
    blob = git(repo, "cat-file", "blob", f"{head}:{ORCHESTRATOR}")
    if blob.returncode != 0 or not blob.stdout:
        raise host.Refused("The launcher checkout has no host orchestrator")
    return head, blob.stdout


def resolve_target(explicit: str | None, repo: pathlib.Path) -> str:
    if explicit is not None:
        return host.need(host.TARGET_RE, explicit, "target (expected user@host)")
    configured = os.environ.get("PLATFORM_DEPLOY_CONFIG")
    path = pathlib.Path(configured) if configured else pathlib.Path.home() / ".config" / "personal-ai-platform" / "deploy.json"
    path = path.resolve()
    if path == repo.resolve() or repo.resolve() in path.parents:
        raise host.Refused("The deployment configuration must stay outside the repository")
    if not path.is_file():
        raise host.Refused(f'Pass -Target user@host or create {path} containing {{"target": "user@host"}}')
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as exc:
        raise host.Refused(f"{path} is not valid deployment configuration") from exc
    if not isinstance(config, dict) or set(config) != {"target"}:
        raise host.Refused(f'{path} must contain only {{"target": "user@host"}}')
    return host.need(host.TARGET_RE, config["target"], "configured target")


def live_main(reader: Any) -> dict[str, Any]:
    payload = reader.get_json(f"repos/{REPOSITORY}/commits/main")
    if not isinstance(payload, dict):
        raise host.Refused("Current main identity is unavailable")
    host.need(host.SHA_RE, payload.get("sha"), "main commit")
    return payload


def require_same_main(reader: Any, revision: str) -> None:
    current = live_main(reader)["sha"]
    if current != revision:
        raise host.Refused(f"main moved from {revision} to {current}. Nothing was started; run the command again.")


def require_still_eligible(reader: Any, request: dict[str, Any], clock: Any = None) -> None:
    """Final check after confirmation: the confirmed candidate must still be current, eligible main."""
    require_same_main(reader, request["revision"])
    clock = clock or platform_authorization.TrustedClock(now=datetime.now(timezone.utc), reliable=True)
    try:
        found = platform_release.discover_candidate(reader, clock=clock)
    except platform_release.ReleaseError as exc:
        raise host.Refused(f"Final eligibility check failed: {exc}. Nothing was started.") from exc
    if ((found["source_commit"], found["source_tree"], found["workflow_run_id"])
            != (request["revision"], request["tree"], request["ci_run"]) or not found["current_main_match"]):
        raise host.Refused("The eligible candidate changed after confirmation. Nothing was started; run the command again.")


def ask_operator(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise host.Refused("Confirmation requires an interactive terminal")
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""


def read_proposal(output: str, code: int) -> dict[str, Any] | None:
    proposals = []
    for line in output.splitlines():
        if line.startswith(host.PROPOSAL):
            proposals.append(line[len(host.PROPOSAL):])
        else:
            host.say(host.clean(line, 600))
    if code != host.EXIT_OK:
        return None
    if len(proposals) != 1:
        raise host.Refused("The host did not return exactly one proposal")
    return None if proposals[0] == host.UNCHANGED else host.decode(proposals[0])


def select_candidate(reader: Any, work: pathlib.Path, *, expected: str | None, launcher: str,
                     clock: Any = None, verifier: Callable[..., Any] | None = None) -> dict[str, Any]:
    clock = clock or platform_authorization.TrustedClock(now=datetime.now(timezone.utc), reliable=True)
    try:
        found = platform_release.discover_candidate(reader, clock=clock)
    except platform_release.ReleaseError as exc:
        hint = next((text for key, text in GUIDANCE.items() if key in str(exc)), "")
        raise host.Refused(f"{exc}. {hint}".strip()) from exc
    revision, run, attempt = found["source_commit"], found["workflow_run_id"], found["workflow_run_attempt"]
    if expected and expected != revision:
        raise host.Refused(f"Requested revision {expected} is not current main {revision}")
    if not found["current_main_match"]:
        raise host.Refused("Candidate is not current main")
    host.need(host.DIGEST_RE, found["artifact_digest"], "or missing candidate archive digest")

    jobs = reader.get_json(f"repos/{REPOSITORY}/actions/runs/{run}/attempts/{attempt}/jobs").get("jobs") or []
    for name in DEPLOY_JOBS:
        results = [job.get("conclusion") for job in jobs if isinstance(job, dict) and job.get("name") == name]
        if results != ["success"]:
            raise host.Refused(f"Required CI job {name} did not succeed in run {run}")
    if launcher != revision:
        relation = reader.get_json(f"repos/{REPOSITORY}/compare/{launcher}...{revision}?per_page=1")
        if not isinstance(relation, dict) or relation.get("status") != "ahead":
            raise host.Refused("The launcher checkout is not part of main history")

    archive = work / "candidate.zip"
    platform_release.retrieve_candidate_archive(reader, found, archive)
    files = platform_release.extract_candidate_archive(archive, work / "extracted", revision)
    candidate = platform_release.validate_retrieved_candidate(files, found)

    policy = platform_provenance.LiveProvenancePolicy(
        gh_executable=platform_provenance.resolve_gh() if verifier is None else "gh",
        source_commit=revision, source_tree=candidate["source_tree"], clock=clock,
        workflow_run_id=run, workflow_run_attempt=attempt, portable_bundle_path=candidate["attestation_path"])
    if verifier is None:
        cache = platform_provenance.evaluate_trusted_root_cache(work / "trust", policy)
        policy = replace(policy, trusted_root_path=cache["path"], trusted_root_retrieved_at=cache["retrieved_at"])
        verifier = platform_authorization.verify_live_github_provenance
    provenance = platform_authorization.require_verified_provenance(
        verifier(candidate["bundle_path"], candidate["manifest_path"], candidate["attestation_path"], policy))
    verdict = platform_promotion.evaluate_unsigned_candidate_eligibility({
        **found, "artifact_available": True, "artifact_expired": False,
        "structural_validity": candidate["structural_validity"], "provenance": provenance,
        "verification_dependency_available": True, "outage_or_timeout": False})
    if not verdict["eligible"]:
        raise host.Refused("Candidate is ineligible: " + "; ".join(verdict["reasons"]))
    data = pathlib.Path(candidate["bundle_path"]).read_bytes()
    if (provenance.bundle_sha256 != host.sha256(data) or provenance.manifest_sha256 != candidate["manifest_sha256"]
            or provenance.source_tree != candidate["source_tree"] or candidate["source_tree"] != found["source_tree"]):
        raise host.Refused("Verified provenance does not match the candidate")
    commit = reader.get_json(f"repos/{REPOSITORY}/commits/{revision}")
    message = str(((commit or {}).get("commit") or {}).get("message") or "")
    return {"revision": revision, "tree": candidate["source_tree"], "bundle_sha256": provenance.bundle_sha256,
            "ci_run": run, "subject": host.clean(message.splitlines()[0] if message else "", 120), "bundle": data}


def pack(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def execute(mode: str, *, revision: str | None, target: str | None, repo: pathlib.Path,
            transport: Any = None, reader: Any = None, ask: Callable[[str], str] = ask_operator,
            **selection: Any) -> int:
    transport = transport or SshTransport()
    if revision is not None:
        host.need(host.SHA_RE, revision, "revision (expected 40 lowercase hex characters)")
        if mode in ("status", "rollback"):
            raise host.Refused("-Revision cannot be combined with -Status or -Rollback")
    target = resolve_target(target, repo)
    launcher, orchestrator = launcher_source(repo)
    request = {"id": secrets.token_hex(8), "mode": mode, "target": target, "revision": None, "tree": None,
               "bundle_sha256": None, "ci_run": None, "subject": ""}
    members = {"orchestrator.py": orchestrator}
    work = pathlib.Path(tempfile.mkdtemp(prefix="platform-push-"))
    try:
        if mode in ("deploy", "check"):
            reader = reader or platform_release.GhApiClient(platform_provenance.resolve_gh())
            host.say("Verifying the CI candidate for current main...")
            chosen = select_candidate(reader, work, expected=revision, launcher=launcher, **selection)
            members["candidate.bundle"] = chosen.pop("bundle")
            request.update(chosen)
        host.validate_request(request)
        payload = pack(members)
        if mode in ("deploy", "check"):
            require_same_main(reader, request["revision"])
        digest = host.sha256(orchestrator)
        if mode in ("status", "check"):
            if transport.upload(target, remote_command(UPLOAD, request["id"], host.sha256(payload)), payload) != 0:
                raise host.Refused("Unable to reach the host or upload the deployment inputs. Nothing was changed.")
            code = transport.session(target, remote_command(SESSION, request["id"], digest, host.encode(request)),
                                     mode != "status")
        else:
            code, output = transport.propose(target, remote_command(PROPOSE, request["id"], host.sha256(payload),
                                                                    digest, host.encode(request)), payload)
            proposal = read_proposal(output, code)
            if code == host.EXIT_REFUSED:
                return code
            if code != host.EXIT_OK:
                raise host.Refused("Unable to reach the host or inspect its state. Nothing was changed.")
            if proposal is None:
                if mode != "deploy":
                    raise host.Refused("The host returned no proposal")
                return host.EXIT_OK
            plan = host.approve(proposal, request, ask)
            if plan["action"] == "deploy":
                require_still_eligible(reader, request, selection.get("clock"))
            code = transport.session(target, remote_command(SESSION, request["id"], digest, host.encode(plan),
                                                            "dispatch"), True)
    finally:
        host.remove_tree(work)
    if code in (host.EXIT_OK, host.EXIT_REFUSED, host.EXIT_RECOVERED, host.EXIT_ACTION):
        return code
    print("The SSH session ended unexpectedly. Run -Status to learn the outcome.", file=sys.stderr)
    return host.EXIT_ACTION


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Operator-initiated push deployment", allow_abbrev=False)
    parser.add_argument("--revision")
    parser.add_argument("--target")
    modes = parser.add_mutually_exclusive_group()
    for mode in ("check", "status", "rollback"):
        modes.add_argument(f"--{mode}", dest="mode", action="store_const", const=mode)
    args = parser.parse_args(argv)
    try:
        return execute(args.mode or "deploy", revision=args.revision, target=args.target, repo=OPS_DIR.parent)
    except (host.Refused, platform_release.ReleaseError, platform_candidate.CandidateError,
            platform_authorization.AuthorizationError, OSError, subprocess.SubprocessError) as exc:
        print(f"Refused: {host.clean(exc, 600)}", file=sys.stderr)
        return host.EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
