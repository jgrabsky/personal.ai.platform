#!/usr/bin/env python3
"""Qualify operational trust maintenance inside a disposable chroot.

tests/run_infra.py runs this as root in a private mount and network namespace
after bootstrapping replay state. Every operational path resolves inside that
chroot, and each controller cycle runs as the unprivileged service identity.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone

OPS = pathlib.Path("/fixture/ops")
sys.path.insert(0, str(OPS))

import platform_controller
import platform_gh_integrity
import platform_provenance
import platform_replay_state
import platform_signer_policy

HOME = pathlib.Path("/var/lib/personal-ai-platform/verifier")
WORK = HOME / "work"
TRUST = HOME / "trust"
CACHE = WORK / platform_controller.CACHE_FILENAME
CALLS = WORK / "gh-config" / "fixture-calls"
CLOCK = pathlib.Path("/fixture/timedatectl")
CONTROLLER = OPS / "platform_controller.py"
SEEDED = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n'
REFRESHED = b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","refresh":true}\n'


def require(condition: object, message: str) -> None:
    if not condition:
        raise SystemExit(f"Native trust maintenance: {message}")


def write(path: pathlib.Path, payload: bytes, mode: int = 0o644, owner: tuple[int, int] = (0, 0)) -> None:
    path.write_bytes(payload)
    os.chown(path, *owner)
    os.chmod(path, mode)


def main() -> int:
    uid, gid = int(sys.argv[1]), int(sys.argv[2])
    service = (uid, gid)
    require(os.geteuid() == 0 and uid != 0, "unexpected fixture identity")
    routes = pathlib.Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
    require("lo" in [name for _index, name in socket.if_nameindex()] and not routes, "network is not isolated")

    os.umask(0o022)
    for path in (platform_gh_integrity.OPERATIONAL_GH.parent, HOME.parent, CLOCK.parent):
        path.mkdir(parents=True, exist_ok=True)
    for path in (HOME, WORK, TRUST, CALLS.parent):
        path.mkdir()
        os.chown(path, *service)
        os.chmod(path, 0o750)

    write(platform_signer_policy.OPERATIONAL_ALLOWED_SIGNERS, platform_signer_policy.construct_allowed_signers(sys.argv[3]))
    write(platform_signer_policy.OPERATIONAL_SIGNER_IDENTITY, platform_signer_policy.construct_signer_identity())
    gh = (
        "#!/bin/sh\n"
        '[ "$1 $2" = "attestation trusted-root" ] || exit 1\n'
        '[ -z "$GH_TOKEN$GITHUB_TOKEN" ] || exit 1\n'
        'echo call >> "$GH_CONFIG_DIR/fixture-calls"\n'
        f"printf '%s\\n' '{REFRESHED.decode().strip()}'\n"
    ).encode()
    write(platform_gh_integrity.OPERATIONAL_GH, gh, 0o755)
    pin = (hashlib.sha256(gh).hexdigest() + "\n").encode()
    write(platform_gh_integrity.OPERATIONAL_PIN, pin)

    state = platform_replay_state.OPERATIONAL_STATE_FILE
    state_before = (state.read_bytes(), state.stat().st_ino, state.stat().st_mtime_ns)
    argv = [
        "/usr/bin/python3", "-I", "-B", str(CONTROLLER), "--operational",
        "--work-dir", str(WORK), "--state-file", str(state), "--trust-dir", str(TRUST),
        "--allowed-signers", str(platform_signer_policy.OPERATIONAL_ALLOWED_SIGNERS),
        "--signer-identity-file", str(platform_signer_policy.OPERATIONAL_SIGNER_IDENTITY),
        "--gh", str(platform_gh_integrity.OPERATIONAL_GH),
        "--gh-pin", str(platform_gh_integrity.OPERATIONAL_PIN),
        "--ssh-keygen", "/usr/bin/ssh-keygen", "--timedatectl", str(CLOCK),
    ]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(HOME), "GH_TOKEN": "fixture-placeholder"}
    identity = {"user": uid, "group": gid, "extra_groups": [], "umask": 0o077, "cwd": str(WORK), "env": env}

    def cycle(code: int, attempts: int) -> dict:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False, **identity)
        require(result.returncode == code, f"exit {result.returncode}: {result.stdout}{result.stderr}")
        payload = json.loads(result.stdout)
        require(payload["request_count"] == 0 and not payload["state_advanced"], f"unexpected activity: {payload}")
        seen = len(CALLS.read_text().splitlines()) if CALLS.exists() else 0
        require(seen == attempts, f"expected {attempts} acquisitions, saw {seen}: {payload}")
        return payload

    def retrieved(generation: str = "current") -> datetime:
        return platform_provenance._inspect_generation(TRUST, generation)["retrieved_at"]

    def seed(moment: datetime) -> None:
        root = TRUST / platform_provenance.TRUST_ROOT_FILENAME
        write(root, SEEDED, 0o600, service)
        platform_provenance.write_trusted_root_metadata(
            TRUST, retrieved_at=moment, digest=hashlib.sha256(SEEDED).hexdigest(), source="gh-attestation-trusted-root"
        )
        os.chown(TRUST / platform_provenance.TRUST_ROOT_META_FILENAME, *service)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    due = now - timedelta(hours=25)
    seed(due)
    cache = platform_controller.empty_cache()
    cache.update(
        retry_after="999999",
        consecutive_failures=2,
        next_eligible_at=platform_controller.utc_timestamp(now + timedelta(seconds=999999)),
    )
    write(CACHE, json.dumps(cache).encode(), 0o600, service)

    for protected in (state, platform_gh_integrity.OPERATIONAL_PIN, platform_gh_integrity.OPERATIONAL_GH):
        probe = subprocess.run(["/usr/bin/test", "-w", str(protected)], check=False, **identity)
        require(probe.returncode == 1, f"service identity can write {protected}")

    write(CLOCK, b"#!/bin/sh\necho no\n", 0o755)
    require(not cycle(2, 0)["clock_reliable"], "unreliable clock was accepted")
    write(CLOCK, b"#!/bin/sh\necho yes\n", 0o755)

    write(platform_gh_integrity.OPERATIONAL_PIN, b"0" * 64 + b"\n")
    require("integrity" in cycle(1, 0)["reason"], "mismatched pin was accepted")
    write(platform_gh_integrity.OPERATIONAL_PIN, pin)

    for _restart in range(2):
        payload = cycle(2, 1)
        require(payload["outcome"] == "deferred" and payload["clock_reliable"], f"unexpected outcome: {payload}")
        require(payload["next_eligible_at"] == cache["next_eligible_at"], "eligibility changed")
    held = json.loads(CACHE.read_bytes())
    require({**held, "last_clock_at": None} == cache, "discovery restriction changed")
    require(retrieved() >= now and retrieved("previous") == due, "trust generation was not renewed")
    root = TRUST / platform_provenance.TRUST_ROOT_FILENAME
    require(root.read_bytes() == REFRESHED and root.stat().st_uid == uid, "unexpected renewed root")

    seed(due)
    corrupt = json.dumps({**cache, "next_eligible_at": "broken"}).encode()
    write(CACHE, corrupt, 0o600, service)
    require("corrupted" in cycle(2, 2)["reason"], "corrupt eligibility was accepted")
    require(CACHE.read_bytes() == corrupt and retrieved() >= now, "corrupt-eligibility handling changed")

    require((state.read_bytes(), state.stat().st_ino, state.stat().st_mtime_ns) == state_before, "state changed")
    print("native_trust_maintenance_qualification=passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
