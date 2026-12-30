#!/usr/bin/env python3
"""Host-side orchestrator for operator-initiated push deployment.

The launcher supplies this file from its own accepted checkout. It is never
loaded from the candidate being deployed. Privileged playbooks run from
root-controlled checkouts, while the operator-owned controller tree keeps its
existing layout and ownership for manual recovery.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

EXIT_OK = 0
EXIT_REFUSED = 2
EXIT_RECOVERED = 3
EXIT_ACTION = 4

UNIT = "platform-deploy"
LOCK_TOKEN = "push-deploy"
# platform_lock in every retained revision, including those older than this
# file, attributes nested acquisition to the outermost ancestor whose command
# line names this program.
LOCK_ANCHOR = "--lock-anchor=ansible-playbook"
PREPARE_BUDGET_S = 1200
APPLY_BUDGET_S = 3600
RECOVERY_BUDGET_S = 2400
RUNTIME_LIMIT_S = PREPARE_BUDGET_S + APPLY_BUDGET_S + RECOVERY_BUDGET_S + 600
HISTORY_LIMIT = 50
STACK_LIMIT = 10
MAX_INPUT_BYTES = 16 * 1024 * 1024
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SYSTEM_PYTHON = "/usr/bin/python3"

PREVALIDATE = "validate.yml"
APPLY = "manage-platform.yml"
HEALTH = ("validate-ollama.yml", "validate-llamacpp.yml")
RECORD = "manage-controller.yml"
REQUIRED_FILES = (
    "ansible/ansible.cfg",
    "ops/bootstrap-controller.sh",
    "ops/platform_deploy.py",
    "ops/platform_lock.py",
    "ops/platform_llamacpp.py",
    "ops/platform_storage.py",
    *(f"ansible/playbooks/{name}" for name in (PREVALIDATE, APPLY, *HEALTH, RECORD)),
)

SHA_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
ID_RE = re.compile(r"[0-9a-f]{16}")
RUN_RE = re.compile(r"[1-9][0-9]{0,19}")
TARGET_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
ACTIONS = ("deploy", "rollback", "resume", "recover")
OUTCOMES = ("succeeded", "recovered", "failed")

# Runs as root before any staged code. It reads the orchestrator once, checks
# the digest fixed by the launcher and executes those same bytes.
LOADER = """
import hashlib, os, stat, sys, types
path, digest = sys.argv[1], sys.argv[2]
flags = os.O_RDONLY | sum(getattr(os, n, 0) for n in ('O_NOFOLLOW', 'O_NONBLOCK', 'O_BINARY'))
try:
    fd = os.open(path, flags)
except OSError:
    print('Unable to open orchestrator', file=sys.stderr)
    sys.exit(2)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    sys.exit(2)
with os.fdopen(fd, 'rb') as handle:
    data = handle.read(1048576)
if hashlib.sha256(data).hexdigest() != digest:
    print('Orchestrator digest mismatch', file=sys.stderr)
    sys.exit(2)
module = types.ModuleType('platform_push_loaded')
sys.modules[module.__name__] = module
module.__dict__.update(__file__=path, LOADED_SOURCE=data)
exec(compile(data, 'platform_push_host.py', 'exec'), module.__dict__)
sys.exit(module.main(sys.argv[3:]))
"""


class Refused(Exception):
    """Nothing was changed on the platform."""


class StepFailed(Exception):
    """A deployment step failed."""


class OutOfTime(StepFailed):
    """A phase exhausted its time budget."""


@dataclass
class Layout:
    controller: pathlib.Path = pathlib.Path("/srv/platform/controller")
    state: pathlib.Path = pathlib.Path("/var/lib/personal-ai-platform/deployment")
    scratch: pathlib.Path = pathlib.Path("/var/tmp")
    bootstrap_expected: pathlib.Path = pathlib.Path("/etc/personal-ai-platform/bootstrap.expected.json")
    lock_dir: pathlib.Path | None = None
    unit: str = UNIT
    root_uid: int = 0
    enforce: bool = os.name != "nt"
    prepare_budget: float = PREPARE_BUDGET_S
    apply_budget: float = APPLY_BUDGET_S
    recovery_budget: float = RECOVERY_BUDGET_S
    runtime_limit: int = RUNTIME_LIMIT_S


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean(value: object, limit: int = 300) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in str(value))[:limit]


def need(pattern: re.Pattern[str], value: object, label: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused(f"Invalid {label}")
    return value


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def say(message: str) -> None:
    print(message, flush=True)


# ---------------------------------------------------------------- files


def read_regular(path: pathlib.Path, limit: int = MAX_INPUT_BYTES) -> bytes:
    try:
        if path.is_symlink():
            raise Refused(f"Refusing symlink: {path}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
    except OSError as exc:
        raise Refused(f"Unable to read {path}: {exc.strerror}") from exc
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise Refused(f"Not a regular file: {path}")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise Refused(f"File is too large: {path}")
    return data


def require_protected(layout: Layout, path: pathlib.Path) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise Refused(f"Missing protected path: {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise Refused(f"Refusing symlink: {path}")
    if layout.enforce and (info.st_uid != layout.root_uid or info.st_mode & 0o022):
        raise Refused(f"Path is not root-controlled: {path}")


def protected_dir(layout: Layout, path: pathlib.Path, mode: int = 0o755) -> pathlib.Path:
    if not os.path.lexists(path):
        path.mkdir(mode=mode)
        os.chmod(path, mode)
    require_protected(layout, path)
    if not path.is_dir():
        raise Refused(f"Not a directory: {path}")
    return path


def ensure_state_dirs(layout: Layout) -> None:
    protected_dir(layout, layout.state.parent)
    protected_dir(layout, layout.state)
    for name in ("sources", "orchestrators", "jobs"):
        protected_dir(layout, layout.state / name)


def write_atomic(path: pathlib.Path, data: bytes, mode: int = 0o644) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    if os.name != "nt":
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def remove_tree(path: pathlib.Path) -> None:
    def retry(function: Callable[..., Any], target: str, _info: object) -> None:
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        function(target)

    if path.exists():
        shutil.rmtree(path, onexc=retry)


# ---------------------------------------------------------------- state


def _check_entry(entry: Any) -> None:
    if not isinstance(entry, dict) or set(entry) != {"revision", "tree", "ci_run"}:
        raise Refused("Deployment state entry is malformed")
    need(SHA_RE, entry["revision"], "state revision")
    need(SHA_RE, entry["tree"], "state tree")
    if entry["ci_run"] is not None:
        need(RUN_RE, entry["ci_run"], "state CI run")


TX_FIELDS = {"id", "action", "target", "from", "to", "phase", "outcome", "detail", "started_at", "updated_at"}


def _check_tx(tx: Any, closed: bool) -> None:
    if not isinstance(tx, dict) or set(tx) != TX_FIELDS:
        raise Refused("Deployment transaction is malformed")
    need(ID_RE, tx["id"], "transaction id")
    need(TARGET_RE, tx["target"], "transaction target")
    _check_entry(tx["from"])
    _check_entry(tx["to"])
    if tx["action"] not in ACTIONS or not all(isinstance(tx[k], str) for k in ("phase", "detail", "started_at", "updated_at")):
        raise Refused("Deployment transaction is malformed")
    if tx["outcome"] not in (OUTCOMES if closed else (None, "failed")):
        raise Refused("Deployment transaction outcome is inconsistent")


def load_state(layout: Layout) -> dict[str, Any] | None:
    path = layout.state / "state.json"
    if not os.path.lexists(layout.state):
        return None
    require_protected(layout, layout.state.parent)
    require_protected(layout, layout.state)
    if not os.path.lexists(path):
        return None
    require_protected(layout, path)
    try:
        state = json.loads(read_regular(path, 1024 * 1024))
    except ValueError as exc:
        raise Refused("Deployment state is corrupt") from exc
    if not isinstance(state, dict) or set(state) != {"version", "applied", "previous", "transaction", "history", "last_job"}:
        raise Refused("Deployment state is malformed")
    if state["version"] != 1 or not isinstance(state["previous"], list) or not isinstance(state["history"], list):
        raise Refused("Deployment state is unsupported")
    _check_entry(state["applied"])
    for entry in state["previous"]:
        _check_entry(entry)
    for tx in state["history"]:
        _check_tx(tx, True)
    if state["transaction"] is not None:
        _check_tx(state["transaction"], False)
        if state["transaction"]["from"] != state["applied"]:
            raise Refused("Open transaction does not match the applied revision")
    job = state["last_job"]
    if job is not None and (not isinstance(job, dict) or set(job) != {"id", "code", "message"}):
        raise Refused("Deployment job record is malformed")
    return state


def save_state(layout: Layout, state: dict[str, Any]) -> None:
    state["history"] = state["history"][-HISTORY_LIMIT:]
    state["previous"] = state["previous"][-STACK_LIMIT:]
    write_atomic(layout.state / "state.json", (json.dumps(state, indent=2, sort_keys=True) + "\n").encode())


def recorded_revision(layout: Layout) -> str:
    path = layout.controller / "managed" / "active-revision"
    if not os.path.lexists(path):
        raise Refused("No applied revision is recorded. Complete the initial manual deployment first.")
    return need(SHA_RE, read_regular(path, 128).decode("ascii", "replace").strip(), "recorded active revision")


def observe(layout: Layout) -> tuple[dict[str, Any] | None, str]:
    state = load_state(layout)
    recorded = recorded_revision(layout)
    if state is None:
        return None, recorded
    applied = state["applied"]["revision"]
    tx = state["transaction"]
    allowed = {applied} | ({tx["to"]["revision"]} if tx else set())
    if recorded not in allowed:
        raise Refused(f"active-revision {recorded} disagrees with deployment state {applied}. Reconcile manually.")
    return state, applied


def rollback_target(state: dict[str, Any] | None) -> dict[str, Any] | None:
    if state is None:
        return None
    if state["transaction"] is not None:
        return state["transaction"]["from"]
    return state["previous"][-1] if state["previous"] else None


# ---------------------------------------------------------------- host operations


class Host:
    """Operating-system effects. Tests replace these."""

    def __init__(self, layout: Layout, operator: str = "") -> None:
        self.layout = layout
        self.operator = operator
        self.deadline = float("inf")

    def budget(self, seconds: float) -> None:
        self.deadline = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise OutOfTime("Time budget exhausted")
        return min(left, 86400)

    def hostname(self) -> str:
        return socket.gethostname()

    def env(self, **extra: str) -> dict[str, str]:
        if os.name == "nt":
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        else:
            import pwd

            env = {"PATH": SAFE_PATH, "LANG": "C.UTF-8", "HOME": pwd.getpwuid(os.geteuid()).pw_dir,
                   "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"}
        env.update(extra)
        return env

    def identity(self) -> dict[str, Any]:
        import pwd

        entry = pwd.getpwnam(self.operator)
        return {"user": entry.pw_uid, "group": entry.pw_gid, "extra_groups": os.getgrouplist(self.operator, entry.pw_gid)}

    def run(self, argv: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None,
            as_operator: bool = False, capture: bool = False) -> subprocess.CompletedProcess[str]:
        timeout = self.remaining()
        env = dict(env or self.env())
        extra: dict[str, Any] = {}
        if os.name != "nt":
            extra["start_new_session"] = True
            if as_operator:
                import pwd

                extra.update(self.identity())
                env.update(HOME=pwd.getpwnam(self.operator).pw_dir, USER=self.operator, LOGNAME=self.operator)
        pipe = subprocess.PIPE if capture else None
        try:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=pipe,
                                       stderr=subprocess.STDOUT if capture else None, text=True, errors="replace", **extra)
        except OSError as exc:
            raise StepFailed(f"Unable to run {argv[0]}: {exc}") from exc
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            if os.name != "nt":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            process.communicate()
            raise OutOfTime(f"Timed out running {pathlib.Path(argv[0]).name}") from exc
        return subprocess.CompletedProcess(argv, process.returncode, output or "", "")

    def must(self, argv: list[str], label: str, **kwargs: Any) -> str:
        result = self.run(argv, **kwargs)
        if result.returncode != 0:
            raise StepFailed(f"{label} failed" + (f": {clean(result.stdout.strip()[-250:])}" if result.stdout else ""))
        return result.stdout

    # git
    def git(self, repo: pathlib.Path | None, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        env = self.env(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
                       GIT_ALLOW_PROTOCOL="file", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
        argv = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false",
                "-c", "transfer.fsckObjects=true", "-c", "advice.detachedHead=false",
                "-c", "core.excludesFile=" + os.devnull, "-c", "core.attributesFile=" + os.devnull]
        if repo is not None:
            argv += ["-C", str(repo)]
        result = self.run([*argv, *args], env=env, capture=True)
        if check and result.returncode != 0:
            raise Refused(f"git {args[0]} failed: {clean(result.stdout.strip())}")
        return result

    def checkout(self, origin: pathlib.Path, destination: pathlib.Path, revision: str, tree: str | None) -> str:
        """Create a fresh checkout that contains only objects reachable from revision."""
        self.git(None, "init", "-q", str(destination))
        self.git(destination, "fetch", "-q", "--no-tags", str(origin), "+refs/*:refs/incoming/*")
        self.git(destination, "update-ref", "refs/heads/main", revision)
        self.git(destination, "checkout", "-q", "--detach", revision)
        return self.verify_source(destination, revision, tree)

    def verify_source(self, source: pathlib.Path, revision: str, tree: str | None) -> str:
        if source.is_symlink() or not (source / ".git").is_dir():
            raise Refused(f"Source checkout is missing: {source}")
        actual = self.git(source, "rev-parse", "HEAD", "HEAD^{tree}").stdout.split()
        if len(actual) != 2 or actual[0] != revision or (tree is not None and actual[1] != tree):
            raise Refused(f"Source at {source} does not match the approved commit and tree")
        if self.git(source, "status", "--porcelain=v1", "--untracked-files=all", "--ignored").stdout.strip():
            raise Refused(f"Source checkout has modifications: {source}")
        for line in self.git(source, "ls-files", "-s").stdout.splitlines():
            if line.split(" ", 1)[0] not in ("100644", "100755"):
                raise Refused("Source contains a symlink or submodule")
        for relative in REQUIRED_FILES:
            if not (source / relative).is_file():
                raise Refused(f"Source lacks {relative}")
        return actual[1]

    def descends(self, source: pathlib.Path, ancestor: str, revision: str) -> bool:
        return self.git(source, "merge-base", "--is-ancestor", ancestor, revision, check=False).returncode == 0

    def export_retained(self, revision: str, destination: pathlib.Path) -> None:
        """Export a pre-existing operator checkout as the operator, so root never opens that repository."""
        retained = self.layout.controller / "revisions" / revision
        if retained.is_symlink() or not retained.is_dir():
            raise Refused(f"Retained checkout for {revision} is missing")
        mirror = destination.with_suffix(".git")
        for args in (["clone", "-q", "--bare", "--no-local", str(retained), str(mirror)],
                     ["-C", str(mirror), "update-ref", "refs/heads/retained", revision],
                     ["-C", str(mirror), "bundle", "create", "-q", str(destination), "refs/heads/retained"]):
            self.must(["git", *args], "Export of the retained revision", as_operator=True, capture=True)

    # systemd
    def unit_active(self) -> bool:
        result = subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", self.layout.unit + ".service"],
                                capture_output=True, text=True, timeout=30, env=self.env())
        state = result.stdout.strip()
        if result.returncode != 0 or not state:
            raise Refused("Unable to determine whether a deployment job is running")
        return state in ("active", "activating", "deactivating", "reloading")

    def start_unit(self, argv: list[str]) -> None:
        command = ["systemd-run", f"--unit={self.layout.unit}", "--collect", "--quiet", "--service-type=exec",
                   f"--property=RuntimeMaxSec={self.layout.runtime_limit}", "--property=UMask=0022",
                   "--description=Platform deployment job", *argv]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60, env=self.env())
        if result.returncode != 0:
            raise Refused(f"Unable to start the deployment job: {clean(result.stderr.strip())}")

    def job_command(self, orchestrator: pathlib.Path, job_id: str) -> list[str]:
        return [SYSTEM_PYTHON, "-I", "-B", str(orchestrator), "run", job_id, LOCK_ANCHOR]

    # platform steps
    def venv(self, revision: str | None) -> pathlib.Path:
        return self.layout.controller / ("venv" if revision is None else f"venvs/{revision}") / "bin"

    def lock(self, source: pathlib.Path, action: str) -> None:
        argv = [SYSTEM_PYTHON, "-I", "-B", str(source / "ops" / "platform_lock.py"), action,
                "--token", LOCK_TOKEN, "--owner-pid", str(os.getpid())]
        if action == "acquire":
            argv += ["--timeout", "15"]
        if self.layout.lock_dir is not None:
            argv += ["--lock-dir", str(self.layout.lock_dir)]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=self.env())
        if result.returncode != 0:
            raise Refused(clean(result.stderr.strip()) or f"Unable to {action} the mutation lock")

    def helper(self, source: pathlib.Path, venv: pathlib.Path, module: str, *args: str) -> str:
        return self.must([str(venv / "python"), "-B", str(source / "ops" / module), *args], f"{module} {args[0]}", capture=True)

    def playbook(self, source: pathlib.Path, venv: pathlib.Path, revision: str, names: tuple[str, ...], *,
                 private: pathlib.Path, check: bool = False, as_operator: bool = False,
                 scratch: pathlib.Path | None = None) -> None:
        ansible = source / "ansible"
        env = self.env(CONTROLLER_ROOT=str(self.layout.controller), REVISION=revision,
                       ANSIBLE_CONFIG=str(ansible / "ansible.cfg"), PLATFORM_PRIVATE_DIR=str(private),
                       ANSIBLE_NOCOLOR="1", ANSIBLE_FORCE_COLOR="0")
        if scratch is not None:
            env.update(ANSIBLE_HOME=str(scratch / "home"), ANSIBLE_LOCAL_TEMP=str(scratch / "local"),
                       ANSIBLE_REMOTE_TEMP=str(scratch / "remote"))
        argv = [str(venv / "ansible-playbook"), "-i", str(private / "inventory.yml")]
        if check:
            argv.append("--check")
        argv += [f"playbooks/{name}" for name in names]
        self.must(argv, " ".join(names), cwd=ansible, env=env, as_operator=as_operator)

    def private(self) -> pathlib.Path:
        return self.layout.controller / "private"

    def prevalidate(self, source: pathlib.Path, revision: str, *, repairing: bool) -> None:
        venv = self.venv(None)
        expected = str(self.private() / "expected.yml")
        self.helper(source, venv, "platform_storage.py", "bootstrap-check", "--expected", str(self.layout.bootstrap_expected))
        if repairing:
            # A failed inference unit would make validate.yml refuse the repair.
            self.helper(source, venv, "platform_storage.py", "validate", "--expected", expected)
            self.prepare_repair(source, venv)
        else:
            self.helper(source, venv, "platform_llamacpp.py", "validate-switch", "--profile", "ollama-rocm")
            self.playbook(source, venv, revision, (PREVALIDATE,), private=self.private())

    def prepare_repair(self, source: pathlib.Path, venv: pathlib.Path) -> None:
        self.helper(source, venv, "platform_llamacpp.py", "validate-rollback", "--action", "restore the platform")
        for unit in ("ollama", "llamacpp"):
            state = self.run(["systemctl", "is-active", unit], capture=True).stdout.strip()
            unhealthy = state in ("activating", "deactivating", "reloading")
            if not unhealthy and state == "active":
                report = json.loads(self.helper(source, venv, "platform_llamacpp.py", "assess-activity"))
                unhealthy = report.get(unit, {}).get("state") in ("unknown", "unavailable")
            if unhealthy:
                # validate-rollback has already established that this service is unhealthy.
                self.must(["systemctl", "stop", unit], f"Stopping unhealthy {unit}")

    def operator_scratch(self) -> pathlib.Path:
        path = pathlib.Path(tempfile.mkdtemp(prefix="platform-deploy-op-", dir=self.layout.scratch))
        if os.name != "nt":
            identity = self.identity()
            os.chown(path, identity["user"], identity["group"])
        return path

    def bootstrap(self, source: pathlib.Path, revision: str) -> None:
        # The operator works from its own copy so Git never crosses an ownership boundary.
        handoff = pathlib.Path(tempfile.mkdtemp(prefix="platform-deploy-src-", dir=self.layout.scratch))
        work = self.operator_scratch()
        try:
            os.chmod(handoff, 0o755)
            bundle = handoff / "source.bundle"
            self.git(source, "bundle", "create", "-q", str(bundle), "refs/heads/main")
            os.chmod(bundle, 0o644)
            clone = work / "source"
            env = self.env(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="file")
            self.must(["git", "clone", "-q", "--no-checkout", str(bundle), str(clone)], "Bootstrap clone",
                      env=env, as_operator=True, capture=True)
            self.must(["git", "-C", str(clone), "checkout", "-q", "--detach", revision], "Bootstrap checkout",
                      env=env, as_operator=True, capture=True)
            self.must(["bash", str(clone / "ops" / "bootstrap-controller.sh"), "--offline", "--bundle", str(bundle), revision],
                      "Controller bootstrap", as_operator=True)
        finally:
            remove_tree(work)
            remove_tree(handoff)

    def apply(self, source: pathlib.Path, revision: str) -> None:
        self.playbook(source, self.venv(revision), revision, (APPLY,), private=self.private())

    def health(self, source: pathlib.Path, revision: str) -> None:
        self.playbook(source, self.venv(revision), revision, HEALTH, private=self.private())

    def record(self, source: pathlib.Path, revision: str) -> None:
        self.playbook(source, self.venv(revision), revision, (RECORD,), private=self.private(), as_operator=True)
        if recorded_revision(self.layout) != revision:
            raise StepFailed("Applied platform revision does not match the selected controller revision.")

    def dry_run(self, source: pathlib.Path, revision: str, scratch: pathlib.Path) -> None:
        venv = self.venv(None)
        private = scratch / "private"
        private.mkdir(mode=0o700)
        for name in ("expected.yml", "inventory.yml"):
            write_atomic(private / name, read_regular(self.private() / name), 0o600)
        self.helper(source, venv, "platform_storage.py", "bootstrap-check", "--expected", str(self.layout.bootstrap_expected))
        self.helper(source, venv, "platform_llamacpp.py", "validate-switch", "--profile", "ollama-rocm")
        self.playbook(source, venv, revision, (PREVALIDATE,), private=private, scratch=scratch)
        self.playbook(source, venv, revision, (APPLY,), private=private, check=True, scratch=scratch)


# ---------------------------------------------------------------- requests


REQUEST_FIELDS = {"id", "mode", "target", "revision", "tree", "bundle_sha256", "ci_run", "subject"}
PLAN_FIELDS = {"id", "action", "target", "host", "operator", "observed", "open_tx", "revision", "tree",
               "bundle_sha256", "ci_run"}


def encode(payload: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode()).decode()


def decode(text: str) -> dict[str, Any]:
    try:
        payload = json.loads(base64.urlsafe_b64decode(text.encode()))
    except ValueError as exc:
        raise Refused("Malformed request") from exc
    if not isinstance(payload, dict):
        raise Refused("Malformed request")
    return payload


def _check_candidate(payload: dict[str, Any]) -> None:
    need(SHA_RE, payload["revision"], "revision")
    need(SHA_RE, payload["tree"], "tree")
    need(DIGEST_RE, payload["bundle_sha256"], "bundle digest")
    need(RUN_RE, payload["ci_run"], "CI run")


def validate_request(request: dict[str, Any]) -> dict[str, Any]:
    if set(request) != REQUEST_FIELDS or request["mode"] not in ("deploy", "check", "status", "rollback"):
        raise Refused("Malformed request")
    need(ID_RE, request["id"], "request id")
    need(TARGET_RE, request["target"], "target")
    if request["mode"] in ("deploy", "check"):
        _check_candidate(request)
    return request


def validate_plan(plan: dict[str, Any]) -> dict[str, Any]:
    if set(plan) != PLAN_FIELDS or plan["action"] not in (*ACTIONS, "check"):
        raise Refused("Malformed plan")
    need(ID_RE, plan["id"], "plan id")
    need(TARGET_RE, plan["target"], "target")
    need(HOST_RE, plan["host"], "host")
    need(SHA_RE, plan["observed"], "observed revision")
    need(SHA_RE, plan["revision"], "revision")
    if plan["operator"] != plan["target"].split("@")[0]:
        raise Refused("Plan operator does not match the target")
    if plan["action"] in ("deploy", "check"):
        _check_candidate(plan)
    if plan["action"] in ("resume", "recover"):
        need(ID_RE, plan["open_tx"], "transaction id")
    elif plan["open_tx"] is not None:
        raise Refused("Malformed plan")
    return plan


def verified_bundle(path: pathlib.Path, digest: str) -> bytes:
    data = read_regular(path)
    if sha256(data) != digest:
        raise Refused("Transferred bundle does not match the approved SHA-256")
    return data


def require_idle(host: Host) -> None:
    if host.unit_active():
        state = load_state(host.layout)
        tx = state["transaction"] if state else None
        detail = f" ({tx['action']} {tx['to']['revision']}, phase {tx['phase']})" if tx else ""
        raise Refused(f"Deployment job {host.layout.unit} is already running{detail}. Nothing was started.")


def describe(host: Host) -> list[str]:
    state, applied = observe(host.layout)
    active = host.unit_active()
    lines = [f"Host: {clean(host.hostname())}", f"Applied platform revision: {applied}"]
    if state is None:
        lines.append("Deployment history: none yet; the next confirmed deployment adopts this revision")
    tx = state["transaction"] if state else None
    if tx:
        label = "Active" if active else "Interrupted"
        lines.append(f"{label} transaction: {tx['action']} {tx['from']['revision']} -> {tx['to']['revision']} "
                     f"(phase {clean(tx['phase'])}, updated {clean(tx['updated_at'])})")
        if tx["detail"]:
            lines.append(f"Detail: {clean(tx['detail'])}")
    else:
        lines.append("Active transaction: starting" if active else "Active transaction: none")
    if state and state["history"]:
        last = state["history"][-1]
        lines.append(f"Last outcome: {last['outcome']} ({last['action']} to {last['to']['revision']} at {clean(last['updated_at'])})")
        if last["detail"]:
            lines.append(f"Last detail: {clean(last['detail'])}")
    else:
        lines.append("Last outcome: none")
    if state and state["last_job"] and state["last_job"]["code"] == EXIT_REFUSED:
        lines.append(f"Last job refused: {clean(state['last_job']['message'])}")
    target = rollback_target(state)
    lines.append(f"Rollback target: {target['revision'] if target else 'none'}")
    return lines


# ---------------------------------------------------------------- operator session


def confirm(ask: Callable[[str], str], prompt: str) -> None:
    if ask(f"{prompt} [y/N] ").strip().lower() not in ("y", "yes"):
        raise Refused("Not confirmed. Nothing was changed.")


def plan_session(host: Host, request: dict[str, Any], staging: pathlib.Path,
                 ask: Callable[[str], str]) -> dict[str, Any] | None:
    """Inspect the host and obtain confirmation. Returns None for a no-op."""
    require_idle(host)
    state, applied = observe(host.layout)
    tx = state["transaction"] if state else None
    mode = request["mode"]
    plan = {"id": request["id"], "action": mode, "target": request["target"], "host": host.hostname(),
            "operator": host.operator, "observed": applied, "open_tx": None, "revision": request["revision"],
            "tree": request["tree"], "bundle_sha256": request["bundle_sha256"], "ci_run": request["ci_run"]}

    if mode in ("deploy", "check"):
        bundle = staging / "candidate.bundle"
        verified_bundle(bundle, request["bundle_sha256"])
        source = staging / "source"
        host.checkout(bundle, source, request["revision"], request["tree"])

    if tx is not None:
        say("\n".join(describe(host)))
        if mode == "check":
            raise Refused("Resolve the interrupted transaction before checking a new deployment.")
        if mode == "rollback":
            choice = "rollback"
        else:
            choice = ask("Type 'resume' to retry it, 'rollback' to restore the last good revision, or Enter to stop: ").strip().lower()
        if choice not in ("resume", "rollback"):
            raise Refused("Interrupted transaction left unchanged.")
        chosen = tx["to"] if choice == "resume" else tx["from"]
        plan.update(action="resume" if choice == "resume" else "recover", open_tx=tx["id"], revision=chosen["revision"],
                    tree=chosen["tree"], ci_run=chosen["ci_run"], bundle_sha256=None)
        say(f"Target {request['target']} ({plan['host']}): {plan['action']} -> {chosen['revision']}")
        confirm(ask, f"Proceed with {plan['action']}?")
        return validate_plan(plan)

    if mode == "rollback":
        chosen = rollback_target(state)
        if chosen is None:
            raise Refused("No previous successful revision is recorded for rollback.")
        plan.update(revision=chosen["revision"], tree=chosen["tree"], ci_run=chosen["ci_run"], bundle_sha256=None)
        say(f"ROLLBACK on {request['target']} ({plan['host']})\n  Current:  {applied}\n  Proposed: {chosen['revision']}")
        confirm(ask, "Roll back to this revision?")
        return validate_plan(plan)

    if request["revision"] == applied and mode == "deploy":
        say(f"{request['target']} is already at {applied}. Nothing to deploy.")
        return None
    if not host.descends(source, applied, request["revision"]):
        raise Refused(f"{request['revision']} does not descend from applied revision {applied}. Use -Rollback to go back.")
    say(f"Target:   {request['target']} ({plan['host']})\nCurrent:  {applied}\nProposed: {request['revision']}\n"
        f"Subject:  {clean(request['subject'], 120)}\nCI run:   {request['ci_run']} (provenance verified on the workstation)")
    if mode == "deploy":
        confirm(ask, "Deploy this revision?")
    return validate_plan(plan)


def follow(host: Host, job_id: str, sleep: Callable[[float], None] = time.sleep) -> int:
    shown = ""
    while True:
        active = host.unit_active()
        state = load_state(host.layout)
        job = state["last_job"] if state else None
        if job and job["id"] == job_id:
            say(clean(job["message"], 600))
            if job["code"] != EXIT_OK:
                say(f"Details: journalctl -u {host.layout.unit}")
            return int(job["code"])
        if not active:
            say(f"The deployment job ended without a result. Run -Status and inspect journalctl -u {host.layout.unit}.")
            return EXIT_ACTION
        tx = state["transaction"] if state else None
        if tx and tx["id"] == job_id and tx["phase"] != shown:
            shown = tx["phase"]
            say(f"Phase: {shown}")
        sleep(3)


def loader_command(path: pathlib.Path, digest: str, *args: str) -> list[str]:
    loader = f"import base64;exec(base64.b64decode('{base64.b64encode(LOADER.encode()).decode()}'))"
    return [SYSTEM_PYTHON, "-I", "-B", "-c", loader, str(path), digest, *args]


def elevate(plan: dict[str, Any], staging: pathlib.Path, digest: str) -> int:
    say("Authenticate with sudo to continue.")
    # -k discards any cached sudo timestamp so this invocation authenticates.
    result = subprocess.run(["sudo", "-k", "--", *loader_command(staging / "orchestrator.py", digest, "start",
                                                                 encode(plan), str(staging))])
    return result.returncode


def session(host: Host, request: dict[str, Any], staging: pathlib.Path, digest: str, *,
            ask: Callable[[str], str] = input, start: Callable[..., int] = elevate) -> int:
    validate_request(request)
    if request["mode"] == "status":
        say("\n".join(describe(host)))
        return EXIT_OK
    plan = plan_session(host, request, staging, ask)
    if plan is None:
        return EXIT_OK
    code = start(plan, staging, digest)
    if code != EXIT_OK:
        return code if code in (EXIT_REFUSED, EXIT_ACTION) else EXIT_REFUSED
    if plan["action"] == "check":
        return EXIT_OK
    say(f"Started {host.layout.unit}. It continues if this session disconnects.")
    try:
        return follow(host, plan["id"])
    except (Refused, KeyboardInterrupt, OSError, subprocess.SubprocessError):
        say("Stopped following the job. Run -Status for its outcome.")
        return EXIT_ACTION


# ---------------------------------------------------------------- privileged side


def check_binding(host: Host, plan: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    if plan["host"] != host.hostname():
        raise Refused("Confirmed plan is for a different host")
    state, applied = observe(host.layout)
    tx = state["transaction"] if state else None
    if applied != plan["observed"] or (tx["id"] if tx else None) != plan["open_tx"]:
        raise Refused("Host deployment state changed after confirmation. Run the command again.")
    expected = None
    if plan["action"] == "resume":
        expected = tx["to"]
    elif plan["action"] in ("rollback", "recover"):
        expected = rollback_target(state)
        if expected is None:
            raise Refused("No rollback target is recorded")
    if expected is not None and (expected["revision"], expected["tree"]) != (plan["revision"], plan["tree"]):
        raise Refused("Confirmed revision does not match the recorded target")
    return state, applied


def run_check(host: Host, plan: dict[str, Any], staging: pathlib.Path) -> int:
    _, applied = check_binding(host, plan)
    data = verified_bundle(staging / "candidate.bundle", plan["bundle_sha256"])
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="platform-deploy-check-", dir=host.layout.scratch))
    try:
        write_atomic(scratch / "candidate.bundle", data, 0o600)
        host.checkout(scratch / "candidate.bundle", scratch / "source", plan["revision"], plan["tree"])
        if not host.descends(scratch / "source", applied, plan["revision"]):
            raise Refused("Proposed revision does not descend from the applied revision")
        host.budget(host.layout.prepare_budget)
        host.dry_run(scratch / "source", plan["revision"], scratch)
    except StepFailed as exc:
        raise Refused(f"Check failed: {exc}") from exc
    finally:
        remove_tree(scratch)
    say("Check passed. No deployment state was changed.")
    return EXIT_OK


def start(host: Host, plan: dict[str, Any], staging: pathlib.Path, orchestrator: bytes) -> int:
    validate_plan(plan)
    require_idle(host)
    if plan["action"] == "check":
        return run_check(host, plan, staging)
    check_binding(host, plan)
    layout = host.layout
    data = verified_bundle(staging / "candidate.bundle", plan["bundle_sha256"]) if plan["action"] == "deploy" else None
    ensure_state_dirs(layout)
    for stale in (layout.state / "jobs").iterdir():
        remove_tree(stale)
    pinned = protected_dir(layout, layout.state / "orchestrators" / sha256(orchestrator)) / "platform_push_host.py"
    if not os.path.lexists(pinned):
        write_atomic(pinned, orchestrator)
    require_protected(layout, pinned)
    if read_regular(pinned) != orchestrator:
        raise Refused("Pinned orchestrator does not match")
    job = protected_dir(layout, layout.state / "jobs" / plan["id"], 0o700)
    try:
        if data is not None:
            write_atomic(job / "candidate.bundle", data, 0o600)
        write_atomic(job / "plan.json", json.dumps(plan).encode(), 0o600)
        host.start_unit(host.job_command(pinned, plan["id"]))
    except BaseException:
        remove_tree(job)
        raise
    return EXIT_OK


def source_path(layout: Layout, revision: str) -> pathlib.Path:
    return layout.state / "sources" / revision


def retain(host: Host, origin: pathlib.Path, revision: str, tree: str | None) -> str:
    final = source_path(host.layout, revision)
    if os.path.lexists(final):
        require_protected(host.layout, final)
        return host.verify_source(final, revision, tree)
    temporary = final.with_name(f".new-{revision}")
    remove_tree(temporary)
    try:
        actual = host.checkout(origin, temporary, revision, tree)
        os.replace(temporary, final)
    finally:
        remove_tree(temporary)
    return actual


def adopt(host: Host, revision: str) -> dict[str, Any]:
    export = host.operator_scratch()
    try:
        host.export_retained(revision, export / "retained.bundle")
        copy = host.layout.state / "jobs" / "retained.bundle"
        write_atomic(copy, read_regular(export / "retained.bundle"), 0o600)
        try:
            tree = retain(host, copy, revision, None)
        finally:
            copy.unlink()
    finally:
        remove_tree(export)
    return {"version": 1, "applied": {"revision": revision, "tree": tree, "ci_run": None},
            "previous": [], "transaction": None, "history": [], "last_job": None}


def finish(layout: Layout, state: dict[str, Any], job_id: str, code: int, message: str) -> int:
    state["last_job"] = {"id": job_id, "code": code, "message": message}
    save_state(layout, state)
    say(message)
    return code


def run_job(host: Host, job_id: str) -> int:
    layout = host.layout
    job = layout.state / "jobs" / need(ID_RE, job_id, "job id")
    require_protected(layout, job)
    plan = validate_plan(json.loads(read_regular(job / "plan.json")))
    try:
        return _run_job(host, plan, job)
    except (Refused, StepFailed) as exc:
        state = load_state(layout)
        if state is None:
            raise Refused(str(exc)) from exc
        return finish(layout, state, job_id, EXIT_REFUSED, f"Refused before changing the platform: {clean(exc)}")
    finally:
        remove_tree(job)


def _run_job(host: Host, plan: dict[str, Any], job: pathlib.Path) -> int:
    layout = host.layout
    host.budget(layout.prepare_budget)
    state, applied = check_binding(host, plan)
    revision = plan["revision"]
    target = source_path(layout, revision)
    if plan["action"] == "deploy":
        bundle = job / "candidate.bundle"
        verified_bundle(bundle, plan["bundle_sha256"])
        retain(host, bundle, revision, plan["tree"])
        if revision == applied or not host.descends(target, applied, revision):
            raise Refused("Proposed revision is not a forward move from the applied revision")
        entry = {"revision": revision, "tree": plan["tree"], "ci_run": plan["ci_run"]}
    else:
        require_protected(layout, target)
        host.verify_source(target, revision, plan["tree"])
        entry = plan_entry(state, plan)
    if state is None:
        try:
            state = adopt(host, applied)
        except StepFailed as exc:
            raise Refused(str(exc)) from exc
        save_state(layout, state)

    previous = state["applied"]
    good = source_path(layout, previous["revision"])
    repairing = plan["action"] in ("resume", "recover")
    locked = False
    try:
        require_protected(layout, good)
        host.verify_source(good, previous["revision"], previous["tree"])
        host.lock(good, "acquire")
        locked = True
        check_binding(host, plan)
        host.prevalidate(good, previous["revision"], repairing=repairing)
        host.bootstrap(target, revision)
        host.remaining()
    except (Refused, StepFailed, OSError, ValueError) as exc:
        if locked:
            host.lock(good, "release")
        return finish(layout, state, plan["id"], EXIT_REFUSED, f"Refused before changing the platform: {clean(exc)}")

    try:
        stamp = now()
        interrupted = state["transaction"]
        kind = interrupted["action"] if interrupted and plan["action"] == "resume" else plan["action"]
        if kind == "resume":
            kind = "deploy"
        if interrupted:
            state["history"].append({**interrupted, "outcome": "failed", "updated_at": stamp,
                                     "detail": interrupted["detail"] or "interrupted"})
        tx = {"id": plan["id"], "action": kind, "target": plan["target"], "from": previous, "to": entry,
              "phase": "apply", "outcome": None, "detail": "", "started_at": stamp, "updated_at": stamp}
        state["transaction"] = tx

        def phase(name: str, detail: str = "") -> None:
            tx.update(phase=name, detail=detail or tx["detail"], updated_at=now())
            save_state(layout, state)

        def close(outcome: str, detail: str = "") -> None:
            state["history"].append({**tx, "phase": "done", "outcome": outcome, "detail": detail, "updated_at": now()})
            state["transaction"] = None

        def converge(source: pathlib.Path, rev: str, prefix: str) -> None:
            phase(prefix + "apply")
            host.apply(source, rev)
            phase(prefix + "health")
            host.health(source, rev)
            phase(prefix + "record")
            host.record(source, rev)

        host.budget(layout.apply_budget)
        try:
            converge(target, revision, "")
        except (StepFailed, Refused, OSError) as exc:
            failure = clean(f"{tx['phase']}: {exc}")
        else:
            if kind == "deploy":
                state["previous"].append(previous)
            elif kind == "rollback":
                state["previous"].pop()
            state["applied"] = entry
            close("succeeded")
            return finish(layout, state, plan["id"], EXIT_OK,
                          f"Platform deployment succeeded. Applied platform revision: {revision}")

        problem = failure
        if entry["revision"] != previous["revision"]:
            phase("recovery-prepare", failure)
            host.budget(layout.recovery_budget)
            try:
                host.verify_source(good, previous["revision"], previous["tree"])
                host.prevalidate(good, previous["revision"], repairing=True)
                host.bootstrap(good, previous["revision"])
                converge(good, previous["revision"], "recovery-")
            except (StepFailed, Refused, OSError, ValueError) as exc:
                problem = clean(f"{failure}; recovery failed: {exc}", 500)
            else:
                close("recovered", failure)
                return finish(layout, state, plan["id"], EXIT_RECOVERED,
                              f"Deployment failed ({failure}). Restored and validated {previous['revision']}.")
        tx.update(outcome="failed", detail=problem, updated_at=now())
        return finish(layout, state, plan["id"], EXIT_ACTION, f"Operator action required: {problem}")
    finally:
        host.lock(good, "release")


def plan_entry(state: dict[str, Any] | None, plan: dict[str, Any]) -> dict[str, Any]:
    if state is None:
        raise Refused("No deployment state exists")
    return dict(state["transaction"]["to"] if plan["action"] == "resume" else rollback_target(state))


# ---------------------------------------------------------------- entry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Host-side push deployment")
    sub = parser.add_subparsers(dest="command", required=True)
    user = sub.add_parser("session")
    user.add_argument("request")
    user.add_argument("staging")
    user.add_argument("digest")
    root = sub.add_parser("start")
    root.add_argument("plan")
    root.add_argument("staging")
    job = sub.add_parser("run")
    job.add_argument("id")
    job.add_argument("--lock-anchor")
    args = parser.parse_args(argv)
    layout = Layout()
    os.umask(0o022)
    try:
        import pwd

        if args.command == "session":
            request = validate_request(decode(args.request))
            operator = pwd.getpwuid(os.getuid()).pw_name
            if os.getuid() == 0 or request["target"].split("@")[0] != operator:
                raise Refused("Session user does not match the target")
            if request["mode"] != "status" and not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise Refused("Interactive TTY is required for privileged deployment.")
            return session(Host(layout, operator), request, pathlib.Path(args.staging), need(DIGEST_RE, args.digest, "digest"))
        if os.geteuid() != 0:
            raise Refused("Root is required")
        if args.command == "start":
            source = globals().get("LOADED_SOURCE")
            plan = validate_plan(decode(args.plan))
            if source is None or os.environ.get("SUDO_USER") != plan["operator"]:
                raise Refused("Privileged start requires the verified loader and the confirming operator")
            return start(Host(layout, plan["operator"]), plan, pathlib.Path(args.staging), source)
        plan = validate_plan(json.loads(read_regular(layout.state / "jobs" / need(ID_RE, args.id, "job id") / "plan.json")))
        return run_job(Host(layout, plan["operator"]), args.id)
    except (Refused, EOFError) as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return EXIT_REFUSED
    except Exception as exc:  # noqa: BLE001 - report an unambiguous outcome
        print(f"Unexpected error: {clean(exc)}", file=sys.stderr, flush=True)
        return EXIT_ACTION


if __name__ == "__main__":
    sys.exit(main())
