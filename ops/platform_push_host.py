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
import urllib.error
import urllib.request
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
INFERENCE_UNITS = ("ollama", "llamacpp")
PROPOSAL = "PLATFORM-PROPOSAL "
UNCHANGED = "unchanged"
# Ansible exits 2 when a task fails. Other codes leave the host state unclassified.
TASK_FAILED = 2
# Pre-bootstrap health lives in this single pinned orchestrator so a legacy
# revision can be qualified before the new helpers are installed.
AMD_VENDOR_ID = 0x1002
HEALTHY = "healthy"
UNHEALTHY = "unhealthy"
UNKNOWN = "unknown"
UNVERIFIED = "unverified"
NOT_APPLICABLE = "not-applicable"
OLLAMA_HOST = "127.0.0.1:11434"
APPROVED_MODEL = "qwen4:35b-a3b-q4_K_M"
ROCM_DISCOVERY_RE = re.compile(r"library=ROCm\b")
VULKAN_DISCOVERY_RE = re.compile(r"library=Vulkan\b")
CPU_COMPUTE_RE = re.compile(r"library=cpu\b")
PROPERTY_RE = re.compile(r"^([A-Za-z0-9_]+)\s+(-?(?:0x)?[0-9A-Fa-f]+|\d+)\s*$")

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


class Unclassified(StepFailed):
    """A failure whose effect on the host is unknown. It never triggers automatic recovery."""


class OutOfTime(Unclassified):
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


def initialized_marker(layout: Layout) -> pathlib.Path:
    """Lives beside the state directory so losing that directory is not mistaken for first adoption."""
    return layout.state.with_name(layout.state.name + ".initialized")


def load_state(layout: Layout) -> dict[str, Any] | None:
    path = layout.state / "state.json"
    if os.path.lexists(layout.state.parent):
        require_protected(layout, layout.state.parent)
    if os.path.lexists(layout.state):
        require_protected(layout, layout.state)
    if not os.path.lexists(path):
        if os.path.lexists(initialized_marker(layout)):
            raise Refused(f"Deployment history was established earlier but {path} is missing. Restore or reconcile it manually.")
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
    if not os.path.lexists(initialized_marker(layout)):
        write_atomic(initialized_marker(layout), b"1\n")


def require_controller_resources(layout: Layout, revision: str) -> None:
    for relative in (f"revisions/{revision}", f"venvs/{revision}"):
        path = layout.controller / relative
        if path.is_symlink() or not path.is_dir():
            raise Refused(f"Controller resources for {revision} are missing: {relative}")
    if not (layout.controller / "venvs" / revision / "bin" / "ansible-playbook").is_file():
        raise Refused(f"Controller environment for {revision} is incomplete")


def require_consistent_controller(host: "Host", revision: str) -> None:
    require_controller_resources(host.layout, revision)
    chosen = host.selected()
    if chosen != revision:
        raise Refused(f"The controller selects {chosen or 'no revision'} but {revision} is applied. Reconcile manually.")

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
            cwd = cwd or pathlib.Path("/")
            if as_operator:
                import pwd

                extra.update(self.identity())
                env.update(HOME=pwd.getpwnam(self.operator).pw_dir, USER=self.operator, LOGNAME=self.operator)
        pipe = subprocess.PIPE if capture else None
        try:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=pipe,
                                       stderr=subprocess.STDOUT if capture else None, text=True, errors="replace", **extra)
        except OSError as exc:
            raise Unclassified(f"Unable to run {argv[0]}: {exc}") from exc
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
            kind = Unclassified if result.returncode < 0 else StepFailed
            raise kind(f"{label} failed" + (f": {clean(result.stdout.strip()[-250:])}" if result.stdout else ""))
        return result.stdout

    def probe(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        """Read-only query that does not depend on a phase budget."""
        try:
            return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=30, env=self.env(),
                                  stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Unclassified(f"Unable to run {argv[0]}: {exc}") from exc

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
    def venv(self, revision: str) -> pathlib.Path:
        return self.layout.controller / "venvs" / revision / "bin"

    def selected(self) -> str | None:
        """Return the revision named by the controller's venv selector."""
        link = self.layout.controller / "venv"
        if not link.is_symlink():
            return None
        chosen = pathlib.Path(os.path.realpath(link))
        if chosen.parent != pathlib.Path(os.path.realpath(self.layout.controller / "venvs")):
            return None
        return chosen.name if SHA_RE.fullmatch(chosen.name) else None

    def require_trusted_inputs(self, revision: str) -> None:
        """Refuse controller inputs that anyone but the operator or root could change."""
        require_controller_resources(self.layout, revision)
        controller = self.layout.controller
        environment = controller / "venvs" / revision
        paths = [controller, controller / "venvs", environment, self.private(),
                 self.private() / "inventory.yml", self.private() / "expected.yml"]
        for path in paths:
            if path.is_symlink():
                raise Refused(f"Refusing symlink: {path}")
        if not self.layout.enforce:
            return
        import grp
        import pwd

        entry = pwd.getpwnam(self.operator)
        group = grp.getgrgid(entry.pw_gid)
        # Ubuntu gives each user a private group and a umask that leaves it writable.
        private_group = (set(group.gr_mem) <= {self.operator}
                         and all(u.pw_uid == entry.pw_uid for u in pwd.getpwall() if u.pw_gid == entry.pw_gid))

        def check(path: str) -> None:
            try:
                info = os.stat(path)
            except OSError as exc:
                raise Refused(f"Unable to inspect {path}") from exc
            shared = info.st_mode & 0o002 or (info.st_mode & 0o020 and not (private_group and info.st_gid == entry.pw_gid))
            if shared or info.st_uid not in (entry.pw_uid, self.layout.root_uid):
                raise Refused(f"Controller input is writable by another identity: {path}")

        for path in paths:
            check(str(path))
        for current, directories, files in os.walk(environment):
            for name in (*directories, *files):
                check(os.path.join(current, name))

    def lock_record(self) -> dict[str, Any] | None:
        path = (self.layout.lock_dir or pathlib.Path("/run/personal-ai-platform")) / "mutation.lock"
        if not os.path.lexists(path):
            return None
        try:
            record = json.loads(read_regular(path, 65536))
        except ValueError:
            record = None
        if (not isinstance(record, dict) or type(record.get("owner_pid")) is not int or record["owner_pid"] <= 0
                or not isinstance(record.get("token"), str) or not isinstance(record.get("owner_starttime"), str)):
            raise Refused(f"Unrecognized mutation lock state in {path}. Inspect it manually.")
        return record

    def require_lock(self) -> None:
        record = self.lock_record()
        if record is None or (record["owner_pid"], record["token"]) != (os.getpid(), LOCK_TOKEN):
            raise Unclassified("The deployment job no longer holds the mutation lock")

    def lock(self, source: pathlib.Path, action: str) -> None:
        argv = [SYSTEM_PYTHON, "-I", "-B", str(source / "ops" / "platform_lock.py"), action,
                "--token", LOCK_TOKEN, "--owner-pid", str(os.getpid())]
        if action == "acquire":
            # platform_lock would reclaim content it cannot parse.
            self.lock_record()
            argv += ["--timeout", "15"]
        if self.layout.lock_dir is not None:
            argv += ["--lock-dir", str(self.layout.lock_dir)]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=self.env())
        if result.returncode != 0:
            raise Refused(clean(result.stderr.strip()) or f"Unable to {action} the mutation lock")
        if action == "acquire":
            self.require_lock()

    def helper(self, source: pathlib.Path, venv: pathlib.Path, module: str, *args: str) -> str:
        return self.must([str(venv / "python"), "-B", str(source / "ops" / module), *args], f"{module} {args[0]}", capture=True)

    def playbook(self, source: pathlib.Path, venv: pathlib.Path, revision: str, names: tuple[str, ...], *,
                 private: pathlib.Path, check: bool = False, as_operator: bool = False,
                 scratch: pathlib.Path | None = None) -> None:
        ansible = source / "ansible"
        env = self.env(CONTROLLER_ROOT=str(self.layout.controller), REVISION=revision,
                       ANSIBLE_CONFIG=str(ansible / "ansible.cfg"), PLATFORM_PRIVATE_DIR=str(private),
                       ANSIBLE_NOCOLOR="1", ANSIBLE_FORCE_COLOR="0")
        argv = [str(venv / "ansible-playbook"), "-i", str(private / "inventory.yml")]
        if check:
            argv.append("--check")
        argv += [f"playbooks/{name}" for name in names]
        # ansible.cfg names a fixed shared path under /tmp; each run gets a private one instead.
        owned = None
        if scratch is None:
            owned = scratch = (self.operator_scratch() if as_operator else
                               pathlib.Path(tempfile.mkdtemp(prefix="platform-deploy-tmp-", dir=self.layout.scratch)))
        else:
            env["ANSIBLE_HOME"] = str(scratch / "home")
        env.update(ANSIBLE_LOCAL_TEMP=str(scratch / "local"), ANSIBLE_REMOTE_TEMP=str(scratch / "remote"))
        try:
            result = self.run(argv, cwd=ansible, env=env, as_operator=as_operator)
        finally:
            if owned is not None:
                remove_tree(owned)
        if result.returncode == TASK_FAILED:
            raise StepFailed(f"{' '.join(names)} failed")
        if result.returncode != 0:
            raise Unclassified(f"{' '.join(names)} exited with code {result.returncode}")

    def private(self) -> pathlib.Path:
        return self.layout.controller / "private"

    def failed_units(self) -> list[str]:
        result = self.probe(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"])
        if result.returncode != 0:
            raise Unclassified("Unable to list failed systemd units")
        return [line.split()[0] for line in result.stdout.splitlines() if line.strip()]

    def packages_clean(self) -> bool:
        result = self.probe(["dpkg", "--audit"])
        return result.returncode == 0 and not result.stdout.strip()

    def unit_state(self, unit: str) -> str:
        return self.probe(["systemctl", "is-active", unit]).stdout.strip()

    def runtime_status(self) -> tuple[bool, str]:
        """Unprivileged, read-only summary of service state. Full validation needs root."""
        marker = self.layout.controller / "managed" / "inference-profile"
        try:
            profile = read_regular(marker, 64).decode("ascii", "replace").strip() if os.path.lexists(marker) else "ollama-rocm"
            states = {unit: self.unit_state(unit) for unit in INFERENCE_UNITS}
            failed = self.failed_units()
        except (Refused, StepFailed) as exc:
            return False, f"unknown ({clean(exc)})"
        wanted = "llamacpp" if profile.startswith("llamacpp-") else "ollama"
        healthy = (profile in ("ollama-rocm", "ollama-vulkan", "llamacpp-hip", "llamacpp-vulkan") and not failed
                   and all(state == "active" if unit == wanted else state == "inactive" for unit, state in states.items()))
        text = f"{clean(profile, 40)}, " + ", ".join(f"{unit} {clean(state, 20) or 'unknown'}" for unit, state in states.items())
        if failed:
            text += f", failed units: {clean(' '.join(failed), 120)}"
        return healthy, text

    def operational_health(self, *, privileged: bool) -> dict[str, Any]:
        """Evaluate the active profile without loading a model or mutating the host."""
        return evaluate_operational_health(self, privileged=privileged)

    def require_operational_health(self) -> dict[str, Any]:
        report = self.operational_health(privileged=True)
        if report["runtime"] != HEALTHY:
            raise Refused(
                "The active operational baseline is not healthy: "
                f"runtime {report['runtime']}, discovery {report['discovery']}, "
                f"devices {report['devices']}, endpoint {report['endpoint']}"
            )
        return report

    def require_recoverable(self, revision: str) -> None:
        """Allow automatic recovery only when the wider host is intact and resources exist."""
        require_controller_resources(self.layout, revision)
        self.require_trusted_inputs(revision)
        if not self.packages_clean():
            raise Unclassified("The package database needs attention")
        other = [unit for unit in self.failed_units() if unit not in {f"{name}.service" for name in INFERENCE_UNITS}]
        if other:
            raise Unclassified(f"Unrelated failed units: {clean(' '.join(other), 120)}")

    def require_adoptable(self, source: pathlib.Path, revision: str) -> None:
        require_consistent_controller(self, revision)
        self.helper(source, self.venv(revision), "platform_llamacpp.py", "verify-consistency")

    def prevalidate(self, source: pathlib.Path, revision: str, *, repairing: bool) -> None:
        self.require_trusted_inputs(revision)
        venv = self.venv(revision)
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
        for unit in INFERENCE_UNITS:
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
        require_consistent_controller(self, revision)
        self.require_trusted_inputs(revision)

    def apply(self, source: pathlib.Path, revision: str) -> None:
        self.playbook(source, self.venv(revision), revision, (APPLY,), private=self.private())

    def health(self, source: pathlib.Path, revision: str) -> None:
        self.playbook(source, self.venv(revision), revision, HEALTH, private=self.private())
        self.require_runtime_convergence(source, revision)

    def require_runtime_convergence(self, source: pathlib.Path, revision: str) -> None:
        """Refuse success when the running invocation has not taken the installed contract."""
        helper = source / "ops" / "platform_lifecycle.py"
        profile = "ollama-rocm"
        marker = self.layout.controller / "managed" / "inference-profile"
        if os.path.lexists(marker):
            profile = read_regular(marker, 64).decode("ascii", "replace").strip() or profile
        if profile.startswith("llamacpp-"):
            return
        if helper.is_file():
            self.helper(source, self.venv(revision), "platform_lifecycle.py", "verify-convergence")
            self.helper(source, self.venv(revision), "platform_lifecycle.py", "publish", "--profile", profile)
            return
        self.require_legacy_startup_convergence()

    def require_legacy_startup_convergence(self) -> None:
        """Historical revisions lack lifecycle helpers; still refuse a stale ROCm invocation."""
        unit = pathlib.Path("/etc/systemd/system/ollama.service")
        if not unit.is_file():
            return
        try:
            text = unit.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise StepFailed(f"Unable to read the installed Ollama unit: {exc}") from exc
        if "wait-discovery" not in text:
            return
        if self.unit_state("ollama") != "active":
            return
        try:
            journal = current_ollama_journal(self)
        except (Refused, StepFailed) as exc:
            raise StepFailed(f"Unable to qualify the running Ollama invocation: {exc}") from exc
        if "ollama-rocm discovery" not in journal:
            raise StepFailed("Running Ollama invocation has not executed the installed startup contract")

    def record(self, source: pathlib.Path, revision: str) -> None:
        self.playbook(source, self.venv(revision), revision, (RECORD,), private=self.private(), as_operator=True)
        if recorded_revision(self.layout) != revision:
            raise StepFailed("Applied platform revision does not match the selected controller revision.")

    def dry_run(self, source: pathlib.Path, revision: str, scratch: pathlib.Path, applied: str) -> None:
        self.require_trusted_inputs(applied)
        venv = self.venv(applied)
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


def _parse_int(value: str) -> int | None:
    try:
        return int(value.strip(), 0)
    except ValueError:
        return None


def _read_text(path: pathlib.Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def classify_discovery(journal: str) -> str:
    has_rocm = bool(ROCM_DISCOVERY_RE.search(journal))
    has_vulkan = bool(VULKAN_DISCOVERY_RE.search(journal))
    if has_rocm and has_vulkan:
        return "mixed"
    if has_rocm:
        return "rocm"
    if has_vulkan:
        return "vulkan"
    if CPU_COMPUTE_RE.search(journal):
        return "cpu"
    return "unknown"


def identify_amd_compute_devices(root: pathlib.Path = pathlib.Path("/")) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    nodes = None
    for relative in ("sys/class/kfd/kfd/topology/nodes", "sys/class/kfd/topology/nodes"):
        candidate = root / relative
        if candidate.is_dir():
            nodes = candidate
            break
    if nodes is None:
        return found
    for node in sorted(nodes.iterdir(), key=lambda path: path.name):
        if not node.is_dir() or not node.name.isdigit():
            continue
        gpu_id = _parse_int(_read_text(node / "gpu_id") or "")
        properties: dict[str, int] = {}
        for raw in (_read_text(node / "properties") or "").splitlines():
            match = PROPERTY_RE.match(raw.strip())
            parsed = None if match is None else _parse_int(match.group(2))
            if match is not None and parsed is not None:
                properties[match.group(1)] = parsed
        vendor = properties.get("vendor_id")
        render_minor = properties.get("drm_render_minor")
        if gpu_id in (None, 0) or vendor != AMD_VENDOR_ID:
            continue
        render_name = None if render_minor is None or render_minor < 0 else f"renderD{render_minor}"
        vendor_text = None if render_name is None else _read_text(root / "sys/class/drm" / render_name / "device/vendor")
        associated = render_name is not None and _parse_int(vendor_text or "") == AMD_VENDOR_ID
        render_node = None if render_name is None else root / "dev/dri" / render_name
        found.append({
            "node": node.name,
            "render_name": render_name,
            "render_node": render_node,
            "associated": bool(associated and render_node is not None and render_node.exists()),
        })
    return found


def device_health(root: pathlib.Path = pathlib.Path("/")) -> tuple[str, str]:
    kfd = root / "dev/kfd"
    devices = identify_amd_compute_devices(root)
    missing: list[str] = []
    if not kfd.exists():
        missing.append("/dev/kfd is missing")
    if not devices:
        missing.append("no AMD KFD compute device is registered")
    for device in devices:
        if not device["associated"]:
            missing.append(f"AMD KFD node {device['node']} has no matching DRM render device")
    return (UNHEALTHY, "; ".join(missing)) if missing else (HEALTHY, "AMD compute devices present")


def current_ollama_journal(host: Host) -> str:
    identity = host.probe(["systemctl", "show", "ollama", "--property=MainPID,InvocationID"])
    if identity.returncode != 0:
        raise Refused("Unable to inspect the Ollama service identity")
    values = dict(line.split("=", 1) for line in identity.stdout.splitlines() if "=" in line)
    pid, invocation = values.get("MainPID", "").strip(), values.get("InvocationID", "").strip()
    if not pid or pid == "0" or not invocation:
        raise Refused("Ollama service identity is unavailable")
    journal = host.probe(["journalctl", "-u", "ollama", f"_SYSTEMD_INVOCATION_ID={invocation}",
                          "--no-pager", "--output=cat"])
    if journal.returncode != 0:
        raise Refused(journal.stderr.strip() or "Unable to read the Ollama journal")
    again = host.probe(["systemctl", "show", "ollama", "--property=MainPID,InvocationID"])
    values2 = dict(line.split("=", 1) for line in again.stdout.splitlines() if "=" in line)
    if values2.get("MainPID", "").strip() != pid or values2.get("InvocationID", "").strip() != invocation:
        raise Refused("Ollama service identity changed while reading discovery evidence")
    return journal.stdout or ""


def api_json(path: str) -> dict[str, Any]:
    request = urllib.request.Request(f"http://{OLLAMA_HOST}{path}", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            loaded = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise Refused(f"Local Ollama API request failed: {exc}") from exc
    if not isinstance(loaded, dict):
        raise Refused("Local Ollama API returned a malformed response")
    return loaded


def evaluate_operational_health(host: Host, *, privileged: bool) -> dict[str, Any]:
    marker = host.layout.controller / "managed" / "inference-profile"
    try:
        profile = read_regular(marker, 64).decode("ascii", "replace").strip() if os.path.lexists(marker) else "ollama-rocm"
    except (Refused, OSError):
        profile = "ollama-rocm"
    report = {
        "profile": profile, "service": UNKNOWN, "endpoint": UNKNOWN, "model": UNKNOWN,
        "devices": NOT_APPLICABLE, "discovery": NOT_APPLICABLE, "runtime": UNKNOWN,
        "inference": NOT_APPLICABLE, "detail": "", "limitation": "",
    }
    service_ok, text = host.runtime_status()
    report["service"] = HEALTHY if service_ok else UNHEALTHY
    report["detail"] = text
    wanted = "llamacpp" if profile.startswith("llamacpp-") else "ollama"
    if wanted != "ollama":
        report["endpoint"] = NOT_APPLICABLE
        report["model"] = NOT_APPLICABLE
        report["runtime"] = report["service"]
        return report
    try:
        api_json("/api/version")
        report["endpoint"] = HEALTHY
    except Refused as exc:
        report["endpoint"] = UNHEALTHY
        report["detail"] = f"{text}; {clean(exc)}"
    try:
        tags = api_json("/api/tags")
        names = set()
        for model in tags.get("models") or []:
            if isinstance(model, dict):
                names.update({str(model.get("name") or ""), str(model.get("model") or "")})
        report["model"] = HEALTHY if APPROVED_MODEL in names else UNHEALTHY
    except Refused:
        report["model"] = UNVERIFIED if report["endpoint"] != HEALTHY else UNHEALTHY
    if profile == "ollama-rocm":
        report["devices"], device_detail = device_health()
        if report["devices"] != HEALTHY:
            report["detail"] = f"{report['detail']}; {device_detail}"
        try:
            discovery = classify_discovery(current_ollama_journal(host))
            report["discovery"] = HEALTHY if discovery == "rocm" else (
                UNVERIFIED if discovery == "unknown" else UNHEALTHY
            )
            if discovery not in ("rocm", "unknown"):
                report["detail"] = f"{report['detail']}; discovery {discovery}"
        except (Refused, StepFailed) as exc:
            report["discovery"] = UNVERIFIED if not privileged else UNKNOWN
            report["limitation"] = (
                "GPU discovery evidence is unavailable to this inspection"
                if not privileged else clean(exc)
            )
    elif profile == "ollama-vulkan":
        try:
            discovery = classify_discovery(current_ollama_journal(host))
            report["discovery"] = HEALTHY if discovery == "vulkan" else (
                UNVERIFIED if discovery == "unknown" else UNHEALTHY
            )
        except (Refused, StepFailed) as exc:
            report["discovery"] = UNVERIFIED if not privileged else UNKNOWN
            report["limitation"] = clean(exc)
    required = [report["service"], report["endpoint"], report["model"], report["devices"], report["discovery"]]
    if any(item == UNHEALTHY for item in required):
        report["runtime"] = UNHEALTHY
    elif any(item in (UNKNOWN, UNVERIFIED) for item in required):
        report["runtime"] = UNVERIFIED if UNVERIFIED in required else UNKNOWN
    else:
        report["runtime"] = HEALTHY
    return report


def format_health_lines(report: dict[str, Any]) -> list[str]:
    lines = [
        f"Inference profile: {clean(report['profile'], 40)}",
        f"Inference endpoint: {report['endpoint']}",
        f"Required model: {report['model']}",
        f"GPU devices: {report['devices']}",
        f"GPU discovery: {report['discovery']}",
        f"Runtime health: {report['runtime']}",
        "Inference execution: not-applicable (routine health does not load a model)",
    ]
    if report.get("limitation"):
        lines.append(f"Health limitation: {clean(report['limitation'])}")
    return lines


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
    failures = [item for item in (state["history"] if state else []) if item["outcome"] != "succeeded"]
    if tx and tx["outcome"] == "failed":
        failures.append(tx)
    if failures:
        bad = failures[-1]
        lines.append(f"Last failure: {bad['outcome']} ({bad['action']} to {bad['to']['revision']} at "
                     f"{clean(bad['updated_at'])}): {clean(bad['detail'])}")
    else:
        lines.append("Last failure: none")
    lines.append("Recovery required: " + ("yes" if tx and not active else "no"))
    if tx:
        recorded = recorded_revision(host.layout)
        lines.append(f"Recorded active-revision: {recorded}")
    chosen = host.selected()
    if tx or chosen != applied:
        lines.append(f"Controller selector: {chosen or 'none'}")
    healthy, text = host.runtime_status()
    lines.append(f"Service availability: {'ok' if healthy else 'attention'} ({text})")
    report = host.operational_health(privileged=os.geteuid() == 0 if hasattr(os, "geteuid") else False)
    lines.extend(format_health_lines(report))
    target = rollback_target(state)
    eligible = "yes" if target and not (tx and not active) else "no"
    if tx and not active:
        eligible = "recovery-required"
    lines.append(f"Rollback eligible: {eligible}")
    lines.append(f"Rollback target: {target['revision'] if target else 'none'}")
    return lines


# ---------------------------------------------------------------- operator session


def confirm(ask: Callable[[str], str], prompt: str) -> None:
    if ask(f"{prompt} [y/N] ").strip().lower() not in ("y", "yes"):
        raise Refused("Not confirmed. Nothing was changed.")


def propose(host: Host, request: dict[str, Any], staging: pathlib.Path) -> dict[str, Any] | None:
    """Inspect the host and propose a plan. The workstation obtains confirmation. None means no-op."""
    require_idle(host)
    state, applied = observe(host.layout)
    tx = state["transaction"] if state else None
    mode = request["mode"]
    plan = {"id": request["id"], "action": mode, "target": request["target"], "host": host.hostname(),
            "operator": host.operator, "observed": applied, "open_tx": None, "revision": request["revision"],
            "tree": request["tree"], "bundle_sha256": request["bundle_sha256"], "ci_run": request["ci_run"]}

    def recorded(action: str, entry: dict[str, Any]) -> dict[str, Any]:
        return validate_plan({**plan, "action": action, "open_tx": tx["id"] if tx else None, "bundle_sha256": None,
                              "revision": entry["revision"], "tree": entry["tree"], "ci_run": entry["ci_run"]})

    if mode in ("deploy", "check"):
        bundle = staging / "candidate.bundle"
        verified_bundle(bundle, request["bundle_sha256"])
        source = staging / "source"
        try:
            host.checkout(bundle, source, request["revision"], request["tree"])
            descends = host.descends(source, applied, request["revision"])
        finally:
            remove_tree(source)

    if tx is not None:
        say("\n".join(describe(host)))
        if mode == "check":
            raise Refused("Resolve the interrupted transaction before checking a new deployment.")
        if mode == "rollback":
            return {"plan": recorded("recover", tx["from"]), "alternate": None}
        return {"plan": recorded("resume", tx["to"]), "alternate": recorded("recover", tx["from"])}

    if mode == "rollback":
        chosen = rollback_target(state)
        if chosen is None:
            raise Refused("No previous successful revision is recorded for rollback.")
        return {"plan": recorded("rollback", chosen), "alternate": None}

    require_consistent_controller(host, applied)
    if request["revision"] == applied and mode == "deploy":
        if state is not None and state["applied"]["tree"] != request["tree"]:
            raise Refused("The recorded tree does not match the candidate")
        report = host.operational_health(privileged=False)
        if report["runtime"] != HEALTHY:
            raise Refused(
                f"{applied} is recorded as applied but operational health is {report['runtime']}: "
                f"discovery {report['discovery']}, devices {report['devices']}, "
                f"endpoint {report['endpoint']}. Nothing to deploy."
            )
        say(f"{request['target']} is already at {applied}. Nothing to deploy. Runtime health: {report['runtime']}.")
        return None
    if not descends:
        raise Refused(f"{request['revision']} does not descend from applied revision {applied}. Use -Rollback to go back.")
    return {"plan": validate_plan(plan), "alternate": None}


def bind_proposal(proposal: dict[str, Any], request: dict[str, Any]) -> list[dict[str, Any]]:
    """Refuse any host proposal that does not answer this exact request."""
    if set(proposal) != {"plan", "alternate"}:
        raise Refused("Malformed proposal from the host")
    plans = [proposal["plan"]] + ([proposal["alternate"]] if proposal["alternate"] is not None else [])
    for plan in plans:
        if not isinstance(plan, dict):
            raise Refused("Malformed proposal from the host")
        validate_plan(plan)
        need(SHA_RE, plan["tree"], "tree")
        if (plan["id"], plan["target"]) != (request["id"], request["target"]):
            raise Refused("The host proposal does not match this request")
    actions = tuple(plan["action"] for plan in plans)
    allowed = {"deploy": (("deploy",), ("resume", "recover")), "rollback": (("rollback",), ("recover",))}
    if actions not in allowed.get(request["mode"], ()):
        raise Refused("The host proposed an unexpected action")
    keys = ("revision", "tree", "bundle_sha256", "ci_run")
    if actions == ("deploy",) and any(plans[0][key] != request[key] for key in keys):
        raise Refused("The host proposal names a different candidate")
    if actions[0] != "deploy" and any(plan["bundle_sha256"] is not None for plan in plans):
        raise Refused("Malformed proposal from the host")
    if plans[-1]["action"] == "recover" and plans[-1]["revision"] != plans[-1]["observed"]:
        raise Refused("The host proposed recovery to an unexpected revision")
    if len(plans) == 2 and any(plans[0][key] != plans[1][key] for key in ("host", "observed", "open_tx")):
        raise Refused("Malformed proposal from the host")
    return plans


def summary(plan: dict[str, Any], subject: str) -> str:
    return (f"Target:   {plan['target']} ({plan['host']})\nCurrent:  {plan['observed']}\nProposed: {plan['revision']}\n"
            f"Tree:     {plan['tree']}\nSubject:  {clean(subject, 120)}\n"
            f"CI run:   {plan['ci_run']} (provenance verified on the workstation)")


def approve(proposal: dict[str, Any], request: dict[str, Any], ask: Callable[[str], str]) -> dict[str, Any]:
    """Show the exact plan and return it only after the operator confirms."""
    plans = bind_proposal(proposal, request)
    plan = plans[0]
    where = f"{plan['target']} ({plan['host']})"
    if len(plans) == 2:
        say(f"Interrupted transaction on {where}: resume -> {plans[0]['revision']}, rollback -> {plans[1]['revision']}")
        choice = ask("Type 'resume' to retry it, 'rollback' to restore the last good revision, or Enter to stop: ").strip().lower()
        if choice not in ("resume", "rollback"):
            raise Refused("Interrupted transaction left unchanged.")
        plan = plans[0] if choice == "resume" else plans[1]
    if plan["action"] == "deploy":
        say(summary(plan, request["subject"]))
        confirm(ask, "Deploy this revision?")
    elif plan["action"] == "rollback":
        say(f"ROLLBACK on {where}\n  Current:  {plan['observed']}\n  Proposed: {plan['revision']}")
        confirm(ask, "Roll back to this revision?")
    else:
        say(f"Target {where}: {plan['action']} -> {plan['revision']}")
        confirm(ask, f"Proceed with {plan['action']}?")
    return dict(plan)


def early_refusal(layout: Layout) -> dict[str, Any] | None:
    """Result of a job refused before any deployment history existed."""
    path = layout.state / "refusal.json"
    if not os.path.lexists(path):
        return None
    require_protected(layout, path)
    try:
        job = json.loads(read_regular(path, 65536))
    except ValueError:
        return None
    return job if isinstance(job, dict) and set(job) == {"id", "code", "message"} else None


def follow(host: Host, job_id: str, sleep: Callable[[float], None] = time.sleep) -> int:
    shown = ""
    while True:
        active = host.unit_active()
        state = load_state(host.layout)
        job = state["last_job"] if state else early_refusal(host.layout)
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


def dispatch(host: Host, plan: dict[str, Any], staging: pathlib.Path, digest: str, *,
             start: Callable[..., int] = elevate) -> int:
    """Start a plan the operator confirmed on the workstation."""
    validate_plan(plan)
    if plan["operator"] != host.operator:
        raise Refused("Confirmed plan is for a different operator")
    require_idle(host)
    check_binding(host, plan)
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


def session(host: Host, request: dict[str, Any], staging: pathlib.Path, digest: str, *,
            start: Callable[..., int] = elevate) -> int:
    """Read-only modes. Changes go through propose and dispatch."""
    validate_request(request)
    if request["mode"] == "status":
        say("\n".join(describe(host)))
        return EXIT_OK
    if request["mode"] != "check":
        raise Refused("Deployment requires confirmation on the workstation")
    plan = propose(host, request, staging)["plan"]
    say(summary(plan, request["subject"]))
    return dispatch(host, plan, staging, digest, start=start)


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
        host.dry_run(scratch / "source", plan["revision"], scratch, applied)
        try:
            host.require_operational_health()
        except Refused as exc:
            raise Refused(f"Check failed: {exc}") from exc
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


def refuse(layout: Layout, state: dict[str, Any] | None, job_id: str, exc: Exception) -> int:
    message = f"Refused before changing the platform: {clean(exc)}"
    if state is not None:
        return finish(layout, state, job_id, EXIT_REFUSED, message)
    write_atomic(layout.state / "refusal.json", json.dumps({"id": job_id, "code": EXIT_REFUSED, "message": message}).encode())
    say(message)
    return EXIT_REFUSED


def run_job(host: Host, job_id: str) -> int:
    layout = host.layout
    job = layout.state / "jobs" / need(ID_RE, job_id, "job id")
    require_protected(layout, job)
    plan = validate_plan(json.loads(read_regular(job / "plan.json")))
    try:
        return _run_job(host, plan, job)
    except (Refused, StepFailed) as exc:
        return refuse(layout, load_state(layout), job_id, exc)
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
    adopting = state is None
    if adopting:
        require_consistent_controller(host, applied)
        state = adopt(host, applied)

    previous = state["applied"]
    good = source_path(layout, previous["revision"])
    repairing = plan["action"] != "deploy"
    # Going back must not depend on the health or controller environment of the current revision.
    checker, checked = (target, revision) if plan["action"] in ("rollback", "recover") else (good, previous["revision"])
    locked = False
    try:
        require_protected(layout, good)
        host.verify_source(good, previous["revision"], previous["tree"])
        host.lock(good, "acquire")
        locked = True
        check_binding(host, plan)
        if not repairing:
            require_consistent_controller(host, applied)
        elif plan["action"] == "rollback":
            host.require_recoverable(revision)
        host.prevalidate(checker, checked, repairing=repairing)
        if not repairing:
            host.require_operational_health()
        if adopting:
            host.require_adoptable(good, applied)
            host.require_operational_health()
            save_state(layout, state)
            adopting = False
        host.remaining()
    except (Refused, StepFailed, OSError, ValueError) as exc:
        if locked:
            try:
                host.lock(good, "release")
            except Refused as lost:
                say(f"Mutation lock was not released: {clean(lost)}")
        return refuse(layout, None if adopting else state, plan["id"], exc)

    try:
        stamp = now()
        untouched = json.loads(json.dumps(state))
        selected = host.selected()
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

        def persist(code: int, message: str) -> int:
            try:
                return finish(layout, state, plan["id"], code, message)
            except OSError as exc:
                say(f"Unable to save the deployment record ({clean(exc)}). Intended result: {message}")
                return EXIT_ACTION

        def phase(name: str, detail: str = "") -> None:
            host.require_lock()
            tx.update(phase=name, detail=detail or tx["detail"], updated_at=now())
            try:
                save_state(layout, state)
            except OSError as exc:
                raise Unclassified(f"Unable to save the deployment record: {exc}") from exc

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

        # Bootstrap replaces the controller selector, so the transaction is recorded first.
        try:
            phase("prepare")
            host.bootstrap(target, revision)
            host.remaining()
        except (Refused, StepFailed, OSError, ValueError) as exc:
            if host.selected() == selected:
                state = untouched
                return persist(EXIT_REFUSED, f"Refused before changing the platform: {clean(exc)}")
            problem = clean(f"prepare: {exc}")
            tx.update(outcome="failed", detail=problem, updated_at=now())
            return persist(EXIT_ACTION, f"Operator action required: {problem}")

        host.budget(layout.apply_budget)
        try:
            converge(target, revision, "")
        except (StepFailed, Refused, OSError) as exc:
            failure = clean(f"{tx['phase']}: {exc}")
            # Only an ordinary task failure while applying or validating is eligible for recovery.
            eligible = type(exc) is StepFailed and tx["phase"] in ("apply", "health")
        else:
            if kind == "deploy":
                state["previous"].append(previous)
            elif kind == "rollback":
                state["previous"].pop()
            state["applied"] = entry
            close("succeeded")
            return persist(EXIT_OK, f"Platform deployment succeeded. Applied platform revision: {revision}")

        problem = failure
        if not eligible:
            problem = clean(f"{failure}; automatic recovery is not attempted for this failure", 500)
        elif entry["revision"] != previous["revision"]:
            host.budget(layout.recovery_budget)
            try:
                phase("recovery-prepare", failure)
                require_protected(layout, good)
                host.verify_source(good, previous["revision"], previous["tree"])
                host.require_recoverable(previous["revision"])
                host.prevalidate(good, previous["revision"], repairing=True)
                host.bootstrap(good, previous["revision"])
                converge(good, previous["revision"], "recovery-")
            except (StepFailed, Refused, OSError, ValueError) as exc:
                problem = clean(f"{failure}; recovery failed: {exc}", 500)
            else:
                close("recovered", failure)
                return persist(EXIT_RECOVERED,
                               f"Deployment failed ({failure}). Restored and validated {previous['revision']}.")
        tx.update(outcome="failed", detail=problem, updated_at=now())
        return persist(EXIT_ACTION, f"Operator action required: {problem}")
    finally:
        try:
            host.lock(good, "release")
        except Refused as exc:
            say(f"Mutation lock was not released: {clean(exc)}")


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
    for name in ("propose", "dispatch"):
        command = sub.add_parser(name)
        command.add_argument("request")
        command.add_argument("staging")
        command.add_argument("digest")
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

        if args.command in ("session", "propose", "dispatch"):
            request = (validate_plan if args.command == "dispatch" else validate_request)(decode(args.request))
            operator = pwd.getpwuid(os.getuid()).pw_name
            if os.getuid() == 0 or request["target"].split("@")[0] != operator:
                raise Refused("Session user does not match the target")
            host, staging, digest = Host(layout, operator), pathlib.Path(args.staging), need(DIGEST_RE, args.digest, "digest")
            if args.command == "propose":
                if request["mode"] not in ("deploy", "rollback"):
                    raise Refused("Malformed request")
                proposal = propose(host, request, staging)
                say(PROPOSAL + (UNCHANGED if proposal is None else encode(proposal)))
                return EXIT_OK
            if request.get("mode") != "status" and not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise Refused("Interactive TTY is required for privileged deployment.")
            return (dispatch if args.command == "dispatch" else session)(host, request, staging, digest)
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
