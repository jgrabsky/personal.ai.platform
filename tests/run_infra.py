#!/usr/bin/env python3
"""Native Linux qualification for verification systemd and Ansible definitions.

This entry point renders repository templates, checks unit syntax, runs
isolated startup against a synthetic layout and applies the shared verifier
filesystem tasks to a disposable fixture. It does not install units, enable
timers or contact operational hosts.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
ANSIBLE_DIR = ROOT / "ansible"
DEFAULTS = ANSIBLE_DIR / "roles" / "platform_verify" / "defaults" / "main.yml"
SERVICE_TEMPLATE = ANSIBLE_DIR / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.service.j2"
TIMER_TEMPLATE = ANSIBLE_DIR / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.timer.j2"
PLAYBOOKS = (
    "playbooks/install-verification.yml",
    "playbooks/activate-verification.yml",
    "playbooks/disable-verification.yml",
    "playbooks/provision-verification-gh.yml",
    "playbooks/provision-verification-signer-policy.yml",
    "playbooks/acquire-verification-trust-roots.yml",
    "playbooks/bootstrap-verification-state.yml",
)
FILESYSTEM_PLAYBOOK = "playbooks/qualify-verification-filesystem.yml"
GH_PLAYBOOK = "playbooks/qualify-verification-gh.yml"
SIGNER_PLAYBOOK = "playbooks/qualify-verification-signer-policy.yml"
TRUST_PLAYBOOK = "playbooks/qualify-verification-trust-roots.yml"
REPLAY_PLAYBOOK = "playbooks/qualify-verification-replay-state.yml"
FORBIDDEN_MUTABLE_PREFIXES = (
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/etc/personal-ai-platform",
    "/var/lib/personal-ai-platform",
    "/srv/platform",
)
REVISION = "a" * 40


def fail(message: str) -> None:
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(1)


def run(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=None if cwd is None else str(cwd),
        env=env,
    )


def sudo(
    argv: list[str],
    *,
    timeout: int = 60,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return run(["sudo", "-n", *argv], timeout=timeout, cwd=cwd, env=env)


def load_defaults() -> dict[str, object]:
    import yaml

    loaded = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        fail("Verifier defaults are invalid")
    return loaded


def render_template(path: pathlib.Path, values: dict[str, object]) -> str:
    from jinja2 import Environment, StrictUndefined

    environment = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
    return environment.from_string(path.read_text(encoding="utf-8")).render(**values)


def require_text(payload: str, expected: str, label: str) -> None:
    if expected not in payload:
        fail(f"{label} is missing {expected}")


def forbid_text(payload: str, unexpected: str, label: str) -> None:
    if unexpected in payload:
        fail(f"{label} unexpectedly contains {unexpected}")


def record_toolchain() -> None:
    os_release = pathlib.Path("/etc/os-release")
    print(f"runner_os={os_release.read_text(encoding='utf-8').splitlines()[0] if os_release.is_file() else sys.platform}")
    systemd = run(["systemctl", "--version"])
    if systemd.returncode != 0:
        fail(systemd.stderr.strip() or "systemctl is unavailable")
    print(systemd.stdout.splitlines()[0])
    ansible = run(["ansible-playbook", "--version"])
    if ansible.returncode != 0:
        fail(ansible.stderr.strip() or "ansible-playbook is unavailable")
    print(ansible.stdout.splitlines()[0])
    print(f"python={sys.version.split()[0]}")


def qualify_ansible() -> None:
    env = os.environ.copy()
    env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
    env["REVISION"] = "a" * 40
    for playbook in (*PLAYBOOKS, FILESYSTEM_PLAYBOOK, GH_PLAYBOOK, SIGNER_PLAYBOOK, TRUST_PLAYBOOK, REPLAY_PLAYBOOK):
        result = run(
            ["ansible-playbook", "--syntax-check", playbook],
            cwd=ANSIBLE_DIR,
            env=env,
        )
        if result.returncode != 0:
            fail(result.stderr.strip() or result.stdout.strip() or f"Syntax check failed for {playbook}")
        print(f"ansible_syntax_ok={playbook}")
    manage = (ANSIBLE_DIR / "playbooks" / "manage-platform.yml").read_text(encoding="utf-8")
    if "platform_verify" in manage or "install-verification.yml" in manage:
        fail("Ordinary deployment unexpectedly references verification installation")
    install = (ANSIBLE_DIR / "playbooks" / "install-verification.yml").read_text(encoding="utf-8")
    if "platform_verify_activate: false" not in install:
        fail("Installation playbook does not keep activation disabled")
    if "provision_gh.yml" in install or "provision-verification-gh.yml" in install:
        fail("Installation playbook unexpectedly provisions GitHub CLI")
    manage = (ANSIBLE_DIR / "playbooks" / "manage-platform.yml").read_text(encoding="utf-8")
    if "provision-verification-gh.yml" in manage or "provision_gh.yml" in manage:
        fail("Ordinary deployment unexpectedly provisions GitHub CLI")
    if "provision-verification-signer-policy.yml" in install or "provision_signer_policy.yml" in install:
        fail("Installation playbook unexpectedly provisions signer policy")
    if "acquire-verification-trust-roots.yml" in install:
        fail("Installation playbook unexpectedly acquires trust roots")
    if "bootstrap-verification-state.yml" in install or "bootstrap_replay_state.yml" in install:
        fail("Installation playbook unexpectedly bootstraps replay state")
    if "bootstrap-verification-state.yml" in manage or "bootstrap_replay_state.yml" in manage:
        fail("Ordinary deployment unexpectedly bootstraps replay state")
    operational_bootstrap = (ANSIBLE_DIR / "playbooks" / "bootstrap-verification-state.yml").read_text(encoding="utf-8")
    operational_tasks = (ANSIBLE_DIR / "roles" / "platform_verify" / "tasks" / "bootstrap_replay_state.yml").read_text(
        encoding="utf-8"
    )
    if "bootstrap_replay_state_qualify.yml" in operational_bootstrap or "bootstrap_replay_state(" in operational_tasks:
        fail("Operational replay-state playbook unexpectedly includes fixture bootstrap tasks")
    if "--bootstrap" not in operational_tasks:
        fail("Operational replay-state tasks do not invoke the operational CLI")
    if "provision-verification-signer-policy.yml" in manage or "acquire-verification-trust-roots.yml" in manage:
        fail("Ordinary deployment unexpectedly provisions signer policy or trust roots")
    disable = (ANSIBLE_DIR / "roles" / "platform_verify" / "tasks" / "disable.yml").read_text(encoding="utf-8")
    if "enabled: false" not in disable:
        fail("Disablement does not stop the verification timer")
    directories = (ANSIBLE_DIR / "roles" / "platform_verify" / "tasks" / "directories.yml").read_text(encoding="utf-8")
    runtime = (ANSIBLE_DIR / "roles" / "platform_verify" / "tasks" / "protect_runtime.yml").read_text(encoding="utf-8")
    if "platform_verify_state_parent" not in directories:
        fail("Directory tasks do not establish the shared platform state parent")
    if "recurse:" in runtime or "recurse:" in directories:
        fail("Verifier filesystem tasks still use recursive attribute changes")
    print("ansible_role_ok=platform_verify")


def ensure_fixture_identity() -> None:
    probe = run(["id", "-u", "platform-verify"])
    if probe.returncode == 0:
        print("fixture_identity=present")
        return
    created = run(
        [
            "sudo",
            "-n",
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            "platform-verify",
        ]
    )
    if created.returncode != 0:
        fail(created.stderr.strip() or "Unable to create the synthetic platform-verify identity")
    print("fixture_identity=created")


def qualify_units(defaults: dict[str, object], fixture_root: pathlib.Path) -> None:
    values = dict(defaults)
    values["platform_verify_revision"] = "a" * 40
    values["platform_verify_root"] = str(fixture_root / "verifier")
    values["platform_verify_state_dir"] = str(fixture_root / "state")
    values["platform_verify_work_dir"] = str(fixture_root / "state" / "work")
    values["platform_verify_trust_dir"] = str(fixture_root / "state" / "trust")
    values["platform_verify_policy_dir"] = str(fixture_root / "policy")
    values["platform_verify_allowed_signers"] = str(fixture_root / "policy" / "allowed_signers")
    values["platform_verify_signer_identity_file"] = str(fixture_root / "policy" / "signer-identity")
    values["platform_verify_state_file"] = str(fixture_root / "policy" / "authorization-state.json")
    values["platform_verify_gh"] = str(fixture_root / "verifier" / "gh" / "gh")
    values["platform_verify_gh_pin"] = str(fixture_root / "policy" / "gh.sha256")
    service = render_template(SERVICE_TEMPLATE, values)
    timer = render_template(TIMER_TEMPLATE, values)
    for expected in (
        "Type=oneshot",
        "User=platform-verify",
        "Group=platform-verify",
        "--operational",
        "--gh-pin",
        "--timedatectl",
        "TimeoutStartSec=240",
        "SuccessExitStatus=2",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "PrivateTmp=true",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        f"ReadWritePaths={fixture_root / 'state'}",
        "Environment=PATH=/usr/bin:/bin",
    ):
        require_text(service, expected, "service")
    for unexpected in ("--clock-status reliable", "platform_deploy", "GH_TOKEN", "/home/", "sudo"):
        forbid_text(service, unexpected, "service")
    require_text(timer, "OnBootSec=2min", "timer")
    require_text(timer, "OnUnitActiveSec=5min", "timer")
    require_text(timer, "Persistent=false", "timer")
    require_text(timer, "Unit=personal-ai-platform-verify.service", "timer")
    unit_dir = fixture_root / "units"
    unit_dir.mkdir(parents=True, exist_ok=True)
    service_path = unit_dir / "personal-ai-platform-verify.service"
    timer_path = unit_dir / "personal-ai-platform-verify.timer"
    service_path.write_text(service, encoding="utf-8")
    timer_path.write_text(timer, encoding="utf-8")
    env = os.environ.copy()
    unit_path = str(unit_dir)
    existing = env.get("SYSTEMD_UNIT_PATH", "/etc/systemd/system:/usr/lib/systemd/system")
    env["SYSTEMD_UNIT_PATH"] = f"{unit_path}:{existing}"
    verified = run(
        ["systemd-analyze", "verify", str(service_path), str(timer_path)],
        env=env,
    )
    output = (verified.stdout + verified.stderr).strip()
    if verified.returncode != 0:
        fail(output or "systemd-analyze verify failed")
    if "Unknown key" in output or "Failed to" in output:
        fail(output)
    print("systemd_analyze_verify=passed")
    if output:
        print(output)


def qualify_python_layout(fixture_root: pathlib.Path) -> None:
    sys.path.insert(0, str(ROOT / "ops"))
    import platform_verify

    revision = "a" * 40
    other = "b" * 40
    verifier = fixture_root / "layout"
    source = verifier / "revisions" / revision
    runtime = verifier / "venvs" / revision
    (source / "ops").mkdir(parents=True)
    for name in platform_verify.VERIFIER_MODULES:
        shutil.copy2(ROOT / "ops" / name, source / "ops" / name)
    created = run([sys.executable, "-m", "venv", "--without-pip", str(runtime)])
    if created.returncode != 0:
        fail(created.stderr.strip() or "Unable to create synthetic verifier runtime")
    (verifier / "current").symlink_to(source, target_is_directory=True)
    (verifier / "venv").symlink_to(runtime, target_is_directory=True)
    selection = platform_verify.evaluate_selection(verifier)
    if not selection["ready"]:
        fail(json.dumps(selection, sort_keys=True))
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = "/tmp/untrusted-pythonpath"
    env["PYTHONNOUSERSITE"] = "1"
    python = verifier / "venv" / "bin" / "python"
    for entry in ("platform_controller.py", "platform_verify.py"):
        result = run(
            [str(python), "-I", str(verifier / "current" / "ops" / entry), "--help"],
            cwd=fixture_root,
            env=env,
        )
        if result.returncode != 0:
            fail(result.stderr.strip() or f"Isolated startup failed for {entry}")
        print(f"isolated_startup_ok={entry}")
    other_source = verifier / "revisions" / other
    (other_source / "ops").mkdir(parents=True)
    for name in platform_verify.VERIFIER_MODULES:
        shutil.copy2(ROOT / "ops" / name, other_source / "ops" / name)
    (verifier / "current").unlink()
    (verifier / "current").symlink_to(other_source, target_is_directory=True)
    mismatched = platform_verify.evaluate_selection(verifier)
    if mismatched["ready"]:
        fail("Mismatched verifier selection was accepted")
    print("selection_mismatch_rejected=true")
    (verifier / "current").unlink()
    (verifier / "current").symlink_to(pathlib.Path("/tmp"), target_is_directory=True)
    unsafe = platform_verify.evaluate_selection(verifier)
    if unsafe["ready"]:
        fail("Unsafe verifier selector destination was accepted")
    print("unsafe_selector_rejected=true")
    mode = stat.S_IMODE((source / "ops" / "platform_verify.py").stat().st_mode)
    if mode & 0o111:
        print(f"module_mode_note={oct(mode)}")
    print("synthetic_layout_ok=true")


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def snapshot(path: pathlib.Path) -> dict[str, object]:
    try:
        info = path.lstat()
    except PermissionError:
        return snapshot_privileged(path)
    payload: dict[str, object] = {
        "mode": oct(stat.S_IMODE(info.st_mode)),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "is_lnk": stat.S_ISLNK(info.st_mode),
        "is_dir": stat.S_ISDIR(info.st_mode),
        "target": os.readlink(path) if path.is_symlink() else None,
        "sha256": None,
    }
    if path.is_file() and not path.is_symlink():
        payload["sha256"] = sha256_file(path)
    return payload


def snapshot_privileged(path: pathlib.Path) -> dict[str, object]:
    script = "\n".join(
        [
            "import hashlib, json, os, pathlib, stat",
            f"path = pathlib.Path({str(path)!r})",
            "info = path.lstat()",
            "payload = {",
            "    'mode': oct(stat.S_IMODE(info.st_mode)),",
            "    'uid': info.st_uid,",
            "    'gid': info.st_gid,",
            "    'is_lnk': stat.S_ISLNK(info.st_mode),",
            "    'is_dir': stat.S_ISDIR(info.st_mode),",
            "    'target': os.readlink(path) if path.is_symlink() else None,",
            "    'sha256': None,",
            "}",
            "if path.is_file() and not path.is_symlink():",
            "    digest = hashlib.sha256()",
            "    digest.update(path.read_bytes())",
            "    payload['sha256'] = digest.hexdigest()",
            "print(json.dumps(payload, sort_keys=True))",
        ]
    )
    result = sudo(["python3", "-c", script])
    if result.returncode != 0:
        fail(result.stderr.strip() or f"Unable to inspect {path}")
    loaded = json.loads(result.stdout)
    if not isinstance(loaded, dict):
        fail(f"Privileged snapshot of {path} was invalid")
    return loaded


def require_inside(path: pathlib.Path, fixture_root: pathlib.Path, label: str) -> pathlib.Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(fixture_root.resolve())
    except ValueError:
        fail(f"{label} escaped the disposable fixture: {path}")
    text = str(resolved)
    for prefix in FORBIDDEN_MUTABLE_PREFIXES:
        if text == prefix or text.startswith(prefix + "/"):
            fail(f"{label} resolved onto a protected host path: {resolved}")
    return resolved


def require_unchanged(before: dict[str, object], after: dict[str, object], label: str) -> None:
    if before != after:
        fail(f"{label} changed: before={before} after={after}")


def parse_changed(output: str) -> int:
    for line in reversed(output.splitlines()):
        if "localhost" in line and "changed=" in line:
            for part in line.replace(":", " ").split():
                if part.startswith("changed="):
                    return int(part.split("=", 1)[1])
    fail("Ansible recap did not report a changed count")
    raise AssertionError("unreachable")


def sudo_python(script: str) -> None:
    result = sudo(["python3", "-c", script], timeout=60)
    if result.returncode != 0:
        fail(result.stderr.strip() or result.stdout.strip() or "Root fixture helper failed")


def fixture_vars(fixture_root: pathlib.Path, *, qualify_runtime: bool) -> dict[str, object]:
    return {
        "platform_verify_root": str(fixture_root / "srv" / "platform" / "verifier"),
        "platform_verify_state_parent": str(fixture_root / "var" / "lib" / "personal-ai-platform"),
        "platform_verify_policy_dir": str(fixture_root / "etc" / "personal-ai-platform" / "verifier"),
        "platform_verify_revision": REVISION,
        "platform_verify_source_root": str(ROOT),
        "platform_verify_python": "/usr/bin/python3",
        "platform_verify_qualify_runtime": qualify_runtime,
        "platform_verify_activate": False,
    }


def validate_fixture_boundary(fixture_root: pathlib.Path, values: dict[str, object]) -> None:
    if not fixture_root.is_dir() or fixture_root.is_symlink():
        fail("Disposable fixture root is missing or unsafe")
    require_inside(fixture_root, fixture_root, "fixture root")
    for key in (
        "platform_verify_root",
        "platform_verify_state_parent",
        "platform_verify_policy_dir",
        "platform_verify_source_root",
    ):
        require_inside(pathlib.Path(str(values[key])), fixture_root if key != "platform_verify_source_root" else ROOT, key)
    if pathlib.Path("/usr/bin/python3").resolve() == pathlib.Path(str(values["platform_verify_root"])).resolve():
        fail("Fixture runtime resolved to system Python")
    sentinel = fixture_root / "sentinel" / "python"
    if sentinel.exists():
        resolved = require_inside(sentinel, fixture_root, "interpreter sentinel")
        if resolved == pathlib.Path("/usr/bin/python3").resolve() or str(resolved).startswith("/usr/"):
            fail("Interpreter sentinel resolved to system Python")


def apply_filesystem_tasks(
    fixture_root: pathlib.Path,
    *,
    qualify_runtime: bool,
    expect_success: bool,
) -> tuple[subprocess.CompletedProcess[str], int | None]:
    values = fixture_vars(fixture_root, qualify_runtime=qualify_runtime)
    validate_fixture_boundary(fixture_root, values)
    extra = fixture_root / "filesystem-vars.json"
    extra.write_text(json.dumps(values), encoding="utf-8")
    env = os.environ.copy()
    env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
    env["REVISION"] = REVISION
    result = run(
        [
            "ansible-playbook",
            "--become",
            "-e",
            f"@{extra}",
            FILESYSTEM_PLAYBOOK,
        ],
        cwd=ANSIBLE_DIR,
        env=env,
        timeout=120,
    )
    output = (result.stdout or "") + (result.stderr or "")
    if expect_success:
        if result.returncode != 0:
            fail(output.strip() or "Filesystem qualification playbook failed")
        changed = parse_changed(result.stdout)
        print(result.stdout.strip())
        return result, changed
    if result.returncode == 0:
        fail("Unsafe filesystem fixture was accepted")
    print(output.strip())
    return result, None


def prepare_common_fixture(fixture_root: pathlib.Path) -> dict[str, pathlib.Path]:
    fixture_root.chmod(0o755)
    sentinel_dir = fixture_root / "sentinel"
    sentinel_dir.mkdir(parents=True)
    sentinel = sentinel_dir / "python"
    sentinel.write_text("synthetic-interpreter-sentinel\n", encoding="utf-8")
    sentinel.chmod(0o644)
    external = fixture_root / "external-tree"
    nested = external / "nested"
    nested.mkdir(parents=True)
    marker = nested / "marker.txt"
    marker.write_text("external-directory-sentinel\n", encoding="utf-8")
    marker.chmod(0o644)
    for path in (
        fixture_root / "var" / "lib",
        fixture_root / "srv" / "platform",
        fixture_root / "etc" / "personal-ai-platform",
    ):
        created = sudo(["mkdir", "-p", str(path)])
        if created.returncode != 0:
            fail(created.stderr.strip() or f"Unable to create {path}")
    return {"sentinel": sentinel, "external_marker": marker, "external": external}


def populate_runtime(fixture_root: pathlib.Path, sentinel: pathlib.Path, external: pathlib.Path) -> pathlib.Path:
    runtime = fixture_root / "srv" / "platform" / "verifier" / "venvs" / REVISION
    sudo_python(
        "\n".join(
            [
                "import os, pathlib, stat",
                f"runtime = pathlib.Path({str(runtime)!r})",
                f"sentinel = pathlib.Path({str(sentinel)!r})",
                f"external = pathlib.Path({str(external)!r})",
                "(runtime / 'bin').mkdir(parents=True, exist_ok=True)",
                "(runtime / 'lib').mkdir(parents=True, exist_ok=True)",
                "(runtime / 'bin' / 'python').symlink_to(sentinel)",
                "(runtime / 'bin' / 'python3').symlink_to('python')",
                "(runtime / 'lib64').symlink_to('lib', target_is_directory=True)",
                "(runtime / 'escape').symlink_to(external, target_is_directory=True)",
                "data = runtime / 'lib' / 'ordinary.txt'",
                "data.write_text('ordinary-runtime-data\\n', encoding='utf-8')",
                "os.chmod(data, 0o644)",
                "tool = runtime / 'bin' / 'tool'",
                "tool.write_text('#!/bin/sh\\nexit 0\\n', encoding='utf-8')",
                "os.chmod(tool, 0o755)",
                "cfg = runtime / 'pyvenv.cfg'",
                "cfg.write_text('home = synthetic\\n', encoding='utf-8')",
                "os.chmod(cfg, 0o644)",
                "os.chmod(runtime, 0o755)",
                "os.chmod(runtime / 'bin', 0o755)",
                "os.chmod(runtime / 'lib', 0o755)",
            ]
        )
    )
    return runtime


def cleanup_fixture(fixture_root: pathlib.Path, prefix: str) -> None:
    resolved = fixture_root.resolve()
    temp_root = pathlib.Path(tempfile.gettempdir()).resolve()
    try:
        resolved.relative_to(temp_root)
    except ValueError:
        fail(f"Refusing to clean a fixture outside the temporary directory: {resolved}")
    if not resolved.name.startswith(prefix):
        fail(f"Refusing to clean an unexpected fixture path: {resolved}")
    removed = sudo(["rm", "-rf", "--", str(resolved)])
    if removed.returncode != 0 or resolved.exists():
        fail(removed.stderr.strip() or f"Unable to clean disposable fixture {resolved}")


def qualify_filesystem() -> None:
    ansible = run(["ansible-playbook", "--version"])
    if ansible.returncode != 0:
        fail(ansible.stderr.strip() or "ansible-playbook is unavailable")
    print(f"filesystem_ansible={ansible.stdout.splitlines()[0]}")

    fixture_root = pathlib.Path(tempfile.mkdtemp(prefix="platform-fs-missing-"))
    try:
        paths = prepare_common_fixture(fixture_root)
        populate_runtime(fixture_root, paths["sentinel"], paths["external"])
        parent = fixture_root / "var" / "lib" / "personal-ai-platform"
        if parent.exists():
            fail("Missing-parent fixture unexpectedly created the shared parent")
        before_sentinel = snapshot(paths["sentinel"])
        before_marker = snapshot(paths["external_marker"])
        before_python = snapshot(fixture_root / "srv" / "platform" / "verifier" / "venvs" / REVISION / "bin" / "python")
        first, first_changed = apply_filesystem_tasks(fixture_root, qualify_runtime=True, expect_success=True)
        print(f"filesystem_missing_parent_first_changed={first_changed}", flush=True)
        if not first_changed:
            fail("First filesystem application did not report required changes")
        parent_stat = snapshot_privileged(parent)
        print(f"filesystem_missing_parent_stat={parent_stat}", flush=True)
        if parent_stat["uid"] != 0 or parent_stat["gid"] != 0 or int(str(parent_stat["mode"]), 8) != 0o755:
            fail(f"Shared parent was not created as root:root 0755: {parent_stat}")
        verifier_state = parent / "verifier"
        work = verifier_state / "work"
        trust = verifier_state / "trust"
        tmp = work / "tmp"
        import pwd

        service = pwd.getpwnam("platform-verify")
        for path, mode in ((verifier_state, 0o750), (work, 0o750), (tmp, 0o750), (trust, 0o750)):
            info = snapshot_privileged(path)
            print(f"filesystem_state_stat={path.name}:{info}", flush=True)
            if info["uid"] != service.pw_uid or info["gid"] != service.pw_gid or int(str(info["mode"]), 8) != mode:
                fail(f"Verifier state directory {path} has unexpected ownership or mode: {info}")
        require_unchanged(before_sentinel, snapshot(paths["sentinel"]), "interpreter sentinel")
        require_unchanged(before_marker, snapshot(paths["external_marker"]), "external directory sentinel")
        runtime = fixture_root / "srv" / "platform" / "verifier" / "venvs" / REVISION
        after_python = snapshot(runtime / "bin" / "python")
        if after_python["target"] != before_python["target"]:
            fail("Interpreter symlink destination changed")
        if os.readlink(runtime / "bin" / "python3") != "python":
            fail("Internal interpreter symlink was replaced")
        if os.readlink(runtime / "lib64") != "lib":
            fail("Internal runtime directory symlink was replaced")
        if pathlib.Path(os.readlink(runtime / "escape")).resolve() != paths["external"].resolve():
            fail("External directory symlink destination changed")
        ordinary = fixture_root / "srv" / "platform" / "verifier" / "venvs" / REVISION / "lib" / "ordinary.txt"
        tool = fixture_root / "srv" / "platform" / "verifier" / "venvs" / REVISION / "bin" / "tool"
        if stat.S_IMODE(ordinary.lstat().st_mode) & 0o111:
            fail("Ordinary runtime file became executable")
        if not stat.S_IMODE(tool.lstat().st_mode) & 0o111:
            fail("Executable runtime file lost its executable bit")
        runtime_dir = fixture_root / "srv" / "platform" / "verifier" / "venvs" / REVISION
        runtime_info = runtime_dir.lstat()
        if runtime_info.st_uid != 0 or runtime_info.st_gid != 0:
            fail("Protected runtime directory is not root-controlled")
        writable_parent = sudo(["-u", "platform-verify", "test", "-w", str(parent)])
        if writable_parent.returncode == 0:
            fail("Verification identity can modify the shared parent")
        writable_work = sudo(["-u", "platform-verify", "test", "-w", str(work)])
        if writable_work.returncode != 0:
            fail(writable_work.stderr.strip() or "Verification identity cannot write its work directory")
        writable_runtime = sudo(["-u", "platform-verify", "test", "-w", str(runtime_dir)])
        if writable_runtime.returncode == 0:
            fail("Verification identity can modify the protected runtime")
        second, second_changed = apply_filesystem_tasks(fixture_root, qualify_runtime=True, expect_success=True)
        print(f"filesystem_missing_parent_second_changed={second_changed}")
        if second_changed != 0:
            fail("Second identical filesystem application was not idempotent")
        require_unchanged(before_sentinel, snapshot(paths["sentinel"]), "interpreter sentinel after repeat")
        require_unchanged(before_marker, snapshot(paths["external_marker"]), "external directory sentinel after repeat")
        print("filesystem_missing_parent=passed")
    finally:
        cleanup_fixture(fixture_root, "platform-fs-missing-")
    print("filesystem_missing_parent_cleanup=passed")

    fixture_root = pathlib.Path(tempfile.mkdtemp(prefix="platform-fs-existing-"))
    try:
        paths = prepare_common_fixture(fixture_root)
        parent = fixture_root / "var" / "lib" / "personal-ai-platform"
        created = sudo(["mkdir", "-p", str(parent)])
        if created.returncode != 0:
            fail(created.stderr.strip() or "Unable to create existing shared parent")
        owned = sudo(["chown", "root:root", str(parent)])
        chmodded = sudo(["chmod", "0755", str(parent)])
        if owned.returncode != 0 or chmodded.returncode != 0:
            fail("Unable to configure the existing shared parent")
        protected_sibling = parent / "apply"
        service_sibling = parent / "notify"
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"protected = pathlib.Path({str(protected_sibling)!r})",
                    f"service = pathlib.Path({str(service_sibling)!r})",
                    "protected.mkdir()",
                    "os.chmod(protected, 0o755)",
                    "marker = protected / 'keep.txt'",
                    "marker.write_text('protected-sibling\\n', encoding='utf-8')",
                    "os.chmod(marker, 0o644)",
                    "service.mkdir()",
                    "os.chmod(service, 0o750)",
                ]
            )
        )
        service_owned = sudo(["chown", "platform-verify:platform-verify", str(service_sibling)])
        if service_owned.returncode != 0:
            fail(service_owned.stderr.strip() or "Unable to create the service-owned sibling")
        populate_runtime(fixture_root, paths["sentinel"], paths["external"])
        before_parent = snapshot(parent)
        before_protected = snapshot(protected_sibling)
        before_protected_marker = snapshot(protected_sibling / "keep.txt")
        before_service = snapshot(service_sibling)
        before_sentinel = snapshot(paths["sentinel"])
        apply_filesystem_tasks(fixture_root, qualify_runtime=True, expect_success=True)
        require_unchanged(before_parent, snapshot(parent), "existing shared parent")
        require_unchanged(before_protected, snapshot(protected_sibling), "protected sibling")
        require_unchanged(before_protected_marker, snapshot(protected_sibling / "keep.txt"), "protected sibling content")
        require_unchanged(before_service, snapshot(service_sibling), "service-owned sibling")
        require_unchanged(before_sentinel, snapshot(paths["sentinel"]), "interpreter sentinel with existing parent")
        _, second_changed = apply_filesystem_tasks(fixture_root, qualify_runtime=True, expect_success=True)
        print(f"filesystem_existing_parent_second_changed={second_changed}")
        if second_changed != 0:
            fail("Existing-parent second application was not idempotent")
        print("filesystem_existing_parent=passed")
    finally:
        cleanup_fixture(fixture_root, "platform-fs-existing-")

    fixture_root = pathlib.Path(tempfile.mkdtemp(prefix="platform-fs-unsafe-"))
    try:
        paths = prepare_common_fixture(fixture_root)
        parent = fixture_root / "var" / "lib" / "personal-ai-platform"
        created = sudo(["mkdir", "-p", str(parent)])
        if created.returncode != 0:
            fail(created.stderr.strip() or "Unable to create unexpected shared parent")
        unexpected = sudo(["chown", "platform-verify:platform-verify", str(parent)])
        if unexpected.returncode != 0:
            fail(unexpected.stderr.strip() or "Unable to assign unexpected parent ownership")
        populate_runtime(fixture_root, paths["sentinel"], paths["external"])
        before_parent = snapshot(parent)
        apply_filesystem_tasks(fixture_root, qualify_runtime=False, expect_success=False)
        require_unchanged(before_parent, snapshot(parent), "unexpected shared parent")
        print("filesystem_unexpected_parent=passed")
    finally:
        cleanup_fixture(fixture_root, "platform-fs-unsafe-")

    fixture_root = pathlib.Path(tempfile.mkdtemp(prefix="platform-fs-link-"))
    try:
        paths = prepare_common_fixture(fixture_root)
        real_parent = fixture_root / "var" / "lib" / "other-parent"
        created = sudo(["mkdir", "-p", str(real_parent)])
        if created.returncode != 0:
            fail(created.stderr.strip() or "Unable to create symlink target parent")
        parent = fixture_root / "var" / "lib" / "personal-ai-platform"
        linked = sudo(["ln", "-s", str(real_parent), str(parent)])
        if linked.returncode != 0:
            fail(linked.stderr.strip() or "Unable to create parent symlink")
        populate_runtime(fixture_root, paths["sentinel"], paths["external"])
        before_target = snapshot(real_parent)
        apply_filesystem_tasks(fixture_root, qualify_runtime=False, expect_success=False)
        require_unchanged(before_target, snapshot(real_parent), "symlink parent target")
        print("filesystem_symlink_parent=passed")
    finally:
        cleanup_fixture(fixture_root, "platform-fs-link-")

    fixture_root = pathlib.Path(tempfile.mkdtemp(prefix="platform-fs-missing-runtime-"))
    try:
        prepare_common_fixture(fixture_root)
        apply_filesystem_tasks(fixture_root, qualify_runtime=True, expect_success=False)
        print("filesystem_missing_runtime=passed")
    finally:
        cleanup_fixture(fixture_root, "platform-fs-missing-runtime-")

    print("filesystem_system_python_untouched=true")
    print("native_ansible_filesystem_qualification=passed")


def cleanup_opt_fixture(fixture_root: pathlib.Path, prefix: str = "platform-e4c-gh-") -> None:
    resolved = fixture_root.resolve()
    if resolved.parent != pathlib.Path("/var/lib") or not resolved.name.startswith(prefix):
        fail(f"Refusing to clean an unexpected fixture path: {resolved}")
    removed = sudo(["rm", "-rf", "--", str(resolved)])
    if removed.returncode != 0 or resolved.exists():
        fail(removed.stderr.strip() or f"Unable to clean disposable fixture {resolved}")


def write_sentinel(path: pathlib.Path, marker: pathlib.Path, label: str) -> str:
    path.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' '{label}' >> '{marker}'\n"
        "exit 0\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return sha256_file(path)


def gh_fixture_vars(
    fixture_root: pathlib.Path,
    *,
    source: pathlib.Path,
    digest: str,
    replace: bool = False,
    recover: bool = False,
    prepare_directories: bool = True,
    run_provision: bool = True,
) -> dict[str, object]:
    return {
        "platform_verify_root": str(fixture_root / "srv" / "platform" / "verifier"),
        "platform_verify_state_parent": str(fixture_root / "var" / "lib" / "personal-ai-platform"),
        "platform_verify_policy_dir": str(fixture_root / "etc" / "personal-ai-platform" / "verifier"),
        "platform_verify_gh": str(fixture_root / "srv" / "platform" / "verifier" / "gh" / "gh"),
        "platform_verify_gh_pin": str(fixture_root / "etc" / "personal-ai-platform" / "verifier" / "gh.sha256"),
        "platform_verify_revision": REVISION,
        "platform_verify_source_root": str(ROOT),
        "platform_verify_python": "/usr/bin/python3",
        "platform_verify_activate": False,
        "platform_verify_gh_qualify": True,
        "platform_verify_gh_source": str(source),
        "platform_verify_gh_approved_sha256": digest,
        "platform_verify_gh_replace": replace,
        "platform_verify_gh_recover": recover,
        "platform_verify_gh_prepare_directories": prepare_directories,
        "platform_verify_gh_run_provision": run_provision,
        "platform_verify_gh_version": "synthetic",
    }


def apply_gh_tasks(
    fixture_root: pathlib.Path,
    values: dict[str, object],
    *,
    expect_success: bool,
) -> tuple[subprocess.CompletedProcess[str], int | None]:
    require_inside(fixture_root, fixture_root, "gh fixture root")
    for key in (
        "platform_verify_root",
        "platform_verify_state_parent",
        "platform_verify_policy_dir",
        "platform_verify_gh",
        "platform_verify_gh_pin",
        "platform_verify_gh_source",
    ):
        require_inside(pathlib.Path(str(values[key])), fixture_root, key)
    extra_handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix="platform-gh-vars-", suffix=".json", delete=False)
    extra = pathlib.Path(extra_handle.name)
    try:
        extra_handle.write(json.dumps(values))
        extra_handle.close()
        env = os.environ.copy()
        env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
        env["REVISION"] = REVISION
        result = run(
            ["ansible-playbook", "--become", "-e", f"@{extra}", GH_PLAYBOOK],
            cwd=ANSIBLE_DIR,
            env=env,
            timeout=120,
        )
    finally:
        extra.unlink(missing_ok=True)
    output = (result.stdout or "") + (result.stderr or "")
    if expect_success:
        if result.returncode != 0:
            fail(output.strip() or "GitHub CLI qualification playbook failed")
        print(result.stdout.strip())
        return result, parse_changed(result.stdout)
    if result.returncode == 0:
        fail("Unsafe GitHub CLI fixture was accepted")
    print(output.strip())
    return result, None


def require_safe_host_ancestry(path: pathlib.Path) -> None:
    current = path
    while True:
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            fail(f"Host ancestry component is unsafe: {current}")
        if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            fail(f"Host ancestry component is not root-controlled: {current} mode={oct(stat.S_IMODE(info.st_mode))}")
        if current.parent == current:
            break
        current = current.parent


def prepare_gh_fixture() -> tuple[pathlib.Path, dict[str, pathlib.Path]]:
    lib = pathlib.Path("/var/lib")
    require_safe_host_ancestry(lib)
    token = hashlib.sha256(os.urandom(16)).hexdigest()[:12]
    fixture_root = lib / f"platform-e4c-gh-{token}"
    created = sudo(["mkdir", "-m", "0755", str(fixture_root)])
    if created.returncode != 0:
        fail(created.stderr.strip() or "Unable to create GitHub CLI fixture")
    owned = sudo(["chown", "root:root", str(fixture_root)])
    chmodded = sudo(["chmod", "0755", str(fixture_root)])
    if owned.returncode != 0 or chmodded.returncode != 0:
        fail("Unable to protect GitHub CLI fixture")
    for path in (
        fixture_root / "srv" / "platform",
        fixture_root / "var" / "lib",
        fixture_root / "etc" / "personal-ai-platform",
    ):
        created_parent = sudo(["mkdir", "-p", str(path)])
        owned_parent = sudo(["chown", "-R", "root:root", str(fixture_root / path.relative_to(fixture_root).parts[0])])
        if created_parent.returncode != 0 or owned_parent.returncode != 0:
            fail(f"Unable to create GitHub CLI fixture parent {path}")
    sudo_python(
        "\n".join(
            [
                "import os, pathlib, shutil, stat",
                f"root = pathlib.Path({str(fixture_root)!r})",
                f"source_ops = pathlib.Path({str(ROOT / 'ops')!r})",
                "ops = root / 'ops'",
                "ops.mkdir()",
                "os.chown(ops, 0, 0)",
                "os.chmod(ops, 0o755)",
                "for path in source_ops.glob('*.py'):",
                "    destination = ops / path.name",
                "    shutil.copy2(path, destination)",
                "    os.chown(destination, 0, 0)",
                "    os.chmod(destination, 0o644)",
                "for current, dirs, _files in os.walk(root):",
                "    os.chown(current, 0, 0)",
                "    os.chmod(current, 0o755)",
            ]
        )
    )
    source_dir = fixture_root / "source"
    marker_dir = fixture_root / "markers"
    sibling = fixture_root / "sibling"
    external = fixture_root / "external"
    for path in (source_dir, marker_dir, sibling, external):
        created_dir = sudo(["mkdir", "-m", "0755", str(path)])
        owned_dir = sudo(["chown", "root:root", str(path)])
        if created_dir.returncode != 0 or owned_dir.returncode != 0:
            fail(f"Unable to create GitHub CLI fixture directory {path}")
    source = source_dir / "gh"
    replacement = source_dir / "gh-next"
    marker = marker_dir / "invoked.txt"
    sibling_file = sibling / "keep.txt"
    external_target = external / "target"
    sudo_python(
        "\n".join(
            [
                "import os, pathlib",
                f"source = pathlib.Path({str(source)!r})",
                f"replacement = pathlib.Path({str(replacement)!r})",
                f"marker = pathlib.Path({str(marker)!r})",
                f"sibling = pathlib.Path({str(sibling_file)!r})",
                f"external = pathlib.Path({str(external_target)!r})",
                "source.write_text(\"#!/bin/sh\\nprintf '%s\\\\n' 'approved' >> '\" + str(marker) + \"'\\nexit 0\\n\", encoding='utf-8')",
                "replacement.write_text(\"#!/bin/sh\\nprintf '%s\\\\n' 'replacement' >> '\" + str(marker) + \"'\\nexit 0\\n\", encoding='utf-8')",
                "os.chmod(source, 0o755)",
                "os.chmod(replacement, 0o755)",
                "sibling.write_text('sibling-keep\\n', encoding='utf-8')",
                "os.chmod(sibling, 0o644)",
                "external.write_text('external-target\\n', encoding='utf-8')",
                "os.chmod(external, 0o644)",
                "marker.write_text('', encoding='utf-8')",
                "os.chmod(marker, 0o666)",
            ]
        )
    )
    return fixture_root, {
        "source": source,
        "replacement": replacement,
        "marker": marker,
        "sibling": sibling_file,
        "external": external_target,
    }


def invoke_as_service(
    executable: pathlib.Path,
    pin: pathlib.Path,
    ops_dir: pathlib.Path,
) -> subprocess.CompletedProcess[str]:
    script = "\n".join(
        [
            "import pathlib, subprocess, sys",
            "sys.path.insert(0, %r)" % str(ops_dir),
            "import platform_gh_integrity",
            "tool = platform_gh_integrity.require_protected_gh(%r, %r)" % (str(executable), str(pin)),
            "completed = subprocess.run([tool], check=False)",
            "raise SystemExit(completed.returncode)",
        ]
    )
    return sudo(["-u", "platform-verify", "python3", "-I", "-c", script], timeout=30)


def qualify_gh_integrity() -> None:
    fixture_root, paths = prepare_gh_fixture()
    try:
        digest = sha256_file(paths["source"])
        replacement_digest = sha256_file(paths["replacement"])
        before_sibling = snapshot(paths["sibling"])
        before_external = snapshot(paths["external"])
        values = gh_fixture_vars(fixture_root, source=paths["source"], digest=digest)
        first, first_changed = apply_gh_tasks(fixture_root, values, expect_success=True)
        print(f"gh_provision_first_changed={first_changed}", flush=True)
        if not first_changed:
            fail("First GitHub CLI provisioning did not report required changes")
        executable = pathlib.Path(str(values["platform_verify_gh"]))
        pin = pathlib.Path(str(values["platform_verify_gh_pin"]))
        exe_stat = snapshot_privileged(executable)
        pin_stat = snapshot_privileged(pin)
        print(f"gh_provision_executable={exe_stat}", flush=True)
        print(f"gh_provision_pin={pin_stat}", flush=True)
        if exe_stat["uid"] != 0 or exe_stat["gid"] != 0 or int(str(exe_stat["mode"]), 8) != 0o755:
            fail(f"Provisioned GitHub CLI ownership or mode is unsafe: {exe_stat}")
        if pin_stat["uid"] != 0 or pin_stat["gid"] != 0 or int(str(pin_stat["mode"]), 8) != 0o644:
            fail(f"Provisioned GitHub CLI pin ownership or mode is unsafe: {pin_stat}")
        invoked = invoke_as_service(executable, pin, fixture_root / "ops")
        if invoked.returncode != 0:
            fail(invoked.stderr.strip() or invoked.stdout.strip() or "Service identity could not execute the validated GitHub CLI")
        if "approved" not in paths["marker"].read_text(encoding="utf-8"):
            fail("Validated synthetic GitHub CLI was not invoked")
        print("gh_service_identity_execute=passed")
        location_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_gh_integrity",
                "try:",
                "    platform_gh_integrity.require_operational_gh(%r, %r)" % (str(executable), str(pin)),
                "except platform_gh_integrity.GhIntegrityError as exc:",
                "    raise SystemExit(0 if 'authorized locations' in str(exc) else 2)",
                "raise SystemExit(3)",
            ]
        )
        location_locked = sudo(["-u", "platform-verify", "python3", "-I", "-c", location_script], timeout=30)
        if location_locked.returncode != 0:
            fail("Operational GitHub CLI selection accepted fixture locations")
        print("gh_operational_location_lock=passed")
        for path, label in (
            (executable, "executable"),
            (pin, "pin"),
            (executable.parent, "executable directory"),
            (pin.parent, "pin directory"),
        ):
            writable = sudo(["-u", "platform-verify", "test", "-w", str(path)])
            if writable.returncode == 0:
                fail(f"Verification identity can modify the protected {label}")
        print("gh_service_identity_write_denied=passed")
        before_exe = snapshot_privileged(executable)
        before_pin = snapshot_privileged(pin)
        second, second_changed = apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["source"],
                digest=digest,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        print(f"gh_provision_second_changed={second_changed}")
        if second_changed != 0:
            fail("Identical GitHub CLI reapplication was not idempotent")
        require_unchanged(before_exe, snapshot_privileged(executable), "identical executable identity")
        require_unchanged(before_pin, snapshot_privileged(pin), "identical pin identity")
        print("gh_provision_idempotent=passed")

        mutated = sudo(["cp", str(paths["replacement"]), str(executable)])
        if mutated.returncode != 0:
            fail(mutated.stderr.strip() or "Unable to mutate synthetic executable")
        refused = invoke_as_service(executable, pin, fixture_root / "ops")
        if refused.returncode == 0:
            fail("Modified GitHub CLI executed after a previous successful validation")
        print("gh_post_readiness_modification_blocked=passed")
        marker_before = paths["marker"].read_text(encoding="utf-8")
        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                prepare_directories=False,
            ),
            expect_success=False,
        )
        print("gh_interrupted_replacement_reapply_blocked=passed")
        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                recover=True,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        recovered_replacement = invoke_as_service(executable, pin, fixture_root / "ops")
        if recovered_replacement.returncode != 0 or "replacement" not in paths["marker"].read_text(encoding="utf-8"):
            fail("Interrupted replacement recovery did not restore a matching executable and pin")
        print("gh_interrupted_replacement_recovery=passed")
        _recovered_again, recovered_changed = apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        print(f"gh_interrupted_replacement_second_changed={recovered_changed}")
        if recovered_changed != 0:
            fail("Identical GitHub CLI reapplication after recovery was not idempotent")
        print("gh_interrupted_replacement_idempotent=passed")
        restored = sudo(["cp", str(paths["source"]), str(executable)])
        owned = sudo(["chown", "root:root", str(executable)])
        chmodded = sudo(["chmod", "0755", str(executable)])
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"pin = pathlib.Path({str(pin)!r})",
                    f"digest = {digest!r}",
                    "pin.write_bytes((digest + '\\n').encode('ascii'))",
                    "os.chown(pin, 0, 0)",
                    "os.chmod(pin, 0o644)",
                ]
            )
        )
        if restored.returncode != 0 or owned.returncode != 0 or chmodded.returncode != 0:
            fail("Unable to restore the approved synthetic executable")
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"pin = pathlib.Path({str(pin)!r})",
                    f"digest = {replacement_digest!r}",
                    "pin.write_bytes((digest + '\\n').encode('ascii'))",
                    "os.chown(pin, 0, 0)",
                    "os.chmod(pin, 0o644)",
                ]
            )
        )
        mismatched_pin = invoke_as_service(executable, pin, fixture_root / "ops")
        if mismatched_pin.returncode == 0:
            fail("Approved executable with an alternative pin executed")
        if paths["marker"].read_text(encoding="utf-8") != marker_before + "replacement\n":
            fail("Mismatched pin invoked an unexpected synthetic executable")
        print("gh_stale_or_alternative_pin_blocked=passed")
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"pin = pathlib.Path({str(pin)!r})",
                    f"digest = {digest!r}",
                    "pin.write_bytes((digest + '\\n').encode('ascii'))",
                    "os.chown(pin, 0, 0)",
                    "os.chmod(pin, 0o644)",
                ]
            )
        )
        removed_exe = sudo(["rm", "-f", "--", str(executable)])
        if removed_exe.returncode != 0:
            fail("Unable to create a missing-executable state")
        missing_exe = invoke_as_service(executable, pin, fixture_root / "ops")
        if missing_exe.returncode == 0:
            fail("Missing executable with an existing pin executed")
        print("gh_missing_executable_blocked=passed")
        restored = sudo(["cp", str(paths["source"]), str(executable)])
        owned = sudo(["chown", "root:root", str(executable)])
        chmodded = sudo(["chmod", "0755", str(executable)])
        if restored.returncode != 0 or owned.returncode != 0 or chmodded.returncode != 0:
            fail("Unable to restore the approved synthetic executable")

        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                replace=True,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        replaced = invoke_as_service(executable, pin, fixture_root / "ops")
        if replaced.returncode != 0 or "replacement" not in paths["marker"].read_text(encoding="utf-8"):
            fail("Explicit synthetic GitHub CLI replacement failed")
        print("gh_explicit_replacement=passed")

        removed_pin = sudo(["rm", "-f", "--", str(pin)])
        if removed_pin.returncode != 0:
            fail("Unable to create interrupted pin state")
        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                prepare_directories=False,
            ),
            expect_success=False,
        )
        blocked = invoke_as_service(executable, pin, fixture_root / "ops")
        if blocked.returncode == 0:
            fail("Interrupted GitHub CLI state executed")
        print("gh_interrupted_state_blocked=passed")
        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                recover=True,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        recovered = invoke_as_service(executable, pin, fixture_root / "ops")
        if recovered.returncode != 0:
            fail("Controlled GitHub CLI recovery failed")
        print("gh_controlled_recovery=passed")

        sudo(["rm", "-f", "--", str(executable)])
        sudo(["ln", "-s", str(paths["external"]), str(executable)])
        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                prepare_directories=False,
            ),
            expect_success=False,
        )
        require_unchanged(before_external, snapshot(paths["external"]), "external symlink target")
        print("gh_executable_symlink_rejected=passed")
        sudo(["rm", "-f", "--", str(executable)])
        sudo(["cp", str(paths["replacement"]), str(executable)])
        sudo(["chown", "root:root", str(executable)])
        sudo(["chmod", "0755", str(executable)])

        sudo(["rm", "-f", "--", str(pin)])
        sudo(["ln", "-s", str(paths["external"]), str(pin)])
        rejected_pin = invoke_as_service(executable, pin, fixture_root / "ops")
        if rejected_pin.returncode == 0:
            fail("Pin symlink was accepted")
        require_unchanged(before_external, snapshot(paths["external"]), "external pin symlink target")
        print("gh_pin_symlink_rejected=passed")
        sudo(["rm", "-f", "--", str(pin)])
        apply_gh_tasks(
            fixture_root,
            gh_fixture_vars(
                fixture_root,
                source=paths["replacement"],
                digest=replacement_digest,
                recover=True,
                prepare_directories=False,
            ),
            expect_success=True,
        )

        sudo(["chown", "platform-verify:platform-verify", str(executable)])
        unsafe_owner = invoke_as_service(executable, pin, fixture_root / "ops")
        if unsafe_owner.returncode == 0:
            fail("Unexpected GitHub CLI ownership was accepted")
        print("gh_unsafe_ownership_rejected=passed")
        sudo(["chown", "root:root", str(executable)])
        sudo(["chmod", "0755", str(executable)])

        require_unchanged(before_sibling, snapshot(paths["sibling"]), "sibling resource")
        require_unchanged(before_external, snapshot(paths["external"]), "external resource")
        print("gh_sibling_preservation=passed")
        print("native_gh_integrity_qualification=passed")
    finally:
        cleanup_opt_fixture(fixture_root)
    print("gh_fixture_cleanup=passed")


def inode_snapshot(path: pathlib.Path) -> dict[str, object]:
    script = "\n".join(
        [
            "import json, pathlib, stat",
            f"path = pathlib.Path({str(path)!r})",
            "info = path.lstat()",
            "print(json.dumps({'ino': info.st_ino, 'mtime_ns': info.st_mtime_ns, 'size': info.st_size, 'mode': oct(stat.S_IMODE(info.st_mode)), 'uid': info.st_uid, 'gid': info.st_gid}, sort_keys=True))",
        ]
    )
    result = sudo(["python3", "-c", script])
    if result.returncode != 0:
        fail(result.stderr.strip() or f"Unable to inspect inode for {path}")
    loaded = json.loads(result.stdout)
    if not isinstance(loaded, dict):
        fail(f"Inode snapshot of {path} was invalid")
    return loaded


def prepare_policy_fixture(prefix: str) -> pathlib.Path:
    lib = pathlib.Path("/var/lib")
    require_safe_host_ancestry(lib)
    token = hashlib.sha256(os.urandom(16)).hexdigest()[:12]
    fixture_root = lib / f"{prefix}{token}"
    created = sudo(["mkdir", "-m", "0755", str(fixture_root)])
    if created.returncode != 0:
        fail(created.stderr.strip() or "Unable to create policy fixture")
    owned = sudo(["chown", "root:root", str(fixture_root)])
    chmodded = sudo(["chmod", "0755", str(fixture_root)])
    if owned.returncode != 0 or chmodded.returncode != 0:
        fail("Unable to protect policy fixture")
    sudo_python(
        "\n".join(
            [
                "import os, pathlib, shutil",
                f"root = pathlib.Path({str(fixture_root)!r})",
                f"source_ops = pathlib.Path({str(ROOT / 'ops')!r})",
                "ops = root / 'ops'",
                "ops.mkdir()",
                "os.chown(ops, 0, 0)",
                "os.chmod(ops, 0o755)",
                "for path in source_ops.glob('*.py'):",
                "    destination = ops / path.name",
                "    shutil.copy2(path, destination)",
                "    os.chown(destination, 0, 0)",
                "    os.chmod(destination, 0o644)",
                "for current, dirs, _files in os.walk(root):",
                "    os.chown(current, 0, 0)",
                "    os.chmod(current, 0o755)",
            ]
        )
    )
    return fixture_root


def generate_fixture_public_key(directory: pathlib.Path, name: str) -> tuple[pathlib.Path, str]:
    private = directory / name
    public = directory / f"{name}.pub"
    generated = sudo(
        [
            "ssh-keygen",
            "-t",
            "ed25519",
            "-f",
            str(private),
            "-N",
            "",
            "-C",
            "platform-fixture-only",
            "-q",
        ]
    )
    if generated.returncode != 0:
        fail(generated.stderr.strip() or "Unable to generate a disposable fixture key")
    fingerprint_result = sudo(["ssh-keygen", "-lf", str(public), "-E", "sha256"])
    if fingerprint_result.returncode != 0:
        fail(fingerprint_result.stderr.strip() or "Unable to fingerprint a disposable fixture key")
    fingerprint = ""
    for token in fingerprint_result.stdout.split():
        if token.startswith("SHA256:"):
            fingerprint = token
            break
    if not fingerprint:
        fail("Disposable fixture fingerprint is missing")
    removed = sudo(["rm", "-f", "--", str(private)])
    if removed.returncode != 0:
        fail("Unable to remove disposable fixture private key")
    owned = sudo(["chown", "root:root", str(public)])
    chmodded = sudo(["chmod", "0644", str(public)])
    if owned.returncode != 0 or chmodded.returncode != 0:
        fail("Unable to protect disposable fixture public key")
    return public, fingerprint


def signer_fixture_vars(
    fixture_root: pathlib.Path,
    *,
    public_key: pathlib.Path,
    fingerprint: str,
    replace: bool = False,
    recover: bool = False,
    prepare_directories: bool = True,
    run_provision: bool = True,
) -> dict[str, object]:
    return {
        "platform_verify_root": str(fixture_root / "srv" / "platform" / "verifier"),
        "platform_verify_state_parent": str(fixture_root / "var" / "lib" / "personal-ai-platform"),
        "platform_verify_policy_dir": str(fixture_root / "etc" / "personal-ai-platform" / "verifier"),
        "platform_verify_allowed_signers": str(
            fixture_root / "etc" / "personal-ai-platform" / "verifier" / "allowed_signers"
        ),
        "platform_verify_signer_identity_file": str(
            fixture_root / "etc" / "personal-ai-platform" / "verifier" / "signer-identity"
        ),
        "platform_verify_revision": REVISION,
        "platform_verify_source_root": str(ROOT),
        "platform_verify_python": "/usr/bin/python3",
        "platform_verify_ssh_keygen": "/usr/bin/ssh-keygen",
        "platform_verify_activate": False,
        "platform_verify_signer_qualify": True,
        "platform_verify_signer_public_key": str(public_key),
        "platform_verify_signer_fingerprint": fingerprint,
        "platform_verify_signer_replace": replace,
        "platform_verify_signer_recover": recover,
        "platform_verify_signer_prepare_directories": prepare_directories,
        "platform_verify_signer_run_provision": run_provision,
    }


def apply_signer_tasks(
    fixture_root: pathlib.Path,
    values: dict[str, object],
    *,
    expect_success: bool,
) -> tuple[subprocess.CompletedProcess[str], int | None]:
    require_inside(fixture_root, fixture_root, "signer fixture root")
    for key in (
        "platform_verify_root",
        "platform_verify_state_parent",
        "platform_verify_policy_dir",
        "platform_verify_allowed_signers",
        "platform_verify_signer_identity_file",
        "platform_verify_signer_public_key",
    ):
        require_inside(pathlib.Path(str(values[key])), fixture_root, key)
    extra_handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", prefix="platform-signer-vars-", suffix=".json", delete=False
    )
    extra = pathlib.Path(extra_handle.name)
    try:
        extra_handle.write(json.dumps(values))
        extra_handle.close()
        env = os.environ.copy()
        env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
        env["REVISION"] = REVISION
        result = run(
            ["ansible-playbook", "--become", "-e", f"@{extra}", SIGNER_PLAYBOOK],
            cwd=ANSIBLE_DIR,
            env=env,
            timeout=120,
        )
    finally:
        extra.unlink(missing_ok=True)
    output = (result.stdout or "") + (result.stderr or "")
    if expect_success:
        if result.returncode != 0:
            fail(output.strip() or "Signer-policy qualification playbook failed")
        print(result.stdout.strip())
        return result, parse_changed(result.stdout)
    if result.returncode == 0:
        fail("Unsafe signer-policy fixture was accepted")
    print(output.strip())
    return result, None


def qualify_signer_policy() -> None:
    fixture_root = prepare_policy_fixture("platform-e4c-signer-")
    try:
        keys = fixture_root / "keys"
        created = sudo(["mkdir", "-m", "0755", str(keys)])
        owned = sudo(["chown", "root:root", str(keys)])
        if created.returncode != 0 or owned.returncode != 0:
            fail("Unable to create signer-policy key fixture")
        public, fingerprint = generate_fixture_public_key(keys, "approved")
        replacement, replacement_fingerprint = generate_fixture_public_key(keys, "replacement")
        values = signer_fixture_vars(fixture_root, public_key=public, fingerprint=fingerprint)
        first, first_changed = apply_signer_tasks(fixture_root, values, expect_success=True)
        print(f"signer_provision_first_changed={first_changed}", flush=True)
        if not first_changed:
            fail("First signer-policy provisioning did not report required changes")
        allowed = pathlib.Path(str(values["platform_verify_allowed_signers"]))
        identity = pathlib.Path(str(values["platform_verify_signer_identity_file"]))
        allowed_stat = snapshot_privileged(allowed)
        identity_stat = snapshot_privileged(identity)
        if allowed_stat["uid"] != 0 or allowed_stat["gid"] != 0 or int(str(allowed_stat["mode"]), 8) != 0o644:
            fail(f"Provisioned allowed-signers ownership or mode is unsafe: {allowed_stat}")
        if identity_stat["uid"] != 0 or identity_stat["gid"] != 0 or int(str(identity_stat["mode"]), 8) != 0o644:
            fail(f"Provisioned signer-identity ownership or mode is unsafe: {identity_stat}")
        readable = sudo(["-u", "platform-verify", "test", "-r", str(allowed)])
        identity_readable = sudo(["-u", "platform-verify", "test", "-r", str(identity)])
        if readable.returncode != 0 or identity_readable.returncode != 0:
            fail("Verification identity cannot read protected signer policy")
        print("signer_service_identity_read=passed")
        for path, label in (
            (allowed, "allowed_signers"),
            (identity, "signer-identity"),
            (allowed.parent, "policy directory"),
        ):
            writable = sudo(["-u", "platform-verify", "test", "-w", str(path)])
            if writable.returncode == 0:
                fail(f"Verification identity can modify the protected {label}")
        print("signer_service_identity_write_denied=passed")
        location_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_signer_policy",
                "try:",
                "    platform_signer_policy.require_operational_signer_policy(%r, %r)" % (str(allowed), str(identity)),
                "except platform_signer_policy.SignerPolicyError as exc:",
                "    raise SystemExit(0 if 'authorized locations' in str(exc) else 2)",
                "raise SystemExit(3)",
            ]
        )
        location_locked = sudo(["-u", "platform-verify", "python3", "-I", "-c", location_script], timeout=30)
        if location_locked.returncode != 0:
            fail("Operational signer-policy selection accepted fixture locations")
        print("signer_operational_location_lock=passed")
        before_allowed = inode_snapshot(allowed)
        before_identity = inode_snapshot(identity)
        second, second_changed = apply_signer_tasks(
            fixture_root,
            signer_fixture_vars(
                fixture_root,
                public_key=public,
                fingerprint=fingerprint,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        print(f"signer_provision_second_changed={second_changed}")
        if second_changed != 0:
            fail("Identical signer-policy reapplication was not idempotent")
        require_unchanged(before_allowed, inode_snapshot(allowed), "identical allowed-signers identity")
        require_unchanged(before_identity, inode_snapshot(identity), "identical signer-identity identity")
        print("signer_provision_idempotent=passed")
        apply_signer_tasks(
            fixture_root,
            signer_fixture_vars(
                fixture_root,
                public_key=replacement,
                fingerprint=replacement_fingerprint,
                prepare_directories=False,
            ),
            expect_success=False,
        )
        print("signer_replacement_without_authority_blocked=passed")
        apply_signer_tasks(
            fixture_root,
            signer_fixture_vars(
                fixture_root,
                public_key=replacement,
                fingerprint=replacement_fingerprint,
                replace=True,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        print("signer_explicit_replacement=passed")
        staging = allowed.parent / ".allowed_signers.provision"
        created_staging = sudo(["cp", str(allowed), str(staging)])
        if created_staging.returncode != 0:
            fail("Unable to create interrupted signer-policy staging")
        apply_signer_tasks(
            fixture_root,
            signer_fixture_vars(
                fixture_root,
                public_key=replacement,
                fingerprint=replacement_fingerprint,
                prepare_directories=False,
            ),
            expect_success=False,
        )
        print("signer_interrupted_reapply_blocked=passed")
        apply_signer_tasks(
            fixture_root,
            signer_fixture_vars(
                fixture_root,
                public_key=replacement,
                fingerprint=replacement_fingerprint,
                recover=True,
                prepare_directories=False,
            ),
            expect_success=True,
        )
        print("signer_interrupted_recovery=passed")
        print("native_signer_policy_qualification=passed")
    finally:
        cleanup_opt_fixture(fixture_root, "platform-e4c-signer-")
    print("signer_fixture_cleanup=passed")


def qualify_trust_bootstrap() -> None:
    fixture_root = prepare_policy_fixture("platform-e4c-trust-")
    try:
        values = {
            "platform_verify_root": str(fixture_root / "srv" / "platform" / "verifier"),
            "platform_verify_state_parent": str(fixture_root / "var" / "lib" / "personal-ai-platform"),
            "platform_verify_policy_dir": str(fixture_root / "etc" / "personal-ai-platform" / "verifier"),
            "platform_verify_trust_dir": str(
                fixture_root / "var" / "lib" / "personal-ai-platform" / "verifier" / "trust"
            ),
            "platform_verify_gh": str(fixture_root / "gh" / "gh"),
            "platform_verify_python": "/usr/bin/python3",
            "platform_verify_source_root": str(fixture_root),
            "platform_verify_timedatectl": "/usr/bin/timedatectl",
            "platform_verify_activate": False,
            "platform_verify_trust_qualify": True,
        }
        env = os.environ.copy()
        env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
        env["REVISION"] = REVISION
        trust_dir = pathlib.Path(str(values["platform_verify_trust_dir"]))
        for path, owner, mode in (
            (pathlib.Path(str(values["platform_verify_state_parent"])), "root:root", "0755"),
            (pathlib.Path(str(values["platform_verify_root"])), "root:root", "0755"),
            (pathlib.Path(str(values["platform_verify_policy_dir"])), "root:root", "0755"),
            (trust_dir.parent, "platform-verify:platform-verify", "0750"),
            (trust_dir, "platform-verify:platform-verify", "0750"),
        ):
            created_dir = sudo(["mkdir", "-p", str(path)])
            owned_dir = sudo(["chown", owner, str(path)])
            chmodded_dir = sudo(["chmod", mode, str(path)])
            if created_dir.returncode != 0 or owned_dir.returncode != 0 or chmodded_dir.returncode != 0:
                fail(f"Unable to create trust fixture directory {path}")
        gh_dir = fixture_root / "gh"
        created = sudo(["mkdir", "-m", "0755", str(gh_dir)])
        owned = sudo(["chown", "root:root", str(gh_dir)])
        if created.returncode != 0 or owned.returncode != 0:
            fail("Unable to create trust-bootstrap GitHub CLI fixture")
        gh = pathlib.Path(str(values["platform_verify_gh"]))
        gh_script = (
            "#!/bin/sh\n"
            "if [ \"$1\" = attestation ] && [ \"$2\" = trusted-root ]; then\n"
            "  printf '%s\\n' '{\"mediaType\":\"application/vnd.dev.sigstore.trustedroot+json;version=0.1\"}'\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n"
        )
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(gh)!r})",
                    f"path.write_text({gh_script!r}, encoding='utf-8')",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o755)",
                    f"config = pathlib.Path({str(pathlib.Path(str(values['platform_verify_trust_dir'])) / 'gh-config')!r})",
                    "config.mkdir(exist_ok=True)",
                ]
            )
        )
        sudo(["chown", "platform-verify:platform-verify", str(pathlib.Path(str(values["platform_verify_trust_dir"])) / "gh-config")])
        extra_handle = tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", prefix="platform-trust-vars-", suffix=".json", delete=False
        )
        extra = pathlib.Path(extra_handle.name)
        extra_handle.write(json.dumps(values))
        extra_handle.close()
        acquired = run(
            ["ansible-playbook", "--become", "-e", f"@{extra}", TRUST_PLAYBOOK],
            cwd=ANSIBLE_DIR,
            env=env,
            timeout=120,
        )
        extra.unlink(missing_ok=True)
        if acquired.returncode != 0:
            fail((acquired.stdout or "") + (acquired.stderr or "") or "Trust-root qualification playbook failed")
        print(acquired.stdout.strip())
        trust_dir = pathlib.Path(str(values["platform_verify_trust_dir"]))
        root_file = trust_dir / "trusted_root.jsonl"
        meta_file = trust_dir / "trusted_root.meta.json"
        present = sudo(["test", "-f", str(root_file)])
        meta_present = sudo(["test", "-f", str(meta_file)])
        if present.returncode != 0 or meta_present.returncode != 0:
            fail("Independent trust-root acquisition did not write a complete generation")
        meta = sudo(["cat", str(meta_file)])
        if meta.returncode != 0 or "retrieved_at" not in meta.stdout:
            fail("Independent trust-root acquisition did not record retrieval time")
        original_meta = meta.stdout
        print("trust_bootstrap_acquired=passed")
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(gh)!r})",
                    "path.write_text('#!/bin/sh\\nexit 1\\n', encoding='utf-8')",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o755)",
                ]
            )
        )
        extra_handle = tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", prefix="platform-trust-vars-", suffix=".json", delete=False
        )
        extra = pathlib.Path(extra_handle.name)
        extra_handle.write(json.dumps(values))
        extra_handle.close()
        retained = run(
            ["ansible-playbook", "--become", "-e", f"@{extra}", TRUST_PLAYBOOK],
            cwd=ANSIBLE_DIR,
            env=env,
            timeout=120,
        )
        extra.unlink(missing_ok=True)
        # Fresh cache is not due for 24h, so a failing gh should still succeed as not-due.
        if retained.returncode != 0:
            fail((retained.stdout or "") + (retained.stderr or "") or "Fresh trust cache was not reusable")
        after = sudo(["cat", str(meta_file)])
        if after.stdout != original_meta:
            fail("Trust-cache reuse renewed retrieval time")
        print("trust_bootstrap_reuse_preserves_timestamp=passed")
        location_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_provenance",
                "try:",
                "    platform_provenance.require_trust_directory(platform_provenance.OPERATIONAL_TRUST_DIR, operational=True)",
                "except Exception:",
                "    pass",
                "try:",
                "    platform_provenance.require_trust_directory(%r, operational=True)" % str(trust_dir),
                "except platform_provenance.ProvenanceError as exc:",
                "    raise SystemExit(0 if 'authorized location' in str(exc) else 2)",
                "raise SystemExit(3)",
            ]
        )
        location_locked = sudo(["python3", "-I", "-c", location_script], timeout=30)
        if location_locked.returncode != 0:
            fail("Operational trust acquisition accepted a fixture trust directory")
        print("trust_operational_location_lock=passed")
        print("native_trust_bootstrap_qualification=passed")
    finally:
        cleanup_opt_fixture(fixture_root, "platform-e4c-trust-")
    print("trust_fixture_cleanup=passed")


def replay_fixture_vars(fixture_root: pathlib.Path) -> dict[str, object]:
    policy = fixture_root / "etc" / "personal-ai-platform" / "verifier"
    return {
        "platform_verify_root": str(fixture_root / "srv" / "platform" / "verifier"),
        "platform_verify_state_parent": str(fixture_root / "var" / "lib" / "personal-ai-platform"),
        "platform_verify_policy_dir": str(policy),
        "platform_verify_state_file": str(policy / "authorization-state.json"),
        "platform_verify_initialized_file": str(policy / "authorization-initialized"),
        "platform_verify_revision": REVISION,
        "platform_verify_source_root": str(fixture_root),
        "platform_verify_python": "/usr/bin/python3",
        "platform_verify_activate": False,
    }


def apply_replay_tasks(fixture_root: pathlib.Path, *, expect_success: bool) -> tuple[str, int]:
    extra_handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", prefix="platform-replay-vars-", suffix=".json", delete=False
    )
    extra = pathlib.Path(extra_handle.name)
    extra_handle.write(json.dumps(replay_fixture_vars(fixture_root)))
    extra_handle.close()
    env = os.environ.copy()
    env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
    env["REVISION"] = REVISION
    result = run(
        ["ansible-playbook", "--become", "-e", f"@{extra}", REPLAY_PLAYBOOK],
        cwd=ANSIBLE_DIR,
        env=env,
        timeout=120,
    )
    extra.unlink(missing_ok=True)
    output = (result.stdout or "") + (result.stderr or "")
    if expect_success and result.returncode != 0:
        fail(output or "Replay-state qualification playbook failed")
    if not expect_success and result.returncode == 0:
        fail(output or "Replay-state qualification playbook unexpectedly succeeded")
    changed = parse_changed(result.stdout) if result.returncode == 0 else -1
    return output, changed


def prepare_replay_fixture() -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    fixture_root = prepare_policy_fixture("platform-e4c-replay-")
    policy = fixture_root / "etc" / "personal-ai-platform" / "verifier"
    for path in (
        fixture_root / "etc",
        fixture_root / "etc" / "personal-ai-platform",
        policy,
    ):
        created = sudo(["mkdir", "-p", str(path)])
        owned = sudo(["chown", "root:root", str(path)])
        chmodded = sudo(["chmod", "0755", str(path)])
        if created.returncode != 0 or owned.returncode != 0 or chmodded.returncode != 0:
            fail(f"Unable to create replay fixture directory {path}")
    sibling = policy / "keep.txt"
    sudo_python(
        "\n".join(
            [
                "import os, pathlib",
                f"path = pathlib.Path({str(sibling)!r})",
                "path.write_text('sibling\\n', encoding='utf-8')",
                "os.chown(path, 0, 0)",
                "os.chmod(path, 0o644)",
            ]
        )
    )
    return fixture_root, policy / "authorization-state.json", policy / "authorization-initialized"


def qualify_replay_state() -> None:
    fixture_root, state, marker = prepare_replay_fixture()
    try:
        sibling = state.parent / "keep.txt"
        before_sibling = inode_snapshot(sibling)
        first_output, first_changed = apply_replay_tasks(fixture_root, expect_success=True)
        print(first_output.strip())
        print(f"replay_bootstrap_first_changed={first_changed}")
        if first_changed < 1:
            fail("Initial replay-state bootstrap did not report a change")
        state_info = inode_snapshot(state)
        marker_info = inode_snapshot(marker)
        if state_info["uid"] != 0 or state_info["gid"] != 0 or int(str(state_info["mode"]), 8) != 0o644:
            fail(f"Bootstrapped replay state is not root:root 0644: {state_info}")
        if marker_info["uid"] != 0 or marker_info["gid"] != 0 or int(str(marker_info["mode"]), 8) != 0o644:
            fail(f"Initialization record is not root:root 0644: {marker_info}")
        payload = sudo(["cat", str(state)])
        sys.path.insert(0, str(ROOT / "ops"))
        import platform_promotion
        import platform_replay_state

        loaded = platform_promotion.load_state_bytes(payload.stdout.encode("utf-8"))
        if (
            not loaded.initialized
            or loaded.highest_accepted_sequence != 0
            or loaded.pending is not None
            or loaded.currently_deployed is not None
            or loaded.last_known_good is not None
            or loaded.completed_approval_ids
        ):
            fail("Bootstrapped replay state does not match the accepted empty history")
        print("replay_bootstrap_schema=passed")
        parent_info = inode_snapshot(state.parent)
        if parent_info["uid"] != 0 or parent_info["gid"] != 0 or int(str(parent_info["mode"]), 8) != 0o755:
            fail(f"Replay-state ancestry is not root:root 0755: {parent_info}")
        print("replay_protected_ancestry=passed")
        readable = sudo(["-u", "platform-verify", "cat", str(state)])
        if readable.returncode != 0:
            fail("Synthetic platform-verify identity cannot read replay state")
        load_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_replay_state",
                "platform_replay_state.validate_protected_replay_state(%r, require_initialized_record=True, initialized_file=%r)"
                % (str(state), str(marker)),
            ]
        )
        loaded_as_service = sudo(["-u", "platform-verify", "python3", "-I", "-c", load_script])
        if loaded_as_service.returncode != 0:
            fail(loaded_as_service.stderr.strip() or "Service identity cannot load protected replay state")
        for action in (
            ["-u", "platform-verify", "test", "-w", str(state)],
            ["-u", "platform-verify", "test", "-w", str(state.parent)],
            ["-u", "platform-verify", "rm", "-f", "--", str(state)],
            ["-u", "platform-verify", "mv", "--", str(state), str(state) + ".moved"],
        ):
            denied = sudo(action)
            if denied.returncode == 0:
                fail("Synthetic platform-verify identity can modify authoritative replay state")
        if sudo(["test", "-f", str(state)]).returncode != 0:
            fail("Service-identity mutation attempt removed authoritative replay state")
        ready_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_replay_state",
                "result = platform_replay_state.evaluate_replay_state(%r)" % str(state),
                "raise SystemExit(0 if result.get('ready') else 2)",
            ]
        )
        ready = sudo(["python3", "-I", "-c", ready_script])
        if ready.returncode != 0:
            fail(ready.stderr.strip() or "Protected replay-state readiness rejected valid initial state")
        print("replay_service_read_write_boundary=passed")
        before_state = inode_snapshot(state)
        before_marker = inode_snapshot(marker)
        before_bytes = sudo(["cat", str(state)]).stdout
        second_output, second_changed = apply_replay_tasks(fixture_root, expect_success=True)
        print(second_output.strip())
        print(f"replay_bootstrap_second_changed={second_changed}")
        if second_changed != 0:
            fail("Identical replay-state bootstrap was not idempotent")
        require_unchanged(before_state, inode_snapshot(state), "identical replay-state identity")
        require_unchanged(before_marker, inode_snapshot(marker), "identical initialization-record identity")
        if sudo(["cat", str(state)]).stdout != before_bytes:
            fail("Identical replay-state bootstrap rewrote state bytes")
        print("replay_bootstrap_reapplication=passed")

        nonzero = platform_promotion.serialize_state(
            platform_promotion.TrustedAuthorizationState(
                schema_version=1,
                initialized=True,
                highest_accepted_sequence=4,
                pending=platform_promotion.ReleasePointer(
                    sequence=4,
                    approval_id="a" * 32,
                    bundle_sha256="b" * 64,
                    source_commit="c" * 40,
                    release_tag="prod-4",
                ),
                currently_deployed=platform_promotion.ReleasePointer(
                    sequence=1,
                    approval_id="d" * 32,
                    bundle_sha256="e" * 64,
                    source_commit="f" * 40,
                    release_tag="prod-1",
                ),
                last_known_good=platform_promotion.ReleasePointer(
                    sequence=1,
                    approval_id="d" * 32,
                    bundle_sha256="e" * 64,
                    source_commit="f" * 40,
                    release_tag="prod-1",
                ),
                completed_approval_ids=("d" * 32,),
            )
        )
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(state)!r})",
                    f"path.write_bytes({nonzero!r})",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o644)",
                ]
            )
        )
        preserved = inode_snapshot(state)
        preserved_bytes = sudo(["cat", str(state)]).stdout
        apply_replay_tasks(fixture_root, expect_success=True)
        require_unchanged(preserved, inode_snapshot(state), "nonzero replay-state identity")
        if sudo(["cat", str(state)]).stdout != preserved_bytes:
            fail("Existing nonzero replay state was rewritten")
        print("replay_nonzero_preservation=passed")

        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(state)!r})",
                    "path.write_bytes(b'{')",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o644)",
                ]
            )
        )
        corrupt_before = sudo(["cat", str(state)]).stdout
        apply_replay_tasks(fixture_root, expect_success=False)
        if sudo(["cat", str(state)]).stdout != corrupt_before:
            fail("Malformed replay state was replaced")
        print("replay_corrupt_refusal=passed")

        unsupported = platform_promotion.serialize_state(platform_promotion.bootstrap_state()).replace(
            b'"schema_version": 1',
            b'"schema_version": 2',
        )
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(state)!r})",
                    f"path.write_bytes({unsupported!r})",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o644)",
                ]
            )
        )
        unsupported_before = sudo(["cat", str(state)]).stdout
        apply_replay_tasks(fixture_root, expect_success=False)
        if sudo(["cat", str(state)]).stdout != unsupported_before:
            fail("Unsupported replay-state schema was replaced")
        print("replay_unsupported_schema_refusal=passed")

        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(state)!r})",
                    f"path.write_bytes({platform_promotion.serialize_state(platform_promotion.bootstrap_state())!r})",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o600)",
                ]
            )
        )
        unsafe_ready = sudo(["python3", "-I", "-c", ready_script])
        if unsafe_ready.returncode == 0:
            fail("Protected replay-state readiness accepted unsafe state permissions")
        apply_replay_tasks(fixture_root, expect_success=False)
        print("replay_unsafe_mode_refusal=passed")

        sudo(["chmod", "0644", str(state)])
        sudo(["chown", "platform-verify:platform-verify", str(state)])
        apply_replay_tasks(fixture_root, expect_success=False)
        print("replay_unsafe_owner_refusal=passed")
        sudo(["chown", "root:root", str(state)])

        external = fixture_root / "external-state.json"
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(external)!r})",
                    "path.write_text('external-sentinel\\n', encoding='utf-8')",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o644)",
                ]
            )
        )
        sudo(["rm", "-f", "--", str(state)])
        linked = sudo(["ln", "-s", str(external), str(state)])
        if linked.returncode != 0:
            fail("Unable to create replay-state symlink fixture")
        apply_replay_tasks(fixture_root, expect_success=False)
        if sudo(["cat", str(external)]).stdout != "external-sentinel\n":
            fail("Replay-state symlink rejection modified the external target")
        print("replay_symlink_refusal=passed")
        sudo(["rm", "-f", "--", str(state)])

        real_policy = state.parent.with_name("verifier.real")
        moved = sudo(["mv", "--", str(state.parent), str(real_policy)])
        linked_parent = sudo(["ln", "-s", str(real_policy), str(state.parent)])
        if moved.returncode != 0 or linked_parent.returncode != 0:
            fail("Unable to create replay-state parent symlink fixture")
        apply_replay_tasks(fixture_root, expect_success=False)
        print("replay_parent_symlink_refusal=passed")
        sudo(["rm", "-f", "--", str(state.parent)])
        restored_parent = sudo(["mv", "--", str(real_policy), str(state.parent)])
        if restored_parent.returncode != 0:
            fail("Unable to restore replay-state parent directory")

        sudo(["rm", "-f", "--", str(marker)])
        apply_replay_tasks(fixture_root, expect_success=True)
        sudo(["rm", "-f", "--", str(marker)])
        inconsistent_output, _inconsistent_changed = apply_replay_tasks(fixture_root, expect_success=False)
        if "inconsistent" not in inconsistent_output:
            fail(inconsistent_output or "Missing initialization record was not classified as inconsistent")
        print("replay_inconsistent_evidence_blocked=passed")
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(marker)!r})",
                    f"path.write_bytes({platform_replay_state.initialized_record_bytes()!r})",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o644)",
                ]
            )
        )
        sudo(["rm", "-f", "--", str(state)])
        lost_output, _lost_changed = apply_replay_tasks(fixture_root, expect_success=False)
        if "missing after prior initialization" not in lost_output:
            fail(lost_output or "State loss after prior initialization was not classified")
        if sudo(["test", "-e", str(state)]).returncode == 0:
            fail("State-loss bootstrap recreated authoritative replay state")
        print("replay_state_loss_blocked=passed")

        sudo(["rm", "-f", "--", str(marker)])
        staging = state.parent / ".authorization-state.publish"
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"path = pathlib.Path({str(staging)!r})",
                    "path.write_bytes(b'{')",
                    "os.chown(path, 0, 0)",
                    "os.chmod(path, 0o600)",
                ]
            )
        )
        apply_replay_tasks(fixture_root, expect_success=False)
        if sudo(["test", "-e", str(state)]).returncode == 0:
            fail("Interrupted staging published partial replay state")
        print("replay_interrupted_staging_blocked=passed")
        sudo(["rm", "-f", "--", str(staging)])
        terminated = sudo(
            [
                "python3",
                "-c",
                "import os, pathlib, sys; path = pathlib.Path(%r); fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, b'{'); os.close(fd); sys.exit(1)"
                % str(staging),
            ]
        )
        if terminated.returncode == 0:
            fail("Interrupted staging helper unexpectedly succeeded")
        apply_replay_tasks(fixture_root, expect_success=False)
        if sudo(["test", "-e", str(state)]).returncode == 0:
            fail("Process-terminated staging published authoritative replay state")
        print("replay_interrupted_process_blocked=passed")
        sudo(["rm", "-f", "--", str(staging)])

        concurrent = []
        script = "\n".join(
            [
                "import json, sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_replay_state",
                "result = platform_replay_state.bootstrap_replay_state(state_file=%r, initialized_file=%r)"
                % (str(state), str(marker)),
                "print(json.dumps(result, sort_keys=True, separators=(',', ':')))",
            ]
        )
        processes = [
            subprocess.Popen(
                ["sudo", "-n", "python3", "-c", script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(3)
        ]
        successes = 0
        for process in processes:
            stdout, stderr = process.communicate(timeout=30)
            concurrent.append((process.returncode, stdout, stderr))
            if process.returncode == 0:
                successes += 1
        if successes < 1:
            fail(f"Concurrent replay-state bootstrap published no state: {concurrent}")
        if sudo(["test", "-f", str(state)]).returncode != 0 or sudo(["test", "-f", str(marker)]).returncode != 0:
            fail("Concurrent replay-state bootstrap did not leave a complete generation")
        final_payload = sudo(["cat", str(state)]).stdout.encode("utf-8")
        platform_promotion.load_state_bytes(final_payload)
        print("replay_concurrent_bootstrap=passed")
        loaded_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_replay_state",
                "platform_replay_state.validate_protected_replay_state(%r, require_initialized_record=True, initialized_file=%r)"
                % (str(state), str(marker)),
            ]
        )
        loaded_ok = sudo(["python3", "-I", "-c", loaded_script])
        if loaded_ok.returncode != 0:
            fail(loaded_ok.stderr.strip() or "Protected replay-state loading rejected a complete generation")
        print("replay_protected_loading=passed")

        location_script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(fixture_root / "ops"),
                "import platform_replay_state",
                "try:",
                "    platform_replay_state.require_operational_replay_state(%r)" % str(state),
                "except platform_replay_state.ReplayStateError as exc:",
                "    raise SystemExit(0 if 'authorized location' in str(exc) else 2)",
                "raise SystemExit(3)",
            ]
        )
        location_locked = sudo(["python3", "-I", "-c", location_script], timeout=30)
        if location_locked.returncode != 0:
            fail("Operational replay-state loading accepted a fixture destination")
        print("replay_operational_location_lock=passed")
        require_unchanged(before_sibling, inode_snapshot(sibling), "replay sibling")
        print("replay_sibling_preservation=passed")
        print("native_replay_state_qualification=passed")
    finally:
        cleanup_opt_fixture(fixture_root, "platform-e4c-replay-")
    print("replay_fixture_cleanup=passed")


def require_host_operational_replay_absent() -> None:
    path = pathlib.Path("/etc/personal-ai-platform")
    if path.exists() or path.is_symlink():
        fail("Host operational replay path is unexpectedly present")


def apply_operational_replay_playbook(*, extra: dict[str, object] | None, expect_success: bool) -> str:
    extra_path = None
    argv = ["ansible-playbook", "--become", "playbooks/bootstrap-verification-state.yml"]
    if extra is not None:
        extra_handle = tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", prefix="platform-replay-operational-vars-", suffix=".json", delete=False
        )
        extra_path = pathlib.Path(extra_handle.name)
        extra_handle.write(json.dumps(extra))
        extra_handle.close()
        argv.extend(["-e", f"@{extra_path}"])
    env = os.environ.copy()
    env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")
    env["REVISION"] = REVISION
    result = run(argv, cwd=ANSIBLE_DIR, env=env, timeout=120)
    if extra_path is not None:
        extra_path.unlink(missing_ok=True)
    output = (result.stdout or "") + (result.stderr or "")
    if expect_success and result.returncode != 0:
        fail(output or "Operational replay-state playbook failed")
    if not expect_success and result.returncode == 0:
        fail(output or "Operational replay-state playbook unexpectedly succeeded")
    return output


def qualify_operational_replay_wrapper() -> None:
    require_host_operational_replay_absent()
    redirected = apply_operational_replay_playbook(
        extra={
            "platform_verify_state_file": "/tmp/authorization-state.json",
            "platform_verify_initialized_file": "/tmp/authorization-initialized",
        },
        expect_success=False,
    )
    if "authorized destinations" not in redirected:
        fail(redirected or "Operational playbook accepted a redirected destination")
    if pathlib.Path("/tmp/authorization-state.json").exists() or pathlib.Path("/tmp/authorization-initialized").exists():
        fail("Redirected operational bootstrap created an alternate destination")
    require_host_operational_replay_absent()
    print("replay_operational_destination_lock=passed")

    missing_parent = apply_operational_replay_playbook(extra=None, expect_success=False)
    if "Inspect verification service activity" not in missing_parent:
        fail(missing_parent or "Operational playbook did not inspect verification service activity")
    if "Inspect verification timer enablement" not in missing_parent:
        fail(missing_parent or "Operational playbook did not inspect verification timer enablement")
    require_host_operational_replay_absent()
    print("replay_operational_playbook_fail_closed=passed")

    fixture_root = prepare_policy_fixture("platform-e4c-replay-op-")
    try:
        chroot = fixture_root / "chroot"
        script = fixture_root / "qualify-operational-wrapper.sh"
        public_key, _fingerprint = generate_fixture_public_key(fixture_root, "fixture_signer")
        key_line = " ".join(public_key.read_text(encoding="ascii").split()[:2])
        service_uid = run(["id", "-u", "platform-verify"]).stdout.strip()
        service_gid = run(["id", "-g", "platform-verify"]).stdout.strip()
        script_text = "\n".join(
            [
                "#!/bin/bash",
                "set -euo pipefail",
                f"chroot={chroot}",
                'mount --bind /usr "$chroot/usr"',
                'mount --bind /bin "$chroot/bin"',
                'mount --bind /lib "$chroot/lib"',
                'if [ -d /lib64 ]; then mount --bind /lib64 "$chroot/lib64"; fi',
                'mount -t proc proc "$chroot/proc"',
                'mount --bind /dev "$chroot/dev"',
                f'mount --bind {ROOT} "$chroot/src"',
                'chroot "$chroot" /usr/bin/python3 /src/ops/platform_replay_state.py --bootstrap',
                'chroot "$chroot" /usr/bin/python3 /src/ops/platform_replay_state.py --bootstrap',
                'chroot "$chroot" /usr/bin/python3 -I -c "import sys; sys.path.insert(0, \'/src/ops\'); import platform_replay_state; platform_replay_state.require_operational_replay_state(platform_replay_state.OPERATIONAL_STATE_FILE)"',
                f'chroot "$chroot" /usr/bin/python3 -I -B /fixture/native_trust_maintenance.py {service_uid} {service_gid} "{key_line}"',
                "",
            ]
        )
        sudo_python(
            "\n".join(
                [
                    "import os, pathlib",
                    f"chroot = pathlib.Path({str(chroot)!r})",
                    "for relative in ('usr', 'bin', 'lib', 'lib64', 'proc', 'sys', 'dev', 'src', 'etc/personal-ai-platform/verifier'):",
                    "    (chroot / relative).mkdir(parents=True, exist_ok=True)",
                    "for current, _dirs, _files in os.walk(chroot):",
                    "    os.chown(current, 0, 0)",
                    "    os.chmod(current, 0o755)",
                    "import shutil",
                    "shutil.copytree(chroot.parent / 'ops', chroot / 'fixture' / 'ops')",
                    f"shutil.copyfile({str(ROOT / 'tests' / 'native_trust_maintenance.py')!r}, chroot / 'fixture' / 'native_trust_maintenance.py')",
                    "os.chmod(chroot / 'fixture', 0o755)",
                    f"script = pathlib.Path({str(script)!r})",
                    f"script.write_text({script_text!r}, encoding='utf-8')",
                    "os.chown(script, 0, 0)",
                    "os.chmod(script, 0o755)",
                ]
            )
        )
        isolated = sudo(
            ["unshare", "--mount", "--net", "--propagation", "private", "bash", str(script)],
            timeout=60,
        )
        if isolated.returncode != 0:
            fail(isolated.stderr.strip() or isolated.stdout.strip() or "Isolated operational replay wrapper failed")
        first, second = isolated.stdout.strip().splitlines()[:2]
        first_payload = json.loads(first)
        second_payload = json.loads(second)
        if first_payload.get("action") != "initialized" or first_payload.get("changed") is not True:
            fail(f"Isolated operational bootstrap did not initialize: {first}")
        if second_payload.get("action") != "unchanged" or second_payload.get("changed") is not False:
            fail(f"Isolated operational reapplication was not unchanged: {second}")
        print("replay_operational_cli_chroot=passed")
        if isolated.stdout.strip().splitlines()[-1] != "native_trust_maintenance_qualification=passed":
            fail(isolated.stdout.strip() or "Native trust maintenance qualification did not complete")
        print("native_trust_maintenance_qualification=passed")
    finally:
        cleanup_opt_fixture(fixture_root, "platform-e4c-replay-op-")
    require_host_operational_replay_absent()
    print("native_operational_replay_wrapper_qualification=passed")


def qualify_selector_idempotency() -> None:
    sys.path.insert(0, str(ROOT / "ops"))
    import platform_verify

    with tempfile.TemporaryDirectory(prefix="platform-selector-") as raw:
        repo = pathlib.Path(raw) / "repo"
        repo.mkdir()
        run(["git", "init"], cwd=repo)
        run(["git", "config", "user.email", "qualify@example.invalid"], cwd=repo)
        run(["git", "config", "user.name", "qualify"], cwd=repo)
        ops = repo / "ops"
        ops.mkdir()
        for name in platform_verify.VERIFIER_MODULES:
            shutil.copy2(ROOT / "ops" / name, ops / name)
        run(["git", "add", "--", "ops"], cwd=repo)
        committed = run(["git", "commit", "-m", "selector fixture"], cwd=repo)
        if committed.returncode != 0:
            fail(committed.stderr.strip() or "Unable to commit selector fixture")
        revision = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        verifier = pathlib.Path(raw) / "verifier"
        verifier.mkdir()
        first = platform_verify.install_revision(
            verifier_root=verifier,
            source_root=repo,
            revision=revision,
            python_executable=pathlib.Path("/usr/bin/python3"),
        )
        if not first["ready"] or first["reused"]:
            fail(json.dumps(first, sort_keys=True))
        current = verifier / "current"
        venv = verifier / "venv"
        before_current = current.lstat()
        before_venv = venv.lstat()
        before_revision = (verifier / "revisions" / revision).lstat()
        before_runtime = (verifier / "venvs" / revision).lstat()
        second = platform_verify.install_revision(
            verifier_root=verifier,
            source_root=repo,
            revision=revision,
            python_executable=pathlib.Path("/usr/bin/python3"),
        )
        if not second["reused"]:
            fail("Identical selector reapplication did not reuse the installed revision")
        after_current = current.lstat()
        after_venv = venv.lstat()
        if after_current.st_ino != before_current.st_ino or after_current.st_mtime_ns != before_current.st_mtime_ns:
            fail("Identical reapplication rewrote the current selector")
        if after_venv.st_ino != before_venv.st_ino or after_venv.st_mtime_ns != before_venv.st_mtime_ns:
            fail("Identical reapplication rewrote the venv selector")
        if (verifier / "revisions" / revision).lstat().st_ino != before_revision.st_ino:
            fail("Identical reapplication replaced the revision directory")
        if (verifier / "venvs" / revision).lstat().st_ino != before_runtime.st_ino:
            fail("Identical reapplication replaced the runtime directory")
        print("selector_inode_mtime_preserved=passed")
        print("native_selector_idempotency_qualification=passed")


def qualify_gpu_startup() -> None:
    sys.path.insert(0, str(ROOT / "ops"))
    import platform_health

    unit_values = {
        "ollama_user": "ollama",
        "ollama_group": "ollama",
        "ollama_gpu_groups": ["render"],
        "ollama_cache_dir": "/srv/ai/cache/ollama",
        "ollama_runtime_root": "/srv/ai/runtimes/ollama",
        "ollama_host": "127.0.0.1:11434",
        "ollama_models_dir": "/srv/ai/models/ollama",
        "ollama_active_profile": "ollama-rocm",
        "ollama_health_root": "/usr/lib/personal-ai-platform",
        "ollama_vulkan_device": "0",
    }
    rendered = render_template(
        ANSIBLE_DIR / "roles" / "ollama_rocm" / "templates" / "ollama.service.j2",
        unit_values,
    )
    for expected in (
        "wait-devices --timeout 45",
        "wait-discovery --profile ollama-rocm --timeout 30",
        "TimeoutStartSec=90",
        "TimeoutStopSec=90",
        "StartLimitBurst=3",
        "StartLimitIntervalSec=600",
        "ExecStartPost=+/usr/bin/python3 -I -B",
        "DeviceAllow=/dev/kfd rw",
        "NoNewPrivileges=true",
    ):
        require_text(rendered, expected, "ollama unit")
    for unexpected in ("renderD128", "Restart=always", "sleep "):
        forbid_text(rendered, unexpected, "ollama unit")
    with tempfile.TemporaryDirectory(prefix="platform-gpu-") as raw:
        fixture = pathlib.Path(raw)
        unit_dir = fixture / "units"
        unit_dir.mkdir()
        helper_root = fixture / "helpers"
        helper_root.mkdir()
        for name in ("platform_health.py", "platform_gpu_ready.py"):
            shutil.copy2(ROOT / "ops" / name, helper_root / name)
            (helper_root / name).chmod(0o755)
        dummy = fixture / "ollama"
        dummy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        dummy.chmod(0o755)
        findmnt = fixture / "findmnt"
        findmnt.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        findmnt.chmod(0o755)
        rendered = rendered.replace("/usr/bin/findmnt", str(findmnt))
        rendered = rendered.replace("/usr/lib/personal-ai-platform", str(helper_root))
        rendered = rendered.replace("/srv/ai/runtimes/ollama/current/bin/ollama", str(dummy))
        rendered = rendered.replace("User=ollama", "User=root")
        rendered = rendered.replace("Group=ollama", "Group=root")
        rendered = rendered.replace("SupplementaryGroups=render\n", "")
        unit_path = unit_dir / "ollama-fixture.service"
        unit_path.write_text(rendered, encoding="utf-8")
        verified = run(["systemd-analyze", "verify", str(unit_path)])
        output = (verified.stdout + verified.stderr).strip()
        if verified.returncode != 0 or "Unknown key" in output:
            fail(output or "ollama unit verify failed")
        print("ollama_systemd_analyze_verify=passed")

        sysroot = fixture / "sysroot"
        (sysroot / "sys/class/kfd/kfd/topology/nodes/0").mkdir(parents=True)
        (sysroot / "sys/class/kfd/kfd/topology/nodes/0/gpu_id").write_text("0\n", encoding="utf-8")
        (sysroot / "sys/class/kfd/kfd/topology/nodes/0/properties").write_text(
            "vendor_id 0\ndrm_render_minor 0\n", encoding="utf-8"
        )
        clock = {"now": 0.0}

        def monotonic() -> float:
            return clock["now"]

        def sleep(seconds: float) -> None:
            clock["now"] += seconds
            if clock["now"] >= 0.5 and not (sysroot / "dev/kfd").exists():
                node = sysroot / "sys/class/kfd/kfd/topology/nodes/1"
                node.mkdir(parents=True)
                (node / "gpu_id").write_text("99\n", encoding="utf-8")
                (node / "properties").write_text("vendor_id 4098\ndrm_render_minor 129\n", encoding="utf-8")
                (sysroot / "dev").mkdir(exist_ok=True)
                (sysroot / "dev/kfd").write_text("", encoding="utf-8")
                render = sysroot / "sys/class/drm/renderD129/device"
                render.mkdir(parents=True)
                (render / "vendor").write_text("0x1002\n", encoding="utf-8")
                (sysroot / "dev/dri").mkdir(parents=True, exist_ok=True)
                (sysroot / "dev/dri/renderD129").write_text("", encoding="utf-8")

        messages = platform_health.wait_for_devices(
            2, root=sysroot, require_access=False, monotonic=monotonic, sleep=sleep
        )
        if "renderD129" not in messages[0]:
            fail("Delayed AMD render readiness was not observed")
        print("gpu_delayed_readiness=passed")

        missing = fixture / "missing"
        missing.mkdir()
        clock["now"] = 0.0
        try:
            platform_health.wait_for_devices(
                1, root=missing, require_access=False, monotonic=monotonic, sleep=sleep
            )
            fail("Missing GPU readiness did not fail")
        except platform_health.HealthError:
            print("gpu_missing_readiness_bound=passed")

        try:
            platform_health.wait_for_discovery(
                "ollama-rocm",
                1,
                journal_reader=lambda: 'msg="inference compute" id=cpu library=cpu name=cpu\n',
            )
            fail("CPU-only discovery satisfied the ROCm profile")
        except platform_health.HealthError:
            print("gpu_cpu_only_rejected=passed")
        platform_health.wait_for_discovery(
            "ollama-rocm",
            1,
            journal_reader=lambda: 'msg="inference compute" id=0 library=ROCm compute=gfx1151 name=ROCm0\n',
        )
        print("gpu_rocm_discovery=passed")

        helper = helper_root / "platform_health.py"
        info = helper.stat()
        if info.st_mode & 0o022:
            fail("Installed health helper is writable by group or others")
        print("gpu_helper_mode=passed")

        service = fixture / "gpu-ready.service"
        service.write_text(
            "\n".join(
                [
                    "[Unit]",
                    "Description=Synthetic GPU readiness",
                    "[Service]",
                    "Type=oneshot",
                    f"ExecStart={sys.executable} -I -B {helper_root / 'platform_gpu_ready.py'} wait-discovery --profile ollama-rocm --timeout 1",
                    "TimeoutStartSec=5",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        verified = run(["systemd-analyze", "verify", str(service)])
        if verified.returncode != 0:
            fail((verified.stdout + verified.stderr).strip() or "synthetic readiness unit verify failed")
        print("gpu_startup_unit_verify=passed")

        probe = helper_root / "probe_identity.py"
        identity_out = fixture / "identity.txt"
        work = fixture / "work"
        work.mkdir()
        probe.write_text(
            "import os, pathlib, sys\n"
            "pathlib.Path(sys.argv[1]).write_text("
            "f'{os.getuid()} {os.geteuid()} {int(sys.flags.isolated)}\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        for path in (helper_root, probe, helper_root / "platform_health.py", helper_root / "platform_gpu_ready.py"):
            owned = sudo(["chown", "root:root", str(path)])
            if owned.returncode != 0:
                fail(owned.stderr.strip() or "Unable to protect synthetic helper ownership")
        probe.chmod(0o755)
        work.chmod(0o777)
        traversable = sudo(["chmod", "0755", str(fixture), str(helper_root)])
        if traversable.returncode != 0:
            fail(traversable.stderr.strip() or "Unable to make the synthetic helper path traversable")
        denied = sudo(["runuser", "-u", "nobody", "--", "sh", "-c", f"echo x > {probe}"])
        if denied.returncode == 0:
            fail("Unprivileged identity wrote the synthetic startup helper")
        print("gpu_helper_unprivileged_write_denied=passed")

        priv_name = f"platform-gpu-priv-{os.urandom(4).hex()}.service"
        priv_unit = pathlib.Path("/run/systemd/system") / priv_name
        priv_body = "\n".join(
            [
                "[Unit]",
                "Description=Synthetic privileged GPU helper",
                "[Service]",
                "Type=simple",
                "User=nobody",
                "Group=nogroup",
                f"WorkingDirectory={work}",
                f"Environment=PYTHONPATH={work}",
                "ExecStart=/bin/sleep 6",
                f"ExecStartPost=+/usr/bin/python3 -I -B {probe} {identity_out}",
                "TimeoutStartSec=10",
                "",
            ]
        )
        sudo_python(
            "import pathlib\n"
            f"pathlib.Path({str(priv_unit)!r}).write_text({priv_body!r}, encoding='utf-8')\n"
        )
        try:
            reload = sudo(["systemctl", "daemon-reload"])
            if reload.returncode != 0:
                fail(reload.stderr.strip() or "systemd daemon-reload failed")
            start = sudo(["systemctl", "start", priv_name], timeout=20)
            if start.returncode != 0:
                fail(start.stderr.strip() or "privileged helper unit failed to start")
            observed = identity_out.read_text(encoding="utf-8").strip().split()
            if observed != ["0", "0", "1"]:
                fail(f"Privileged helper identity was {observed!r}")
            print("gpu_helper_privileged_execution=passed")
        finally:
            sudo(["systemctl", "stop", priv_name])
            sudo(["systemctl", "reset-failed", priv_name])
            sudo(["rm", "-f", str(priv_unit)])
            sudo(["systemctl", "daemon-reload"])

        limit_name = f"platform-gpu-limit-{os.urandom(4).hex()}.service"
        limit_unit = pathlib.Path("/run/systemd/system") / limit_name
        limit_body = "\n".join(
            [
                "[Unit]",
                "Description=Synthetic bounded GPU start limit",
                "StartLimitBurst=3",
                "StartLimitIntervalSec=20",
                "[Service]",
                "Type=simple",
                "ExecStart=/bin/sh -c \"trap '' TERM; sleep 30\"",
                "ExecStartPost=/bin/sleep 10",
                "Restart=on-failure",
                "RestartSec=1",
                "TimeoutStartSec=2",
                "TimeoutStopSec=2",
                "",
            ]
        )
        sudo_python(
            "import pathlib\n"
            f"pathlib.Path({str(limit_unit)!r}).write_text({limit_body!r}, encoding='utf-8')\n"
        )
        try:
            sudo(["systemctl", "daemon-reload"])
            sudo(["systemctl", "start", limit_name], timeout=25)
            deadline = time.time() + 25
            state = ""
            while time.time() < deadline:
                shown = sudo(["systemctl", "show", limit_name, "-p", "ActiveState", "-p", "NRestarts", "-p", "Result"])
                state = shown.stdout
                if "ActiveState=failed" in state and "NRestarts=3" in state:
                    break
                time.sleep(1)
            if "ActiveState=failed" not in state or "NRestarts=3" not in state:
                fail(state.strip() or "Bounded start limit did not exhaust")
            journal = sudo(["journalctl", "-u", limit_name, "--no-pager", "-o", "cat"])
            if "Start request repeated too quickly." not in journal.stdout:
                fail("Start-limit exhaustion was not recorded")
            time.sleep(3)
            again = sudo(["systemctl", "show", limit_name, "-p", "ActiveState", "-p", "NRestarts"])
            if "ActiveState=failed" not in again.stdout or "NRestarts=3" not in again.stdout:
                fail(again.stdout.strip() or "Failed unit restarted after start-limit exhaustion")
            print("gpu_start_limit_exhausted=passed")
        finally:
            sudo(["systemctl", "stop", limit_name])
            sudo(["systemctl", "reset-failed", limit_name])
            sudo(["rm", "-f", str(limit_unit)])
            sudo(["systemctl", "daemon-reload"])
    print("native_gpu_startup_qualification=passed")


def qualify_push_deploy() -> None:
    import pwd

    require_safe_host_ancestry(pathlib.Path("/var/lib"))
    fixture = pathlib.Path(f"/var/lib/platform-push-{os.urandom(6).hex()}")
    driver = fixture / "driver"
    try:
        for argv in (["install", "-d", "-m", "0755", str(fixture), str(driver)],
                     ["cp", "-r", str(ROOT / "ops") + "/.", str(driver)],
                     ["cp", str(ROOT / "tests" / "native_push_deploy.py"), str(driver)],
                     ["chown", "-R", "root:root", str(driver)]):
            result = sudo(argv)
            if result.returncode != 0:
                fail(result.stderr)
        result = sudo([sys.executable, "-I", "-B", str(driver / "native_push_deploy.py"), "main", str(fixture),
                       pwd.getpwuid(os.getuid()).pw_name, str(pathlib.Path(sys.executable).parent), str(ROOT)],
                      timeout=600)
        print(result.stdout[-6000:])
        if result.returncode != 0 or "native_push_deploy_qualification=passed" not in result.stdout:
            print(sudo(["journalctl", "-u", f"{fixture.name}-job", "--no-pager", "-n", "150"]).stdout)
            fail(result.stderr or "Native push deployment qualification failed")
    finally:
        sudo(["systemctl", "stop", f"{fixture.name}-job"])
        sudo(["rm", "-rf", "--one-file-system", str(fixture)])


def main() -> int:
    if os.name == "nt":
        fail("Native infrastructure qualification requires Linux")
    record_toolchain()
    ensure_fixture_identity()
    defaults = load_defaults()
    qualify_ansible()
    with tempfile.TemporaryDirectory(prefix="platform-infra-") as raw:
        fixture_root = pathlib.Path(raw)
        verifier = fixture_root / "verifier"
        (verifier / "venv" / "bin").mkdir(parents=True)
        (verifier / "current" / "ops").mkdir(parents=True)
        (verifier / "gh").mkdir(parents=True)
        (fixture_root / "state" / "work" / "tmp").mkdir(parents=True)
        (fixture_root / "state" / "trust").mkdir(parents=True)
        (fixture_root / "policy").mkdir(parents=True)
        python = verifier / "venv" / "bin" / "python"
        python.symlink_to(sys.executable)
        controller = verifier / "current" / "ops" / "platform_controller.py"
        controller.write_text("print('fixture')\n", encoding="utf-8")
        gh = verifier / "gh" / "gh"
        gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        gh.chmod(0o755)
        qualify_units(defaults, fixture_root)
        qualify_python_layout(fixture_root)
    qualify_filesystem()
    qualify_gh_integrity()
    qualify_signer_policy()
    qualify_trust_bootstrap()
    qualify_replay_state()
    qualify_operational_replay_wrapper()
    qualify_selector_idempotency()
    qualify_gpu_startup()
    qualify_push_deploy()
    print("native_infrastructure_qualification=passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:
        import traceback

        traceback.print_exc()
        sys.exit(1)
