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

ROOT = pathlib.Path(__file__).resolve().parents[1]
ANSIBLE_DIR = ROOT / "ansible"
DEFAULTS = ANSIBLE_DIR / "roles" / "platform_verify" / "defaults" / "main.yml"
SERVICE_TEMPLATE = ANSIBLE_DIR / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.service.j2"
TIMER_TEMPLATE = ANSIBLE_DIR / "roles" / "platform_verify" / "templates" / "personal-ai-platform-verify.timer.j2"
PLAYBOOKS = (
    "playbooks/install-verification.yml",
    "playbooks/activate-verification.yml",
    "playbooks/disable-verification.yml",
)
FILESYSTEM_PLAYBOOK = "playbooks/qualify-verification-filesystem.yml"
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
    for playbook in (*PLAYBOOKS, FILESYSTEM_PLAYBOOK):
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
    service = render_template(SERVICE_TEMPLATE, values)
    timer = render_template(TIMER_TEMPLATE, values)
    for expected in (
        "Type=oneshot",
        "User=platform-verify",
        "Group=platform-verify",
        "--operational",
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
