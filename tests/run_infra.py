#!/usr/bin/env python3
"""Native Linux qualification for verification systemd and Ansible definitions.

This entry point renders repository templates, checks unit syntax and runs
isolated startup against a synthetic layout. It does not install units,
enable timers or contact operational hosts.
"""

from __future__ import annotations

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


def fail(message: str) -> None:
    raise SystemExit(message)


def run(argv: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
        cwd=None if cwd is None else str(cwd),
        env=env,
    )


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
    for playbook in PLAYBOOKS:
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
    print("native_infrastructure_qualification=passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
