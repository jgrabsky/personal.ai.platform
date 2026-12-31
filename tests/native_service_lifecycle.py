#!/usr/bin/env python3
"""Native managed-service lifecycle qualification with real Ansible and systemd."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNIT_PATH = pathlib.Path("/etc/systemd/system/ollama.service")
NOTIFY = ROOT / "ansible" / "playbooks" / "notify-ollama-restart.yml"


def ansible_playbook() -> str:
    candidates = [
        shutil.which("ansible-playbook"),
        str(pathlib.Path(sys.executable).resolve().parent / "ansible-playbook"),
        "/usr/local/bin/ansible-playbook",
        "/usr/bin/ansible-playbook",
    ]
    for candidate in candidates:
        if candidate and pathlib.Path(candidate).is_file():
            return candidate
    fail("ansible-playbook is required")
    raise AssertionError("unreachable")


def fail(message: str) -> None:
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(1)


def run(
    argv: list[str],
    *,
    timeout: int = 60,
    env: dict[str, str] | None = None,
    cwd: pathlib.Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=None if cwd is None else str(cwd),
        check=False,
    )


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


def identity() -> dict[str, str]:
    shown = run(["systemctl", "show", "ollama", "--property=ActiveState,MainPID,InvocationID,NeedDaemonReload"])
    return dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)


def journal(invocation: str) -> str:
    result = run(["journalctl", "-u", "ollama", f"_SYSTEMD_INVOCATION_ID={invocation}", "--no-pager", "--output=cat"])
    return result.stdout or ""


def write_executable(path: pathlib.Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


class Fixture:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.helpers = root / "helpers"
        self.health_root = root / "installed"
        self.profile = root / "profile"
        self.vulkan = root / "vulkan"
        self.runtime = root / "current"
        self.activation = root / "activation.json"
        self.activity = root / "activity.py"
        self.busy = root / "busy"
        self.serve = root / "serve.sh"
        self.unit_legacy = root / "legacy.service"
        self.unit_current = root / "current.service"
        self.unit_delay = root / "delay.service"
        self.unit_fail = root / "fail.service"
        self.ansible_vars = root / "vars.json"
        self.defect_notify = root / "notify-defect.yml"
        self.defect_play = root / "defect.yml"

    def unit_text(self, *, contract: bool, fail_start: bool = False, delay: bool = False) -> str:
        start = "/bin/false" if fail_start else str(self.serve)
        post = ""
        if contract:
            if delay:
                post += "ExecStartPost=/bin/sleep 2\n"
            post += "ExecStartPost=/bin/echo ollama-rocm discovery rocm\n"
            post += "# wait-discovery\n"
        return (
            "[Unit]\nDescription=Synthetic Ollama lifecycle fixture\n"
            "[Service]\nType=simple\n"
            f"ExecStart={start}\n"
            f"{post}"
            "Restart=on-failure\nRestartSec=1\nTimeoutStartSec=15\nTimeoutStopSec=5\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )

    def prepare(self) -> None:
        self.helpers.mkdir()
        self.health_root.mkdir()
        self.runtime.write_text("runtime\n", encoding="utf-8")
        self.profile.write_text("ollama-rocm\n", encoding="utf-8")
        for name in ("platform_health.py", "platform_gpu_ready.py"):
            (self.helpers / name).write_text(f"legacy-{name}\n", encoding="utf-8")
        write_executable(
            self.activity,
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            f"busy = pathlib.Path({str(self.busy)!r})\n"
            "if busy.exists():\n"
            "    print('runtime is busy', file=sys.stderr)\n"
            "    raise SystemExit(1)\n"
            "print('idle')\n",
        )
        write_executable(
            self.serve,
            "#!/bin/sh\n"
            "echo library=ROCm\n"
            "trap 'exit 0' TERM INT\n"
            "while true; do sleep 1; done\n",
        )
        self.unit_legacy.write_text(self.unit_text(contract=False), encoding="utf-8")
        self.unit_current.write_text(self.unit_text(contract=True), encoding="utf-8")
        self.unit_delay.write_text(self.unit_text(contract=True, delay=True), encoding="utf-8")
        self.unit_fail.write_text(self.unit_text(contract=True, fail_start=True), encoding="utf-8")
        self.write_vars(self.unit_current)
        original = NOTIFY.read_text(encoding="utf-8")
        self.defect_notify.write_text(original.replace("changed_when: true", "changed_when: false"), encoding="utf-8")
        defect_lifecycle = self.root / "lifecycle-defect.yml"
        defect_lifecycle.write_text(
            (ROOT / "ansible" / "roles" / "ollama_rocm" / "tasks" / "lifecycle.yml")
            .read_text(encoding="utf-8")
            .replace(
                "{{ role_path }}/../../playbooks/notify-ollama-restart.yml",
                str(self.defect_notify),
            )
            .replace(
                "\n- name: Verify the managed Ollama invocation matches installed configuration\n"
                "  ansible.builtin.include_tasks: \"{{ role_path }}/../../playbooks/verify-ollama-lifecycle.yml\"\n",
                "\n",
            ),
            encoding="utf-8",
        )
        play = (ROOT / "tests" / "lifecycle_apply.yml").read_text(encoding="utf-8")
        self.defect_play.write_text(
            play.replace(
                "    - name: Apply the production Ollama lifecycle tasks\n"
                "      ansible.builtin.include_role:\n"
                "        name: ollama_rocm\n"
                "        tasks_from: lifecycle.yml\n",
                "    - name: Apply the defective Ollama lifecycle tasks\n"
                f"      ansible.builtin.include_tasks: {defect_lifecycle}\n",
            )
            + "  handlers:\n"
            + "    - name: Reload systemd and restart ollama\n"
            + "      ansible.builtin.systemd:\n"
            + "        name: ollama\n"
            + "        state: restarted\n"
            + "        daemon_reload: true\n"
            + "        enabled: true\n",
            encoding="utf-8",
        )

    def write_vars(self, unit_src: pathlib.Path) -> None:
        self.ansible_vars.write_text(
            json.dumps(
                {
                    "lifecycle_activity_helper": str(self.activity),
                    "lifecycle_health_helper": str(self.helpers / "platform_health.py"),
                    "lifecycle_gpu_ready_helper": str(self.helpers / "platform_gpu_ready.py"),
                    "lifecycle_helper": str(ROOT / "ops" / "platform_lifecycle.py"),
                    "lifecycle_health_root": str(self.health_root),
                    "lifecycle_profile_path": str(self.profile),
                    "lifecycle_vulkan_path": str(self.vulkan),
                    "lifecycle_activation_path": str(self.activation),
                    "lifecycle_runtime_path": str(self.runtime),
                    "lifecycle_unit_src": str(unit_src),
                    "ollama_lifecycle_helper": str(ROOT / "ops" / "platform_lifecycle.py"),
                    "ollama_health_root": str(self.health_root),
                    "ollama_profile_path": str(self.profile),
                    "ollama_vulkan_device_path": str(self.vulkan),
                    "ollama_activation_path": str(self.activation),
                    "ollama_runtime_path": str(self.runtime),
                    "ollama_unit_path": str(UNIT_PATH),
                    "llamacpp_helper": str(self.activity),
                }
            ),
            encoding="utf-8",
        )

    def install_running_legacy(self) -> dict[str, str]:
        for name in ("platform_health.py", "platform_gpu_ready.py"):
            target = self.health_root / name
            target.write_text(f"legacy-{name}\n", encoding="utf-8")
            target.chmod(0o755)
        UNIT_PATH.write_text(self.unit_legacy.read_text(encoding="utf-8"), encoding="utf-8")
        require(run(["systemctl", "daemon-reload"]).returncode == 0, "daemon-reload failed")
        started = run(["systemctl", "enable", "--now", "ollama"], timeout=20)
        require(started.returncode == 0, started.stderr or "legacy fixture failed to start")
        current = identity()
        require(current.get("ActiveState") == "active", str(current))
        return current

    def stage_corrected_files(self) -> None:
        for name in ("platform_health.py", "platform_gpu_ready.py"):
            (self.helpers / name).write_text(f"corrected-{name}\n", encoding="utf-8")
            target = self.health_root / name
            target.write_text(f"corrected-{name}\n", encoding="utf-8")
            target.chmod(0o755)
        UNIT_PATH.write_text(self.unit_current.read_text(encoding="utf-8"), encoding="utf-8")
        require(run(["systemctl", "daemon-reload"]).returncode == 0, "daemon-reload failed")

    def apply(self, *, check: bool = False, publish: bool = True, playbook: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
        argv = [
            ansible_playbook(),
            "-i",
            "localhost,",
            str(playbook or (ROOT / "tests" / "lifecycle_apply.yml")),
            "-e",
            f"@{self.ansible_vars}",
            "-e",
            f"lifecycle_publish={str(publish).lower()}",
        ]
        if check:
            argv.append("--check")
        env = os.environ.copy()
        env["ANSIBLE_CONFIG"] = str(ROOT / "ansible" / "ansible.cfg")
        env["ANSIBLE_ROLES_PATH"] = str(ROOT / "ansible" / "roles")
        env["ANSIBLE_LOCAL_TEMP"] = str(self.root / "ansible-local")
        (self.root / "ansible-local").mkdir(exist_ok=True)
        return run(argv, timeout=120, env=env, cwd=ROOT / "ansible")


def changed_count(output: str) -> int:
    for line in output.splitlines()[::-1]:
        if "changed=" in line and "localhost" in line:
            for part in line.replace(":", " ").split():
                if part.startswith("changed="):
                    return int(part.split("=", 1)[1])
    fail("Ansible recap with changed= was not found:\n" + output)


def cleanup() -> None:
    run(["systemctl", "stop", "ollama"])
    run(["systemctl", "disable", "ollama"])
    run(["systemctl", "reset-failed", "ollama"])
    if UNIT_PATH.exists():
        UNIT_PATH.unlink()
    drop_in = pathlib.Path("/etc/systemd/system/ollama.service.d")
    if drop_in.exists():
        shutil.rmtree(drop_in)
    run(["systemctl", "daemon-reload"])


def qualify() -> None:
    require(hasattr(os, "geteuid") and os.geteuid() == 0, "Native lifecycle qualification must run as root")
    require(not UNIT_PATH.exists(), "Refusing to replace an existing ollama.service")
    active = run(["systemctl", "is-active", "ollama"]).stdout.strip()
    require(active in ("inactive", "unknown", "failed", ""), f"ollama is already {active}")
    with tempfile.TemporaryDirectory(prefix="platform-lifecycle-") as raw:
        fixture = Fixture(pathlib.Path(raw))
        fixture.prepare()
        try:
            before = fixture.install_running_legacy()
            print(f"lifecycle_baseline_invocation={before.get('InvocationID')}", flush=True)
            print(f"lifecycle_baseline_pid={before.get('MainPID')}", flush=True)

            fixture.stage_corrected_files()
            still = identity()
            require(still.get("InvocationID") == before.get("InvocationID"), "daemon-reload restarted the fixture")
            require(still.get("NeedDaemonReload") == "no", str(still))
            defect = fixture.apply(publish=False, playbook=fixture.defect_play)
            print(defect.stdout, flush=True)
            print(defect.stderr, flush=True)
            after_defect = identity()
            require(after_defect.get("InvocationID") == before.get("InvocationID"), "defect demonstration unexpectedly restarted")
            print("lifecycle_original_defect_reproduced=passed", flush=True)

            fixture.write_vars(fixture.unit_current)
            upgrade = fixture.apply()
            print(upgrade.stdout, flush=True)
            require(upgrade.returncode == 0, upgrade.stderr or upgrade.stdout or "scenario B failed")
            require("Queueing the Ollama service restart after the activity recheck." in upgrade.stdout, "restart was not queued")
            require("Reload systemd and restart ollama" in upgrade.stdout, "restart handler did not execute")
            after_b = identity()
            require(after_b.get("InvocationID") != before.get("InvocationID"), "scenario B kept the stale invocation")
            require("ollama-rocm discovery" in journal(after_b["InvocationID"]), "new startup contract did not execute")
            print(f"lifecycle_scenario_b_invocation={after_b.get('InvocationID')}", flush=True)
            print("lifecycle_scenario_b=passed", flush=True)

            again = fixture.apply()
            print(again.stdout, flush=True)
            require(again.returncode == 0, again.stderr or "scenario C failed")
            after_c = identity()
            require(after_c.get("InvocationID") == after_b.get("InvocationID"), "identical reapplication restarted the service")
            require(after_c.get("MainPID") == after_b.get("MainPID"), "identical reapplication replaced the process")
            require(changed_count(again.stdout) == 0, f"identical reapplication changed={changed_count(again.stdout)}")
            print("lifecycle_scenario_c=passed", flush=True)

            (fixture.helpers / "platform_gpu_ready.py").write_text("helper-v2\n", encoding="utf-8")
            changed = fixture.apply()
            print(changed.stdout, flush=True)
            require(changed.returncode == 0, changed.stderr or "scenario A failed")
            require("Reload systemd and restart ollama" in changed.stdout, "scenario A handler did not execute")
            after_a = identity()
            require(after_a.get("InvocationID") != after_c.get("InvocationID"), "scenario A did not restart")
            print(f"lifecycle_scenario_a_invocation={after_a.get('InvocationID')}", flush=True)
            print("lifecycle_scenario_a=passed", flush=True)

            (fixture.helpers / "platform_health.py").write_text("health-v2\n", encoding="utf-8")
            fixture.busy.write_text("busy\n", encoding="utf-8")
            busy = fixture.apply()
            print(busy.stdout, flush=True)
            print(busy.stderr, flush=True)
            require(busy.returncode != 0, "busy activity allowed a managed restart")
            after_e = identity()
            require(after_e.get("InvocationID") == after_a.get("InvocationID"), "busy refusal still restarted the service")
            fixture.busy.unlink()
            print("lifecycle_scenario_e=passed", flush=True)

            omitted = run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "ops" / "platform_lifecycle.py"),
                    "verify-transition",
                    "--previous-invocation",
                    after_e["InvocationID"],
                    "--unit-path",
                    str(UNIT_PATH),
                    "--health-root",
                    str(fixture.health_root),
                    "--profile-path",
                    str(fixture.profile),
                    "--vulkan-path",
                    str(fixture.vulkan),
                    "--runtime-path",
                    str(fixture.runtime),
                    "--activation-path",
                    str(fixture.activation),
                ]
            )
            require(omitted.returncode != 0, "omitted transition was accepted")
            print("lifecycle_scenario_d=passed", flush=True)

            fixture.write_vars(fixture.unit_delay)
            delayed = fixture.apply()
            print(delayed.stdout, flush=True)
            require(delayed.returncode == 0, delayed.stderr or delayed.stdout or "delayed startup failed")
            delayed_after = identity()
            require(delayed_after.get("ActiveState") == "active", str(delayed_after))
            print("lifecycle_delayed_startup=passed", flush=True)

            fixture.write_vars(fixture.unit_fail)
            failed = fixture.apply()
            print(failed.stdout, flush=True)
            print(failed.stderr, flush=True)
            require(failed.returncode != 0, "failed restart produced success")
            print("lifecycle_scenario_f=passed", flush=True)

            fixture.write_vars(fixture.unit_current)
            run(["systemctl", "reset-failed", "ollama"])
            UNIT_PATH.write_text(fixture.unit_current.read_text(encoding="utf-8"), encoding="utf-8")
            run(["systemctl", "daemon-reload"])
            restarted = run(["systemctl", "restart", "ollama"], timeout=20)
            require(restarted.returncode == 0, restarted.stderr or "fixture recovery restart failed")
            check_before = identity()
            checked = fixture.apply(check=True)
            print(checked.stdout, flush=True)
            require(checked.returncode == 0, checked.stderr or "check mode failed")
            check_after = identity()
            require(check_after.get("InvocationID") == check_before.get("InvocationID"), "check mode restarted the service")
            print("lifecycle_check_mode=passed", flush=True)
        finally:
            cleanup()
    print("native_service_lifecycle_qualification=passed", flush=True)


if __name__ == "__main__":
    qualify()
