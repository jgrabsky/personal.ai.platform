#!/usr/bin/env python3
"""Qualify push deployment with real systemd, Ansible, Git and ownership.

tests/run_infra.py runs this as root against a disposable fixture. Fixture
playbooks reuse the real lock and recording tasks.
"""

from __future__ import annotations

import json
import os
import pathlib
import pwd
import shutil
import signal
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import platform_push_host as host

PLAY = """---
- hosts: localhost
  connection: local
  gather_facts: false
  become: {become}
  vars:
    platform_mutation_lock_token: ordinary-deploy
  tasks:
{tasks}"""
SHELL = "    - ansible.builtin.shell: {cmd}\n      args:\n        executable: /bin/bash\n"


def require(condition, message):
    if not condition:
        raise SystemExit(f"Native push deployment: {message}")


def sh(*argv, **kwargs):
    result = subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=120, **kwargs)
    require(result.returncode == 0, f"{argv}: {result.stdout}{result.stderr}")
    return result.stdout.strip()


def layout_for(root, limit=300):
    return host.Layout(controller=root / "controller", state=root / "lib" / "deployment", scratch=root / "scratch",
                       bootstrap_expected=root / "expected.json", lock_dir=root / "lock",
                       unit=f"{root.name}-job", runtime_limit=limit)


class FixtureHost(host.Host):
    def __init__(self, root, operator, limit=300):
        super().__init__(layout_for(root, limit), operator)
        self.root = root

    def run(self, argv, **kwargs):
        env = dict(kwargs.pop("env", None) or self.env())
        env.setdefault("ANSIBLE_LOCAL_TEMP", str(self.root / ("tmp-op" if kwargs.get("as_operator") else "tmp-root")))
        return super().run(argv, env=env, **kwargs)

    # The runner's own services and packages are outside the fixture.
    def failed_units(self):
        return ["ollama.service"] if (self.root / "out" / "ollama-failed").exists() else []

    def bootstrap(self, source, revision):
        super().bootstrap(source, revision)
        if (self.root / "out" / "die-after-bootstrap").exists():
            os.kill(os.getpid(), signal.SIGKILL)

    def packages_clean(self):
        return True

    def unit_state(self, unit):
        return "active" if unit == "ollama" else "inactive"

    def operational_health(self, *, privileged):
        runtime = host.UNHEALTHY if (self.root / "out" / "ollama-failed").exists() else host.HEALTHY
        return {
            "profile": "ollama-rocm", "service": runtime, "endpoint": runtime, "model": runtime,
            "devices": runtime, "discovery": runtime, "runtime": runtime, "inference": host.NOT_APPLICABLE,
            "detail": "fixture", "limitation": "",
        }

    def require_operational_health(self):
        report = self.operational_health(privileged=True)
        if report["runtime"] != host.HEALTHY:
            raise host.Refused("The active operational baseline is not healthy: fixture")
        return report

    def job_command(self, orchestrator, job_id):
        return [sys.executable, "-I", "-B", str(HERE / "native_push_deploy.py"), "job", str(self.root),
                self.operator, job_id, host.LOCK_ANCHOR]


def play(tasks, become="true"):
    return PLAY.format(become=become, tasks=tasks)


def shell(cmd):
    return SHELL.format(cmd=json.dumps(cmd))


def build_repo(root, repo_source):
    repo = root / "authoring"
    out = root / "out"
    git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    sh("git", "init", "-q", "-b", "main", repo)
    files = {name: (repo_source / name).read_text() for name in host.REQUIRED_FILES}
    for name in ("acquire-mutation-lock.yml", "release-mutation-lock.yml"):
        files[f"ansible/playbooks/{name}"] = (repo_source / "ansible/playbooks" / name).read_text().replace(
            "      - --token\n", f"      - --lock-dir\n      - {root}/lock\n      - --token\n")
    files["ops/platform_storage.py"] = "print('ok')\n"
    files["ops/platform_llamacpp.py"] = "print('{}')\n"
    controller = root / "controller"
    files["ops/bootstrap-controller.sh"] = f"""set -eu
rev=$4
src=$(cd "$(dirname "$0")/.." && pwd)
c={controller}
[ -d "$c/revisions/$rev" ] || git clone -q "$src" "$c/revisions/$rev"
mkdir -p "$c/venvs/$rev"
[ -d "$c/venvs/$rev/bin" ] || cp -a "$c/template" "$c/venvs/$rev/bin"
ln -sfn "$c/venvs/$rev" "$c/venv"
"""
    files["ansible/playbooks/validate.yml"] = play(shell(f"test ! -e {out}/ollama-failed"), "false")
    for name in host.HEALTH:
        files[f"ansible/playbooks/{name}"] = play(shell(f"test ! -e {out}/unhealthy-$(cat ../../marker)"))

    def commit(marker, extra=None):
        files["marker"] = marker
        files["ansible/playbooks/manage-platform.yml"] = play(
            "    - ansible.builtin.include_tasks: acquire-mutation-lock.yml\n"
            + shell(f"cp {root}/lock/mutation.lock {out}/lock-{marker}; "
                    f"while [ -e {out}/hold ]; do sleep 0.2; done; echo {marker} > {out}/applied")
            + "    - ansible.builtin.include_tasks: release-mutation-lock.yml\n"
            + "    - ansible.builtin.stat:\n        path: " + f"{root}/lock/mutation.lock\n      register: held\n"
            + "    - ansible.builtin.assert:\n        that: held.stat.exists\n      when: not ansible_check_mode\n")
        files.update(extra or {})
        for name, text in files.items():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text(text)
        sh(*git, "add", ".")
        sh(*git, "commit", "-qm", marker)
        rev, tree = sh(*git, "rev-parse", "HEAD", "HEAD^{tree}").split()
        sh(*git, "bundle", "create", "-q", root / f"{marker}.bundle", "refs/heads/main")
        return rev, tree

    return [commit("old"), commit("new", {"ops/platform_push_host.py": "raise SystemExit('candidate code')\n"}),
            commit("bad")]


def tree_state(path):
    return {str(p): (p.lstat().st_mtime_ns, p.lstat().st_uid, p.lstat().st_mode) for p in [path, *path.rglob("*")]}


def wait_for(predicate, message, limit=120):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.3)
    require(False, f"timed out waiting for {message}")


def main(root, operator, ansible_bin, repo_source):
    user = pwd.getpwnam(operator)
    fixture = FixtureHost(root, operator)
    layout = fixture.layout
    (root / "tmp-root").mkdir(mode=0o700)
    (root / "tmp-op").mkdir(mode=0o700)
    os.chown(root / "tmp-op", user.pw_uid, user.pw_gid)
    for name in ("out", "scratch", "lib"):
        (root / name).mkdir()
    (root / "expected.json").write_text("{}")
    (old, _), (new, new_tree), (bad, bad_tree) = build_repo(root, repo_source)

    controller = layout.controller
    for name in ("managed", "private", "revisions", "venvs", "template"):
        (controller / name).mkdir(parents=True)
    sh("git", "clone", "-q", root / "old.bundle", controller / "revisions" / old)
    sh("git", "-C", controller / "revisions" / old, "checkout", "-q", "--detach", old)
    (controller / "managed" / "active-revision").write_text(old + "\n")
    (controller / "private" / "expected.yml").write_text("{}\n")
    shutil.copy(repo_source / "ansible/inventory/localhost.example.yml", controller / "private" / "inventory.yml")
    for tool in ("python", "ansible-playbook"):
        wrapper = controller / "template" / tool
        wrapper.write_text(f'#!/bin/sh\nexec {ansible_bin}/{tool} "$@"\n')
        wrapper.chmod(0o755)
    shutil.copytree(controller / "template", controller / "venvs" / old / "bin")
    (controller / "venv").symlink_to(controller / "venvs" / old)
    sh("chown", "-R", "-h", f"{user.pw_uid}:{user.pw_gid}", controller)
    sh("chmod", "-R", "go-w", controller)

    counter = iter(range(1, 100))

    def stage(marker, rev, tree, mode="deploy"):
        ident = f"{next(counter):016x}"
        staging = root / f"stage-{ident}"
        staging.mkdir()
        os.chown(staging, user.pw_uid, user.pw_gid)
        data = (root / f"{marker}.bundle").read_bytes()
        (staging / "candidate.bundle").write_bytes(data)
        request = {"id": ident, "mode": mode, "target": f"{operator}@fixture", "revision": rev, "tree": tree,
                   "bundle_sha256": host.sha256(data), "ci_run": "1", "subject": marker}
        return request, staging

    def plan_for(*args, answer="y", **kwargs):
        request, staging = stage(*args, **kwargs)
        proposal = host.propose(fixture, request, staging)
        if request["mode"] == "check":
            return proposal["plan"], staging
        return host.approve(proposal, request, lambda _p: answer), staging

    def refused(attempt, message):
        try:
            attempt()
        except host.Refused:
            return
        require(False, message)

    def outcome(plan):
        wait_for(lambda: not fixture.unit_active(), "job completion")
        job = host.load_state(layout)["last_job"]
        require(job and job["id"] == plan["id"], "job left no result")
        return job

    source = (HERE / "platform_push_host.py").read_bytes()

    # Remote staging helpers.
    import platform_push as push
    home = root / "home"
    home.mkdir()
    os.chown(home, user.pw_uid, user.pw_gid)
    as_user = dict(user=user.pw_uid, group=user.pw_gid, env={"HOME": str(home), "PATH": host.SAFE_PATH})
    payload = push.pack({"orchestrator.py": b"import sys; sys.exit(3)\n"})
    ident = "f" * 16
    subprocess.run(["sh", "-c", push.remote_command(push.UPLOAD, ident, host.sha256(payload))], input=payload,
                   check=True, **as_user)
    staged = home / ".platform-deploy-staging" / ident
    require(staged.stat().st_mode & 0o777 == 0o700, "staging mode")
    require((staged / "orchestrator.py").stat().st_mode & 0o777 == 0o600, "staged file mode")
    digest = host.sha256(b"import sys; sys.exit(3)\n")
    code = subprocess.run(["sh", "-c", push.remote_command(push.SESSION, ident, digest, "e30=")], **as_user).returncode
    require(code == 3 and not staged.exists(), "session helper cleanup")

    def propose_remote(name, body):
        body = body.encode()
        data = push.pack({"orchestrator.py": body})
        return subprocess.run(["sh", "-c", push.remote_command(push.PROPOSE, name, host.sha256(data), host.sha256(body), "e30=")],
                              input=data, capture_output=True, **as_user)

    base = staged.parent
    require(propose_remote("1" * 16, "import sys; sys.exit(2)").returncode == 2 and not (base / ("1" * 16)).exists(),
            "refused proposal left staging")
    require(propose_remote("2" * 16, "print('PLATFORM-PROPOSAL unchanged')").returncode == 0
            and not (base / ("2" * 16)).exists(), "no-op left staging")
    for name in ("3" * 16, "4" * 16):
        require(propose_remote(name, "print('PLATFORM-PROPOSAL e30=')").returncode == 0 and (base / name).is_dir(),
                "proposal staging not kept")
    (base / ("4" * 16) / "unrelated").write_text("keep")
    for name in ("3" * 16, "4" * 16):
        os.utime(base / name, (1, 1))
    propose_remote("5" * 16, "print('PLATFORM-PROPOSAL unchanged')")
    require(not (base / ("3" * 16)).exists() and (base / ("4" * 16) / "unrelated").exists(), "abandoned staging handling")
    print("push_staging=passed")

    # Inputs another identity could change are refused.
    fixture.require_trusted_inputs(old)
    exposed = controller / "venvs" / old / "bin" / "ansible-playbook"
    exposed.chmod(0o757)
    refused(lambda: fixture.require_trusted_inputs(old), "world-writable input accepted")
    exposed.chmod(0o755)

    # Root loader rejects altered code and symlinks.
    good = source
    (root / "o.py").write_bytes(good)
    (root / "l.py").symlink_to(root / "o.py")

    def load(path, wanted):
        return subprocess.run(host.loader_command(path, wanted, "--help"),
                              capture_output=True, text=True)

    loaded = load(root / "o.py", host.sha256(good))
    require(loaded.returncode == 0, f"loader: {loaded.returncode} {loaded.stderr}")
    require(load(root / "o.py", "0" * 64).returncode == 2, "loader accepted altered code")
    require(load(root / "l.py", host.sha256(good)).returncode == 2, "loader followed a symlink")
    try:
        host.read_regular(root / "l.py")
        require(False, "symlink accepted")
    except host.Refused:
        pass

    # Nonmutating check.
    before = tree_state(controller)
    plan, staging = plan_for("new", new, new_tree, mode="check")
    require(host.start(fixture, plan, staging, source) == 0, "check failed")
    require(tree_state(controller) == before, "check changed the controller")
    require(not layout.state.exists() and not any(layout.scratch.iterdir()) and not any((root / "out").iterdir()),
            "check left changes")
    print("push_check_nonmutating=passed")

    # Survival after the launcher dies, duplicate refusal, root-controlled staging.
    (root / "out" / "hold").touch()
    plan, staging = plan_for("new", new, new_tree)
    (root / "plan").write_text(host.encode(plan))
    launcher = subprocess.Popen([sys.executable, "-I", "-B", __file__, "launch", str(root), operator, str(staging)],
                                start_new_session=True)
    wait_for(lambda: (root / "out" / "lock-new").exists() or launcher.poll() is not None, "apply phase")
    require(launcher.poll() is None, "launcher exited early")
    os.killpg(launcher.pid, signal.SIGKILL)
    launcher.wait()
    require(fixture.unit_active(), "job died with its launcher")
    owner = json.loads((root / "out" / "lock-new").read_text())
    main_pid = int(sh("systemctl", "show", "-p", "MainPID", "--value", layout.unit))
    require(owner["owner_pid"] == main_pid and owner["token"] == host.LOCK_TOKEN, "nested lock ownership")
    job_dir = layout.state / "jobs" / plan["id"]
    require(job_dir.stat().st_uid == 0 and job_dir.stat().st_mode & 0o777 == 0o700, "job staging")
    require((layout.state / "sources" / new / "marker").stat().st_uid == 0, "source ownership")
    for attempt in (lambda: host.start(fixture, plan, staging, source), lambda: fixture.start_unit(["/bin/true"])):
        refused(attempt, "duplicate job accepted")
    rival = subprocess.run([sys.executable, str(HERE / "platform_lock.py"), "acquire", "--token", "ordinary-deploy",
                            "--timeout", "1", "--lock-dir", str(root / "lock")], capture_output=True)
    require(rival.returncode == 1, "ordinary deployment took the held lock")
    for other in (user, pwd.getpwnam("platform-verify")):
        for flag, path in (("-w", layout.state / "state.json"), ("-w", layout.state / "sources" / new),
                           ("-r", job_dir / "plan.json")):
            probe = subprocess.run(["test", flag, str(path)], user=other.pw_uid, group=other.pw_gid, extra_groups=[])
            require(probe.returncode == 1, f"{other.pw_name} has {flag} access to {path}")
    (root / "out" / "hold").unlink()
    require(outcome(plan)["code"] == 0, f"deploy failed: {host.load_state(layout)['last_job']}")
    print("push_transient_job=passed")

    wrong = [str(p) for p in controller.rglob("*") if p.lstat().st_uid != user.pw_uid]
    require(not wrong, f"ownership changed: {wrong[:5]}")
    require((layout.state / "state.json").stat().st_uid == 0, "state ownership")
    require(not (root / "lock" / "mutation.lock").exists(), "lock leaked")
    print("push_ownership=passed")

    # Recovery to a revision without the new code.
    require(not (layout.state / "sources" / old / "ops" / "platform_push_host.py").exists(), "fixture")
    (root / "out" / "unhealthy-bad").touch()
    plan, staging = plan_for("bad", bad, bad_tree)
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == host.EXIT_RECOVERED, "recovery to new failed")
    request, staging = stage("new", new, new_tree)
    require(host.propose(fixture, request, staging) is None, "no-op not recognized")
    plan, staging = plan_for("new", new, new_tree, mode="rollback")
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == 0, "rollback failed")
    plan, staging = plan_for("bad", bad, bad_tree)
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == host.EXIT_RECOVERED, "recovery to old failed")
    require((root / "out" / "applied").read_text().strip() == "old", "old revision not restored")
    print("push_recovery=passed")

    # Runtime limit leaves a detectable interrupted transaction.
    (root / "out" / "hold").touch()
    limited = FixtureHost(root, operator, limit=25)
    plan, staging = plan_for("new", new, new_tree)
    host.start(limited, plan, staging, source)
    wait_for(lambda: not limited.unit_active(), "runtime limit", 90)
    require("Interrupted transaction" in "\n".join(host.describe(fixture)), "interruption not detected")
    print("push_runtime_limit=passed")

    # The same unit name is usable again and the dead owner's lock is reclaimed.
    (root / "out" / "hold").unlink()
    plan, staging = plan_for("new", new, new_tree, mode="rollback")
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == 0, f"restart after timeout failed: {host.load_state(layout)['last_job']}")
    print("push_restart_after_timeout=passed")

    # The job dies after replacing the selector and before apply.
    out = root / "out"
    (out / "applied").write_text("old\n")
    (out / "die-after-bootstrap").touch()
    plan, staging = plan_for("new", new, new_tree)
    host.start(fixture, plan, staging, source)
    wait_for(lambda: not fixture.unit_active(), "interrupted bootstrap")
    (out / "die-after-bootstrap").unlink()
    state = host.load_state(layout)
    require(state["transaction"]["phase"] == "prepare" and state["applied"]["revision"] == old, "interruption unrecorded")
    require(fixture.selected() == new and (out / "applied").read_text().strip() == "old", "wrong interruption point")
    status = "\n".join(host.describe(fixture))
    require("Interrupted transaction" in status and f"Controller selector: {new}" in status, status)
    refused(lambda: plan_for("new", new, new_tree, answer=""), "deployment proceeded over an interruption")
    plan, staging = plan_for("new", new, new_tree, mode="rollback")
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == 0 and fixture.selected() == old, "selector not restored")
    print("push_interrupted_bootstrap=passed")

    # Explicit rollback while the current inference service has failed.
    plan, staging = plan_for("new", new, new_tree)
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == 0, "redeploy failed")
    (out / "ollama-failed").touch()
    plan, staging = plan_for("bad", bad, bad_tree)
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == host.EXIT_REFUSED, "forward deployment ignored a failed unit")
    plan, staging = plan_for("new", new, new_tree, mode="rollback")
    host.start(fixture, plan, staging, source)
    require(outcome(plan)["code"] == 0 and fixture.selected() == old, "rollback from failed service failed")
    require((out / "applied").read_text().strip() == "old", "old revision not reapplied")
    print("push_unhealthy_rollback=passed")
    print("native_push_deploy_qualification=passed")


if __name__ == "__main__":
    os.umask(0o022)
    mode, base, who = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
    if mode == "job":
        sys.exit(host.run_job(FixtureHost(base, who), sys.argv[4]))
    if mode == "launch":
        host.start(FixtureHost(base, who), host.decode((base / "plan").read_text()), pathlib.Path(sys.argv[4]),
                   (HERE / "platform_push_host.py").read_bytes())
        time.sleep(600)
    main(base, who, sys.argv[4], pathlib.Path(sys.argv[5]))
