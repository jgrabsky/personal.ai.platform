#!/usr/bin/env python3
"""Offline tests for operator-initiated push deployment."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_authorization
import platform_candidate
import platform_provenance
import platform_push as push
import platform_push_host as host
import platform_release
from test_authorization import git, init_repo, synthetic_verified_provenance_for_tests, write_bootstrap_tree
from test_release import CLOCK, FakeReader, discovery_payloads

REPO = f"repos/{push.REPOSITORY}"
TARGET = "operator@platform.example"
A, B, C, X = ("a" * 40, "b" * 40, "c" * 40, "e" * 40)
HISTORY = {A: [], B: [A], C: [A, B], X: []}


def tree_of(rev: str) -> str:
    return hashlib.sha1(rev.encode()).hexdigest()


def snapshot(root: pathlib.Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() if p.is_file() else b"<dir>" for p in root.rglob("*")}


class FakeHost(host.Host):
    def __init__(self, layout: host.Layout) -> None:
        super().__init__(layout, "operator")
        self.calls: list[str] = []
        self.fail: set[str] = set()
        self.active = False
        self.locked = False
        self.defer = False
        self.pending: str | None = None
        self.crash: str | None = None

    def step(self, name: str) -> None:
        self.calls.append(name)
        if name == self.crash:
            raise KeyboardInterrupt
        if name in self.fail:
            raise host.StepFailed(f"{name} failed")

    def hostname(self) -> str:
        return "platform"

    def operator_scratch(self) -> pathlib.Path:
        return pathlib.Path(tempfile.mkdtemp(dir=self.layout.scratch))

    def checkout(self, origin, destination, revision, tree):
        if origin.read_text() != revision:
            raise host.Refused("commit missing")
        destination.mkdir()
        (destination / "rev").write_text(revision)
        return self.verify_source(destination, revision, tree)

    def verify_source(self, source, revision, tree):
        if not (source / "rev").exists() or (source / "rev").read_text() != revision or tree not in (None, tree_of(revision)):
            raise host.Refused("source mismatch")
        return tree_of(revision)

    def descends(self, source, ancestor, revision):
        return ancestor == revision or ancestor in HISTORY[revision]

    def export_retained(self, revision, destination):
        destination.write_text(revision)

    def unit_active(self):
        return self.active

    def start_unit(self, argv):
        self.calls.append("start")
        self.command = argv
        if self.defer:
            self.pending = argv[-2]
        else:
            host.run_job(self, argv[-2])

    def lock(self, source, action):
        if action == "acquire" and "lock" in self.fail:
            raise host.Refused("lock held")
        self.calls.append(action)
        self.locked = action == "acquire"

    def guarded(self, name, source):
        assert self.locked, name
        assert source.parent == self.layout.state / "sources"
        self.step(name)

    def prevalidate(self, source, revision, *, repairing):
        self.guarded("repair" if repairing else "prevalidate", source)

    def bootstrap(self, source, revision):
        self.guarded(f"bootstrap:{revision[0]}", source)

    def apply(self, source, revision):
        self.guarded(f"apply:{revision[0]}", source)

    def health(self, source, revision):
        self.guarded(f"health:{revision[0]}", source)

    def record(self, source, revision):
        self.guarded(f"record:{revision[0]}", source)
        (self.layout.controller / "managed" / "active-revision").write_text(revision + "\n")

    def dry_run(self, source, revision, scratch):
        self.step("dry-run")


class HostTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="push-test-"))
        self.addCleanup(host.remove_tree, self.root)
        controller = self.root / "controller"
        (controller / "managed").mkdir(parents=True)
        (controller / "managed" / "active-revision").write_text(A + "\n")
        (self.root / "scratch").mkdir()
        (self.root / "lib").mkdir()
        self.layout = host.Layout(controller=controller, state=self.root / "lib" / "deployment",
                                  scratch=self.root / "scratch", enforce=False)
        self.host = FakeHost(self.layout)
        self.count = 0
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def request(self, mode="deploy", rev=B):
        self.count += 1
        staging = self.root / f"stage{self.count}"
        staging.mkdir()
        request = {"id": f"{self.count:016x}", "mode": mode, "target": TARGET, "revision": None, "tree": None,
                   "bundle_sha256": None, "ci_run": None, "subject": "subject"}
        if mode in ("deploy", "check"):
            (staging / "candidate.bundle").write_bytes(rev.encode())
            request.update(revision=rev, tree=tree_of(rev), bundle_sha256=host.sha256(rev.encode()), ci_run="44")
        return request, staging

    def run_session(self, mode="deploy", rev=B, answers=("y",), before_start=None):
        request, staging = self.request(mode, rev)
        replies = iter(answers)

        def start(plan, stage, digest):
            if before_start:
                before_start(plan, stage)
            return host.start(self.host, plan, stage, b"# orchestrator")

        return host.session(self.host, request, staging, "0" * 64, ask=lambda _p: next(replies), start=start)

    def state(self):
        return host.load_state(self.layout)

    def interrupt(self):
        self.host.crash = "health:b"
        with self.assertRaises(KeyboardInterrupt):
            self.run_session()
        self.host.crash = None
        self.host.calls.clear()

    def test_deploy_adopts_baseline_and_records_after_health(self):
        self.assertEqual(self.run_session(), host.EXIT_OK)
        self.assertEqual(self.host.calls, ["start", "acquire", "prevalidate", "bootstrap:b", "apply:b",
                                           "health:b", "record:b", "release"])
        state = self.state()
        self.assertEqual(state["applied"], {"revision": B, "tree": tree_of(B), "ci_run": "44"})
        self.assertEqual(state["previous"][0]["revision"], A)
        tx = state["history"][-1]
        self.assertEqual((tx["action"], tx["outcome"], tx["target"]), ("deploy", "succeeded", TARGET))
        self.assertTrue(tx["started_at"] and tx["updated_at"])
        self.assertEqual(self.host.command[-1], host.LOCK_ANCHOR)
        self.assertIn("orchestrators", self.host.command[-4])
        self.assertEqual(list((self.layout.state / "jobs").iterdir()), [])
        for text in (TARGET, A, B, "subject", "44"):
            self.assertIn(text, self.output.getvalue())

    def test_declined_confirmation_changes_nothing(self):
        for answer in ("", "n", "maybe"):
            with self.assertRaises(host.Refused):
                self.run_session(answers=(answer,))
        self.assertEqual(self.host.calls, [])
        self.assertFalse(self.layout.state.exists())

    def test_noop_and_forward_only(self):
        self.assertEqual(self.run_session(rev=A, answers=()), 0)
        self.assertFalse(self.layout.state.exists())
        with self.assertRaisesRegex(host.Refused, "does not descend"):
            self.run_session(rev=X)
        self.run_session()
        self.host.calls.clear()
        self.assertEqual(self.run_session(answers=()), 0)
        with self.assertRaisesRegex(host.Refused, "does not descend"):
            self.run_session(rev=A)
        self.assertEqual(self.host.calls, [])

    def test_tampering_and_stale_confirmation(self):
        request, staging = self.request()
        (staging / "candidate.bundle").write_bytes(b"other")
        with self.assertRaisesRegex(host.Refused, "SHA-256"):
            host.plan_session(self.host, request, staging, lambda _p: "y")
        with self.assertRaisesRegex(host.Refused, "SHA-256"):
            self.run_session(before_start=lambda _p, s: (s / "candidate.bundle").write_bytes(b"other"))
        with self.assertRaisesRegex(host.Refused, "changed after confirmation"):
            self.run_session(before_start=lambda p, _s: p.update(observed=C))
        with self.assertRaisesRegex(host.Refused, "different host"):
            self.run_session(before_start=lambda p, _s: p.update(host="elsewhere"))
        with self.assertRaises(host.Refused):
            self.run_session(before_start=lambda p, _s: p.update(operator="root"))
        request, staging = self.request()
        request["tree"] = "f" * 40
        with self.assertRaises(host.Refused):
            host.plan_session(self.host, request, staging, lambda _p: "y")
        self.assertNotIn("start", self.host.calls)

    def test_concurrent_job_is_reported(self):
        self.host.active = True
        with self.assertRaisesRegex(host.Refused, "already running"):
            self.run_session()
        self.host.active = False
        with self.assertRaisesRegex(host.Refused, "already running"):
            self.run_session(before_start=lambda *_: setattr(self.host, "active", True))
        self.assertEqual(self.host.calls, [])

    def test_refusals_before_mutation_do_not_recover(self):
        for failure in ("lock", "prevalidate", "bootstrap:b"):
            self.host.fail = {failure}
            self.host.calls.clear()
            self.assertEqual(self.run_session(), host.EXIT_REFUSED)
            self.assertFalse(any(c.startswith(("apply", "repair")) for c in self.host.calls))
            self.assertFalse(self.host.locked)
            self.assertIsNone(self.state()["transaction"])

    def test_failure_recovers_once(self):
        for failure in ("apply:b", "health:b"):
            self.host.fail = {failure}
            self.host.calls.clear()
            self.assertEqual(self.run_session(), host.EXIT_RECOVERED)
            self.assertEqual(self.host.calls.count("apply:a"), 1)
            self.assertEqual(self.state()["applied"]["revision"], A)
            self.assertEqual(self.state()["history"][-1]["outcome"], "recovered")
            self.assertFalse(self.host.locked)

    def test_failed_recovery_requires_operator(self):
        self.host.fail = {"apply:b", "apply:a"}
        self.assertEqual(self.run_session(), host.EXIT_ACTION)
        self.assertEqual(self.host.calls.count("apply:a"), 1)
        self.assertEqual(self.state()["transaction"]["outcome"], "failed")
        self.host.fail = set()
        self.assertEqual(self.run_session(answers=("resume", "y")), 0)
        self.assertEqual(self.state()["previous"][0]["revision"], A)

    def test_exhausted_budget_stops(self):
        self.host.fail = {"apply:b"}
        original = self.host.prevalidate

        def prevalidate(source, revision, *, repairing):
            if repairing:
                raise host.OutOfTime("Time budget exhausted")
            original(source, revision, repairing=repairing)

        self.host.prevalidate = prevalidate
        self.assertEqual(self.run_session(), host.EXIT_ACTION)

    def test_interruption_requires_choice(self):
        self.interrupt()
        self.assertIn("Interrupted transaction", "\n".join(host.describe(self.host)))
        with self.assertRaises(host.Refused):
            self.run_session(answers=("",))
        with self.assertRaises(host.Refused):
            self.run_session(answers=("rollback", ""))
        with self.assertRaises(host.Refused):
            self.run_session("check")
        self.assertEqual(self.host.calls, [])
        self.assertEqual(self.run_session(answers=("rollback", "y")), 0)
        self.assertIn("apply:a", self.host.calls)
        self.assertIsNone(self.state()["transaction"])

    def test_job_without_result_needs_attention(self):
        self.host.defer = True
        self.assertEqual(self.run_session(), host.EXIT_ACTION)

    def test_rollback(self):
        with self.assertRaisesRegex(host.Refused, "No previous"):
            self.run_session("rollback")
        self.run_session(rev=B)
        self.run_session(rev=C)
        with self.assertRaises(host.Refused):
            self.run_session("rollback", answers=("",))
        with self.assertRaises(host.Refused):
            self.run_session("rollback", before_start=lambda p, _s: p.update(revision=A, tree=tree_of(A)))
        self.assertEqual(self.run_session("rollback"), 0)
        self.assertEqual(self.state()["applied"]["revision"], B)
        self.assertEqual(host.rollback_target(self.state())["revision"], A)

    def test_check_and_status_do_not_mutate(self):
        before = snapshot(self.layout.controller)
        self.assertEqual(self.run_session("status"), 0)
        self.assertEqual(self.run_session("check", answers=()), 0)
        self.assertEqual(self.host.calls, ["dry-run"])
        self.assertEqual(snapshot(self.layout.controller), before)
        self.assertFalse(self.layout.state.exists())
        self.assertEqual(list(self.layout.scratch.iterdir()), [])
        self.host.fail = {"dry-run"}
        with self.assertRaisesRegex(host.Refused, "Check failed"):
            self.run_session("check")
        self.assertEqual(list(self.layout.scratch.iterdir()), [])

    def test_corrupt_or_inconsistent_state_fails_closed(self):
        self.run_session()
        path = self.layout.state / "state.json"
        good = path.read_bytes()
        for bad in (b"{", b"[]", good.replace(b'"version": 1', b'"version": 9')):
            path.write_bytes(bad)
            with self.assertRaises(host.Refused):
                self.run_session("status")
        path.write_bytes(good)
        (self.layout.controller / "managed" / "active-revision").write_text(C)
        with self.assertRaisesRegex(host.Refused, "disagrees"):
            self.run_session(rev=C)

    def test_history_is_bounded(self):
        self.run_session()
        state = self.state()
        state["history"] *= host.HISTORY_LIMIT + 5
        host.save_state(self.layout, state)
        self.assertEqual(len(self.state()["history"]), host.HISTORY_LIMIT)


class HostCommandTest(unittest.TestCase):
    def test_loader_executes_only_verified_orchestrator(self):
        path = ROOT / push.ORCHESTRATOR
        digest = host.sha256(path.read_bytes())
        command = [sys.executable, *host.loader_command(path, digest)[1:-1]]
        good = subprocess.run([*command, digest, "--help"], capture_output=True, text=True, timeout=60)
        self.assertEqual(good.returncode, 0, good.stderr)
        bad = subprocess.run([*command, "0" * 64, "--help"], capture_output=True, text=True, timeout=60)
        self.assertEqual(bad.returncode, 2)
    def test_commands(self):
        real = host.Host(host.Layout(), "operator")
        with mock.patch.object(host.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
            real.start_unit(["x"])
            unit = run.call_args.args[0]
            real.lock(pathlib.Path("/src"), "acquire")
            lock = run.call_args.args[0]
            with contextlib.redirect_stdout(io.StringIO()):
                host.elevate({}, pathlib.Path("/s"), "0" * 64)
            sudo = run.call_args.args[0]
        self.assertIn("--unit=platform-deploy", unit)
        self.assertIn(f"--property=RuntimeMaxSec={host.RUNTIME_LIMIT_S}", unit)
        self.assertIn("--collect", unit)
        self.assertEqual(lock[lock.index("--owner-pid") + 1], str(os.getpid()))
        self.assertEqual(sudo[:2], ["sudo", "-k"])

    def test_dry_run_is_confined_to_scratch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "c" / "private").mkdir(parents=True)
            for name in ("expected.yml", "inventory.yml"):
                (root / "c" / "private" / name).write_text("x")
            (root / "s").mkdir()
            real = host.Host(host.Layout(controller=root / "c"), "operator")
            with mock.patch.object(real, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                real.dry_run(root / "src", B, root / "s")
            last = run.call_args
            self.assertIn("--check", last.args[0])
            self.assertTrue(last.kwargs["env"]["ANSIBLE_LOCAL_TEMP"].startswith(str(root / "s")))
            self.assertTrue(last.kwargs["env"]["PLATFORM_PRIVATE_DIR"].startswith(str(root / "s")))
            self.assertIn("validate-switch", run.call_args_list[1].args[0])

    def test_budget(self):
        real = host.Host(host.Layout())
        real.budget(-1)
        with self.assertRaises(host.OutOfTime):
            real.run(["unused"])

    def test_real_git_identity_and_ancestry(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="push-git-"))
        self.addCleanup(host.remove_tree, root)
        repo = root / "repo"
        repo.mkdir()
        init_repo(repo)
        for name in host.REQUIRED_FILES:
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text("x\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "one")
        first = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "commit", "-q", "--allow-empty", "-m", "two")
        second, tree = git(repo, "rev-parse", "HEAD", "HEAD^{tree}").stdout.split()
        git(repo, "bundle", "create", "-q", str(root / "b"), "refs/heads/main")
        real = host.Host(host.Layout(controller=root / "c"), "operator")
        self.assertEqual(real.checkout(root / "b", root / "src", second, tree), tree)
        self.assertTrue(real.descends(root / "src", first, second))
        self.assertFalse(real.descends(root / "src", second, first))
        with self.assertRaises(host.Refused):
            real.verify_source(root / "src", second, "f" * 40)
        (root / "src" / "extra").write_text("x")
        with self.assertRaisesRegex(host.Refused, "modifications"):
            real.verify_source(root / "src", second, tree)
        (root / "c" / "revisions").mkdir(parents=True)
        shutil.move(str(repo), root / "c" / "revisions" / second)
        run = real.run
        real.run = lambda argv, as_operator=False, **kwargs: run(argv, **kwargs)
        real.export_retained(second, root / "export.bundle")
        self.assertEqual(real.checkout(root / "export.bundle", root / "again", second, None), tree)


class FakeTransport:
    def __init__(self, code=0, upload_code=0):
        self.code, self.upload_code, self.calls = code, upload_code, []

    def upload(self, target, command, payload):
        self.calls.append(("upload", target, command))
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            self.members = {m.name: archive.extractfile(m).read() for m in archive}
        return self.upload_code

    def session(self, target, command, interactive):
        self.calls.append(("session", target, command))
        self.request = host.decode(command.split()[-1])
        return self.code


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = pathlib.Path(tempfile.mkdtemp(prefix="push-client-"))
        cls.repo = cls.root / "repo"
        cls.repo.mkdir()
        init_repo(cls.repo)
        (cls.repo / "ops").mkdir()
        (cls.repo / push.ORCHESTRATOR).write_text("# orchestrator\n", newline="\n")
        git(cls.repo, "add", ".")
        write_bootstrap_tree(cls.repo)
        git(cls.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        cls.commit, cls.tree = git(cls.repo, "rev-parse", "HEAD", "HEAD^{tree}").stdout.split()
        out = cls.root / "out"
        made = platform_candidate.generate_candidate(
            cls.repo, out, commit=cls.commit, repository=platform_candidate.EXPECTED_REPOSITORY,
            source_ref="refs/heads/main", workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
            event_name="push", workflow_run_id="12", workflow_run_attempt="1")
        cls.bundle, cls.manifest = pathlib.Path(made["bundle"]), pathlib.Path(made["manifest"])
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.write(cls.bundle, cls.bundle.name)
            archive.write(cls.manifest, cls.manifest.name)
            archive.writestr("attestation.sigstore.json", b"{}\n")
        cls.archive = buffer.getvalue()

    @classmethod
    def tearDownClass(cls):
        host.remove_tree(cls.root)

    def setUp(self):
        self.payloads = discovery_payloads(self.commit, run_id=12)
        del self.payloads[f"{REPO}/immutable-releases"]
        self.main = {"sha": self.commit, "commit": {"tree": {"sha": self.tree}, "message": "fixture\nbody"}}
        self.payloads[f"{REPO}/commits/main"] = self.main
        self.payloads[f"{REPO}/commits/{self.commit}"] = self.main
        self.jobs = [{"name": n, "conclusion": "success"} for n in push.DEPLOY_JOBS]
        self.payloads[f"{REPO}/actions/runs/12/attempts/1/jobs"] = {"jobs": self.jobs}
        self.artifact = {"id": 55, "name": platform_candidate.artifact_name(self.commit), "expired": False,
                         "expires_at": "2027-03-26T22:05:57Z", "size_in_bytes": len(self.archive),
                         "digest": "sha256:" + host.sha256(self.archive)}
        self.artifacts = [self.artifact]
        self.payloads[f"{REPO}/actions/runs/12/artifacts?per_page=100"] = {"artifacts": self.artifacts}
        self.reader = FakeReader(self.payloads, {f"{REPO}/actions/artifacts/55/zip": self.archive})
        self.transport = FakeTransport()

    def provenance(self, *_args, **overrides):
        auth = platform_authorization
        claims = dict(repository=auth.EXPECTED_REPOSITORY, repository_id=auth.EXPECTED_REPOSITORY_ID,
                      workflow_path=auth.EXPECTED_WORKFLOW_REF, signer_workflow=auth.EXPECTED_SIGNER_WORKFLOW,
                      source_commit=self.commit, source_tree=self.tree, source_ref="refs/heads/main",
                      event_name="push", workflow_run_id="12", workflow_run_attempt="1",
                      runner_environment="github-hosted", bundle_sha256=auth.sha256_file(self.bundle),
                      manifest_sha256=auth.sha256_file(self.manifest), subjects=("bundle", "manifest"))
        claims.update(overrides)
        return synthetic_verified_provenance_for_tests(**claims)

    def execute(self, mode="deploy", revision=None, verifier=None):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return push.execute(mode, revision=revision, target=TARGET, repo=self.repo, transport=self.transport,
                                reader=self.reader, clock=CLOCK, verifier=verifier or self.provenance)

    def test_deploy_sends_verified_candidate(self):
        self.assertEqual(self.execute(revision=self.commit), 0)
        self.assertEqual(self.transport.members["candidate.bundle"], self.bundle.read_bytes())
        self.assertEqual(self.transport.members["orchestrator.py"], b"# orchestrator\n")
        self.assertEqual(self.transport.request["tree"], self.tree)
        self.assertEqual(self.transport.request["subject"], "fixture")
        self.assertEqual(len(self.transport.calls), 2)

    def test_ineligible_candidates_never_reach_the_host(self):
        with self.assertRaisesRegex(host.Refused, "not current main"):
            self.execute(revision=A)
        self.jobs[1]["conclusion"] = "failure"
        with self.assertRaisesRegex(host.Refused, "linux-infra"):
            self.execute()
        self.jobs[1]["conclusion"] = "success"
        self.artifact["expired"] = True
        with self.assertRaisesRegex(host.Refused, "expired.*fresh candidate"):
            self.execute()
        self.artifact["expired"] = False
        self.artifacts.append(dict(self.artifact, id=56))
        with self.assertRaisesRegex(host.Refused, "ambiguous"):
            self.execute()
        self.artifacts.clear()
        with self.assertRaisesRegex(host.Refused, "missing"):
            self.execute()
        self.assertEqual(self.transport.calls, [])

    def test_provenance_is_mandatory(self):
        def broken(*_args):
            raise platform_provenance.ProvenanceError("bad attestation")

        with self.assertRaises(platform_authorization.AuthorizationError):
            self.execute(verifier=broken)
        with self.assertRaises(platform_authorization.AuthorizationError):
            self.execute(verifier=lambda *_a: True)
        with self.assertRaisesRegex(host.Refused, "does not match"):
            self.execute(verifier=lambda *_a: self.provenance(bundle_sha256="0" * 64))
        self.assertEqual(self.transport.calls, [])

    def test_main_drift_aborts(self):
        def drift(*_args):
            self.payloads[f"{REPO}/commits/main"] = {"sha": A}
            return self.provenance()

        with self.assertRaisesRegex(host.Refused, "main moved"):
            self.execute(verifier=drift)
        self.assertEqual(self.transport.calls, [])

    def test_outage_blocks_only_new_deployment(self):
        self.reader.payloads = {}
        with self.assertRaisesRegex(host.Refused, "unavailable"):
            self.execute()
        self.assertEqual(self.execute("status"), 0)
        self.assertEqual(self.execute("rollback"), 0)
        self.assertEqual(set(self.transport.members), {"orchestrator.py"})

    def test_transport_outcomes(self):
        self.transport.code = 3
        self.assertEqual(self.execute("rollback"), 3)
        self.transport.code = 255
        self.assertEqual(self.execute("rollback"), host.EXIT_ACTION)
        self.transport.upload_code = 255
        with self.assertRaises(host.Refused):
            self.execute("status")

    def test_dirty_or_unaccepted_launcher_is_refused(self):
        stray = self.repo / "stray.txt"
        stray.write_text("x")
        try:
            with self.assertRaisesRegex(host.Refused, "modifications"):
                self.execute()
        finally:
            stray.unlink()
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        try:
            with self.assertRaisesRegex(host.Refused, "accepted main"):
                self.execute("status")
        finally:
            git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    def test_inputs_and_configuration(self):
        for bad in ("host", "-oProxyCommand=x@h", "u@h;id", "u@h x"):
            with self.assertRaises(host.Refused):
                push.resolve_target(bad, self.repo)
        with self.assertRaises(host.Refused):
            push.remote_command("pass", "a;b")
        with self.assertRaises(host.Refused):
            self.execute("status", revision=A)
        config = self.root / "deploy.json"
        config.write_text(json.dumps({"target": TARGET}))
        with mock.patch.dict(os.environ, {"PLATFORM_DEPLOY_CONFIG": str(config)}):
            self.assertEqual(push.resolve_target(None, self.repo), TARGET)
        with mock.patch.dict(os.environ, {"PLATFORM_DEPLOY_CONFIG": str(self.repo / "c.json")}):
            with self.assertRaisesRegex(host.Refused, "outside"):
                push.resolve_target(None, self.repo)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            push.main(["--check", "--status"])

    def test_ssh_options(self):
        with mock.patch.object(push.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run, \
                mock.patch.dict(os.environ, {"SSH_ASKPASS": "helper"}):
            push.SshTransport().upload(TARGET, "true", b"")
            push.SshTransport().session(TARGET, "true", True)
        for call in run.call_args_list:
            self.assertIn("StrictHostKeyChecking=yes", call.args[0])
            self.assertNotIn("SSH_ASKPASS", call.kwargs["env"])
        self.assertEqual(run.call_args.args[0][1], "-t")


class LauncherTest(unittest.TestCase):
    def test_source_guarantees(self):
        source = "".join((ROOT / "ops" / n).read_text(encoding="utf-8")
                         for n in ("platform_push.py", "platform_push_host.py", "Invoke-PlatformDeploy.ps1"))
        for banned in ("rollback-ollama.yml", "sudo -v", "NOPASSWD", "create_bundle", "/tmp/platform",
                       "/etc/personal-ai-platform/verifier", "--yes", "immutable"):
            self.assertNotIn(banned, source)
        self.assertEqual(len({host.EXIT_OK, host.EXIT_REFUSED, host.EXIT_RECOVERED, host.EXIT_ACTION}), 4)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is unavailable")
    def test_launcher_rejects_conflicts(self):
        result = subprocess.run(["pwsh", "-NoProfile", "-File", str(ROOT / "ops" / "Invoke-PlatformDeploy.ps1"),
                                 "-Check", "-Rollback"], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("only one", result.stderr)


if __name__ == "__main__":
    unittest.main()
