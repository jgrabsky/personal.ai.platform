#!/usr/bin/env python3
"""Offline tests for release-candidate packaging, integrity and eligibility."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "tests"))

import platform_candidate


BOOTSTRAP_FILES = (
    "ops/bootstrap-controller.sh",
    "ops/platform_deploy.py",
    "ops/platform_venv.py",
    "ops/check-host.sh",
)


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def init_repo(directory: pathlib.Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=directory, check=True, capture_output=True, timeout=30)
    git(directory, "config", "user.email", "test@example.invalid")
    git(directory, "config", "user.name", "Test")
    git(directory, "config", "core.autocrlf", "false")
    git(directory, "config", "commit.gpgsign", "false")


def write_bootstrap_tree(repo: pathlib.Path) -> None:
    for relative in BOOTSTRAP_FILES:
        source = ROOT / relative
        destination = repo / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    (repo / "README.md").write_text("candidate fixture\n", encoding="utf-8", newline="\n")
    git(repo, "add", "--", "README.md", *BOOTSTRAP_FILES)
    git(repo, "update-index", "--chmod=+x", "ops/check-host.sh")
    git(repo, "commit", "-m", "fixture")


def eligible_context(**overrides: object) -> dict[str, object]:
    sha = "a" * 40
    context: dict[str, object] = {
        "repository": platform_candidate.EXPECTED_REPOSITORY,
        "event_name": "push",
        "ref": "refs/heads/main",
        "source_sha": sha,
        "checkout_sha": sha,
        "live_main_sha": sha,
        "cancelled": False,
        "mode": "local",
        "workflow_path": platform_candidate.EXPECTED_WORKFLOW_PATH,
        "prerequisites": {
            "windows-offline": "success",
            "linux-offline": "success",
            "dependency-integration": "success",
        },
    }
    context.update(overrides)
    return context


class CandidatePackagingTest(unittest.TestCase):
    def test_valid_self_contained_bundle_preserves_commit_and_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
            output = pathlib.Path(temp) / "out"
            generated = platform_candidate.generate_candidate(
                repo,
                output,
                commit=commit,
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
                event_name="local",
                workflow_run_id="local",
                workflow_run_attempt="1",
            )
            validated = platform_candidate.validate_bundle(
                generated["bundle"],
                expected_commit=commit,
                expected_tree=tree,
            )
            self.assertEqual(validated["commit"], commit)
            self.assertEqual(validated["tree"], tree)
            heads = platform_candidate.list_bundle_heads(generated["bundle"])
            self.assertEqual(len(heads), 1)
            self.assertTrue(heads[0][1].endswith("main"))

    def test_detached_head_is_supported(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            git(repo, "checkout", "--detach", commit)
            bundle = pathlib.Path(temp) / platform_candidate.bundle_filename(commit)
            platform_candidate.create_bundle(repo, commit, bundle)
            platform_candidate.validate_bundle(bundle, expected_commit=commit)

    def test_shallow_repository_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            (repo / "README.md").write_text("second\n", encoding="utf-8", newline="\n")
            git(repo, "add", "README.md")
            git(repo, "commit", "-m", "second")
            shallow = pathlib.Path(temp) / "shallow"
            cloned = subprocess.run(
                ["git", "clone", "--depth", "1", repo.as_uri(), str(shallow)],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cloned.returncode, 0, cloned.stderr)
            commit = git(shallow, "rev-parse", "HEAD").stdout.strip()
            bundle = pathlib.Path(temp) / platform_candidate.bundle_filename(commit)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.create_bundle(shallow, commit, bundle)

    def test_untracked_working_tree_files_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            (repo / "untracked-secret.txt").write_text("do-not-pack\n", encoding="utf-8")
            (repo / ".gitignore").write_text("ignored-cache/\n", encoding="utf-8", newline="\n")
            ignored = repo / "ignored-cache"
            ignored.mkdir()
            (ignored / "cache.bin").write_bytes(b"cache")
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            bundle = pathlib.Path(temp) / platform_candidate.bundle_filename(commit)
            platform_candidate.create_bundle(repo, commit, bundle)
            clone = pathlib.Path(temp) / "clone"
            platform_candidate.clone_bundle(bundle, clone, commit)
            self.assertFalse((clone / "untracked-secret.txt").exists())
            self.assertFalse((clone / "ignored-cache" / "cache.bin").exists())

    def test_missing_required_reference_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            git(repo, "branch", "other")
            bundle = pathlib.Path(temp) / "missing-main.bundle"
            created = subprocess.run(
                ["git", "-C", str(repo), "bundle", "create", str(bundle), "other"],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.verify_bundle_format(bundle)

    def test_unexpected_advertised_reference_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            git(repo, "branch", "other")
            bundle = pathlib.Path(temp) / "extra.bundle"
            created = subprocess.run(
                ["git", "-C", str(repo), "bundle", "create", str(bundle), "main", "other"],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.verify_bundle_format(bundle)

    def test_prerequisite_dependent_bundle_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            first = git(repo, "rev-parse", "HEAD").stdout.strip()
            (repo / "README.md").write_text("second\n", encoding="utf-8", newline="\n")
            git(repo, "add", "README.md")
            git(repo, "commit", "-m", "second")
            bundle = pathlib.Path(temp) / "range.bundle"
            created = subprocess.run(
                ["git", "-C", str(repo), "bundle", "create", str(bundle), f"{first}..main"],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.verify_bundle_format(bundle)


class CandidateIntegrityTest(unittest.TestCase):
    def _generated(self, temp: str) -> tuple[pathlib.Path, pathlib.Path, str, str]:
        repo = pathlib.Path(temp) / "repo"
        repo.mkdir()
        init_repo(repo)
        write_bootstrap_tree(repo)
        commit = git(repo, "rev-parse", "HEAD").stdout.strip()
        tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
        generated = platform_candidate.generate_candidate(
            repo,
            pathlib.Path(temp) / "out",
            commit=commit,
            repository=platform_candidate.EXPECTED_REPOSITORY,
            source_ref="refs/heads/main",
            workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
            event_name="local",
            workflow_run_id="local",
            workflow_run_attempt="1",
        )
        return generated["bundle"], generated["manifest"], commit, tree

    def test_valid_manifest_matches_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, tree = self._generated(temp)
            loaded = platform_candidate.validate_manifest(
                manifest,
                bundle,
                expected_commit=commit,
                expected_tree=tree,
                context="local",
            )
            self.assertEqual(loaded["bundle_sha256"], platform_candidate.sha256_file(bundle))
            self.assertEqual(loaded["bundle_byte_size"], bundle.stat().st_size)

    def test_invalid_manifest_structure_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, _tree = self._generated(temp)
            manifest.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(manifest, bundle, expected_commit=commit, context="local")

    def test_incorrect_filename_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, _tree = self._generated(temp)
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["bundle_filename"] = "wrong.bundle"
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(manifest, bundle, expected_commit=commit, context="local")

    def test_incorrect_byte_size_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, _tree = self._generated(temp)
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["bundle_byte_size"] = payload["bundle_byte_size"] + 1
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(manifest, bundle, expected_commit=commit, context="local")

    def test_incorrect_sha256_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, _tree = self._generated(temp)
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["bundle_sha256"] = "0" * 64
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(manifest, bundle, expected_commit=commit, context="local")

    def test_truncated_bundle_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, _manifest, commit, _tree = self._generated(temp)
            data = bundle.read_bytes()
            bundle.write_bytes(data[: max(16, len(data) // 4)])
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_bundle(bundle, expected_commit=commit)

    def test_wrong_expected_revision_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, _manifest, _commit, _tree = self._generated(temp)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_bundle(bundle, expected_commit="b" * 40)

    def test_wrong_expected_tree_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, _manifest, commit, _tree = self._generated(temp)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_bundle(bundle, expected_commit=commit, expected_tree="c" * 40)

    def test_altered_manifest_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, tree = self._generated(temp)
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["source_tree"] = "d" * 40
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(
                    manifest,
                    bundle,
                    expected_commit=commit,
                    expected_tree=tree,
                    context="local",
                )


class CandidateEligibilityTest(unittest.TestCase):
    def test_successful_trusted_main_push_is_eligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context())
        self.assertTrue(decision["eligible"], decision["reasons"])

    def test_pull_request_event_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context(event_name="pull_request"))
        self.assertFalse(decision["eligible"])

    def test_unexpected_repository_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context(repository="example/fork"))
        self.assertFalse(decision["eligible"])

    def test_feature_branch_push_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(
            eligible_context(ref="refs/heads/feature/03c-05c4-release-candidate-generation")
        )
        self.assertFalse(decision["eligible"])

    def test_tag_push_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context(ref="refs/tags/v0"))
        self.assertFalse(decision["eligible"])

    def test_failed_prerequisite_is_ineligible(self) -> None:
        context = eligible_context()
        prerequisites = dict(context["prerequisites"])  # type: ignore[arg-type]
        prerequisites["linux-offline"] = "failure"
        decision = platform_candidate.evaluate_eligibility(eligible_context(prerequisites=prerequisites))
        self.assertFalse(decision["eligible"])

    def test_cancelled_prerequisite_is_ineligible(self) -> None:
        context = eligible_context()
        prerequisites = dict(context["prerequisites"])  # type: ignore[arg-type]
        prerequisites["windows-offline"] = "cancelled"
        decision = platform_candidate.evaluate_eligibility(eligible_context(prerequisites=prerequisites))
        self.assertFalse(decision["eligible"])

    def test_skipped_prerequisite_is_ineligible(self) -> None:
        context = eligible_context()
        prerequisites = dict(context["prerequisites"])  # type: ignore[arg-type]
        prerequisites["dependency-integration"] = "skipped"
        decision = platform_candidate.evaluate_eligibility(eligible_context(prerequisites=prerequisites))
        self.assertFalse(decision["eligible"])

    def test_superseded_revision_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context(live_main_sha="e" * 40))
        self.assertFalse(decision["eligible"])

    def test_cancelled_workflow_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context(cancelled=True))
        self.assertFalse(decision["eligible"])

    def test_checkout_mismatch_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(eligible_context(checkout_sha="f" * 40))
        self.assertFalse(decision["eligible"])


class CandidateHygieneTest(unittest.TestCase):
    def test_reviewed_historical_host_blob_is_accepted_in_repository_history(self) -> None:
        commit = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as temp:
            output = pathlib.Path(temp) / "out"
            generated = platform_candidate.generate_candidate(
                ROOT,
                output,
                commit=commit,
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
                event_name="local",
                workflow_run_id="local",
                workflow_run_attempt="1",
            )
            platform_candidate.validate_bundle(generated["bundle"], expected_commit=commit)

    def test_new_prohibited_runtime_material_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            host = repo / "config" / "host.json"
            host.parent.mkdir(parents=True, exist_ok=True)
            host.write_text('{"note":"runtime"}\n', encoding="utf-8", newline="\n")
            git(repo, "add", "config/host.json")
            git(repo, "commit", "-m", "runtime host")
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            bundle = pathlib.Path(temp) / platform_candidate.bundle_filename(commit)
            platform_candidate.create_bundle(repo, commit, bundle)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_bundle(bundle, expected_commit=commit)

    def test_generated_cache_files_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            cache = repo / "__pycache__"
            cache.mkdir()
            (cache / "module.pyc").write_bytes(b"cache")
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            bundle = pathlib.Path(temp) / platform_candidate.bundle_filename(commit)
            platform_candidate.create_bundle(repo, commit, bundle)
            clone = pathlib.Path(temp) / "clone"
            platform_candidate.clone_bundle(bundle, clone, commit)
            self.assertFalse((clone / "__pycache__").exists())

    def test_deleted_historical_prohibited_content_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            leaked = repo / "notes.txt"
            marker = "-".join(("123e4567", "e89b", "12d3", "a456", "426614174000"))
            leaked.write_text(f"marker {marker}\n", encoding="utf-8", newline="\n")
            git(repo, "add", "notes.txt")
            git(repo, "commit", "-m", "historical marker")
            leaked.unlink()
            git(repo, "add", "notes.txt")
            git(repo, "commit", "-m", "remove marker")
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            self.assertFalse((repo / "notes.txt").exists())
            bundle = pathlib.Path(temp) / platform_candidate.bundle_filename(commit)
            platform_candidate.create_bundle(repo, commit, bundle)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_bundle(bundle, expected_commit=commit)


class CandidateIndependentValidationTest(unittest.TestCase):
    def _packaged(self, temp: str, marker: pathlib.Path | None = None) -> tuple[pathlib.Path, pathlib.Path, str, str]:
        repo = pathlib.Path(temp) / "repo"
        repo.mkdir()
        init_repo(repo)
        write_bootstrap_tree(repo)
        if marker is not None:
            deploy = repo / "ops" / "platform_deploy.py"
            deploy.write_text(
                "from pathlib import Path\n"
                f"Path(r'{marker}').write_text('executed\\n', encoding='utf-8')\n",
                encoding="utf-8",
                newline="\n",
            )
            hook_dir = repo / ".git" / "hooks"
            hook_dir.mkdir(parents=True, exist_ok=True)
            hook = hook_dir / "post-checkout"
            hook.write_text(
                "#!/bin/sh\n"
                f"echo executed > '{marker.as_posix()}-hook'\n",
                encoding="utf-8",
                newline="\n",
            )
            git(repo, "add", "ops/platform_deploy.py")
            git(repo, "commit", "-m", "marker deploy")
        commit = git(repo, "rev-parse", "HEAD").stdout.strip()
        tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
        output = pathlib.Path(temp) / "out"
        bundle = output / platform_candidate.bundle_filename(commit)
        output.mkdir()
        platform_candidate.create_bundle(repo, commit, bundle)
        manifest = output / platform_candidate.manifest_filename(commit)
        payload = platform_candidate.build_manifest(
            repository=platform_candidate.EXPECTED_REPOSITORY,
            source_commit=commit,
            source_tree=tree,
            source_ref="refs/heads/main",
            workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
            event_name="local",
            workflow_run_id="local",
            workflow_run_attempt="1",
            bundle_path=bundle,
        )
        platform_candidate.write_manifest(manifest, payload)
        return bundle, manifest, commit, tree

    def test_malformed_manifest_is_rejected_before_candidate_code_runs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            marker = pathlib.Path(temp) / "executed.marker"
            bundle, manifest, commit, _tree = self._packaged(temp, marker)
            manifest.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_independent_artifact(
                    bundle,
                    manifest,
                    expected_commit=commit,
                    context="local",
                )
            self.assertFalse(marker.exists())
            self.assertFalse(pathlib.Path(str(marker) + "-hook").exists())

    def test_standalone_validation_does_not_execute_candidate_code(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            marker = pathlib.Path(temp) / "executed.marker"
            bundle, manifest, commit, tree = self._packaged(temp, marker)
            validated = platform_candidate.validate_independent_artifact(
                bundle,
                manifest,
                expected_commit=commit,
                expected_tree=tree,
                context="local",
            )
            self.assertEqual(validated["commit"], commit)
            self.assertFalse(marker.exists())
            self.assertFalse(pathlib.Path(str(marker) + "-hook").exists())

    def test_corrupted_bundle_is_rejected_by_independent_validation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, _tree = self._packaged(temp)
            bundle.write_bytes(bundle.read_bytes()[:32])
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_independent_artifact(
                    bundle,
                    manifest,
                    expected_commit=commit,
                    context="local",
                )

    def test_incorrect_digest_is_rejected_before_clone(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            marker = pathlib.Path(temp) / "executed.marker"
            bundle, manifest, commit, _tree = self._packaged(temp, marker)
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["bundle_sha256"] = "0" * 64
            manifest.write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_independent_artifact(
                    bundle,
                    manifest,
                    expected_commit=commit,
                    context="local",
                )
            self.assertFalse(marker.exists())

    def test_unexpected_source_identity_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, _commit, _tree = self._packaged(temp)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_independent_artifact(
                    bundle,
                    manifest,
                    expected_commit="b" * 40,
                    context="local",
                )

    def test_valid_candidate_retains_independent_validation_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle, manifest, commit, tree = self._packaged(temp)
            validated = platform_candidate.validate_independent_artifact(
                bundle,
                manifest,
                expected_commit=commit,
                expected_tree=tree,
                context="local",
            )
            self.assertEqual(validated["tree"], tree)


class CandidateIdentityTest(unittest.TestCase):
    def test_suffix_workflow_identity_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(
            eligible_context(workflow_path="evil/.github/workflows/ci.yml")
        )
        self.assertFalse(decision["eligible"])
        hosted = platform_candidate.evaluate_eligibility(
            eligible_context(
                mode="ci",
                workflow_path="attacker/" + platform_candidate.EXPECTED_WORKFLOW_REF,
                workflow_run_id="12",
                workflow_run_attempt="1",
            )
        )
        self.assertFalse(hosted["eligible"])

    def test_missing_ci_workflow_identity_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(
            eligible_context(
                mode="ci",
                workflow_path="",
                workflow_run_id="12",
                workflow_run_attempt="1",
            )
        )
        self.assertFalse(decision["eligible"])

    def test_ci_workflow_reference_is_required_for_hosted_eligibility(self) -> None:
        decision = platform_candidate.evaluate_eligibility(
            eligible_context(
                mode="ci",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
                workflow_run_id="12",
                workflow_run_attempt="1",
            )
        )
        self.assertTrue(decision["eligible"], decision["reasons"])

    def test_missing_ci_run_identity_is_ineligible(self) -> None:
        decision = platform_candidate.evaluate_eligibility(
            eligible_context(
                mode="ci",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
                workflow_run_id="",
                workflow_run_attempt="1",
            )
        )
        self.assertFalse(decision["eligible"])

    def test_wrong_source_ref_is_rejected_in_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            generated = platform_candidate.generate_candidate(
                repo,
                pathlib.Path(temp) / "out",
                commit=commit,
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
                event_name="local",
                workflow_run_id="local",
                workflow_run_attempt="1",
            )
            payload = json.loads(generated["manifest"].read_text(encoding="utf-8"))
            payload["source_ref"] = "refs/heads/feature"
            generated["manifest"].write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(
                    generated["manifest"],
                    generated["bundle"],
                    expected_commit=commit,
                    context="local",
                )

    def test_wrong_event_is_rejected_in_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            generated = platform_candidate.generate_candidate(
                repo,
                pathlib.Path(temp) / "out",
                commit=commit,
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
                event_name="local",
                workflow_run_id="local",
                workflow_run_attempt="1",
            )
            payload = json.loads(generated["manifest"].read_text(encoding="utf-8"))
            payload["event_name"] = "push"
            generated["manifest"].write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(
                    generated["manifest"],
                    generated["bundle"],
                    expected_commit=commit,
                    context="local",
                )

    def test_invalid_artifact_format_version_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            generated = platform_candidate.generate_candidate(
                repo,
                pathlib.Path(temp) / "out",
                commit=commit,
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
                event_name="local",
                workflow_run_id="local",
                workflow_run_attempt="1",
            )
            payload = json.loads(generated["manifest"].read_text(encoding="utf-8"))
            payload["artifact_format_version"] = 99
            generated["manifest"].write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(
                    generated["manifest"],
                    generated["bundle"],
                    expected_commit=commit,
                    context="local",
                )

    def test_invalid_or_missing_run_identity_is_rejected(self) -> None:
        decision = platform_candidate.evaluate_eligibility(
            eligible_context(
                mode="ci",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
                workflow_run_id="0",
                workflow_run_attempt="1",
            )
        )
        self.assertFalse(decision["eligible"])
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
            output = pathlib.Path(temp) / "out"
            output.mkdir()
            bundle = output / platform_candidate.bundle_filename(commit)
            platform_candidate.create_bundle(repo, commit, bundle)
            manifest = output / platform_candidate.manifest_filename(commit)
            payload = platform_candidate.build_manifest(
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_commit=commit,
                source_tree=tree,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_REF,
                event_name="push",
                workflow_run_id="12",
                workflow_run_attempt="1",
                bundle_path=bundle,
            )
            payload["workflow_run_id"] = "unknown"
            platform_candidate.write_manifest(manifest, payload)
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(
                    manifest,
                    bundle,
                    expected_commit=commit,
                    context="hosted",
                )

    def test_altered_manifest_authority_metadata_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp) / "repo"
            repo.mkdir()
            init_repo(repo)
            write_bootstrap_tree(repo)
            commit = git(repo, "rev-parse", "HEAD").stdout.strip()
            generated = platform_candidate.generate_candidate(
                repo,
                pathlib.Path(temp) / "out",
                commit=commit,
                repository=platform_candidate.EXPECTED_REPOSITORY,
                source_ref="refs/heads/main",
                workflow_path=platform_candidate.EXPECTED_WORKFLOW_PATH,
                event_name="local",
                workflow_run_id="local",
                workflow_run_attempt="1",
            )
            payload = json.loads(generated["manifest"].read_text(encoding="utf-8"))
            payload["workflow_path"] = "other/.github/workflows/ci.yml"
            generated["manifest"].write_bytes(platform_candidate.canonical_json_bytes(payload))
            with self.assertRaises(platform_candidate.CandidateError):
                platform_candidate.validate_manifest(
                    generated["manifest"],
                    generated["bundle"],
                    expected_commit=commit,
                    context="local",
                )


if __name__ == "__main__":
    unittest.main()
