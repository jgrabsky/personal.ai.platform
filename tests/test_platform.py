#!/usr/bin/env python3
"""Behavior tests for storage, deployment and bootstrap safeguards."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))

import platform_deploy
import platform_storage
import platform_venv


def fake_uuid() -> str:
    return str(uuid.uuid4())


def mount(path, source, fstype, ident, device_bytes=10000000, filesystem_bytes=9500000, usable_bytes=9000000, options="rw", device_fstype=""):
    return {
        "path": path,
        "source": source,
        "device": source if str(source).startswith("/dev/") else "/dev/models",
        "fstype": fstype,
        "uuid": ident,
        "device_bytes": device_bytes,
        "filesystem_bytes": filesystem_bytes,
        "usable_bytes": usable_bytes,
        "options": options,
        "device_fstype": device_fstype or fstype,
    }


class StorageFixture:
    def __init__(self) -> None:
        self.ids = {path: fake_uuid() for path in ("/", "/boot", "/boot/efi", "/srv/platform", "/srv/ai", "/mnt/models")}
        self.state = {
            "root_source": "/dev/mapper/root",
            "var_target": "/",
            "swap_bytes": 8000000,
            "errors": [],
            "mounts": {
                "/": mount("/", "/dev/mapper/root", "ext4", self.ids["/"]),
                "/boot": mount("/boot", "/dev/boot", "ext4", self.ids["/boot"]),
                "/boot/efi": mount("/boot/efi", "/dev/efi", "vfat", self.ids["/boot/efi"]),
                "/srv/platform": mount("/srv/platform", "/dev/mapper/platform", "ext4", self.ids["/srv/platform"]),
                "/srv/ai": mount("/srv/ai", "/dev/mapper/ai", "ext4", self.ids["/srv/ai"]),
                "/mnt/models": mount(
                    "/mnt/models",
                    "/dev/models",
                    "fuseblk",
                    self.ids["/mnt/models"],
                    options="rw,nosuid,nodev,relatime,user_id=0,group_id=0,allow_other,blksize=4096",
                    device_fstype="ntfs",
                ),
            },
        }

    def expected(self) -> dict:
        mounts = {}
        for path, observed in self.state["mounts"].items():
            mounts[path] = {
                "uuid": observed["uuid"],
                "min_usable_bytes": observed["usable_bytes"],
                "min_filesystem_bytes": observed["filesystem_bytes"],
                "min_device_bytes": observed["device_bytes"],
            }
        return {
            "platform_expected_mounts": mounts,
            "platform_expected_swap_min_bytes": self.state["swap_bytes"],
        }


class StorageValidationTest(unittest.TestCase):
    def test_valid_storage_configuration(self) -> None:
        fixture = StorageFixture()
        messages = platform_storage.validate_state(fixture.state, fixture.expected())
        self.assertIn("Mount valid: /srv/platform", messages)

    def test_missing_platform_mount(self) -> None:
        fixture = StorageFixture()
        expected = fixture.expected()
        fixture.state["mounts"]["/srv/platform"] = None
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, expected)
        self.assertIn("missing", str(raised.exception))

    def test_incorrect_filesystem_identity(self) -> None:
        fixture = StorageFixture()
        expected = fixture.expected()
        expected["platform_expected_mounts"]["/srv/platform"]["uuid"] = fake_uuid()
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, expected)
        self.assertIn("identity", str(raised.exception))

    def test_incorrect_filesystem_type(self) -> None:
        fixture = StorageFixture()
        fixture.state["mounts"]["/srv/platform"]["fstype"] = "xfs"
        fixture.state["mounts"]["/srv/platform"]["device_fstype"] = "xfs"
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, fixture.expected())
        self.assertIn("fstype", str(raised.exception))

    def test_root_filesystem_fallback(self) -> None:
        fixture = StorageFixture()
        fixture.state["mounts"]["/srv/platform"]["source"] = fixture.state["root_source"]
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, fixture.expected())
        self.assertIn("root filesystem", str(raised.exception))

    def test_missing_uuid_or_capacity_fields(self) -> None:
        fixture = StorageFixture()
        expected = fixture.expected()
        fixture.state["mounts"]["/srv/ai"]["uuid"] = ""
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, expected)
        self.assertIn("uuid", str(raised.exception))

        fixture = StorageFixture()
        expected = fixture.expected()
        del fixture.state["mounts"]["/boot"]["usable_bytes"]
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, expected)
        self.assertIn("usable_bytes", str(raised.exception))

    def test_insufficient_filesystem_capacity(self) -> None:
        fixture = StorageFixture()
        expected = fixture.expected()
        expected["platform_expected_mounts"]["/srv/ai"]["min_usable_bytes"] = 99000000
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, expected)
        self.assertIn("usable capacity", str(raised.exception))

    def test_missing_private_baseline(self) -> None:
        fixture = StorageFixture()
        with self.assertRaises(platform_storage.StorageError):
            platform_storage.validate_state(fixture.state, {})

    def test_empty_and_incomplete_baseline_command(self) -> None:
        fixture = StorageFixture()
        with tempfile.TemporaryDirectory() as temp:
            empty = pathlib.Path(temp) / "empty.yml"
            empty.write_text("", encoding="utf-8")
            empty_result = subprocess.run(
                [sys.executable, str(ROOT / "ops" / "platform_storage.py"), "validate", "--expected", str(empty)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(empty_result.returncode, 0)
            self.assertNotIn("Storage validation passed", empty_result.stdout)

            incomplete = fixture.expected()
            observed_ai = fake_uuid()
            fixture.state["mounts"]["/srv/ai"]["uuid"] = observed_ai
            del incomplete["platform_expected_mounts"]["/srv/ai"]
            incomplete_path = pathlib.Path(temp) / "incomplete.yml"
            incomplete_path.write_text(json.dumps(incomplete), encoding="utf-8")
            incomplete_result = subprocess.run(
                [sys.executable, str(ROOT / "ops" / "platform_storage.py"), "validate", "--expected", str(incomplete_path)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(incomplete_result.returncode, 0)
            self.assertNotIn("Storage validation passed", incomplete_result.stdout)
            self.assertIn("/srv/ai", incomplete_result.stderr)

    def test_fuseblk_alone_does_not_prove_ntfs(self) -> None:
        fixture = StorageFixture()
        fixture.state["mounts"]["/mnt/models"]["source"] = "/dev/models"
        fixture.state["mounts"]["/mnt/models"]["device_fstype"] = ""
        fixture.state["mounts"]["/mnt/models"]["options"] = "rw"
        with self.assertRaises(platform_storage.StorageError) as raised:
            platform_storage.validate_state(fixture.state, fixture.expected())
        self.assertIn("NTFS", str(raised.exception))

    def test_fuseblk_with_ntfs_device_is_accepted(self) -> None:
        fixture = StorageFixture()
        fixture.state["mounts"]["/mnt/models"]["source"] = "/dev/models"
        fixture.state["mounts"]["/mnt/models"]["device_fstype"] = "ntfs"
        fixture.state["mounts"]["/mnt/models"]["options"] = "rw,nosuid,nodev"
        messages = platform_storage.validate_state(fixture.state, fixture.expected())
        self.assertIn("Mount valid: /mnt/models", messages)

    def test_bootstrap_requires_reviewed_identity(self) -> None:
        fixture = StorageFixture()
        with tempfile.TemporaryDirectory() as temp:
            expected = pathlib.Path(temp) / "bootstrap.expected.json"
            with self.assertRaises(platform_storage.StorageError):
                platform_storage.bootstrap_check(expected, fixture.state)
            expected.write_text(json.dumps({"platform_uuid": fixture.ids["/srv/platform"], "platform_fstype": "ext4"}), encoding="utf-8")
            mount_info = platform_storage.bootstrap_check(expected, fixture.state)
            self.assertEqual(mount_info["uuid"], fixture.ids["/srv/platform"])
            expected.write_text(json.dumps({"platform_uuid": fake_uuid(), "platform_fstype": "ext4"}), encoding="utf-8")
            with self.assertRaises(platform_storage.StorageError):
                platform_storage.bootstrap_check(expected, fixture.state)

    def test_production_rejects_fixture_override(self) -> None:
        with mock.patch.dict(os.environ, {"PLATFORM_STORAGE_FIXTURE": "fixture.json"}):
            with self.assertRaises(platform_storage.StorageError) as raised:
                platform_storage.reject_test_overrides()
            self.assertIn("PLATFORM_STORAGE_FIXTURE", str(raised.exception))


class DeployAndBootstrapTest(unittest.TestCase):
    def make_repo(self, directory: pathlib.Path) -> str:
        subprocess.run(["git", "init"], cwd=directory, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=directory, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=directory, check=True, capture_output=True)
        (directory / "README").write_text("ok\n", encoding="utf-8")
        subprocess.run(["git", "add", "README"], cwd=directory, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=directory, check=True, capture_output=True)
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=directory, text=True).strip()

    def bash(self) -> str:
        candidates = [
            pathlib.Path(r"C:\Program Files\Git\bin\bash.exe"),
            pathlib.Path("/usr/bin/bash"),
            pathlib.Path("/bin/bash"),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        found = shutil.which("bash")
        if found and "system32" not in found.lower() and "windowsapps" not in found.lower():
            return found
        self.skipTest("bash is required for bootstrap behavior tests")
        raise unittest.SkipTest("bash is required for bootstrap behavior tests")

    def test_incorrect_git_revision(self) -> None:
        with self.assertRaises(platform_deploy.DeployError):
            platform_deploy.require_full_sha("main")

    def test_checkout_head_must_match_approved_revision(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp)
            revision = self.make_repo(repo)
            (repo / "README").write_text("next\n", encoding="utf-8")
            subprocess.run(["git", "add", "README"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "next"], cwd=repo, check=True, capture_output=True)
            with self.assertRaises(platform_deploy.DeployError) as raised:
                platform_deploy.verify_checkout(repo, revision)
            self.assertIn("expected", str(raised.exception))

    def test_modified_deployment_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = pathlib.Path(temp)
            revision = self.make_repo(repo)
            platform_deploy.verify_checkout(repo, revision)
            (repo / "README").write_text("changed\n", encoding="utf-8")
            with self.assertRaises(platform_deploy.DeployError) as raised:
                platform_deploy.verify_checkout(repo, revision)
            self.assertIn("modifications", str(raised.exception))
            self.assertEqual((repo / "README").read_text(encoding="utf-8"), "changed\n")

    def test_invalid_shell_line_endings(self) -> None:
        for relative in ("ops/bootstrap-controller.sh", "ops/check-host.sh", "ops/enroll-bootstrap-identity.sh"):
            data = (ROOT / relative).read_bytes()
            self.assertNotIn(b"\r\n", data, relative)
            self.assertTrue(data.endswith(b"\n"), relative)

    def test_explicit_recovery_and_failed_packages(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            stub_dir = pathlib.Path(temp) / "bin"
            stub_dir.mkdir()
            dpkg = stub_dir / "dpkg"
            dpkg.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8", newline="\n")
            dpkg.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = str(stub_dir) + os.pathsep + env.get("PATH", "")
            failed = subprocess.run(
                [self.bash(), str(ROOT / "ops" / "bootstrap-controller.sh"), "--recovery", "a" * 40],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("Missing packages", failed.stderr + failed.stdout)
            script = (ROOT / "ops" / "bootstrap-controller.sh").read_text(encoding="utf-8")
            self.assertIn("--recovery", script)
            self.assertIn("Recovery mode", script)
            self.assertNotIn("PLATFORM_STORAGE_FIXTURE:-", script)

    def test_ordinary_bootstrap_does_not_silently_recover(self) -> None:
        env = os.environ.copy()
        ordinary = subprocess.run(
            [self.bash(), str(ROOT / "ops" / "bootstrap-controller.sh"), "a" * 40],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertNotEqual(ordinary.returncode, 0)
        self.assertNotIn("Recovery mode", ordinary.stdout + ordinary.stderr)

    def test_failed_replacement_preserves_previous_environment(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            controller = pathlib.Path(temp) / "controller"
            previous = controller / "venvs" / ("b" * 40)
            previous.mkdir(parents=True)
            marker = previous / "usable.txt"
            marker.write_text("working\n", encoding="utf-8")
            current = controller / "venv"
            try:
                current.symlink_to(previous, target_is_directory=True)
            except OSError:
                current.mkdir()
                (current / "usable.txt").write_text("working\n", encoding="utf-8")
            checkout = pathlib.Path(temp) / "checkout"
            checkout.mkdir()
            (checkout / "ansible").mkdir()
            (checkout / "ansible" / "requirements.txt").write_text("ansible-core==2.21.7\n", encoding="utf-8")

            def fake_run(argv, cwd=None):
                if "-m" in argv and "venv" in argv:
                    pathlib.Path(argv[-1]).mkdir(parents=True, exist_ok=True)
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "pip" in argv and "install" in argv:
                    return subprocess.CompletedProcess(argv, 1, "", "install failed")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(platform_venv, "run", side_effect=fake_run):
                with self.assertRaises(platform_venv.VenvError):
                    platform_venv.build_and_select(controller, "c" * 40, checkout, checkout / "ansible" / "requirements.txt")
            self.assertTrue(marker.exists())
            self.assertEqual(marker.read_text(encoding="utf-8"), "working\n")
            if current.is_symlink():
                self.assertEqual(current.resolve(), previous.resolve())
            else:
                self.assertEqual((current / "usable.txt").read_text(encoding="utf-8"), "working\n")
            self.assertFalse((controller / "venvs" / ("c" * 40)).exists())
            source = (ROOT / "ops" / "platform_venv.py").read_text(encoding="utf-8")
            self.assertNotIn(".staging-", source)
            self.assertNotIn("staging.rename", source)
            self.assertIn('venvs / revision', source)

    def test_real_environment_keeps_its_permanent_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target = pathlib.Path(temp) / "venvs" / ("d" * 40)
            created = subprocess.run([sys.executable, "-m", "venv", str(target)], capture_output=True, text=True)
            self.assertEqual(created.returncode, 0, created.stderr)
            config = (target / "pyvenv.cfg").read_text(encoding="utf-8")
            self.assertNotIn(".staging", config)
            self.assertIn(target.name, config)

    def test_failed_activation_restores_previous_selection(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            controller = pathlib.Path(temp) / "controller"
            previous = controller / "venvs" / ("b" * 40)
            current_revision = "c" * 40
            target = controller / "venvs" / current_revision
            previous.mkdir(parents=True)
            target.mkdir()
            link = controller / "venv"
            try:
                link.symlink_to(previous, target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks are required for activation rollback tests")
            checkout = pathlib.Path(temp) / "checkout"

            def fail_verify(venv_dir, _checkout):
                if venv_dir == link:
                    raise platform_venv.VenvError("activation check failed")

            with mock.patch.object(platform_venv, "verify_environment", side_effect=fail_verify):
                with self.assertRaises(platform_venv.VenvError):
                    platform_venv.activate_environment(controller, current_revision, checkout)
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.resolve(), previous.resolve())

    def test_existing_environment_is_reused_without_reinstall(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            controller = pathlib.Path(temp) / "controller"
            revision = "c" * 40
            target = controller / "venvs" / revision
            target.mkdir(parents=True)
            checkout = pathlib.Path(temp) / "checkout"
            checkout.mkdir()
            (checkout / "ansible").mkdir()
            (checkout / "ansible" / "requirements.txt").write_text("ansible-core==2.21.7\n", encoding="utf-8")
            with mock.patch.object(platform_venv, "verify_environment") as verify:
                with mock.patch.object(platform_venv, "activate_environment") as activate:
                    with mock.patch.object(platform_venv, "run") as run:
                        platform_venv.build_and_select(
                            controller, revision, checkout, checkout / "ansible" / "requirements.txt"
                        )
            run.assert_not_called()
            verify.assert_called()
            activate.assert_called_once()


class LineEndingAndDependencyTest(unittest.TestCase):
    def test_working_tree_shell_scripts_are_lf(self) -> None:
        for path in (ROOT / "ops").glob("*.sh"):
            self.assertNotIn(b"\r\n", path.read_bytes(), path.name)

    def test_pinned_dependencies_exist_and_support_python_312(self) -> None:
        import urllib.request

        requirements = []
        for line in (ROOT / "ansible" / "requirements.txt").read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, version = line.split("==")
            requirements.append((name, version))
            with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=20) as response:
                payload = json.loads(response.read().decode("utf-8"))
            requires_python = payload["info"].get("requires_python") or ""
            self.assertTrue(payload["info"]["version"] == version)
            if requires_python:
                self.assertNotIn(">=3.13", requires_python.replace(" ", ""))
        self.assertGreaterEqual(len(requirements), 8)

    def test_pinned_dependencies_resolve_together(self) -> None:
        pip_probe = subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True, text=True)
        if pip_probe.returncode != 0:
            self.skipTest("system pip is not required on the platform host")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--dry-run",
                "--ignore-installed",
                "--requirement",
                str(ROOT / "ansible" / "requirements.txt"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
