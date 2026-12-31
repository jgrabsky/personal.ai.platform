#!/usr/bin/env python3
"""Build and select revision-specific controller virtual environments."""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys


class VenvError(Exception):
    """Raised when a replacement controller environment cannot be selected."""


def run(argv: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=False, capture_output=True, text=True, cwd=cwd)


def require_child(controller_root: pathlib.Path, child: pathlib.Path) -> pathlib.Path:
    root = controller_root.resolve()
    resolved = child.resolve()
    if resolved != root and root not in resolved.parents:
        raise VenvError(f"{child} resolved outside the controller root")
    if child.exists() and child.is_symlink():
        raise VenvError(f"{child} is a symlink")
    return resolved


def environment_python(venv_dir: pathlib.Path) -> pathlib.Path:
    return venv_dir / "bin" / "python"


def assert_permanent_layout(venv_dir: pathlib.Path) -> None:
    if ".staging" in str(venv_dir):
        raise VenvError("Environment path is a staging location")
    config = venv_dir / "pyvenv.cfg"
    if config.exists() and ".staging" in config.read_text(encoding="utf-8", errors="replace"):
        raise VenvError("Environment still references a staging path")
    binary_dir = venv_dir / "bin"
    if binary_dir.is_dir():
        for binary in binary_dir.iterdir():
            if not binary.is_file() or binary.is_symlink():
                continue
            try:
                prefix = binary.read_bytes()[:240]
            except OSError:
                continue
            if b".staging" in prefix:
                raise VenvError(f"{binary.name} still references a staging path")


def verify_environment(venv_dir: pathlib.Path, checkout: pathlib.Path) -> None:
    assert_permanent_layout(venv_dir)
    python = environment_python(venv_dir)
    ansible = venv_dir / "bin" / "ansible"
    playbook = venv_dir / "bin" / "ansible-playbook"
    pip_check = run([str(python), "-m", "pip", "check"])
    if pip_check.returncode != 0:
        raise VenvError(pip_check.stderr.strip() or "pip check failed")
    version = run([str(ansible), "--version"])
    if version.returncode != 0:
        raise VenvError(version.stderr.strip() or "Ansible is not available")
    playbook_version = run([str(playbook), "--version"])
    if playbook_version.returncode != 0:
        raise VenvError(playbook_version.stderr.strip() or "ansible-playbook is not available")
    env = os.environ.copy()
    env["ANSIBLE_CONFIG"] = str(checkout / "ansible" / "ansible.cfg")
    for name in (
        "discover-storage.yml",
        "validate.yml",
        "manage-controller.yml",
        "rollback-controller.yml",
        "manage-ollama.yml",
        "validate-ollama.yml",
        "acquire-ollama-model.yml",
        "rollback-ollama.yml",
        "qualify-ollama-rocm.yml",
        "qualify-ollama-vulkan.yml",
        "switch-ollama-profile.yml",
        "validate-ollama-vulkan-env.yml",
        "observe-ollama-backend.yml",
        "enable-ollama-vulkan.yml",
    ):
        syntax = subprocess.run(
            [str(playbook), "--syntax-check", str(checkout / "ansible" / "playbooks" / name)],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            cwd=checkout / "ansible",
        )
        if syntax.returncode != 0:
            raise VenvError(syntax.stderr.strip() or f"Playbook syntax check failed for {name}")


def selected_target(controller_root: pathlib.Path) -> pathlib.Path | None:
    link = controller_root / "venv"
    if not link.is_symlink():
        return None
    return link.resolve()


def restore_selection(controller_root: pathlib.Path, previous: str | None) -> None:
    link = controller_root / "venv"
    if link.exists() or link.is_symlink():
        link.unlink()
    if previous is not None:
        link.symlink_to(previous, target_is_directory=True)


def activate_environment(controller_root: pathlib.Path, revision: str, checkout: pathlib.Path) -> None:
    target = require_child(controller_root, controller_root / "venvs" / revision)
    link = controller_root / "venv"
    previous = os.readlink(link) if link.is_symlink() else None
    if link.exists() and not link.is_symlink():
        raise VenvError("Active controller environment is not a symlink")
    temp_link = controller_root / f".venv-next-{revision}"
    if temp_link.exists() or temp_link.is_symlink():
        temp_link.unlink()
    try:
        temp_link.symlink_to(target, target_is_directory=True)
        os.replace(temp_link, link)
        if not link.is_symlink() or link.resolve() != target.resolve():
            raise VenvError("Active environment symlink does not point at the approved revision")
        verify_environment(link, checkout)
        assert_permanent_layout(link.resolve())
    except Exception:
        if temp_link.exists() or temp_link.is_symlink():
            temp_link.unlink()
        restore_selection(controller_root, previous)
        raise


def build_and_select(
    controller_root: pathlib.Path,
    revision: str,
    checkout: pathlib.Path,
    requirements: pathlib.Path,
) -> pathlib.Path:
    require_child(controller_root, controller_root / "venvs")
    venvs = controller_root / "venvs"
    venvs.mkdir(parents=True, exist_ok=True)
    target = venvs / revision
    created_now = False
    try:
        if target.exists():
            verify_environment(target, checkout)
        else:
            created = run([sys.executable, "-m", "venv", str(target)])
            created_now = True
            if created.returncode != 0:
                raise VenvError(created.stderr.strip() or "Unable to create replacement environment")
            installed = run(
                [
                    str(environment_python(target)),
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-input",
                    "--require-hashes",
                    "--requirement",
                    str(requirements),
                ]
            )
            if installed.returncode != 0:
                raise VenvError(installed.stderr.strip() or "Controller dependency installation failed")
            verify_environment(target, checkout)
        activate_environment(controller_root, revision, checkout)
        return target
    except Exception:
        if created_now and target.exists() and selected_target(controller_root) != target.resolve():
            shutil.rmtree(target)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and select a revision-specific controller environment")
    parser.add_argument("controller_root")
    parser.add_argument("revision")
    parser.add_argument("checkout")
    args = parser.parse_args(argv)
    try:
        controller_root = pathlib.Path(args.controller_root)
        checkout = pathlib.Path(args.checkout)
        build_and_select(
            controller_root,
            args.revision,
            checkout,
            checkout / "ansible" / "requirements.txt",
        )
        print(f"Selected controller environment for {args.revision}")
        return 0
    except VenvError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
