#!/usr/bin/env bash
# Bootstrap the local Ansible controller from an approved commit.
# Ordinary deployment writes beneath /srv/platform only after a reviewed identity match.
# Recovery is explicit. This script never discards operator checkout changes.
set -euo pipefail

usage() {
  echo "Usage: $0 [--recovery] [--offline] [--bundle PATH] <approved-40-character-git-commit>" >&2
  exit 1
}

recovery=0
offline=0
bundle=""
revision=""

while (($#)); do
  case "$1" in
    --recovery) recovery=1 ;;
    --offline) offline=1 ;;
    --bundle)
      shift
      bundle="${1:-}"
      [[ -n "${bundle}" ]] || usage
      ;;
    --help|-h) usage ;;
    -*)
      echo "Unknown option: $1" >&2
      usage
      ;;
    *)
      if [[ -n "${revision}" ]]; then
        usage
      fi
      revision="$1"
      ;;
  esac
  shift
done

[[ -n "${revision}" ]] || usage

for override in PLATFORM_STORAGE_FIXTURE PLATFORM_SYSROOT PLATFORM_BOOTSTRAP_EXPECTED PLATFORM_CONTROLLER_ROOT PLATFORM_RECOVERY_ROOT; do
  if [[ -n "${!override:-}" ]]; then
    echo "Production bootstrap refuses test or alternate-path override ${override}." >&2
    exit 1
  fi
done

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_root="$(cd "${script_dir}/.." && pwd)"
preferred_root="/srv/platform/controller"
recovery_root="${HOME}/.platform-controller"
bootstrap_expected="/etc/personal-ai-platform/bootstrap.expected.json"
platform_mount="/srv/platform"

if [[ ! "${revision}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Revision must be an approved full 40-character Git commit SHA." >&2
  exit 1
fi

need_packages=()
for package in git python3 python3-venv; do
  if ! dpkg -s "${package}" >/dev/null 2>&1; then
    need_packages+=("${package}")
  fi
done
if ((${#need_packages[@]})); then
  echo "Missing packages: ${need_packages[*]}" >&2
  echo "Install them with interactive sudo, then rerun this script." >&2
  exit 1
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
  echo "python3-venv is required so the controller can create an isolated environment." >&2
  exit 1
fi

if [[ ! -d "${source_root}/.git" ]]; then
  echo "Bootstrap source must be a Git checkout of the approved revision." >&2
  exit 1
fi
python3 "${script_dir}/platform_deploy.py" "${source_root}" "${revision}"

canonical_root=""
if ((recovery)); then
  canonical_root="${recovery_root}"
  echo "Recovery mode: using ${canonical_root}"
else
  if [[ -L "${platform_mount}" ]]; then
    echo "/srv/platform is a symlink. Refusing ordinary deployment." >&2
    exit 1
  fi
  python3 "${script_dir}/platform_storage.py" bootstrap-check --expected "${bootstrap_expected}"
  canonical_root="${preferred_root}"
fi

controller_root="${canonical_root}"
if [[ -L "${controller_root}" ]]; then
  echo "Controller root is a symlink. Refusing to continue." >&2
  exit 1
fi

if ((recovery == 0)); then
  platform_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${platform_mount}")"
  controller_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${controller_root}")"
  case "${controller_real}" in
    "${platform_real}"|"${platform_real}"/*) ;;
    *)
      echo "Controller root resolved outside the verified platform mount." >&2
      exit 1
      ;;
  esac
fi

revision_root="${controller_root}/revisions/${revision}"
private_dir="${controller_root}/private"

python3 - "${controller_root}" "${revision_root}" "${private_dir}" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1]).resolve()
for raw in sys.argv[2:]:
    child = pathlib.Path(raw)
    resolved = child.resolve()
    if resolved != root and root not in resolved.parents:
        raise SystemExit(f"{child} resolved outside the controller root")
    if child.exists() and child.is_symlink():
        raise SystemExit(f"{child} is a symlink")
PY

if [[ ! -d "${controller_root}" ]]; then
  if mkdir -p "${controller_root}" 2>/dev/null; then
    :
  else
    sudo mkdir -p "${controller_root}"
    sudo chown "$(id -u):$(id -g)" "${controller_root}"
  fi
fi

mkdir -p "${controller_root}/revisions" "${controller_root}/venvs" "${private_dir}"
chmod 700 "${private_dir}"

clone_source=""
if [[ -d "${source_root}/.git" ]] && git -C "${source_root}" rev-parse --verify "${revision}^{commit}" >/dev/null 2>&1; then
  clone_source="${source_root}"
elif [[ -n "${bundle}" ]]; then
  clone_source="${bundle}"
elif ((offline)); then
  echo "Offline deployment requires a local checkout or Git bundle. Network clone is disabled." >&2
  exit 1
elif [[ -n "${PLATFORM_REPO_URL:-}" ]]; then
  clone_source="${PLATFORM_REPO_URL}"
else
  clone_source="https://github.com/jgrabsky/personal.ai.platform.git"
fi

if ((offline)); then
  export GIT_ALLOW_PROTOCOL=file
  export GIT_TERMINAL_PROMPT=0
fi

if [[ -d "${revision_root}" ]]; then
  python3 "${script_dir}/platform_deploy.py" "${revision_root}" "${revision}"
else
  git clone --no-checkout "${clone_source}" "${revision_root}"
  fetch_args=("${revision_root}" "${revision}" --fetch)
  if ((offline)); then
    fetch_args+=(--offline)
  fi
  if [[ -n "${bundle}" ]]; then
    fetch_args+=(--bundle "${bundle}")
  fi
  python3 "${script_dir}/platform_deploy.py" "${fetch_args[@]}" || {
    echo "Unable to fetch the approved revision." >&2
    exit 1
  }
  git -C "${revision_root}" checkout --detach "${revision}"
  python3 "${script_dir}/platform_deploy.py" "${revision_root}" "${revision}"
fi

if ! python3 "${script_dir}/platform_venv.py" "${controller_root}" "${revision}" "${revision_root}"; then
  echo "Replacement controller environment failed. Previous environment was left unchanged." >&2
  exit 1
fi

"${controller_root}/venv/bin/python" -m pip freeze > "${private_dir}/controller-freeze.txt"
chmod 600 "${private_dir}/controller-freeze.txt"

if [[ ! -f "${private_dir}/inventory.yml" ]]; then
  cp "${revision_root}/ansible/inventory/localhost.example.yml" "${private_dir}/inventory.yml"
  chmod 600 "${private_dir}/inventory.yml"
fi

echo "Controller ready."
echo "CONTROLLER_ROOT=${controller_root}"
echo "Revision checkout: ${revision_root}"
echo "ANSIBLE_CONFIG=${revision_root}/ansible/ansible.cfg"
echo "PLATFORM_PRIVATE_DIR=${private_dir}"
echo "Revision: ${revision}"
echo "Ansible: $("${controller_root}/venv/bin/ansible" --version | head -n 1)"
echo "Next: discover storage identities, review them, then write ${private_dir}/expected.yml"
