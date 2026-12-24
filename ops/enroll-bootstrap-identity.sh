#!/usr/bin/env bash
# Enroll the reviewed /srv/platform identity on the root filesystem.
# This command never trusts the currently mounted filesystem automatically.
set -euo pipefail

reviewed_uuid=""
confirm=0

while (($#)); do
  case "$1" in
    --reviewed) confirm=1 ;;
    --platform-uuid)
      shift
      reviewed_uuid="${1:-}"
      ;;
    *)
      echo "Usage: $0 --reviewed --platform-uuid <reviewed-uuid>" >&2
      exit 1
      ;;
  esac
  shift
done

if ((confirm == 0)) || [[ -z "${reviewed_uuid}" ]]; then
  echo "Usage: $0 --reviewed --platform-uuid <reviewed-uuid>" >&2
  exit 1
fi

for override in PLATFORM_STORAGE_FIXTURE PLATFORM_SYSROOT PLATFORM_BOOTSTRAP_EXPECTED PLATFORM_CONTROLLER_ROOT PLATFORM_RECOVERY_ROOT; do
  if [[ -n "${!override:-}" ]]; then
    echo "Production enrollment refuses test or alternate-path override ${override}." >&2
    exit 1
  fi
done

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
expected_dir="/etc/personal-ai-platform"
expected_file="${expected_dir}/bootstrap.expected.json"

live_uuid="$(python3 - "${script_dir}/platform_storage.py" <<'PY'
import os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import platform_storage
platform_storage.reject_test_overrides()
state = platform_storage.collect_live_state()
mount = state.get("mounts", {}).get("/srv/platform") or {}
print(mount.get("uuid") or "")
PY
)"

if [[ -z "${live_uuid}" ]]; then
  echo "Unable to read the live /srv/platform identity." >&2
  exit 1
fi

if [[ "${live_uuid}" != "${reviewed_uuid}" ]]; then
  echo "Live /srv/platform identity does not match the reviewed UUID." >&2
  exit 1
fi

sudo mkdir -p "${expected_dir}"
sudo chown root:root "${expected_dir}"
sudo chmod 755 "${expected_dir}"

tmp_file="$(mktemp)"
python3 - "${tmp_file}" "${reviewed_uuid}" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
path.write_text(json.dumps({
    "platform_mount": "/srv/platform",
    "platform_fstype": "ext4",
    "platform_uuid": sys.argv[2],
}, indent=2) + "\n", encoding="utf-8")
PY
sudo install -o root -g root -m 644 "${tmp_file}" "${expected_file}"
rm -f "${tmp_file}"
echo "Enrolled reviewed bootstrap identity at ${expected_file}"
