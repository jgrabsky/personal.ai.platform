# Run a revision-pinned llama.cpp operator action on the platform host.
# This script uses OpenSSH only. It does not install Ansible, WSL, or a local Linux environment.
param(
    [Parameter(Mandatory = $true)]
    [string]$Revision,
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        'SwitchHip',
        'SwitchVulkan',
        'SwitchRocm',
        'QualifyHip',
        'QualifyVulkan',
        'ObserveHip',
        'ObserveVulkan',
        'EnableLlamaCpp',
        'RestoreRocm',
        'Rollback'
    )]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
if ($Revision -notmatch '^[0-9a-f]{40}$') {
    throw 'Revision must be the approved 40-character Git commit.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$head = (git -C $repoRoot rev-parse HEAD).Trim()
if ($head -ne $Revision) {
    throw "Local HEAD $head does not match the approved revision."
}
$status = git -C $repoRoot status --porcelain=v1 --untracked-files=all
if ($status) {
    throw 'Local checkout has modifications. Refusing to run the operator action.'
}

$playbook = switch ($Action) {
    'SwitchHip' { 'playbooks/switch-inference-profile.yml' }
    'SwitchVulkan' { 'playbooks/switch-inference-profile.yml' }
    'SwitchRocm' { 'playbooks/switch-inference-profile.yml' }
    'QualifyHip' { 'playbooks/qualify-llamacpp-hip.yml' }
    'QualifyVulkan' { 'playbooks/qualify-llamacpp-vulkan.yml' }
    'ObserveHip' { 'playbooks/observe-llamacpp-backend.yml' }
    'ObserveVulkan' { 'playbooks/observe-llamacpp-backend.yml' }
    'EnableLlamaCpp' { 'playbooks/enable-llamacpp.yml' }
    'RestoreRocm' { 'playbooks/switch-inference-profile.yml' }
    'Rollback' { 'playbooks/rollback-llamacpp.yml' }
}
$profile = switch ($Action) {
    'SwitchHip' { 'llamacpp-hip' }
    'SwitchVulkan' { 'llamacpp-vulkan' }
    'ObserveHip' { 'llamacpp-hip' }
    'ObserveVulkan' { 'llamacpp-vulkan' }
    'QualifyVulkan' { 'llamacpp-vulkan' }
    'QualifyHip' { 'llamacpp-hip' }
    default { 'ollama-rocm' }
}

$remote = @"
set -euo pipefail
revision=$Revision
export CONTROLLER_ROOT=/srv/platform/controller
export REVISION=`$revision
export ANSIBLE_CONFIG="`$CONTROLLER_ROOT/revisions/`$REVISION/ansible/ansible.cfg"
export PLATFORM_PRIVATE_DIR="`$CONTROLLER_ROOT/private"
export PLATFORM_TARGET_PROFILE=$profile
test -L "`$CONTROLLER_ROOT/venv"
selected=`$(basename "`$(readlink -f "`$CONTROLLER_ROOT/venv")")
if [[ "`$selected" != "`$REVISION" ]]; then
  echo "Selected controller revision `$selected does not match `$REVISION." >&2
  exit 1
fi
if [[ ! -t 0 || ! -t 1 ]]; then
  echo "Interactive TTY is required for privileged llama.cpp operations." >&2
  exit 1
fi
ansible_dir="`$CONTROLLER_ROOT/revisions/`$REVISION/ansible"
cd "`$ansible_dir"
"`$CONTROLLER_ROOT/venv/bin/ansible-playbook" -i "`$PLATFORM_PRIVATE_DIR/inventory.yml" --become --ask-become-pass $playbook
echo "llama.cpp operator action $Action completed."
"@

$remoteLf = $remote.Replace("`r`n", "`n").Replace("`r", "`n")
if (-not $remoteLf.EndsWith("`n")) {
    $remoteLf += "`n"
}
$remotePath = Join-Path $env:TEMP "platform-llamacpp-$Action-$Revision.sh"
[System.IO.File]::WriteAllText($remotePath, $remoteLf, (New-Object System.Text.UTF8Encoding $false))
scp -o StrictHostKeyChecking=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=20 $remotePath "${Target}:/tmp/platform-llamacpp-$Action-$Revision.sh"
if ($LASTEXITCODE -ne 0) {
    throw "Operator script transfer failed with exit code $LASTEXITCODE"
}
ssh -t -o StrictHostKeyChecking=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=20 $Target "bash /tmp/platform-llamacpp-$Action-$Revision.sh"
if ($LASTEXITCODE -ne 0) {
    throw "llama.cpp operator action failed with exit code $LASTEXITCODE"
}
