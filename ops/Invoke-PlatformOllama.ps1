# Run a revision-pinned Ollama operator action on the platform host.
# This script uses OpenSSH only. It does not install Ansible, WSL, or a local Linux environment.
param(
    [Parameter(Mandatory = $true)]
    [string]$Revision,
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        'ValidateVulkanEnv',
        'SwitchRocm',
        'SwitchVulkan',
        'QualifyRocm',
        'QualifyVulkan',
        'ObserveRocm',
        'ObserveVulkan',
        'EnableVulkan',
        'RestoreRocm'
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
    'ValidateVulkanEnv' { 'playbooks/validate-ollama-vulkan-env.yml' }
    'SwitchRocm' { 'playbooks/switch-ollama-profile.yml' }
    'SwitchVulkan' { 'playbooks/switch-ollama-profile.yml' }
    'QualifyRocm' { 'playbooks/qualify-ollama-rocm.yml' }
    'QualifyVulkan' { 'playbooks/qualify-ollama-vulkan.yml' }
    'ObserveRocm' { 'playbooks/observe-ollama-backend.yml' }
    'ObserveVulkan' { 'playbooks/observe-ollama-backend.yml' }
    'EnableVulkan' { 'playbooks/enable-ollama-vulkan.yml' }
    'RestoreRocm' { 'playbooks/switch-ollama-profile.yml' }
}
$profile = switch ($Action) {
    'SwitchVulkan' { 'ollama-vulkan' }
    'ObserveVulkan' { 'ollama-vulkan' }
    'QualifyVulkan' { 'ollama-vulkan' }
    default { 'ollama-rocm' }
}

$remote = @"
set -euo pipefail
revision=$Revision
export CONTROLLER_ROOT=/srv/platform/controller
export REVISION=`$revision
export ANSIBLE_CONFIG="`$CONTROLLER_ROOT/revisions/`$REVISION/ansible/ansible.cfg"
export PLATFORM_PRIVATE_DIR="`$CONTROLLER_ROOT/private"
export OLLAMA_TARGET_PROFILE=$profile
test -L "`$CONTROLLER_ROOT/venv"
selected=`$(basename "`$(readlink -f "`$CONTROLLER_ROOT/venv")")
if [[ "`$selected" != "`$REVISION" ]]; then
  echo "Selected controller revision `$selected does not match `$REVISION." >&2
  exit 1
fi
if [[ ! -t 0 || ! -t 1 ]]; then
  echo "Interactive TTY is required for privileged Ollama operations." >&2
  exit 1
fi
ansible_dir="`$CONTROLLER_ROOT/revisions/`$REVISION/ansible"
cd "`$ansible_dir"
"`$CONTROLLER_ROOT/venv/bin/ansible-playbook" -i "`$PLATFORM_PRIVATE_DIR/inventory.yml" --become --ask-become-pass $playbook
echo "Ollama operator action $Action completed."
"@

$remoteLf = $remote.Replace("`r`n", "`n").Replace("`r", "`n")
if (-not $remoteLf.EndsWith("`n")) {
    $remoteLf += "`n"
}
$remotePath = Join-Path $env:TEMP "platform-ollama-$Action-$Revision.sh"
[System.IO.File]::WriteAllText($remotePath, $remoteLf, (New-Object System.Text.UTF8Encoding $false))
scp -o StrictHostKeyChecking=yes $remotePath "${Target}:/tmp/platform-ollama-$Action-$Revision.sh"
if ($LASTEXITCODE -ne 0) {
    throw "Operator script transfer failed with exit code $LASTEXITCODE"
}
ssh -t -o StrictHostKeyChecking=yes $Target "bash /tmp/platform-ollama-$Action-$Revision.sh"
if ($LASTEXITCODE -ne 0) {
    throw "Ollama operator action failed with exit code $LASTEXITCODE"
}
