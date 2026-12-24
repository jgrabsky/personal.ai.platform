# Start deployment on the platform host from an authorized Windows client.
# This script uses OpenSSH only. It does not install Ansible, WSL, or a local Linux environment.
param(
    [Parameter(Mandatory = $true)]
    [string]$Revision,
    [Parameter(Mandatory = $true)]
    [string]$Target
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
    throw 'Local checkout has modifications. Refusing to deploy.'
}

$bundleName = "platform-$Revision.bundle"
$bundlePath = Join-Path $env:TEMP $bundleName
if (Test-Path $bundlePath) {
    Remove-Item $bundlePath -Force
}
git -C $repoRoot bundle create $bundlePath HEAD
if ($LASTEXITCODE -ne 0) {
    throw 'Unable to create the Git bundle.'
}

scp -o StrictHostKeyChecking=yes $bundlePath "${Target}:/tmp/$bundleName"
if ($LASTEXITCODE -ne 0) {
    throw "Bundle transfer failed with exit code $LASTEXITCODE"
}

$remote = @"
set -euo pipefail
revision=$Revision
bundle=/tmp/platform-`$revision.bundle
src=/tmp/platform-src-`$revision
rm -rf "`$src"
git clone "`$bundle" "`$src"
git -C "`$src" checkout --detach "`$revision"
bash "`$src/ops/bootstrap-controller.sh" --offline --bundle "`$bundle" "`$revision"
export CONTROLLER_ROOT=/srv/platform/controller
export REVISION=`$revision
export ANSIBLE_CONFIG="`$CONTROLLER_ROOT/revisions/`$REVISION/ansible/ansible.cfg"
export PLATFORM_PRIVATE_DIR="`$CONTROLLER_ROOT/private"
test -L "`$CONTROLLER_ROOT/venv"
"`$CONTROLLER_ROOT/venv/bin/python" -m pip check
"`$CONTROLLER_ROOT/venv/bin/ansible" --version
"`$CONTROLLER_ROOT/venv/bin/ansible-playbook" --version
if [[ ! -f "`$PLATFORM_PRIVATE_DIR/expected.yml" ]]; then
  echo "Reviewed private baseline is missing. Discover and review identities before validation." >&2
  exit 1
fi
"`$CONTROLLER_ROOT/venv/bin/ansible-playbook" -i "`$PLATFORM_PRIVATE_DIR/inventory.yml" "`$CONTROLLER_ROOT/revisions/`$REVISION/ansible/playbooks/validate.yml"
"`$CONTROLLER_ROOT/venv/bin/ansible-playbook" -i "`$PLATFORM_PRIVATE_DIR/inventory.yml" "`$CONTROLLER_ROOT/revisions/`$REVISION/ansible/playbooks/manage-controller.yml"
"@

$remoteLf = $remote.Replace("`r`n", "`n").Replace("`r", "`n")
if (-not $remoteLf.EndsWith("`n")) {
    $remoteLf += "`n"
}
$remotePath = Join-Path $env:TEMP "platform-deploy-$Revision.sh"
[System.IO.File]::WriteAllText($remotePath, $remoteLf, (New-Object System.Text.UTF8Encoding $false))
cmd.exe /c "ssh -o StrictHostKeyChecking=yes $Target bash -s < `"$remotePath`""
if ($LASTEXITCODE -ne 0) {
    throw "Deployment command failed with exit code $LASTEXITCODE"
}
