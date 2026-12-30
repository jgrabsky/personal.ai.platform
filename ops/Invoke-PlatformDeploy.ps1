# Start deployment on the platform host from an authorized Windows client.
# This script uses OpenSSH only. It does not install Ansible, WSL, or a local Linux environment.
# Exit codes: 0 success or no change, 2 refused, 3 failed and recovered, 4 operator action required.
[CmdletBinding()]
param(
    [string]$Revision,
    [string]$Target,
    [switch]$Check,
    [switch]$Status,
    [switch]$Rollback
)

$ErrorActionPreference = 'Stop'
$modes = @()
if ($Check) { $modes += '--check' }
if ($Status) { $modes += '--status' }
if ($Rollback) { $modes += '--rollback' }
if ($modes.Count -gt 1) {
    [Console]::Error.WriteLine('Choose only one of -Check, -Status and -Rollback.')
    exit 2
}

$arguments = @('-B', (Join-Path $PSScriptRoot 'platform_push.py')) + $modes
if ($PSBoundParameters.ContainsKey('Revision')) {
    if ($Revision -cnotmatch '^[0-9a-f]{40}$') {
        [Console]::Error.WriteLine('Revision must be the approved 40-character Git commit.')
        exit 2
    }
    $arguments += @('--revision', $Revision)
}
if ($PSBoundParameters.ContainsKey('Target')) {
    if ($Target -cnotmatch '^[a-z_][a-z0-9_-]*@[A-Za-z0-9][A-Za-z0-9.-]*$') {
        [Console]::Error.WriteLine('Target must be user@host.')
        exit 2
    }
    $arguments += @('--target', $Target)
}

$python = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $python) {
    [Console]::Error.WriteLine('python is required on PATH.')
    exit 2
}
$ErrorActionPreference = 'Continue'
& $python.Source @arguments
exit $LASTEXITCODE
