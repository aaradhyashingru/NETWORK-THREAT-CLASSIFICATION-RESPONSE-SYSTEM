# NetGuard AI - One-Command System Runner (Workspace Root)
param(
    [switch]$NoAdmin,
    [switch]$NoWireshark,
    [switch]$NoBrowser
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$NestedScript = "$ScriptDir\NETWORK THREAT CLASSIFICATION RESONSE SYSTEM\run.ps1"

if (Test-Path $NestedScript) {
    & $NestedScript @PSBoundParameters
} else {
    Write-Error "Could not find nested run.ps1 script."
}
