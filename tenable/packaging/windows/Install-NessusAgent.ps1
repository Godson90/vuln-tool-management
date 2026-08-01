<#
.SYNOPSIS
    Install + link the Nessus Agent on Windows, and emit a version manifest.
.DESCRIPTION
    Delivered by SCCM / Intune / GPO. Records a version-controlled manifest so endpoint
    agent versions stay traceable/auditable.
.PARAMETER MsiPath      Path to NessusAgent.msi (staged by the deployment pipeline).
.PARAMETER LinkingKey   Tenable linking key (injected from a secrets store at deploy time).
.PARAMETER AgentGroup   Region/agent group to join.
#>
param(
    [Parameter(Mandatory)] [string]$MsiPath,
    [Parameter(Mandatory)] [string]$LinkingKey,
    [Parameter(Mandatory)] [string]$AgentGroup
)

$ErrorActionPreference = "Stop"

# Silent install with linking baked into MSI properties (Tenable-documented flags).
$args = @(
    "/i", "`"$MsiPath`"",
    "NESSUS_GROUPS=`"$AgentGroup`"",
    "NESSUS_SERVER=cloud.tenable.com:443",
    "NESSUS_KEY=$LinkingKey",
    "/quiet", "/norestart"
)
Write-Host "Installing Nessus Agent..."
$proc = Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "msiexec failed with exit code $($proc.ExitCode)" }

$version = (Get-Item $MsiPath).VersionInfo.ProductVersion
$manifest = [ordered]@{
    platform     = "windows"
    agent        = "nessus-agent"
    version      = $version
    agent_group  = $AgentGroup
    installed_at = (Get-Date).ToString("o")
    hostname     = $env:COMPUTERNAME
}
$manifest | ConvertTo-Json | Write-Output
Write-Host "Nessus Agent $version installed + linked to $AgentGroup."
