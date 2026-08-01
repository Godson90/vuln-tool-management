<#
.SYNOPSIS
    Install + activate the Qualys Cloud Agent on Windows, and emit a version manifest.
.DESCRIPTION
    Intended to be delivered by SCCM / Intune / GPO. Records a version-controlled manifest
    so endpoint agent versions stay traceable/auditable (JD requirement).
.PARAMETER MsiPath
    Path to QualysCloudAgent.msi (already staged by the deployment pipeline).
.PARAMETER ActivationId
.PARAMETER CustomerId
#>
param(
    [Parameter(Mandatory)] [string]$MsiPath,
    [Parameter(Mandatory)] [string]$ActivationId,
    [Parameter(Mandatory)] [string]$CustomerId
)

$ErrorActionPreference = "Stop"

# Silent install with activation baked into MSI properties (Qualys-documented flags).
$args = @(
    "/i", "`"$MsiPath`"",
    "CustomerId={$CustomerId}",
    "ActivationId={$ActivationId}",
    "/quiet", "/norestart"
)
Write-Host "Installing Qualys Cloud Agent..."
$proc = Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "msiexec failed with exit code $($proc.ExitCode)" }

# Emit the manifest the deployment pipeline collects for version control / inventory.
$version = (Get-Item $MsiPath).VersionInfo.ProductVersion
$manifest = [ordered]@{
    platform      = "windows"
    agent         = "qualys-cloud-agent"
    version       = $version
    activation_id = $ActivationId
    customer_id   = $CustomerId
    installed_at  = (Get-Date).ToString("o")
    hostname      = $env:COMPUTERNAME
}
$manifest | ConvertTo-Json | Write-Output
Write-Host "Qualys Cloud Agent $version installed + activated."
