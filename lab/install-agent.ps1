<#
.SYNOPSIS
  Installs the Wazuh Windows agent on this PC (pointing at the local Docker manager)
  and turns on the audit policies the detection rules need. Run as Administrator.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$v = "4.14.11-1"
$msi = "$env:TEMP\wazuh-agent-$v.msi"

if (-not (Test-Path $msi)) {
    Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$v.msi" -OutFile $msi -UseBasicParsing
}
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch 'O="?Wazuh, Inc') {
    throw "MSI signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
}

Write-Host "==> Installing agent" -ForegroundColor Cyan
$p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=lab-win" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec failed with exit code $($p.ExitCode)" }
Start-Sleep 10
Start-Service WazuhSvc
Get-Service WazuhSvc | Format-Table -AutoSize

Write-Host "==> Enabling audit policies" -ForegroundColor Cyan
# GUIDs instead of names: subcategory names are localized on Turkish Windows
$logon = "{0CCE9215-69AE-11D9-BED3-505054503030}"   # Logon -> 4625
$group = "{0CCE9237-69AE-11D9-BED3-505054503030}"   # Security Group Management -> 4732
$proc  = "{0CCE922B-69AE-11D9-BED3-505054503030}"   # Process Creation -> 4688
auditpol /set /subcategory:$logon /failure:enable
auditpol /set /subcategory:$group /success:enable
auditpol /set /subcategory:$proc /success:enable
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
auditpol /get /subcategory:"$logon,$group,$proc"
