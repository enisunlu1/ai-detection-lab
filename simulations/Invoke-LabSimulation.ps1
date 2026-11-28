<#
.SYNOPSIS
  Generates benign test events that should trigger the lab detections.
  Run in an Administrator PowerShell on the machine with the Wazuh agent.

.DESCRIPTION
  Every scenario is harmless and cleans up after itself:
    bruteforce   - 6 failed logons for a non-existent user        -> rules 100100 / 100101
    localadmin   - creates a temp user, adds it to Administrators,
                   then deletes it                                  -> rule 100110
    encodedps    - runs PowerShell with an encoded "Write-Output"  -> rule 100120

.EXAMPLE
  .\Invoke-LabSimulation.ps1 -Scenario all
#>
param(
    [ValidateSet("bruteforce", "localadmin", "encodedps", "all")]
    [string]$Scenario = "all"
)

function Invoke-BruteForce {
    Write-Host "[bruteforce] 6 failed logons for 'labfakeuser'" -ForegroundColor Cyan
    1..6 | ForEach-Object {
        net use \\127.0.0.1\IPC$ /user:labfakeuser "WrongPass$_" 2>$null | Out-Null
        net use \\127.0.0.1\IPC$ /delete 2>$null | Out-Null
        Start-Sleep -Seconds 2
    }
}

function Invoke-LocalAdmin {
    $user = "labtemp$(Get-Random -Maximum 9999)"
    $adminGroup = (Get-LocalGroup -SID "S-1-5-32-544").Name   # "Administrators" / "Yöneticiler"
    Write-Host "[localadmin] create $user, add to '$adminGroup', delete" -ForegroundColor Cyan
    $pw = ConvertTo-SecureString ([guid]::NewGuid().ToString() + "!Aa1") -AsPlainText -Force
    New-LocalUser -Name $user -Password $pw -Description "ai-detection-lab temporary user" | Out-Null
    Add-LocalGroupMember -Group $adminGroup -Member $user
    Start-Sleep -Seconds 3
    Remove-LocalUser -Name $user
    Write-Host "[localadmin] $user removed" -ForegroundColor DarkGray
}

function Invoke-EncodedPowerShell {
    Write-Host "[encodedps] powershell -enc <Write-Output 'ai-detection-lab test'>" -ForegroundColor Cyan
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'ai-detection-lab test'"))
    powershell.exe -NoProfile -enc $enc
}

switch ($Scenario) {
    "bruteforce" { Invoke-BruteForce }
    "localadmin" { Invoke-LocalAdmin }
    "encodedps"  { Invoke-EncodedPowerShell }
    "all"        { Invoke-BruteForce; Invoke-LocalAdmin; Invoke-EncodedPowerShell }
}
Write-Host "Done. Check Wazuh dashboard > Threat Hunting, filter: rule.groups:lab_detection" -ForegroundColor Green
