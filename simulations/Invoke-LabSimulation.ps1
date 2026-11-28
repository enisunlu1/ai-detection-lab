<#
.SYNOPSIS
  Generates benign test events that should trigger the lab detections.
  Run on the machine with the Wazuh agent. Only "localadmin" needs an Administrator PowerShell.

.DESCRIPTION
  Every scenario is harmless and cleans up after itself:
    bruteforce   - 6 failed logons for a non-existent user        -> rules 100100 / 100101
    localadmin   - creates a temp user, adds it to Administrators,
                   then deletes it (needs admin)                    -> rule 100110
    encodedps    - runs PowerShell with an encoded "Write-Output"  -> rule 100120
    discovery    - whoami, net user, net localgroup, systeminfo,
                   ipconfig /all                                    -> rules 100130-100133
    certutil     - Base64-encodes and decodes a temp text file     -> rule 100140
    schtask      - creates a disabled-in-practice task (runs once
                   in 2099), then deletes it                        -> rule 100150
    runkey       - adds an HKCU Run value, then deletes it         -> rule 100160
    nonadmin     - every scenario above except localadmin

.EXAMPLE
  .\Invoke-LabSimulation.ps1 -Scenario all
#>
param(
    [ValidateSet("bruteforce", "localadmin", "encodedps", "discovery", "certutil", "schtask", "runkey", "nonadmin", "all")]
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

function Invoke-Discovery {
    Write-Host "[discovery] whoami, net user, net localgroup, systeminfo, ipconfig /all" -ForegroundColor Cyan
    whoami.exe /all | Out-Null
    net.exe user | Out-Null
    net.exe localgroup | Out-Null
    systeminfo.exe | Out-Null
    ipconfig.exe /all | Out-Null
}

function Invoke-Certutil {
    $src = Join-Path $env:TEMP "lab-certutil.txt"
    Write-Host "[certutil] encode + decode $src" -ForegroundColor Cyan
    Set-Content $src "ai-detection-lab test"
    certutil.exe -f -encode $src "$src.b64" | Out-Null
    certutil.exe -f -decode "$src.b64" "$src.out" | Out-Null
    Remove-Item $src, "$src.b64", "$src.out" -ErrorAction SilentlyContinue
}

function Invoke-ScheduledTask {
    $name = "ai-detection-lab-test"
    Write-Host "[schtask] create '$name' (runs once in 2099), delete" -ForegroundColor Cyan
    schtasks.exe /create /tn $name /tr "cmd.exe /c echo ai-detection-lab" /sc once /st 00:00 /sd 01/01/2099 /f | Out-Null
    schtasks.exe /delete /tn $name /f | Out-Null
}

function Invoke-RunKey {
    $key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    Write-Host "[runkey] add + delete value 'ai-detection-lab-test' under $key" -ForegroundColor Cyan
    reg.exe add $key /v ai-detection-lab-test /t REG_SZ /d "cmd.exe /c echo ai-detection-lab" /f | Out-Null
    reg.exe delete $key /v ai-detection-lab-test /f | Out-Null
}

$nonAdmin = { Invoke-BruteForce; Invoke-EncodedPowerShell; Invoke-Discovery; Invoke-Certutil; Invoke-ScheduledTask; Invoke-RunKey }
switch ($Scenario) {
    "bruteforce" { Invoke-BruteForce }
    "localadmin" { Invoke-LocalAdmin }
    "encodedps"  { Invoke-EncodedPowerShell }
    "discovery"  { Invoke-Discovery }
    "certutil"   { Invoke-Certutil }
    "schtask"    { Invoke-ScheduledTask }
    "runkey"     { Invoke-RunKey }
    "nonadmin"   { & $nonAdmin }
    "all"        { & $nonAdmin; Invoke-LocalAdmin }
}
Write-Host "Done. Check Wazuh dashboard > Threat Hunting, filter: rule.groups:lab_detection" -ForegroundColor Green
