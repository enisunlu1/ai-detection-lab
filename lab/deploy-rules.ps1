<#
.SYNOPSIS
  Copies detections\wazuh\local_rules.xml into the Wazuh manager container,
  checks the configuration and restarts the manager.
#>
$ErrorActionPreference = "Stop"
$Rules = Join-Path $PSScriptRoot "..\detections\wazuh\local_rules.xml"
$Compose = Join-Path $PSScriptRoot "wazuh-docker\single-node\docker-compose.yml"

$Manager = docker compose -f $Compose ps -q wazuh.manager
if (-not $Manager) { throw "Wazuh manager container is not running. Run .\setup-wazuh.ps1 first." }

Write-Host "==> Copying rules into $Manager" -ForegroundColor Cyan
docker cp $Rules "${Manager}:/var/ossec/etc/rules/local_rules.xml"
docker exec $Manager chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml

Write-Host "==> Validating configuration" -ForegroundColor Cyan
docker exec $Manager /var/ossec/bin/wazuh-analysisd -t
if ($LASTEXITCODE -ne 0) { throw "Rule validation failed - manager NOT restarted." }

Write-Host "==> Restarting manager" -ForegroundColor Cyan
docker exec $Manager /var/ossec/bin/wazuh-control restart
Write-Host "Rules deployed." -ForegroundColor Green
