<#
.SYNOPSIS
  Brings up a single-node Wazuh stack (manager + indexer + dashboard) in Docker Desktop.

.NOTES
  Requirements: Windows 10/11, Docker Desktop (WSL2 backend), Git, ~8 GB free RAM.
  Run from this folder in PowerShell:  .\setup-wazuh.ps1
#>
$ErrorActionPreference = "Stop"
$WazuhVersion = "v4.14.11"
$LabDir = $PSScriptRoot
$RepoDir = Join-Path $LabDir "wazuh-docker"   # git-ignored, not part of this repo

Write-Host "==> Checking prerequisites" -ForegroundColor Cyan
foreach ($cmd in "docker", "git") {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "$cmd not found. Please install it first." }
}
docker info *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker Desktop is not running." }

Write-Host "==> Setting vm.max_map_count for the Wazuh indexer (OpenSearch needs it)" -ForegroundColor Cyan
wsl -d docker-desktop sysctl -w vm.max_map_count=262144

if (-not (Test-Path $RepoDir)) {
    Write-Host "==> Cloning official wazuh-docker $WazuhVersion" -ForegroundColor Cyan
    git clone --depth 1 --branch $WazuhVersion https://github.com/wazuh/wazuh-docker.git $RepoDir
}

Push-Location (Join-Path $RepoDir "single-node")
try {
    if (-not (Test-Path ".\config\wazuh_indexer_ssl_certs\root-ca.pem")) {
        Write-Host "==> Generating TLS certificates" -ForegroundColor Cyan
        docker compose -f generate-indexer-certs.yml run --rm generator
    }
    Write-Host "==> Starting Wazuh (first start takes a few minutes)" -ForegroundColor Cyan
    docker compose up -d
    docker compose ps
}
finally { Pop-Location }

Write-Host ""
Write-Host "Dashboard: https://localhost  (self-signed certificate warning is expected)" -ForegroundColor Green
Write-Host "Default login is in wazuh-docker\single-node\docker-compose.yml - change it before exposing anything." -ForegroundColor Yellow
Write-Host "Next: install the Windows agent (see lab\README.md), then run .\deploy-rules.ps1"
