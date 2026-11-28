# Lab setup

The lab runs entirely on one Windows PC:

- **Wazuh manager, indexer, dashboard** run in Docker Desktop (official `wazuh-docker` single-node, pinned to v4.14.11).
- **Wazuh agent** is installed on the Windows host itself, so the PC is both the SIEM and the monitored endpoint.

## 1. Start Wazuh

```powershell
cd lab
.\setup-wazuh.ps1
```

Open https://localhost and log in (the default credentials are in `wazuh-docker\single-node\docker-compose.yml`; change them).

## 2. Install the Windows agent and audit policies

In an **Administrator** PowerShell:

```powershell
.\install-agent.ps1
```

It downloads the official agent MSI, checks its Wazuh, Inc. signature, installs it pointing at the local manager, and enables the audit policies the rules need: failed logons (4625), group membership changes (4732) and process creation with command line (4688). Policies are set by GUID because subcategory names are localized on non-English Windows.

The agent should appear as **Active** in the dashboard within a minute.

## 3. Deploy the custom rules

```powershell
.\deploy-rules.ps1
```

## 4. Generate test events

See [`../simulations/`](../simulations/).

## Stopping / resetting

```powershell
cd lab\wazuh-docker\single-node
docker compose down        # stop, keep data
docker compose down -v     # stop and wipe all indexed data
```
