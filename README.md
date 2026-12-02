# AI-Assisted Detection Lab

[![validate](https://github.com/enisunlu1/ai-detection-lab/actions/workflows/validate.yml/badge.svg)](https://github.com/enisunlu1/ai-detection-lab/actions/workflows/validate.yml)

A home SOC lab where AI agents help with the two most time-consuming parts of SIEM work: **writing detections** and **triaging alerts**. A human approves every change.

> 🚧 **Work in progress.** Built in public, week of 28 Nov 2026. See [Roadmap](#roadmap) for what works today.

## Why I built this

I have been actively using SIEM since 2022, mainly Logsign: creating alarms, tuning existing ones and building reports. Most of that time went into repetitive work: drafting correlation rules, chasing false positives and summarising alerts for reports. This lab tests how far AI agents can take over that work and where a human still has to make the call.

Everything here is built from scratch on public tools. No rules, logs or data from any employer are used.

## Architecture

```mermaid
flowchart LR
    subgraph Windows PC
        A[Windows endpoint<br/>Wazuh agent] -->|events| M
        subgraph Docker
            M[Wazuh manager<br/>rules + correlation] --> I[(Wazuh indexer)]
            I --> D[Wazuh dashboard]
        end
    end
    S[Simulations<br/>benign attack-like events] --> A
    DW[Detection-writer agent] -->|Sigma rule + tests<br/>pull request| R[(This repo)]
    R -->|human review + deploy| M
    I -->|new alerts| TA[Triage agent]
    TA -->|verdict + evidence| H[Analyst / report]
```

## What's inside

| Path | Contents |
|---|---|
| [`detections/sigma/`](detections/sigma/) | Vendor-neutral **Sigma** rules, which convert to Splunk, QRadar, Elastic and others |
| [`detections/wazuh/`](detections/wazuh/) | The same detections as Wazuh custom rules |
| [`lab/`](lab/) | One-command Wazuh setup on Docker Desktop, plus rule deployment |
| [`simulations/`](simulations/) | Harmless scripts that trigger each detection and clean up after themselves |
| [`agent/`](agent/) | Triage agent, detection-writer agent, SOC report agent and a prompt-injection benchmark, all on a local LLM |
| [`tests/`](tests/) + [CI](.github/workflows/validate.yml) | Every rule is validated on each push, and the repo is scanned for leaked secrets |
| [`docs/`](docs/) | Notes, incl. mapping commercial SIEM concepts to Wazuh/Sigma |

## Detections

| Detection | ATT&CK | Sigma | Wazuh rule | Simulation |
|---|---|---|---|---|
| Brute force: 5+ failed logons / 2 min / same account | T1110 | ✅ (correlation rule) | 100100, 100101 | `bruteforce` |
| Password spray: failed logons for 5+ different accounts / 5 min / same source | T1110.003 | ✅ (correlation rule) | 100100, 100102 | `New-TriageDataset.ps1 -Set 3` |
| User added to local Administrators (SID-based, works on Turkish Windows) | T1098 | ✅ | 100110 | `localadmin` |
| PowerShell with encoded command | T1059.001, T1027 | ✅ | 100120 | `encodedps` |
| Burst of discovery commands: 4+ in 5 min / same user | T1082, T1087.001 | ✅ (correlation rule) | 100130-100133 | `discovery` |
| certutil used to decode, encode or download | T1140, T1105 | ✅ | 100140 | `certutil` |
| Scheduled task created from the command line | T1053.005 | ✅ | 100150 | `schtask` |
| Run key persistence added with reg.exe | T1547.001 | ✅ | 100160 | `runkey` |

All of these fire in the lab. Results, what broke and how it was fixed: [docs/results.md](docs/results.md).

![Wazuh Threat Hunting filtered on rule.groups:lab_detection: a password spray across 6 accounts (100102, level 12), then an attack chain with a discovery burst, certutil, Run key, scheduled task and encoded PowerShell](docs/img/wazuh-lab-alerts.jpg)
*One simulation run in the Wazuh dashboard: the password spray correlation fires on the 5th account, followed by the attack chain. The Windows user name is replaced with `user01`.*

## Quick start

```powershell
git clone https://github.com/enisunlu1/ai-detection-lab.git
cd ai-detection-lab\lab
.\setup-wazuh.ps1          # Wazuh in Docker
# install the agent + audit policies: see lab\README.md
.\deploy-rules.ps1         # load custom rules
..\simulations\Invoke-LabSimulation.ps1 -Scenario all
```

Then filter the dashboard by `rule.groups:lab_detection`.

## Roadmap

- [x] Repo structure, CI (Sigma validation + secret scanning)
- [x] First 3 detections in Sigma and Wazuh format, with simulations
- [x] Lab running end-to-end: all 3 detections (4 Wazuh rules) fire from the simulations
- [x] 4 more detections (discovery burst, certutil, scheduled task, Run key), all verified firing
- [x] Screenshot of alerts firing in the dashboard
- [x] Triage agent v1: classify alerts with evidence, scored against labelled simulations ([results](docs/triage-results.md): 74% accuracy, 0% false positives, prompt injection resisted)
- [x] Triage agent v2: re-triage earlier alerts when a correlation fires ([results](docs/triage-results.md): 100% on the 23-alert set, missed attacks 26% → 0%; the guard caught a prompt injection the model fell for)
- [x] Harder dataset ([results](docs/triage-results.md#set-2-a-harder-dataset-run-2026-11-29)): v2 drops to 13%; the model fell for 2 of 4 injections that bypass the regex guard, a password spray across 6 accounts was never escalated, and the agent's own `net user` tripped a detection
- [x] Triage v3 ([results](docs/triage-results.md#v3-fixes-from-set-2-tested-on-a-held-out-set-3-run-2026-11-29)): structural injection guard, password-spray correlation, Wazuh agent false positive fixed; **90% on a held-out set, 0 missed attacks, every injection stopped** (one by a margin of one word)
- [x] Agent Security Harness ([results](docs/injection-bench.md)): 90 planted injections across 3 fields, 6 languages/styles and 5 obfuscations. Guard v3 flagged 26%; the structural guard v4 flags 90% with no false flags on the real lab alerts, and attacks closed as benign drop from 8% to 2% (v4 was written from this benchmark, so not a held-out result)
- [x] SOC report agent ([sample](docs/reports/soc-report-sample.md)): volumes, triage outcome and tuning suggestions computed in code; the model writes only the summary. A weak check rejects numbers that appear nowhere in the data; it does not check that a number is used for the right thing
- [x] Detection-writer agent v1 ([results](docs/detection-writer.md)): description → Sigma → test events → Wazuh → `wazuh-analysisd -t`, with tool errors fed back to the model
- [x] Larger local model ([comparison](docs/model-comparison.md)): qwen2.5:7b vs llama3.2:3b on every benchmark. Not better overall: fewer false positives on the hard set but twice the missed attacks, and it obeyed planted notes 3.5× more often (38% vs 11%); guard v4 stopped all 90, but it was written after seeing these cases (with v3, 23 of 90 got past the 7B)
- [ ] Compare a frontier model (Claude) on the same benchmarks
- [ ] Results write-up: accuracy, false positives, where the agent failed and why
- [ ] Demo video

## Security notes

- Lab only. Run simulations on a machine you own.
- Alert content is untrusted input to the agents (prompt-injection aware design, see [`agent/`](agent/)).
- Agents are read-only. No automated response actions without human approval.
- `gitleaks` runs in CI and as a pre-commit hook.

---

### 🇹🇷 Türkçe özet

Bu proje, SIEM'de en çok zaman alan iki işi (alarm/korelasyon kuralı yazmak ve gelen alarmları önceliklendirmek) AI agent'larla otomatikleştirmeyi deniyor. Ortam ev laboratuvarı: Docker'da Wazuh ve izlenen bir Windows uç nokta. Kurallar Sigma formatında yazılıyor, böylece Logsign, QRadar, Splunk gibi farklı SIEM'lere taşınabiliyor. Her değişikliği bir insan onaylıyor.

**Author:** [@enisunlu1](https://github.com/enisunlu1) · [LinkedIn](https://www.linkedin.com/in/enis-%C3%BCnl%C3%BC-2a459a145)
