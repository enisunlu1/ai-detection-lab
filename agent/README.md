# Agents

Two agents sit on top of the lab. **The triage agent (v3: re-triage on correlation, structural injection guard) is built and scored on three datasets** ([results](../docs/triage-results.md)); the detection-writer is still a design.

## Quick start: triage agent

Needs Python 3.10+ (standard library only) and [Ollama](https://ollama.com) with `llama3.2:3b`.

```powershell
python agent\triage.py      # verdicts for agent\samples\alerts.jsonl -> agent\samples\verdicts.jsonl
python agent\score.py       # compare with agent\samples\labels.json
```

To build a fresh dataset from your own lab: `simulations\New-TriageDataset.ps1` (about 50 min, no admin rights), then `python agent\export_alerts.py`. The exporter replaces user name, computer name and SIDs with neutral placeholders.

The harder set 2 (benign look-alikes, a password spray, injections that bypass the guard) is in `samples\set2\`:

```powershell
python agent\triage.py --alerts agent\samples\set2\alerts.jsonl --out agent\samples\set2\verdicts.jsonl
python agent\score.py --verdicts agent\samples\set2\verdicts.jsonl --labels agent\samples\set2\labels.json
```

Set 3 (`samples\set3\`, same commands with `set3`) is the held-out test for the fixes made after set 2. Rebuild a set with `New-TriageDataset.ps1 -Set 2` or `-Set 3` (about 70 min each), then `export_alerts.py --episodes agent\samples\set2\episodes.json --out agent\samples\set2`.

| File | Role |
|---|---|
| `export_alerts.py` | Pull lab alerts from the Wazuh manager, keep needed fields, sanitize, label by episode |
| `triage.py` | Context (same host, previous 10 min) → local LLM → schema validation → injection guard; re-triage of earlier alerts when a correlation fires (`--no-retriage` for v1) |
| `score.py` | Accuracy, false positive rate, missed attack rate, per episode, model alone vs model + guard |
| `samples/` | Sanitized, labelled dataset from the lab; `verdicts.jsonl` (v2) and `verdicts-v1.jsonl` |

## 1. Detection-writer agent

**Input:** a plain-language description of a behaviour, e.g. *"alert when someone clears the Security event log"*.

**Loop:**
1. Draft a Sigma rule (title, logsource, detection, false positives, ATT&CK tags).
2. Run `sigma check` + the repo's tests. Feed errors back and retry (max 3 attempts).
3. Translate to a Wazuh rule and run `wazuh-analysisd -t` in the manager container.
4. Fire the matching simulation and confirm the alert arrives.
5. Open a pull request for **human review**. The agent never merges or deploys on its own.

## 2. Triage agent

**Input:** new Wazuh alerts (`alerts.json` / indexer API).

**Output per alert:** `verdict` (true positive / benign / needs review), `confidence`, a 3-line explanation, and the evidence it used (related alerts for the same user/host in the last 24h, rule history).

**Guardrails:**
- Read-only access to Wazuh. No response actions (blocking, disabling users) without a human.
- Alert content is treated as **untrusted data**: usernames, command lines and file names can contain prompt-injection text. The agent prompt separates instructions from alert data, and its output is validated against a JSON schema.
- Every verdict is logged so it can be scored against ground truth.

## How it will be measured

The simulations generate labelled events (we know which ones are "attacks"). The triage agent's verdicts are compared to those labels to report precision/recall and the false-positive rate, plus where and why it was wrong.
