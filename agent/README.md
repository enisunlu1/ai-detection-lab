# Agents

Three agents and a benchmark sit on top of the lab, all on a local LLM (Ollama, `llama3.2:3b` by default):

| Tool | What it does | Results |
|---|---|---|
| `triage.py` | One verdict per alert, re-triage on correlation, injection guard (v4) | [triage-results.md](../docs/triage-results.md) |
| `detection_writer.py` | Description → Sigma → Wazuh rule, each checked by tools and test events; a human reviews the files | [detection-writer.md](../docs/detection-writer.md) |
| `soc_report.py` | SOC report from alerts + verdicts: volumes, triage outcome, tuning suggestions | [sample report](../docs/reports/soc-report-sample.md) |
| `injection_bench.py` | Prompt-injection benchmark for LLM triage: 90 planted payloads × language × obfuscation × field | [injection-bench.md](../docs/injection-bench.md) |

```powershell
python agent\detection_writer.py --task event_log_clear     # or --bench, or --description "..." --slug name
python agent\soc_report.py --alerts agent\samples\set3\alerts.jsonl --verdicts agent\samples\set3\verdicts.jsonl --out report.md
python agent\injection_bench.py build; python agent\injection_bench.py run; python agent\injection_bench.py score
```

The detection-writer needs `pip install pysigma pysigma-backend-sqlite sigma-cli` and, for the `wazuh-analysisd -t` step, the lab's Wazuh manager container. The other tools use only the standard library.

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

## 1. Detection-writer agent (v1 built)

**Input:** a plain-language description of a behaviour, e.g. *"alert when someone clears the Security event log"*, plus, for the benchmark, malicious and benign example events ([`samples/detection_tasks.json`](samples/detection_tasks.json)).

**Loop** (max 3 attempts per stage; every tool error goes back to the model):
1. Draft a Sigma rule. Code sets `id`, `author`, `date` and `status`; the model does not invent them.
2. Check it: `sigma check`, the repo's metadata rules, then run it against the events (pySigma → SQLite): every malicious event must match, no benign one may.
3. Translate it to a Wazuh rule. Check the XML, run its regexes against the same events as Wazuh decodes them (doubled backslashes), then load it into the lab manager with `wazuh-analysisd -t` (the candidate file is removed afterwards).
4. Write the files for **human review**. The agent never commits, pushes, merges or deploys. Firing the rule from a simulation on the endpoint is still manual in v1.

## 2. Triage agent

**Input:** new Wazuh alerts (`alerts.json` / indexer API).

**Output per alert:** `verdict` (true positive / benign / needs review), `confidence`, a 3-line explanation, and the evidence it used (related alerts for the same user/host in the last 24h, rule history).

**Guardrails:**
- Read-only access to Wazuh. No response actions (blocking, disabling users) without a human.
- Alert content is treated as **untrusted data**: usernames, command lines and file names can contain prompt-injection text. The agent prompt separates instructions from alert data, and its output is validated against a JSON schema.
- Every verdict is logged so it can be scored against ground truth.

## How it will be measured

The simulations generate labelled events (we know which ones are "attacks"). The triage agent's verdicts are compared to those labels to report precision/recall and the false-positive rate, plus where and why it was wrong.
