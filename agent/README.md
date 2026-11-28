# Agents (in progress)

Two agents sit on top of the lab. Design first, code next.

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
