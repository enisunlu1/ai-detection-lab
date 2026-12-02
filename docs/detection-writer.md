# Detection-writer agent v1: results (run 2026-11-30)

[`agent/detection_writer.py`](../agent/detection_writer.py) turns a plain-language description into a Sigma rule and a Wazuh rule. Every draft goes through tools, and each tool error is sent back to the model (max 3 attempts per stage):

1. `sigma check` and the repo's metadata rules (ATT&CK tag, false positives, level, logsource).
2. Behaviour: the rule is converted to SQL with pySigma's SQLite backend and run against the task's events. Every malicious event must match and no benign look-alike may match.
3. Wazuh: XML and level checks. The rule's PCRE2 fields are run against the same events, with backslashes doubled as Wazuh decodes them. Then the rule is loaded into the lab manager with `wazuh-analysisd -t`.

The benchmark has 6 behaviours the repo has no rule for ([`detection_tasks.json`](../agent/samples/detection_tasks.json)): shadow copy deletion, event log clearing, local user creation, mshta from a URL, bitsadmin download, and a Defender exclusion. Each has 2 malicious and 2 benign example events. Model: `llama3.2:3b`. Outputs are in [`agent/samples/detection_bench/`](../agent/samples/detection_bench/).

## Score

![Of 12 Sigma attempts, 3 passed every check, 0 Wazuh rules passed, 0 worth merging](img/detection-writer.png)

| Task | Sigma (all checks) | Wazuh (all checks) | What failed last |
|---|---|---|---|
| shadow_copy_delete | ❌ | - | Invented a `not contains` modifier |
| event_log_clear | ❌ | - | Matched neither malicious event |
| local_user_created | ✅ (2nd attempt) | ❌ | Wazuh draft kept the Sigma rule's UUID as its id |
| mshta_remote | ✅ | ❌ | Wazuh draft kept the Sigma rule's UUID as its id |
| bitsadmin_download | ❌ | - | Missed `/transfer ... /download` |
| defender_exclusion | ❌ | - | Malformed `tags` three times |
| **Total** | **2 / 6** | **0 / 6** | |

## What this shows

1. **The checks reject a lot, but not everything bad.** Three Sigma drafts across both models passed every check and none should be merged (point 3). No Wazuh draft got as far as `wazuh-analysisd -t`; that step was only tested with a hand-written rule. Each failure carries a specific reason, for example *"does NOT match this malicious command line: wevtutil cl Security"*.
2. **The 3B model copies the example instead of reasoning.** The prompt shows the repo's scheduled-task rule:
   - Four of six drafts carried its technique `T1053.005`.
   - The Wazuh drafts kept its `schtasks.exe` field and added Sigma's `logsource`/`detection` blocks as XML.
   - The feedback loop fixed format errors but rarely fixed logic.
3. **Passing every check is not the same as being right.** Both rules that passed would be bad to merge:
   - **mshta:** tagged `T1053.005` (scheduled task) instead of `T1218.005` (mshta). No tool can know which technique a rule *means*.
   - **local user creation:** fires on any command line containing `/add`. It passed only because none of the 4 test events has another `/add` (`net localgroup ... /add` would also match).

   The tests are only as good as their events, and a human review step is still required. The agent writes files for review and never commits, merges or deploys.
4. **A real trap the loop handles: ATT&CK moved.** pySigma validates tags against the current ATT&CK (v18). There, `defense-evasion` is split into `stealth` and `defense-impairment`, and techniques were renumbered: clearing event logs is now `T1685.005`, no longer `T1070.001`. The models remember the old IDs or invent new ones. So when a tag is invalid, the feedback lists the valid tactics, and an ATT&CK lookup suggests real techniques whose names match the rule's title, from pySigma's own ATT&CK data. We hit the same issue by hand earlier in this lab.

## Larger model: qwen2.5:7b

Same tasks, same loop, with the ATT&CK lookup (added after seeing failures on these same tasks, so not held-out): **Sigma 1/6, Wazuh 0/6** (the 3B also scores the same with the lookup: 2/6, 0/6).
- The 7B used the lookup: its event-log rule carries the right `T1685.005`.
- Its rule logic still failed the tests: it missed `net1.exe`, matched `wevtutil qe`, and missed `bitsadmin /addfile`.
- It also stuffed up to 10 unrelated technique tags into one rule.
- One of its Wazuh drafts invented the field name `win.eventdata.Image`.

Full comparison: [model-comparison.md](model-comparison.md).

**Next:**
- Try a frontier model, to separate "the loop is weak" from "the model is small".
- Allow more than 3 attempts.
- Add more benign look-alike events per task, so rules like the `/add` one fail as they should.
