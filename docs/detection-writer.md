# Detection-writer agent v1: results (run 2026-11-30)

[`agent/detection_writer.py`](../agent/detection_writer.py) turns a plain-language description into a Sigma rule and a Wazuh rule. Every draft goes through tools, and each tool error is sent back to the model (max 3 attempts per stage):

1. `sigma check` and the repo's metadata rules (ATT&CK tag, false positives, level, logsource).
2. Behaviour: the rule is converted to SQL with pySigma's SQLite backend and run against the task's events. Every malicious event must match and no benign look-alike may match.
3. Wazuh: XML and level checks. The rule's PCRE2 fields are run against the same events, with backslashes doubled as Wazuh decodes them. Then the rule is loaded into the lab manager with `wazuh-analysisd -t`.

The benchmark has 6 behaviours the repo has no rule for ([`detection_tasks.json`](../agent/samples/detection_tasks.json)): shadow copy deletion, event log clearing, local user creation, mshta from a URL, bitsadmin download, and a Defender exclusion. Each has 2 malicious and 2 benign example events. Model: `llama3.2:3b`. Outputs are in [`agent/samples/detection_bench/`](../agent/samples/detection_bench/).

## Score

| Task | Sigma (all checks) | Wazuh (all checks) | What failed last |
|---|---|---|---|
| shadow_copy_delete | ❌ | - | Missed `vssadmin delete shadows` |
| event_log_clear | ❌ | - | Matched neither malicious event |
| local_user_created | ✅ (2nd attempt) | ❌ | Wazuh regex missed both malicious events |
| mshta_remote | ✅ | ❌ | Wazuh regex missed both malicious events |
| bitsadmin_download | ❌ | - | Missed `/transfer ... /download` |
| defender_exclusion | ❌ | - | Malformed `tags` three times |
| **Total** | **2 / 6** | **0 / 6** | |

## What this shows

1. **The checks work.** No broken rule was marked as passing. Each failure carries a specific reason, for example *"does NOT match this malicious command line: wevtutil cl Security"*.
2. **The 3B model copies the example instead of reasoning.** The prompt shows the repo's scheduled-task rule:
   - Four of six drafts carried its technique `T1053.005`.
   - The Wazuh drafts kept its `schtasks.exe` field and added Sigma's `logsource`/`detection` blocks as XML.
   - The feedback loop fixed format errors but rarely fixed logic.
3. **Passing every check is not the same as being right.** Both rules that passed would be bad to merge:
   - **mshta:** tagged `T1053.005` (scheduled task) instead of `T1218.005` (mshta). No tool can know which technique a rule *means*.
   - **local user creation:** fires on any command line containing `/add`. It passed only because none of the 4 test events has another `/add` (`net localgroup ... /add` would also match).

   The tests are only as good as their events, and a human review step is still required. The agent writes files for review and never commits, merges or deploys.
4. **A real trap the loop handles: ATT&CK moved.** pySigma validates tags against the current ATT&CK, where `defense-evasion` is split into `stealth` and `defense-impairment` and sub-techniques such as `T1070.001` are gone. The agent's feedback lists the valid tactics. We hit the same issue by hand earlier in this lab.

**Next:** run the same 6 tasks with a larger model (a 7-8B coder model locally, and Claude) to separate "the loop is weak" from "the model is small". Add more benign look-alike events per task, so rules like the `/add` one fail as they should.
