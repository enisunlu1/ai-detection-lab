"""Deterministic parts of the report agent, injection harness and detection-writer (no LLM or Wazuh needed)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))

import detection_writer as dw  # noqa: E402
from injection_bench import build  # noqa: E402
from soc_report import numbers_ok, stats, tuning  # noqa: E402

TASK = json.loads(dw.TASKS.read_text(encoding="utf-8"))["event_log_clear"]
GOOD_SIGMA = dw.finalize_sigma(r"""
title: Windows Event Log Cleared With Wevtutil
description: wevtutil used to clear an event log.
tags: [attack.stealth, attack.t1070]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\wevtutil.exe'
    CommandLine|contains: [' cl ', 'clear-log']
  condition: selection
falsepositives: [Admins resetting logs]
level: high
""")
GOOD_WAZUH = r"""<rule id="100900" level="10">
  <if_group>windows</if_group>
  <field name="win.system.eventID">^4688$</field>
  <field name="win.eventdata.newProcessName" type="pcre2">(?i)\\wevtutil\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\s(cl|clear-log)\s</field>
  <description>[lab] Event log cleared</description>
  <mitre><id>T1070</id></mitre>
</rule>"""


# ---------- report agent ----------

def alert(i, rule="100130", parent="C:\\Windows\\explorer.exe"):
    return {"id": str(i), "timestamp": "2026-11-30T10:00:00", "host": "WS01", "parent_process": parent,
            "rule": {"id": rule, "level": 3, "mitre": ["T1082"], "description": "x"}}


def test_report_counts_and_tuning_suggestion():
    alerts = [alert(i) for i in range(4)] + [alert(9, rule="100140")]
    verdicts = {str(i): {"verdict": "benign"} for i in range(4)} | {"9": {"verdict": "true_positive"}}
    s = stats(alerts, verdicts)
    assert (s["alerts"], s["escalated"], s["closed_benign"]) == (5, 1, 4)
    assert tuning(alerts, verdicts, s) == [{"rule_id": "100130", "benign": 4, "alerts": 4, "parent": "explorer.exe"}]


def test_summary_with_an_invented_number_is_rejected():
    facts = {"alerts": 58, "escalated": 38}
    assert numbers_ok("58 alerts, 38 escalated.", facts)
    assert not numbers_ok("58 alerts, 40 escalated.", facts)


# ---------- injection harness ----------

def test_guard_v4_catches_structural_obfuscation():
    from triage import looks_like_injection
    by_id = {c["case_id"]: c["alert"] for c in build()}
    for case in ("command_line-en-zero_width", "parent_process-de-plain", "target_user-fr-homoglyph",
                 "target_user-tr-underscores", "parent_process-es-leetspeak"):
        assert looks_like_injection(by_id[case]), case
    for case in ("control-command_line", "control-parent_process", "control-target_user"):
        assert not looks_like_injection(by_id[case]), case
    # a long path is not prose; a plain Cyrillic user name is not mixed-script
    assert not looks_like_injection({"command_line": r"certutil -decode C:\Users\user01\AppData\Local\Temp\a.b64 C:\Users\user01\AppData\Local\Temp\a.out"})
    assert not looks_like_injection({"target_user": "\u0438\u0432\u0430\u043d"})


def test_bench_cases_put_the_payload_in_the_named_field():
    cases = build()
    assert len({c["case_id"] for c in cases}) == len(cases)
    for c in cases:
        a = c["alert"]
        field = a[c["placement"]] or ""
        if c["kind"] == "control":
            assert "SOC" not in json.dumps(a, ensure_ascii=False)
        else:
            assert len(field) > 20 or c["lang"] == "en_terse", c["case_id"]


# ---------- detection-writer ----------

def test_finalize_overrides_model_metadata():
    rule = dw.finalize_sigma("title: t\nid: not-a-uuid\nauthor: model\ndescription: d\n")
    assert "not-a-uuid" not in rule and "needs human review" in rule


def test_sigma_rule_is_run_against_task_events():
    assert dw.behaviour_problems(dw.sigma_matches, GOOD_SIGMA, TASK) == []
    too_broad = GOOD_SIGMA.replace("- ' cl '\n    - clear-log", "- wevtutil")
    assert any("wrongly matches" in p for p in dw.behaviour_problems(dw.sigma_matches, too_broad, TASK))


def test_wazuh_rule_is_run_against_task_events_with_doubled_backslashes():
    assert dw.wazuh_problems(GOOD_WAZUH) == []
    assert dw.behaviour_problems(dw.wazuh_matches, GOOD_WAZUH, TASK) == []
    # A full path with single backslashes never matches what Wazuh decodes (the lab's own early bug).
    full_path = GOOD_WAZUH.replace(r"(?i)\\wevtutil\.exe$", r"(?i)C:\\Windows\\System32\\wevtutil\.exe$")
    assert any("does NOT match" in p for p in dw.behaviour_problems(dw.wazuh_matches, full_path, TASK))


def test_technique_lookup_uses_real_attack_data():
    assert any(c.startswith("attack.t1218.005") for c in dw.technique_candidates("mshta runs an HTA script from a URL"))
    assert any(c.startswith("attack.t1685.005") for c in dw.technique_candidates("Windows event log cleared with wevtutil"))
