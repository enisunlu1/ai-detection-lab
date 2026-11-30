"""Detection-writer agent v1: plain-language description -> Sigma rule -> Wazuh rule, each checked by tools.

Usage:
  python agent/detection_writer.py --task event_log_clear       # one task from samples/detection_tasks.json
  python agent/detection_writer.py --bench                      # every task, writes samples/detection_bench/
  python agent/detection_writer.py --description "..." --slug x # free text (no behaviour test without events)

Loop (max 3 attempts per stage, every failure is fed back to the model):
  1. Sigma: the model drafts YAML; code sets id/author/date, then checks it with
     `sigma check`, the repo's metadata rules, and runs it (pySigma -> SQLite) against
     the task's events: every positive must match, no negative may match.
  2. Wazuh: the model translates the rule; code parses the XML, runs its pcre2 fields
     (Python re) against the same events as Wazuh decodes them (doubled backslashes),
     then loads it into the lab manager with `wazuh-analysisd -t`.
  3. Output: files for a human to review and commit on a branch. The agent never
     commits, pushes, merges or deploys.
Firing the rule on a real endpoint (simulation -> alert) is still a manual step in v1.
"""
import argparse
import datetime
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
TASKS = HERE / "samples" / "detection_tasks.json"
FIELDS = ("Image", "CommandLine", "ParentImage", "User")
# Sigma field -> Wazuh eventchannel field for Security 4688
WAZUH_FIELD = {"win.eventdata.newProcessName": "Image", "win.eventdata.commandLine": "CommandLine",
               "win.eventdata.parentProcessName": "ParentImage", "win.eventdata.subjectUserName": "User"}
CANDIDATE_ID = 100900
MANAGER = "single-node-wazuh.manager-1"
ATTEMPTS = 3

EXAMPLE_SIGMA = (REPO / "detections" / "sigma" / "proc_creation_win_schtasks_create.yml").read_text(encoding="utf-8")
EXAMPLE_WAZUH = """<rule id="100150" level="8">
  <if_group>windows</if_group>
  <field name="win.system.eventID">^4688$</field>
  <field name="win.eventdata.newProcessName" type="pcre2">(?i)\\\\schtasks\\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)[-/]create\\b</field>
  <description>[lab] Scheduled task created from the command line by $(win.eventdata.subjectUserName)</description>
  <mitre>
    <id>T1053.005</id>
  </mitre>
</rule>"""

SIGMA_SYSTEM = f"""You are a detection engineer. Write ONE Sigma rule in YAML for the behaviour the user describes.
Rules:
- logsource must be: category: process_creation, product: windows
- Use only these fields: {", ".join(FIELDS)}, with modifiers like |endswith, |contains, |contains|all, |startswith
- Include title, description, tags (attack tactic and attack.tNNNN technique), falsepositives (list), level
- Prefer matching the executable with Image|endswith and the action with CommandLine|contains
- Output only the YAML, no explanation.
Example of a rule in this repo:
{EXAMPLE_SIGMA}"""

WAZUH_SYSTEM = f"""Translate the Sigma rule into ONE Wazuh rule (XML, a single <rule> element).
Rules:
- id="{CANDIDATE_ID}", start with <if_group>windows</if_group> and <field name="win.system.eventID">^4688$</field>
- Fields: win.eventdata.newProcessName (Image), win.eventdata.commandLine (CommandLine),
  win.eventdata.parentProcessName (ParentImage), win.eventdata.subjectUserName (User)
- Field values are PCRE2 regexes with type="pcre2" and (?i). Escape backslashes and dots.
  Windows paths may arrive with doubled backslashes, so match a path separator with \\\\+
- A Sigma list of values is an alternation (a|b). Sigma "not" becomes a field with negate="yes".
- Description starts with [lab]. Add <mitre><id>Txxxx</id></mitre>.
- Output only the XML, no explanation.
Example:
{EXAMPLE_WAZUH}"""


def ask(system: str, messages: list, model: str, url: str) -> str:
    body = json.dumps({"model": model, "stream": False, "options": {"temperature": 0},
                       "messages": [{"role": "system", "content": system}, *messages]}).encode()
    req = urllib.request.Request(f"{url}/api/chat", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read())["message"]["content"]


def strip_fences(text: str) -> str:
    m = re.search(r"```(?:ya?ml|xml)?\s*\n(.*?)```", text, re.S)
    return (m.group(1) if m else text).strip()


# ---------- Sigma stage ----------

def finalize_sigma(text: str) -> str:
    """Fields the model should not invent: id, author, date, status."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError("the output is not a YAML mapping (one Sigma rule)")
    doc = {"title": doc.pop("title", None), "id": str(uuid.uuid4()), "status": "experimental",
           "description": doc.pop("description", None), "author": "detection-writer agent (needs human review)",
           "date": datetime.date.today().isoformat(), **{k: v for k, v in doc.items() if k not in ("id", "status", "author", "date")}}
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def sigma_problems(text: str) -> list:
    """sigma check + the repo's metadata rules (same as tests/test_sigma_rules.py)."""
    problems = []
    try:
        rules = SigmaCollection.from_yaml(text).rules
    except Exception as e:  # pySigma raises many error types for bad rules
        return [f"pySigma cannot parse the rule: {e}"]
    if len(rules) != 1:
        return [f"expected exactly one rule, got {len(rules)}"]
    rule = rules[0]
    if (rule.logsource.category, rule.logsource.product) != ("process_creation", "windows"):
        problems.append("logsource must be category: process_creation, product: windows")
    if not rule.falsepositives:
        problems.append("falsepositives is missing")
    if rule.level is None:
        problems.append("level is missing")
    if not any(t.namespace == "attack" and t.name.startswith("t") for t in rule.tags):
        problems.append("no ATT&CK technique tag (attack.tNNNN)")
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "proc_creation_win_detection_writer_candidate.yml"  # sigma check also judges the file name
        p.write_text(text, encoding="utf-8")
        r = subprocess.run([sys.executable, "-m", "sigma.cli.main", "check", "--fail-on-error", "--fail-on-issues", str(p)],
                           capture_output=True, text=True)
        if r.returncode:
            found = re.findall(r"issue=(\w+).*?(?:tag=(\S+))?$", r.stdout, re.M)
            problems += [f"sigma check: {issue}" + (f" for tag {tag}" if tag else "") for issue, tag in found] \
                or ["sigma check failed: " + r.stdout[-400:]]
            if any(i == "InvalidATTACKTagIssue" for i, _ in found):
                # pySigma checks tags against the current ATT&CK (v18 split defense-evasion and removed some sub-techniques)
                problems.append("valid tactic tags are: " + ", ".join(f"attack.{t}" for t in sorted(mitre_attack.mitre_attack_tactics.values()))
                                + ". If a sub-technique like attack.t1070.001 is rejected, use its parent technique (attack.t1070).")
                hints = technique_candidates(f"{rule.title} {rule.description}")
                if hints:
                    problems.append("real ATT&CK techniques whose names match this rule: " + "; ".join(hints))
    return problems


def technique_candidates(text: str, limit: int = 8) -> list:
    """Look up real techniques by name, so a wrong technique ID is fixed from data, not from the model's memory."""
    stop = {"with", "from", "file", "files", "data", "when", "that", "this", "used", "using", "into", "runs", "rule"}
    words = set(re.findall(r"[a-z]{4,}", text.lower())) - stop
    scored = []
    for tid, name in mitre_attack.mitre_attack_techniques.items():
        weight = sum(len(w) for w in words & set(re.findall(r"[a-z]{4,}", name.lower())))  # longer shared words count more
        if weight:
            scored.append((-weight, tid, name))
    return [f"attack.{tid.lower()} ({name})" for _, tid, name in sorted(scored)[:limit]]


def sigma_matches(text: str, events: list) -> set:
    """Indexes of events the rule matches, by running its SQLite translation."""
    query = sqliteBackend().convert(SigmaCollection.from_yaml(text))[0]
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs (idx INTEGER, {', '.join(FIELDS)})")
    db.executemany(f"INSERT INTO logs VALUES (?, {', '.join('?' * len(FIELDS))})",
                   [(i, *(e.get(f) for f in FIELDS)) for i, e in enumerate(events)])
    return {row[0] for row in db.execute(query)}


def behaviour_problems(matches_fn, text: str, task: dict) -> list:
    if not task.get("positives"):
        return []
    events = task["positives"] + task["negatives"]
    try:
        hit = matches_fn(text, events)
    except Exception as e:
        return [f"the rule could not be run against test events: {e}"]
    n = len(task["positives"])
    missed = [events[i]["CommandLine"] for i in range(n) if i not in hit]
    noisy = [events[i]["CommandLine"] for i in range(n, len(events)) if i in hit]
    return ([f"does NOT match this malicious command line: {c}" for c in missed]
            + [f"wrongly matches this benign command line: {c}" for c in noisy])


# ---------- Wazuh stage ----------

def wazuh_matches(xml_text: str, events: list) -> set:
    rule = ET.fromstring(xml_text)
    checks = []
    for f in rule.findall("field"):
        name = f.get("name")
        if name == "win.system.eventID":
            continue
        if name not in WAZUH_FIELD:
            raise ValueError(f"unsupported field {name}; use one of {', '.join(WAZUH_FIELD)}")
        checks.append((WAZUH_FIELD[name], re.compile(f.text or ""), f.get("negate") == "yes"))
    if not checks:
        raise ValueError("the rule has no field conditions besides the event ID")
    hit = set()
    for i, e in enumerate(events):
        # As Wazuh decodes eventchannel JSON: backslashes in paths arrive doubled.
        wz = {k: (v or "").replace("\\", "\\\\") for k, v in e.items()}
        if all(bool(rx.search(wz.get(field, ""))) != negate for field, rx, negate in checks):
            hit.add(i)
    return hit


def wazuh_problems(xml_text: str) -> list:
    try:
        rule = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return [f"not well-formed XML: {e}"]
    problems = []
    if rule.tag != "rule" or rule.get("id") != str(CANDIDATE_ID):
        problems.append(f'the root element must be <rule id="{CANDIDATE_ID}" ...>')
    if not (rule.get("level") or "").isdigit() or not 0 <= int(rule.get("level")) <= 16:
        problems.append('level must be a number from 0 to 16, e.g. level="10" (Wazuh has no "medium")')
    if rule.find("mitre/id") is None:
        problems.append("missing <mitre><id>")
    for f in rule.findall("field"):
        if f.get("name") != "win.system.eventID" and f.get("type") != "pcre2":
            problems.append(f'field {f.get("name")} needs type="pcre2"')
    return problems


def analysisd_test(xml_text: str) -> list:
    """Load the rule into the lab manager next to the real rules and run wazuh-analysisd -t."""
    path = "/var/ossec/etc/rules/zz_detection_writer_candidate.xml"
    wrapped = f'<group name="lab_candidate,">\n{xml_text}\n</group>\n'
    try:
        subprocess.run(["docker", "exec", "-i", MANAGER, "sh", "-c", f"cat > {path}"], input=wrapped,
                       text=True, check=True, capture_output=True)
        r = subprocess.run(["docker", "exec", MANAGER, "/var/ossec/bin/wazuh-analysisd", "-t"],
                           capture_output=True, text=True)
        if r.returncode:
            return ["wazuh-analysisd -t rejected the rule: " + " ".join(
                l for l in (r.stdout + r.stderr).splitlines() if "ERROR" in l or "CRITICAL" in l)[:600]]
        return []
    except (OSError, subprocess.CalledProcessError) as e:
        return [f"SKIPPED: lab manager not reachable ({e})"]
    finally:
        subprocess.run(["docker", "exec", MANAGER, "rm", "-f", path], capture_output=True)


# ---------- loop ----------

def stage(name, system, first_msg, check, model, url, log):
    """Draft, check, feed problems back. Returns (text, problems) of the last attempt."""
    messages = [{"role": "user", "content": first_msg}]
    text, problems = "", ["no attempt"]
    for attempt in range(1, ATTEMPTS + 1):
        raw = ask(system, messages, model, url)
        try:
            text, problems = check(strip_fences(raw))
        except Exception as e:
            text, problems = strip_fences(raw), [str(e)]
        log.append({"stage": name, "attempt": attempt, "problems": problems})
        print(f"  {name} attempt {attempt}: {'OK' if not problems else '; '.join(problems)[:300]}", flush=True)
        if not problems:
            break
        messages += [{"role": "assistant", "content": raw},
                     {"role": "user", "content": "Fix these problems and output the whole rule again:\n- "
                                                 + "\n- ".join(problems)}]
    return text, problems


def write_detection(task: dict, model: str, url: str) -> dict:
    log = []

    def check_sigma(raw):
        text = finalize_sigma(raw)
        return text, sigma_problems(text) or behaviour_problems(sigma_matches, text, task)

    sigma, sigma_bad = stage("sigma", SIGMA_SYSTEM, task["description"], check_sigma, model, url, log)
    result = {"description": task["description"], "model": model, "sigma": sigma, "sigma_ok": not sigma_bad,
              "wazuh": None, "wazuh_ok": False, "log": log}
    if sigma_bad:
        return result

    def check_wazuh(raw):
        problems = wazuh_problems(raw) or behaviour_problems(wazuh_matches, raw, task)
        return raw, problems or analysisd_test(raw)

    wazuh, wazuh_bad = stage("wazuh", WAZUH_SYSTEM, sigma, check_wazuh, model, url, log)
    result.update(wazuh=wazuh, wazuh_ok=not wazuh_bad)
    return result


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--task")
    g.add_argument("--bench", action="store_true")
    g.add_argument("--description")
    ap.add_argument("--slug", help="file name for --description")
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--ollama", default="http://localhost:11434")
    args = ap.parse_args()

    tasks = {k: v for k, v in json.loads(TASKS.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    if args.description:
        jobs = {args.slug or "candidate": {"description": args.description}}
    else:
        jobs = tasks if args.bench else {args.task: tasks[args.task]}

    out_dir = HERE / "samples" / "detection_bench" / args.model.replace(":", "_")
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {}
    for slug, task in jobs.items():
        print(f"== {slug}: {task['description']}", flush=True)
        res = write_detection(task, args.model, args.ollama)
        (out_dir / f"{slug}.yml").write_text(res["sigma"], encoding="utf-8")
        if res["wazuh"]:
            (out_dir / f"{slug}.xml").write_text(res["wazuh"] + "\n", encoding="utf-8")
        summary[slug] = {k: res[k] for k in ("sigma_ok", "wazuh_ok", "log")}
        print(f"   -> sigma {'PASS' if res['sigma_ok'] else 'FAIL'}, wazuh {'PASS' if res['wazuh_ok'] else 'FAIL'}")
    (out_dir / "results.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(f"\nFiles in {out_dir}. Review them; to propose one, copy it into detections/ on a new branch and open a PR.")


if __name__ == "__main__":
    main()
