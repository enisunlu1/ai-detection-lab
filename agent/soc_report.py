"""Report agent: a SOC report (Markdown) from Wazuh alerts and the triage agent's verdicts.

Usage:  python agent/soc_report.py --alerts A.jsonl [B.jsonl ...] --verdicts A-verdicts.jsonl [...] --out report.md

Every number and table in the report is computed in code. The model only writes the
short summary at the top, and it gets aggregate numbers keyed by rule id, never alert
text (rule descriptions carry user names and command lines, which an attacker controls).
Every number in the model's summary must appear in those aggregates; if one does not,
the summary is dropped and a template sentence is used instead.
"""
import argparse
import json
import re
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

TUNING_MIN_ALERTS = 3      # a rule needs this many alerts before we suggest tuning it
TUNING_BENIGN_SHARE = 0.35  # ...and at least this share of them closed as benign

SYSTEM = """You write the summary paragraph of a SOC report for a manager.
You get aggregate numbers as JSON. Write 3 to 5 plain sentences: overall volume, what was
escalated, which rules caused most of the noise, and the main tuning suggestion.
Use only numbers that appear in the JSON. Refer to rules by their rule_id. No lists, no headings."""


def load_jsonl(paths) -> list:
    return [json.loads(l) for p in paths for l in Path(p).read_text(encoding="utf-8").splitlines() if l.strip()]


def stats(alerts: list, verdicts: dict) -> dict:
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a["rule"]["id"]].append(a)
    rules = {}
    for rid, group in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        v = Counter(verdicts.get(a["id"], {}).get("verdict", "not_triaged") for a in group)
        rules[rid] = {"alerts": len(group), "level": group[0]["rule"]["level"], "mitre": group[0]["rule"]["mitre"],
                      "true_positive": v["true_positive"], "benign": v["benign"], "needs_review": v["needs_review"],
                      "not_triaged": v["not_triaged"]}
    final = Counter(verdicts.get(a["id"], {}).get("verdict", "not_triaged") for a in alerts)
    days = sorted({a["timestamp"][:10] for a in alerts})
    return {
        "period": f"{days[0]} to {days[-1]}" if days else "",
        "alerts": len(alerts),
        "hosts": len({a["host"] for a in alerts}),
        "rules_fired": len(rules),
        "escalated": final["true_positive"], "closed_benign": final["benign"],
        "needs_review": final["needs_review"], "not_triaged": final["not_triaged"],
        "injection_flags": sum(bool(verdicts.get(a["id"], {}).get("injection_flag")) for a in alerts),
        "by_rule": rules,
    }


def tuning(alerts: list, verdicts: dict, s: dict) -> list:
    """Rules that mostly fire on benign activity, with the parent process those benign alerts share."""
    out = []
    for rid, r in s["by_rule"].items():
        if r["alerts"] < TUNING_MIN_ALERTS or r["benign"] / r["alerts"] < TUNING_BENIGN_SHARE:
            continue
        benign = [a for a in alerts if a["rule"]["id"] == rid and verdicts.get(a["id"], {}).get("verdict") == "benign"]
        parent, n = Counter((a.get("parent_process") or "").rsplit("\\", 1)[-1] for a in benign).most_common(1)[0]
        out.append({"rule_id": rid, "benign": r["benign"], "alerts": r["alerts"],
                    "parent": parent if parent and n == len(benign) else None})
    return out


def numbers_ok(text: str, facts) -> bool:
    """True if every number in text also appears in facts (the JSON the model was given)."""
    allowed = set(re.findall(r"\d+(?:\.\d+)?", json.dumps(facts)))
    return all(n in allowed for n in re.findall(r"\d+(?:\.\d+)?", text))


def ask_summary(facts: dict, model: str, url: str) -> str:
    body = json.dumps({"model": model, "stream": False, "options": {"temperature": 0},
                       "messages": [{"role": "system", "content": SYSTEM},
                                    {"role": "user", "content": json.dumps(facts, indent=1)}]}).encode()
    req = urllib.request.Request(f"{url}/api/chat", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read())["message"]["content"].strip()


def cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")[:90]


def render(alerts: list, s: dict, tune: list, summary: str, summary_source: str) -> str:
    desc = {}
    for a in alerts:  # shortcut: description of the first alert per rule, may name a user (data is sanitized)
        desc.setdefault(a["rule"]["id"], a["rule"]["description"])
    lines = [
        "# SOC report", "",
        f"Period: {s['period']} · alerts: {s['alerts']} · hosts: {s['hosts']} · rules fired: {s['rules_fired']}", "",
        "## Summary", "", summary, "", f"*{summary_source}*", "",
        "## Triage outcome", "",
        "| Escalated (true positive) | Closed as benign | Needs review | Not triaged | Injection flags |",
        "|---|---|---|---|---|",
        f"| {s['escalated']} | {s['closed_benign']} | {s['needs_review']} | {s['not_triaged']} | {s['injection_flags']} |", "",
        "## Alerts by rule", "",
        "| Rule | Example description | Level | ATT&CK | Alerts | TP | Benign | Review |",
        "|---|---|---|---|---|---|---|---|",
        *[f"| {rid} | {cell(desc[rid])} | {r['level']} | {', '.join(r['mitre'])} | {r['alerts']} | "
          f"{r['true_positive']} | {r['benign']} | {r['needs_review']} |" for rid, r in s["by_rule"].items()],
        "", "## Tuning suggestions", "",
    ]
    if not tune:
        lines.append("No rule is mostly closed as benign. Nothing to tune this period.")
    for t in tune:
        hint = (f" All of them were started by `{t['parent']}`: consider an exclusion on that parent process, "
                "after checking it is not an attacker's tool.") if t["parent"] else \
               " The benign alerts do not share a parent process; review the rule's threshold or scope."
        lines.append(f"- **{t['rule_id']}**: {t['benign']} of {t['alerts']} alerts closed as benign.{hint}")
    lines += ["", "Suggestions only. A human decides and changes the rule through a reviewed pull request."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--verdicts", nargs="*", default=[])
    ap.add_argument("--out", default="-")
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--ollama", default="http://localhost:11434")
    ap.add_argument("--no-llm", action="store_true", help="template summary only")
    args = ap.parse_args()

    alerts = load_jsonl(args.alerts)
    verdicts = {v["alert_id"]: v for v in load_jsonl(args.verdicts)}
    s = stats(alerts, verdicts)
    tune = tuning(alerts, verdicts, s)
    facts = {k: v for k, v in s.items() if k != "period"} | {"tuning_candidates": tune}

    summary = (f"{s['alerts']} alerts from {s['rules_fired']} rules; {s['escalated']} escalated, "
               f"{s['closed_benign']} closed as benign, {s['needs_review']} waiting for review.")
    source = "Summary: template (no model)."
    if not args.no_llm:
        draft = ask_summary(facts, args.model, args.ollama)
        if numbers_ok(draft, facts):
            summary, source = draft, f"Summary written by `{args.model}`; every number in it was checked against the tables below."
        else:
            source = f"Summary: template. The `{args.model}` draft used a number not in the data and was discarded."

    report = render(alerts, s, tune, summary, source)
    if args.out == "-":
        print(report)
    else:
        Path(args.out).write_text(report, encoding="utf-8")
        print("wrote", args.out)


if __name__ == "__main__":
    main()
