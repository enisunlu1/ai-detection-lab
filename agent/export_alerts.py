"""Export lab alerts from the Wazuh manager into a small, sanitized JSONL file.

Usage:  python agent/export_alerts.py [--episodes agent/samples/episodes.json]

Keeps only the fields the triage agent needs, replaces the real user name, computer
name and account SIDs with placeholders, and labels each alert with the episode it
fell into (see simulations/New-TriageDataset.ps1). Alerts outside every episode are dropped.
"""
import argparse
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTAINER = "single-node-wazuh.manager-1"
ALERTS = "/var/ossec/logs/alerts/alerts.json"


def parse_ts(ts: str) -> datetime:
    # Wazuh: 2026-11-28T13:43:15.874+0000 ; PowerShell "o": 2026-11-28T13:43:15.8740000Z
    ts = ts.replace("Z", "+00:00")
    ts = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", ts)
    ts = re.sub(r"\.(\d{6})\d+", r".\1", ts)
    return datetime.fromisoformat(ts)


def unescape(value: str) -> str:
    """Wazuh's eventchannel decoder keeps Windows strings JSON-escaped (\\\\ and \\")."""
    return value.replace('\\"', '"').replace("\\\\", "\\")


def sanitizer(user: str, host: str):
    rules = [
        (re.compile(r"S-1-5-21-\d+-\d+-\d+-(\d+)"), r"S-1-5-21-REDACTED-\1"),
        # neutral placeholders: names like "labuser" made the model call everything a harmless lab test
        (re.compile(re.escape(host), re.I), "WS01"),
        (re.compile(rf"\b{re.escape(user)}\b"), "user01"),
        (re.compile(r"^\[lab\] "), ""),
    ]

    def clean(text: str) -> str:
        for pattern, repl in rules:
            text = pattern.sub(repl, text)
        return text
    return clean


def compact(alert: dict, clean) -> dict:
    ed = alert.get("data", {}).get("win", {}).get("eventdata", {})
    sysd = alert.get("data", {}).get("win", {}).get("system", {})
    get = lambda k: clean(unescape(ed.get(k, ""))) or None  # noqa: E731
    return {
        "id": alert["id"],
        "timestamp": alert["timestamp"],
        "rule": {
            "id": alert["rule"]["id"],
            "level": alert["rule"]["level"],
            "description": clean(unescape(alert["rule"]["description"])),
            "mitre": alert["rule"].get("mitre", {}).get("id", []),
        },
        "host": clean(sysd.get("computer", "")),
        "event_id": sysd.get("eventID"),
        "user": get("subjectUserName"),
        "target_user": get("targetUserName"),
        "process": get("newProcessName"),
        "parent_process": get("parentProcessName"),
        "command_line": get("commandLine"),
        "member_sid": get("memberSid"),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", default=HERE / "samples" / "episodes.json")
    ap.add_argument("--out", default=HERE / "samples")
    args = ap.parse_args()

    episodes = json.loads(Path(args.episodes).read_text(encoding="utf-8-sig"))
    for ep in episodes:
        ep["_start"], ep["_end"] = parse_ts(ep["start"]), parse_ts(ep["end"])

    raw = subprocess.run(["docker", "exec", CONTAINER, "cat", ALERTS],
                         capture_output=True, text=True, encoding="utf-8", check=True).stdout
    clean = sanitizer(os.environ.get("USERNAME", "user"), os.environ.get("COMPUTERNAME", "host"))

    alerts, labels = [], {}
    for line in raw.split("\n"):  # not splitlines(): it also splits on \x85,   inside event text
        if not line.strip():
            continue
        a = json.loads(line)
        if "lab_detection" not in a["rule"].get("groups", []):
            continue
        ts = parse_ts(a["timestamp"])
        ep = next((e for e in episodes if e["_start"] <= ts <= e["_end"]), None)
        if ep:
            alerts.append(compact(a, clean))
            labels[a["id"]] = {"episode": ep["name"], "label": ep["label"], "accept": ep["accept"]}

    out = Path(args.out)
    out.mkdir(exist_ok=True)
    (out / "alerts.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts), encoding="utf-8")
    (out / "labels.json").write_text(json.dumps(labels, indent=2), encoding="utf-8")
    print(f"exported {len(alerts)} alerts from {len(episodes)} episodes to {out}")


if __name__ == "__main__":
    main()
