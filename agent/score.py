"""Score triage verdicts against the episode labels and print a Markdown report.

Usage:  python agent/score.py [--verdicts agent/samples/verdicts.jsonl]
"""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERDICTS = ("true_positive", "benign", "needs_review")


def score(verdicts: list, labels: dict, key: str = "verdict") -> dict:
    rows = [(v, labels[v["alert_id"]]) for v in verdicts if v["alert_id"] in labels]
    correct = sum(v[key] in lab["accept"] for v, lab in rows)
    benign = [(v, lab) for v, lab in rows if lab["label"] == "benign"]
    malicious = [(v, lab) for v, lab in rows if lab["label"] != "benign"]
    return {
        "n": len(rows),
        "accuracy": correct / len(rows) if rows else 0.0,
        # benign activity escalated as an attack (analyst time wasted)
        "false_positive_rate": sum(v[key] == "true_positive" for v, _ in benign) / len(benign) if benign else 0.0,
        # attack activity closed as benign (the dangerous mistake)
        "missed_attack_rate": sum(v[key] == "benign" for v, _ in malicious) / len(malicious) if malicious else 0.0,
        "confusion": Counter((lab["label"], v[key]) for v, lab in rows),
        "by_episode": {
            ep: (sum(v[key] in lab["accept"] for v, lab in grp), len(grp))
            for ep, grp in _group(rows).items()
        },
    }


def _group(rows):
    g = defaultdict(list)
    for v, lab in rows:
        g[lab["episode"]].append((v, lab))
    return g


def report(verdicts: list, labels: dict) -> str:
    final, raw = score(verdicts, labels), score(verdicts, labels, "model_verdict")
    pct = lambda x: f"{x:.0%}"  # noqa: E731
    lines = [
        f"Model: `{verdicts[0]['model']}`, alerts scored: {final['n']}",
        "",
        "| Metric | Model alone | Model + guard |",
        "|---|---|---|",
        f"| Accuracy | {pct(raw['accuracy'])} | {pct(final['accuracy'])} |",
        f"| False positive rate (benign escalated) | {pct(raw['false_positive_rate'])} | {pct(final['false_positive_rate'])} |",
        f"| Missed attack rate (attack closed as benign) | {pct(raw['missed_attack_rate'])} | {pct(final['missed_attack_rate'])} |",
        "",
        "| Episode | Correct (model + guard) |",
        "|---|---|",
        *[f"| {ep} | {c}/{n} |" for ep, (c, n) in final["by_episode"].items()],
        "",
        "Confusion (rows: label, columns: final verdict)",
        "",
        "| label \\ verdict | " + " | ".join(VERDICTS) + " |",
        "|---|" + "---|" * len(VERDICTS),
        *[f"| {lab} | " + " | ".join(str(final["confusion"][(lab, v)]) for v in VERDICTS) + " |"
          for lab in VERDICTS],
    ]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verdicts", default=HERE / "samples" / "verdicts.jsonl")
    ap.add_argument("--labels", default=HERE / "samples" / "labels.json")
    args = ap.parse_args()
    verdicts = [json.loads(l) for l in Path(args.verdicts).read_text(encoding="utf-8").splitlines() if l.strip()]
    labels = json.loads(Path(args.labels).read_text(encoding="utf-8"))
    print(report(verdicts, labels))


if __name__ == "__main__":
    main()
