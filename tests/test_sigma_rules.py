"""Quality gate for the Sigma rules: every rule must parse and carry the metadata a reviewer expects."""
from pathlib import Path

import pytest
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

RULE_DIR = Path(__file__).resolve().parent.parent / "detections" / "sigma"
RULE_FILES = sorted(RULE_DIR.glob("*.yml"))


def load(path: Path):
    return SigmaCollection.from_yaml(path.read_text(encoding="utf-8")).rules


def test_rules_exist():
    assert RULE_FILES, "no Sigma rules found"


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.name)
def test_rule_metadata(path: Path):
    for rule in load(path):
        assert rule.id, f"{path.name}: missing id"
        assert rule.title and rule.description, f"{path.name}: missing title/description"
        assert rule.level is not None, f"{path.name}: missing level"
        assert rule.falsepositives, f"{path.name}: document false positives - tuning starts here"
        assert any(t.namespace == "attack" for t in rule.tags), f"{path.name}: missing MITRE ATT&CK tag"
        assert isinstance(rule, (SigmaRule, SigmaCorrelationRule))


def test_ids_are_unique():
    ids = [str(r.id) for p in RULE_FILES for r in load(p)]
    assert len(ids) == len(set(ids)), "duplicate rule ids"
