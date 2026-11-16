"""Tests for the patch template registry and completeness check against detection rules."""

from pathlib import Path
import yaml

from analyst.patching.registry import get_registry


def test_every_implemented_rule_has_template_or_no_template_entry():
    rules_file = Path(__file__).resolve().parent.parent / "analyst" / "detection" / "rules.yaml"
    rules_data = yaml.safe_load(rules_file.read_text(encoding="utf-8"))
    active_rules = {r["id"] for r in rules_data.get("rules", [])}

    registry = get_registry()
    registered = registry.all_registered_rule_ids()
    no_template = registry.all_no_template_rule_ids()

    covered = registered | no_template
    missing = active_rules - covered

    assert not missing, f"Rules missing from patch template system: {missing}"
    assert len(active_rules) == 40
    assert len(registered) == 38
    assert len(no_template) == 2


def test_no_template_entries_have_valid_reasons():
    registry = get_registry()
    for rule_id in registry.all_no_template_rule_ids():
        info = registry.get_no_template_info(rule_id)
        assert info is not None
        assert "reason" in info
        assert len(info["reason"].strip()) > 20

