import argparse
import json
import sys

import pytest

from normalizer.policy import find_blocking_findings, main, parse_bool


def test_policy_blocks_high_and_critical_findings_in_enabled_categories():
    findings = [
        {"finding_type": "sast", "severity": "high", "title": "High SAST"},
        {"finding_type": "sca", "severity": "critical", "title": "Critical SCA"},
        {"finding_type": "iac", "severity": "medium", "title": "Medium IaC"},
        {"finding_type": "sast", "severity": "low", "title": "Low SAST"},
        {"finding_type": "secret", "severity": "high", "title": "Secret"},
    ]

    blocking = find_blocking_findings(findings)

    assert [finding["title"] for finding in blocking] == ["High SAST", "Critical SCA"]


def test_policy_honors_disabled_categories():
    findings = [
        {"finding_type": "sast", "severity": "critical"},
        {"finding_type": "sca", "severity": "high"},
        {"finding_type": "iac", "severity": "critical"},
    ]

    blocking = find_blocking_findings(
        findings,
        fail_on_sast=False,
        fail_on_sca=True,
        fail_on_iac=False,
    )

    assert [finding["finding_type"] for finding in blocking] == ["sca"]


def test_policy_rejects_non_object_findings():
    with pytest.raises(ValueError, match="JSON object"):
        find_blocking_findings([{"finding_type": "sast", "severity": "high"}, None])


@pytest.mark.parametrize(
    ("value", "expected"),
    [("true", True), ("YES", True), ("0", False), ("false", False)],
)
def test_parse_bool_accepts_workflow_boolean_values(value, expected):
    assert parse_bool(value) is expected


def test_parse_bool_rejects_unknown_values():
    with pytest.raises(argparse.ArgumentTypeError, match="expected a boolean value"):
        parse_bool("sometimes")


def test_policy_cli_blocks_high_findings_but_reports_lower_findings(tmp_path, monkeypatch, capsys):
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        json.dumps(
            [
                {"finding_type": "sast", "severity": "high", "title": "Blocking issue"},
                {"finding_type": "sast", "severity": "medium", "title": "Reported issue"},
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "normalizer.policy",
            "--findings",
            str(findings_path),
            "--fail-on-sast",
            "true",
            "--fail-on-sca",
            "false",
            "--fail-on-iac",
            "false",
        ],
    )

    assert main() == 1
    output = capsys.readouterr().out
    assert "HIGH SAST: Blocking issue" in output
    assert "Reported issue" not in output
