"""Tests for Trivy output parsing."""
from __future__ import annotations

import json
import pytest

from code_guardian.trivy_runner import _parse_trivy_json
from code_guardian.models import Severity


SAMPLE_TRIVY_OUTPUT = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-1234",
                    "PkgName": "lodash",
                    "InstalledVersion": "4.17.15",
                    "FixedVersion": "4.17.21",
                    "Severity": "CRITICAL",
                    "Title": "Prototype Pollution in lodash",
                    "Description": "Lodash versions prior to 4.17.21 are vulnerable.",
                },
                {
                    "VulnerabilityID": "CVE-2021-5678",
                    "PkgName": "axios",
                    "InstalledVersion": "0.21.0",
                    "FixedVersion": "0.21.2",
                    "Severity": "HIGH",
                    "Title": "SSRF in axios",
                    "Description": "Axios is vulnerable to SSRF.",
                },
                {
                    "VulnerabilityID": "CVE-2021-9999",
                    "PkgName": "express",
                    "InstalledVersion": "4.17.0",
                    "FixedVersion": None,  # no fix available
                    "Severity": "MEDIUM",
                    "Title": "Open Redirect in express",
                    "Description": "",
                },
            ],
            "Dependencies": [
                {"ID": "lodash@4.17.15", "DependsOn": ["express@4.17.0"]},
                {"ID": "axios@0.21.0", "DependsOn": ["lodash@4.17.15"]},
            ],
        }
    ]
}


def test_parse_trivy_json_counts():
    raw = json.dumps(SAMPLE_TRIVY_OUTPUT)
    counts, vulns, edges = _parse_trivy_json(raw)
    assert counts.CRITICAL == 1
    assert counts.HIGH == 1
    assert counts.MEDIUM == 1
    assert counts.LOW == 0
    assert counts.total() == 3


def test_parse_trivy_json_vulnerabilities():
    raw = json.dumps(SAMPLE_TRIVY_OUTPUT)
    _, vulns, _ = _parse_trivy_json(raw)
    assert len(vulns) == 3
    crit = next(v for v in vulns if v.severity == Severity.CRITICAL)
    assert crit.pkg_name == "lodash"
    assert crit.vuln_id == "CVE-2021-1234"
    assert crit.fixed_version == "4.17.21"


def test_parse_trivy_json_none_fixed_version():
    """FixedVersion: null should become 'N/A' not crash."""
    raw = json.dumps(SAMPLE_TRIVY_OUTPUT)
    _, vulns, _ = _parse_trivy_json(raw)
    medium = next(v for v in vulns if v.severity == Severity.MEDIUM)
    assert medium.fixed_version == "N/A"


def test_parse_trivy_json_dependency_edges():
    raw = json.dumps(SAMPLE_TRIVY_OUTPUT)
    _, _, edges = _parse_trivy_json(raw)
    assert len(edges) == 2
    # lodash has a critical vuln so its edges should be marked
    critical_edges = [e for e in edges if e.has_critical]
    assert len(critical_edges) > 0


def test_parse_trivy_json_empty_results():
    raw = json.dumps({"Results": []})
    counts, vulns, edges = _parse_trivy_json(raw)
    assert counts.total() == 0
    assert vulns == []
    assert edges == []


def test_parse_trivy_json_malformed():
    """Malformed JSON should not raise — return empty results."""
    counts, vulns, edges = _parse_trivy_json("not valid json {{}")
    assert counts.total() == 0
    assert vulns == []


def test_parse_trivy_json_missing_results_key():
    """Missing Results key should not crash."""
    raw = json.dumps({"SchemaVersion": 2})
    counts, vulns, edges = _parse_trivy_json(raw)
    assert counts.total() == 0


def test_parse_trivy_json_unknown_severity():
    """Unknown severity values should be bucketed as UNKNOWN."""
    data = {
        "Results": [{
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-X",
                "PkgName": "pkg",
                "InstalledVersion": "1.0",
                "Severity": "WHATISTHIS",
                "Title": "test",
            }]
        }]
    }
    counts, vulns, _ = _parse_trivy_json(json.dumps(data))
    assert counts.UNKNOWN == 1
    assert vulns[0].severity == Severity.UNKNOWN
