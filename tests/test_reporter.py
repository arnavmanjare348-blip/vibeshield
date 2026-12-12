"""Tests for vibeshield.reporter module."""

import json
from vibeshield.reporter import (
    calculate_score,
    grade_from_score,
    generate_report,
    LaunchReadinessReport,
    SEVERITY_WEIGHTS,
    MAX_DEDUCTION,
)
from vibeshield.scanner import Finding, Severity, Framework, ScanResult


def make_finding(severity: Severity, rule_id: str = "TEST_RULE") -> Finding:
    return Finding(
        id=f"{rule_id}_1",
        title="Test Finding",
        description="Test description",
        severity=severity,
        framework=Framework.NEXTJS,
        file_path="test.ts",
        line_number=10,
        code_snippet="const x = 1",
        rule_id=rule_id,
        fix_prompt="Fix it",
        cwe_id="CWE-123",
    )


def test_calculate_score_no_findings():
    score = calculate_score([])
    assert score == 100


def test_calculate_score_critical():
    findings = [make_finding(Severity.CRITICAL) for _ in range(2)]
    score = calculate_score(findings)
    expected = MAX_DEDUCTION - (SEVERITY_WEIGHTS[Severity.CRITICAL] * 2)
    assert score == expected


def test_calculate_score_mixed():
    findings = [
        make_finding(Severity.CRITICAL),
        make_finding(Severity.HIGH),
        make_finding(Severity.MEDIUM),
        make_finding(Severity.LOW),
        make_finding(Severity.INFO),
    ]
    score = calculate_score(findings)
    deduction = sum(SEVERITY_WEIGHTS[s] for s in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])
    assert score == MAX_DEDUCTION - deduction


def test_calculate_score_floor_at_zero():
    findings = [make_finding(Severity.CRITICAL) for _ in range(10)]
    score = calculate_score(findings)
    assert score == 0


def test_grade_from_score():
    assert grade_from_score(95) == "A"
    assert grade_from_score(85) == "B"
    assert grade_from_score(75) == "C"
    assert grade_from_score(65) == "D"
    assert grade_from_score(55) == "F"
    assert grade_from_score(90) == "A"
    assert grade_from_score(80) == "B"
    assert grade_from_score(70) == "C"
    assert grade_from_score(60) == "D"


def test_generate_report_empty():
    result = ScanResult()
    report = generate_report(result)

    assert report.score == 100
    assert report.grade == "A"
    assert report.total_findings == 0
    assert report.by_severity == {s.value: 0 for s in Severity}
    assert "Excellent" in report.summary


def test_generate_report_with_findings():
    findings = [
        make_finding(Severity.CRITICAL, "RULE1"),
        make_finding(Severity.HIGH, "RULE2"),
        make_finding(Severity.MEDIUM, "RULE3"),
    ]
    result = ScanResult(findings=findings, frameworks_detected={Framework.NEXTJS}, files_scanned=5)
    report = generate_report(result)

    assert report.total_findings == 3
    assert report.by_severity["critical"] == 1
    assert report.by_severity["high"] == 1
    assert report.by_severity["medium"] == 1
    assert report.score < 100
    assert len(report.recommendations) > 0


def test_report_to_json():
    findings = [make_finding(Severity.HIGH)]
    result = ScanResult(findings=findings)
    report = generate_report(result)

    json_str = report.to_json()
    data = json.loads(json_str)

    assert data["score"] == report.score
    assert data["grade"] == report.grade
    assert data["total_findings"] == 1
    assert len(data["findings"]) == 1


def test_report_to_sarif():
    findings = [make_finding(Severity.HIGH, "TEST_RULE")]
    result = ScanResult(findings=findings)
    report = generate_report(result)

    sarif_str = report.to_sarif()
    data = json.loads(sarif_str)

    assert data["version"] == "2.1.0"
    assert len(data["runs"]) == 1
    assert len(data["runs"][0]["results"]) == 1
    result_obj = data["runs"][0]["results"][0]
    assert result_obj["ruleId"] == "TEST_RULE"
    assert result_obj["level"] == "error"
    assert "properties" in result_obj


def test_severity_weights_complete():
    for sev in Severity:
        assert sev in SEVERITY_WEIGHTS
        assert SEVERITY_WEIGHTS[sev] > 0


def test_report_findings_sorted_by_severity():
    findings = [
        make_finding(Severity.LOW),
        make_finding(Severity.CRITICAL),
        make_finding(Severity.MEDIUM),
    ]
    result = ScanResult(findings=findings)
    report = generate_report(result)

    # Findings in report should be sorted by severity (critical first)
    severities = [f["severity"] for f in report.findings]
    assert severities[0] == "critical"
    assert severities[1] == "medium"
    assert severities[2] == "low"


def test_recommendations_include_urgent_for_critical():
    findings = [make_finding(Severity.CRITICAL)]
    result = ScanResult(findings=findings)
    report = generate_report(result)

    urgent_recs = [r for r in report.recommendations if "URGENT" in r]
    assert len(urgent_recs) > 0


def test_recommendations_include_high_severity():
    findings = [make_finding(Severity.HIGH)]
    result = ScanResult(findings=findings)
    report = generate_report(result)

    high_recs = [r for r in report.recommendations if "high-severity" in r.lower()]
    assert len(high_recs) > 0