"""Launch Readiness Score and report generation."""

import json
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional
from pathlib import Path
from .scanner import Finding, Severity, ScanResult


SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 1,
}

# String-keyed version for CLI report (findings use string severity)
SEVERITY_WEIGHTS_STR = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
}

MAX_DEDUCTION = 100


@dataclass
class LaunchReadinessReport:
    score: int
    grade: str
    total_findings: int
    by_severity: Dict[str, int]
    findings: List[Dict]
    summary: str
    recommendations: List[str]

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    def to_sarif(self) -> str:
        sarif = {
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "vibeshield",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/vibeshield/vibeshield",
                    }
                },
                "results": [],
            }]
        }

        for f in self.findings:
            level_map = {
                "critical": "error",
                "high": "error",
                "medium": "warning",
                "low": "note",
                "info": "note",
            }
            sarif["runs"][0]["results"].append({
                "ruleId": f["rule_id"],
                "level": level_map.get(f["severity"], "note"),
                "message": {"text": f["description"]},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file_path"]},
                        "region": {"startLine": f["line_number"]},
                    }
                }],
                "properties": {
                    "severity": f["severity"],
                    "framework": f["framework"],
                    "fixPrompt": f["fix_prompt"],
                },
            })

        return json.dumps(sarif, indent=2)


def calculate_score(findings: List[Finding]) -> int:
    deduction = 0
    for f in findings:
        deduction += SEVERITY_WEIGHTS.get(f.severity, 0)
    score = max(0, MAX_DEDUCTION - deduction)
    return score


def grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 60:
        return "D"
    else:
        return "F"


def generate_report(result: ScanResult) -> LaunchReadinessReport:
    findings_sorted = sorted(result.findings, key=lambda f: SEVERITY_WEIGHTS.get(f.severity, 0), reverse=True)
    findings_dicts = [f.to_dict() for f in findings_sorted]

    by_severity = {}
    for s in Severity:
        by_severity[s.value] = sum(1 for f in result.findings if f.severity == s)

    score = calculate_score(result.findings)
    grade = grade_from_score(score)

    critical_count = by_severity.get("critical", 0)
    high_count = by_severity.get("high", 0)

    if score >= 90:
        summary = "Excellent. Ready for launch."
    elif score >= 75:
        summary = "Good. Minor issues to address before launch."
    elif score >= 60:
        summary = "Needs work. Several security issues require fixes."
    else:
        summary = "Not ready. Critical security issues must be resolved."

    recommendations = []
    if critical_count > 0:
        recommendations.append(f"URGENT: Fix {critical_count} critical issue(s) immediately - secrets exposed, missing auth, or unverified webhooks")
    if high_count > 0:
        recommendations.append(f"Address {high_count} high-severity issue(s) - missing rate limits, trusting client IDs, CORS misconfig")
    if by_severity.get("medium", 0) > 0:
        recommendations.append("Review medium-severity issues - missing security headers, potential injection risks")
    if not recommendations:
        recommendations.append("No major issues found. Consider adding security headers and rate limiting as defense in depth.")

    recommendations.extend([
        "Run 'vibeshield scan --probe http://localhost:3000' to test live endpoints",
        "Use 'vibeshield cloak' to manage secrets before deploying",
        "Add vibeshield to CI/CD pipeline for continuous scanning",
    ])

    return LaunchReadinessReport(
        score=score,
        grade=grade,
        total_findings=len(result.findings),
        by_severity=by_severity,
        findings=findings_dicts,
        summary=summary,
        recommendations=recommendations,
    )


def print_report(report: LaunchReadinessReport, json_output: bool = False, sarif_output: bool = False) -> None:
    if json_output:
        print(report.to_json())
        return
    if sarif_output:
        print(report.to_sarif())
        return

    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text

    console = Console()

    score_color = "green" if report.score >= 80 else "yellow" if report.score >= 60 else "red"
    console.print(Panel(
        f"[bold {score_color}]Launch Readiness Score: {report.score}/100 (Grade {report.grade})[/bold {score_color}]\n"
        f"[white]{report.summary}[/white]",
        title="vibeshield Report",
        border_style=score_color,
    ))

    sev_table = Table(title="Findings by Severity")
    sev_table.add_column("Severity", style="bold")
    sev_table.add_column("Count", justify="right")
    for sev in Severity:
        count = report.by_severity.get(sev.value, 0)
        if count > 0:
            color = {"critical": "red", "high": "magenta", "medium": "yellow", "low": "blue", "info": "cyan"}[sev.value]
            sev_table.add_row(f"[{color}]{sev.value.upper()}[/{color}]", str(count))
    console.print(sev_table)

    if report.findings:
        findings_table = Table(title="Top Findings")
        findings_table.add_column("Rule", style="bold")
        findings_table.add_column("File", style="cyan")
        findings_table.add_column("Line", justify="right")
        findings_table.add_column("Severity")
        findings_table.add_column("Description")

        for f in sorted(report.findings, key=lambda x: SEVERITY_WEIGHTS.get(Severity(x["severity"]), 0), reverse=True)[:20]:
            color = {"critical": "red", "high": "magenta", "medium": "yellow", "low": "blue", "info": "cyan"}[f["severity"]]
            findings_table.add_row(
                f["rule_id"],
                f["file_path"],
                str(f["line_number"]),
                f"[{color}]{f['severity'].upper()}[/{color}]",
                f["description"][:80] + ("..." if len(f["description"]) > 80 else ""),
            )
        console.print(findings_table)

    console.print("\n[bold]AI Fix Prompts:[/bold]")
    for f in sorted(report.findings, key=lambda x: SEVERITY_WEIGHTS.get(Severity(x["severity"]), 0), reverse=True)[:10]:
        console.print(Panel(
            f[ "fix_prompt" ],
            title=f"Fix for {f['rule_id']} ({f['file_path']}:{f['line_number']})",
            border_style="dim",
        ))

    console.print("\n[bold]Recommendations:[/bold]")
    for i, rec in enumerate(report.recommendations, 1):
        console.print(f"  {i}. {rec}")


def save_report(report: LaunchReadinessReport, output_dir: str = ".") -> Dict[str, str]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    files = {}
    json_path = out / "vibeshield-report.json"
    json_path.write_text(report.to_json())
    files["json"] = str(json_path)

    sarif_path = out / "vibeshield-report.sarif"
    sarif_path.write_text(report.to_sarif())
    files["sarif"] = str(sarif_path)

    return files