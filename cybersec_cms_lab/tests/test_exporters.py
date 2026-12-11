"""Tests de exportadores (JSON / CSV / Markdown)."""
import json
from types import SimpleNamespace

from lab.exporters import (
    export_analyses_csv,
    export_analyses_json,
    export_markdown,
    export_results_csv,
    export_results_json,
)


def _result(t="SQL", sev="CRITICAL", success=True):
    return SimpleNamespace(
        success=success, attack_type=t, severity=sev,
        target_url="http://x/y", payload="p", response_snippet="snip",
        description="desc", timestamp="2026-04-29T12:00:00",
        target_file="cms/app.py", vulnerable_code="bad", fixed_code="",
        duration_ms=42, request_count=2, cwe="CWE-89", owasp="A03:2021",
        endpoint="/login", evidence={"k": "v"}, error="",
    )


def _analysis(name="SQL Injection", sev="CRITICAL"):
    return SimpleNamespace(
        vulnerability_name=name, severity=sev, cvss_score=9.5,
        explanation="exp", impact="imp", vulnerable_code="bad",
        fixed_code="good", mitigation_steps=["a", "b"],
        owasp_category="A03:2021", references=["https://owasp.org"],
        timestamp="2026-04-29T12:00:00", cwe="CWE-89",
        confidence="high", source="ai",
    )


def test_results_json_roundtrip():
    js = export_results_json([_result(), _result("XSS", "HIGH", False)],
                             summary={"posture_score": 60.0})
    data = json.loads(js)
    assert data["version"] == "2.0"
    assert data["summary"]["posture_score"] == 60.0
    assert len(data["results"]) == 2
    assert data["results"][0]["attack_type"] == "SQL"


def test_results_csv_has_headers_and_rows():
    csv = export_results_csv([_result(), _result("XSS", "HIGH")])
    lines = csv.strip().split("\n")
    assert "attack_type" in lines[0]
    assert "duration_ms" in lines[0]
    assert len(lines) == 3  # header + 2 rows


def test_analyses_json():
    js = export_analyses_json([_analysis()])
    data = json.loads(js)
    assert data["analyses"][0]["cvss_score"] == 9.5
    assert data["analyses"][0]["source"] == "ai"


def test_analyses_csv():
    csv = export_analyses_csv([_analysis()])
    assert "vulnerability_name" in csv
    assert "SQL Injection" in csv


def test_markdown_export():
    md = export_markdown([_result(), _result("XSS", "HIGH", success=False)],
                         analyses=[_analysis()],
                         summary={"posture_score": 50.0,
                                  "successful": 1,
                                  "total_attacks": 2,
                                  "total_duration_ms": 84})
    assert "# CyberSec CMS Lab" in md
    assert "Posture score" in md
    assert "**CRITICAL**" in md
    assert "## Hallazgos" in md
    assert "SQL Injection" in md
    assert "```python" in md  # bloque de fix
