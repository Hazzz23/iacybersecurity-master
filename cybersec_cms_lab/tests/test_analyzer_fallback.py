"""Tests del analizador (fallback local)."""
from types import SimpleNamespace

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from lab.catalog import CATALOG, DEFAULT_CVSS, KEYS


def test_catalog_completeness():
    expected = {"sql", "xss_stored", "xss_reflected", "rce", "idor",
                "path", "cmd", "info", "ssrf", "ssti", "redirect", "csrf"}
    assert set(KEYS) == expected
    for k, v in CATALOG.items():
        assert v.fix_code.strip(), f"fix_code vacio en {k}"
        assert len(v.mitigation) >= 2
        assert v.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert v.cwe.startswith("CWE-")


def _mock_attack(key="sql", attack_type="SQL Injection - Login Bypass",
                 severity="CRITICAL"):
    return SimpleNamespace(
        key=key,
        attack_type=attack_type,
        severity=severity,
        target_url="http://localhost/x",
        payload="admin'--",
        response_snippet="",
        vulnerable_code="vulnerable code here",
        target_file=None,
        owasp="A03:2021",
        cwe="CWE-89",
    )


def test_fallback_returns_full_analysis(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    a = LLMSecurityAnalyzer(api_key="")
    a.client = None
    result = a.analyze_vulnerability(_mock_attack())
    assert result.source == "fallback"
    assert result.severity == "CRITICAL"
    assert result.cvss_score == CATALOG["sql"].cvss
    assert "SQL" in result.vulnerability_name
    assert result.fixed_code.strip()
    assert len(result.mitigation_steps) >= 2
    assert result.owasp_category.startswith("A03")
    assert result.key == "sql"


def test_fallback_handles_unknown_key(monkeypatch):
    a = LLMSecurityAnalyzer(api_key="")
    a.client = None
    result = a.analyze_vulnerability(
        _mock_attack(key="", attack_type="Vector Desconocido"))
    assert result.source == "fallback"
    assert result.confidence == "low"


def test_default_cvss_ordering():
    assert DEFAULT_CVSS["CRITICAL"] > DEFAULT_CVSS["HIGH"]
    assert DEFAULT_CVSS["HIGH"] > DEFAULT_CVSS["MEDIUM"]
    assert DEFAULT_CVSS["MEDIUM"] > DEFAULT_CVSS["LOW"]


def test_fallback_covers_all_catalog_keys(monkeypatch):
    """Cada key del catalogo produce un dossier completo."""
    a = LLMSecurityAnalyzer(api_key="")
    a.client = None
    for key in KEYS:
        result = a.analyze_vulnerability(_mock_attack(key=key))
        assert result.fixed_code.strip()
        assert result.explanation.strip()
        assert len(result.mitigation_steps) >= 2


def test_generate_report_html_structure():
    a = LLMSecurityAnalyzer(api_key="")
    a.client = None
    analyses = [a.analyze_vulnerability(
        _mock_attack(key=k, attack_type=CATALOG[k].name,
                     severity=CATALOG[k].severity))
        for k in ("sql", "xss_stored", "redirect")]
    html = a.generate_report(analyses)
    assert "<!DOCTYPE html>" in html
    assert "CyberSec CMS Lab" in html
    assert "SQL Injection" in html
    assert "XSS Almacenado" in html
    assert "Open Redirect" in html
    assert "CVSS" in html
