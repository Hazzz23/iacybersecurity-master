"""Exportador PDF (reportlab). Se salta si reportlab no esta instalado."""
import pytest

from attacks.cms_attacker import AttackResult
from lab import exporters as X


def _result(success=True, sev="CRITICAL"):
    return AttackResult(
        success=success, key="sql", attack_type="SQLi",
        target_url="http://localhost:5000/search", payload="' OR 1=1--",
        response_snippet="", severity=sev,
        description="Inyeccion SQL <demostrada> & probada",
        timestamp="t", owasp="A03:2021", cwe="CWE-89",
        endpoint="/search",
    )


pytestmark = pytest.mark.skipif(
    not X.pdf_available(), reason="reportlab no instalado")


def test_export_pdf_returns_pdf_bytes():
    out = X.export_pdf([_result()], summary={
        "posture_score": 42.0, "successful": 1, "total_attacks": 12,
        "total_duration_ms": 1234})
    assert isinstance(out, bytes)
    assert out[:5] == b"%PDF-"          # firma de archivo PDF
    assert len(out) > 800


def test_export_pdf_empty_results():
    out = X.export_pdf([], summary=None)
    assert out[:5] == b"%PDF-"


def test_export_pdf_escapes_markup_chars():
    # payload/descripcion con < > & no deben romper el build de reportlab
    out = X.export_pdf([_result()], summary={})
    assert out[:5] == b"%PDF-"


def test_pdf_available_is_true_here():
    assert X.pdf_available() is True
