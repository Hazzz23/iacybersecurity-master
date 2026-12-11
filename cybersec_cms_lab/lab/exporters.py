"""Exportadores: AttackResult / SecurityAnalysis -> JSON, CSV, Markdown."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict, is_dataclass
from datetime import datetime
from typing import Any, Iterable, List


def _to_dict(obj: Any) -> dict:
    if is_dataclass(obj):
        return asdict(obj)
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in obj.__dict__.items() if not k.startswith("_")}
    return dict(obj)


# ============================================================
# JSON
# ============================================================
def export_results_json(results: Iterable[Any], summary: dict | None = None) -> str:
    """Serializa la lista de AttackResult + summary a JSON pretty."""
    payload = {
        "exported_at": datetime.now().isoformat(),
        "version": "2.0",
        "summary": summary or {},
        "results": [_to_dict(r) for r in results],
    }
    return json.dumps(payload, indent=2, default=str, ensure_ascii=False)


def export_analyses_json(analyses: Iterable[Any]) -> str:
    payload = {
        "exported_at": datetime.now().isoformat(),
        "version": "2.0",
        "analyses": [_to_dict(a) for a in analyses],
    }
    return json.dumps(payload, indent=2, default=str, ensure_ascii=False)


# ============================================================
# CSV
# ============================================================
def export_results_csv(results: Iterable[Any]) -> str:
    """CSV plano con los hits/miss para abrir en Excel/Sheets."""
    rows = [_to_dict(r) for r in results]
    if not rows:
        return ""
    fields = ["timestamp", "attack_type", "severity", "success",
              "owasp", "cwe", "endpoint", "target_url", "payload",
              "duration_ms", "request_count", "description", "error"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in fields})
    return buf.getvalue()


def export_analyses_csv(analyses: Iterable[Any]) -> str:
    rows = [_to_dict(a) for a in analyses]
    if not rows:
        return ""
    fields = ["timestamp", "vulnerability_name", "severity", "cvss_score",
              "owasp_category", "cwe", "source", "confidence",
              "explanation", "impact"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in fields})
    return buf.getvalue()


# ============================================================
# MARKDOWN
# ============================================================
def export_markdown(results: Iterable[Any], analyses: Iterable[Any] | None = None,
                    summary: dict | None = None) -> str:
    """Reporte ejecutivo en Markdown listo para PR/issue."""
    results = list(results)
    analyses = list(analyses or [])
    successful = [r for r in results if getattr(r, "success", False)]

    lines: List[str] = []
    lines.append("# CyberSec CMS Lab - Security Report")
    lines.append("")
    lines.append(f"_Generado:_ {datetime.now().isoformat()}  ")
    if summary:
        lines.append(f"_Posture score:_ **{summary.get('posture_score', '?'):.1f}/100**  ")
        lines.append(f"_Hits:_ {summary.get('successful', 0)}/"
                     f"{summary.get('total_attacks', 0)}  ")
        lines.append(f"_Tiempo total:_ {summary.get('total_duration_ms', 0)} ms  ")
        lines.append("")

    lines.append("## Resumen por severidad")
    lines.append("")
    lines.append("| Severidad | Hits |")
    lines.append("|-----------|------|")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = len([r for r in successful if getattr(r, "severity", "") == sev])
        lines.append(f"| **{sev}** | {n} |")
    lines.append("")

    if successful:
        lines.append("## Hallazgos")
        lines.append("")
        for i, r in enumerate(successful, 1):
            lines.append(f"### {i}. {getattr(r, 'attack_type', '?')} "
                         f"`{getattr(r, 'severity', '')}`")
            lines.append("")
            lines.append(f"- **OWASP:** {getattr(r, 'owasp', '-')} &middot; "
                         f"**CWE:** {getattr(r, 'cwe', '-')}")
            lines.append(f"- **Endpoint:** `{getattr(r, 'endpoint', '-')}`")
            lines.append(f"- **URL atacada:** `{getattr(r, 'target_url', '-')}`")
            lines.append(f"- **Payload:** `{getattr(r, 'payload', '-')}`")
            ev = getattr(r, "evidence", {}) or {}
            if ev:
                lines.append(f"- **Evidencia:** `{json.dumps(ev, default=str)[:200]}`")
            lines.append(f"- **Descripcion:** {getattr(r, 'description', '')}")
            lines.append("")

    if analyses:
        lines.append("## Recomendaciones (analisis IA)")
        lines.append("")
        for a in analyses:
            lines.append(f"### {getattr(a, 'vulnerability_name', '?')} "
                         f"(CVSS {getattr(a, 'cvss_score', '?')})")
            lines.append("")
            lines.append(f"_{getattr(a, 'explanation', '')}_")
            lines.append("")
            lines.append("**Mitigacion:**")
            for step in getattr(a, "mitigation_steps", []) or []:
                lines.append(f"- {step}")
            lines.append("")
            fix = getattr(a, "fixed_code", "")
            if fix:
                lines.append("**Fix sugerido:**")
                lines.append("")
                lines.append("```python")
                lines.append(fix)
                lines.append("```")
                lines.append("")

    lines.append("---")
    lines.append("_CyberSec CMS Lab - uso exclusivamente educativo._")
    return "\n".join(lines)


# ============================================================
# PDF
# ============================================================
def pdf_available() -> bool:
    """True si reportlab esta instalado (PDF es opcional)."""
    try:
        import reportlab  # noqa: F401
        return True
    except ImportError:
        return False


_SEV_COLORS = {
    "CRITICAL": "#b04a3f", "HIGH": "#c08043",
    "MEDIUM": "#b0a049", "LOW": "#6f8f6f",
}


def export_pdf(results: Iterable[Any], analyses: Iterable[Any] | None = None,
               summary: dict | None = None) -> bytes:
    """Reporte ejecutivo en PDF (bytes). Requiere reportlab.

    Lanza RuntimeError con instrucciones si reportlab no esta instalado.
    """
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as e:
        raise RuntimeError(
            "PDF export requiere 'reportlab'. Instala con: "
            "pip install reportlab") from e

    results = list(results)
    analyses = list(analyses or [])
    successful = [r for r in results if getattr(r, "success", False)]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, title="CyberSec CMS Lab - Security Report",
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm)
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20,
                        spaceAfter=4, textColor=colors.HexColor("#2b2b2b"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13,
                        spaceBefore=12, spaceAfter=6,
                        textColor=colors.HexColor("#3a3a3a"))
    body = ParagraphStyle("body", parent=ss["Normal"], fontSize=9.5,
                          leading=13, alignment=TA_LEFT)
    dim = ParagraphStyle("dim", parent=body, fontSize=8,
                         textColor=colors.HexColor("#777777"))
    mono = ParagraphStyle("mono", parent=body, fontName="Courier",
                          fontSize=8)

    el: List[Any] = []
    el.append(Paragraph("CyberSec CMS Lab", h1))
    el.append(Paragraph("Security Report", ss["Heading3"]))
    el.append(Paragraph(f"Generado: {datetime.now().isoformat(timespec='seconds')}",
                        dim))
    el.append(Spacer(1, 8))

    if summary:
        posture = summary.get("posture_score", 0) or 0
        rows = [
            ["Posture score", f"{posture:.1f} / 100"],
            ["Hits", f"{summary.get('successful', 0)} / "
                     f"{summary.get('total_attacks', 0)}"],
            ["Duracion", f"{summary.get('total_duration_ms', 0)} ms"],
        ]
        t = Table(rows, colWidths=[45 * mm, 90 * mm])
        t.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#666666")),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor("#dddddd")),
        ]))
        el.append(t)

    # Resumen por severidad
    el.append(Paragraph("Resumen por severidad", h2))
    sev_rows = [["Severidad", "Hits"]]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = len([r for r in successful
                 if getattr(r, "severity", "") == sev])
        sev_rows.append([sev, str(n)])
    st = Table(sev_rows, colWidths=[45 * mm, 25 * mm])
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
    ]
    for i, sev in enumerate(("CRITICAL", "HIGH", "MEDIUM", "LOW"), 1):
        style.append(("TEXTCOLOR", (0, i), (0, i),
                      colors.HexColor(_SEV_COLORS[sev])))
    st.setStyle(TableStyle(style))
    el.append(st)

    # Hallazgos
    if successful:
        el.append(Paragraph("Hallazgos", h2))
        for i, r in enumerate(successful, 1):
            sev = getattr(r, "severity", "")
            color = _SEV_COLORS.get(sev, "#444444")
            el.append(Paragraph(
                f"<b>{i}. {getattr(r, 'attack_type', '?')}</b> "
                f"<font color='{color}'>[{sev}]</font>", body))
            el.append(Paragraph(
                f"OWASP: {getattr(r, 'owasp', '-')} &middot; "
                f"CWE: {getattr(r, 'cwe', '-')} &middot; "
                f"Endpoint: {getattr(r, 'endpoint', '-')}", dim))
            payload = str(getattr(r, "payload", "-"))[:160]
            el.append(Paragraph(_esc(payload), mono))
            desc = str(getattr(r, "description", ""))
            if desc:
                el.append(Paragraph(_esc(desc), body))
            el.append(Spacer(1, 6))

    # Recomendaciones IA
    if analyses:
        el.append(Paragraph("Recomendaciones (analisis IA)", h2))
        for a in analyses:
            el.append(Paragraph(
                f"<b>{getattr(a, 'vulnerability_name', '?')}</b> "
                f"(CVSS {getattr(a, 'cvss_score', '?')})", body))
            expl = str(getattr(a, "explanation", ""))
            if expl:
                el.append(Paragraph(_esc(expl), body))
            for step in getattr(a, "mitigation_steps", []) or []:
                el.append(Paragraph(f"&bull; {_esc(str(step))}", body))
            el.append(Spacer(1, 6))

    el.append(Spacer(1, 10))
    el.append(Paragraph(
        "CyberSec CMS Lab - uso exclusivamente educativo.", dim))

    doc.build(el)
    return buf.getvalue()


def _esc(s: str) -> str:
    """Escapa caracteres que reportlab interpreta como markup."""
    return (s.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))
