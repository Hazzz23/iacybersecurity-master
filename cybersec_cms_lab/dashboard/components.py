"""Componentes HTML reutilizables para el dashboard."""
from __future__ import annotations

import socket
from typing import Optional

import streamlit as st


def esc(s: Optional[str]) -> str:
    return ((s or "").replace("&", "&amp;")
                     .replace("<", "&lt;")
                     .replace(">", "&gt;"))


# Sin cache: detectar caidas inmediatamente. Es una operacion local de < 1ms.
def is_port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def severity_icon(sev: str) -> str:
    return {"CRITICAL": "[!!]", "HIGH": "[!]",
            "MEDIUM": "[~]", "LOW": "[.]"}.get(sev, "[ ]")


def severity_badge(sev: str) -> str:
    return f"<span class='sev sev-{sev}'>{sev}</span>"


# Bandas cualitativas de CVSS v3.1 (FIRST). El numero solo no le dice
# nada a quien esta aprendiendo a priorizar: la banda si.
_CVSS_BANDS = (
    (9.0, "Critica"),
    (7.0, "Alta"),
    (4.0, "Media"),
    (0.1, "Baja"),
    (0.0, "Ninguna"),
)


def cvss_band(score: float) -> str:
    """Nivel cualitativo CVSS v3.1 para una puntuacion 0-10."""
    s = max(0.0, min(10.0, float(score)))
    for floor, label in _CVSS_BANDS:
        if s >= floor:
            return label
    return "Ninguna"


def cvss_dial(score: float) -> str:
    pct = max(0.0, min(10.0, float(score))) * 10.0
    band = cvss_band(score)
    return f"""
    <div class='cvss-dial'><div class='cvss-fill' style='width:{pct:.0f}%;'></div></div>
    <div style='display:flex;justify-content:space-between;color:var(--txt-dim);
                font-size:.65rem;margin-top:6px;letter-spacing:.04em;'>
      <span>0.0 Ninguna</span>
      <span style='color:var(--txt);font-weight:600;'>{score:.1f} / 10
        &middot; {band}</span>
      <span>10.0 Critica</span>
    </div>"""


def led(label: str, ok: bool, target: str = "") -> str:
    state = "on" if ok else "off"
    sub = f" <span style='color:var(--txt-dim)'>·</span> <b>{target}</b>" if target else ""
    status = "online" if ok else "offline"
    return (f"<div class='led-row'><span class='led {state}'></span>"
            f"<span class='led-txt'>{label} · <b>{status}</b>{sub}</span></div>")


def diff_block(code: str, kind: str = "vuln", title: str = "") -> str:
    """HTML crudo del bloque (legacy). Preferir diff_view: el <pre>
    inyectado con unsafe_allow_html dispara el bug 'removeChild' de
    Streamlit/React al re-renderizar."""
    label = title or ("Vulnerable" if kind == "vuln" else "Corregido")
    return f"""
    <div class='diff-card {kind}'>
      <div class='lbl'>{label}</div>
      <pre>{esc(code)}</pre>
    </div>"""


def diff_view(code: str, kind: str = "vuln", title: str = "") -> None:
    """Renderiza un bloque de codigo con st.code (componente nativo que
    React reconcilia sin el NotFoundError 'removeChild'). Solo el label
    usa HTML minimo y estable."""
    color = "#c97064" if kind == "vuln" else "#6a9c78"
    label = title or ("Vulnerable" if kind == "vuln" else "Corregido")
    st.markdown(
        f"<div style='font-size:.72rem;letter-spacing:.06em;"
        f"text-transform:uppercase;font-weight:600;color:{color};"
        f"margin:4px 0 2px 0;'>{esc(label)}</div>",
        unsafe_allow_html=True,
    )
    st.code(code or "(vacio)", language="python")


def posture_color(score: float) -> str:
    if score >= 80:
        return "#6a9c78"
    if score >= 60:
        return "#c2a26a"
    if score >= 40:
        return "#c98e64"
    return "#c97064"


def posture_ring(score: float, label: str = "Posture") -> str:
    color = posture_color(score)
    pct = max(0.0, min(100.0, float(score)))
    R = 86
    circ = 2 * 3.14159 * R
    offset = circ * (1 - pct / 100)
    return f"""
    <div class='posture-ring'>
      <svg viewBox='0 0 200 200' width='200' height='200'>
        <circle cx='100' cy='100' r='{R}' fill='none'
                stroke='var(--bg-input)' stroke-width='8'/>
        <circle class='ring-value' cx='100' cy='100' r='{R}' fill='none'
                stroke='{color}' stroke-width='8' stroke-linecap='round'
                stroke-dasharray='{circ:.1f}'
                stroke-dashoffset='{offset:.1f}'
                transform='rotate(-90 100 100)'
                style='--ring-circumference:{circ:.1f};
                       --ring-target:{offset:.1f};'/>
      </svg>
      <div class='num' style='color:{color};'>
        {pct:.0f}<small>{label}</small>
      </div>
    </div>"""


def tab_header(crumb: str, title: str, lead: str = "",
               aside: str = "") -> str:
    aside_html = (f"<div style='text-align:right;'>{aside}</div>"
                  if aside else "")
    return f"""
    <div class='tab-header'>
      <div>
        <div class='crumb'>{esc(crumb)}</div>
        <h2>{esc(title)}</h2>
        {f'<div class="lead">{esc(lead)}</div>' if lead else ''}
      </div>
      {aside_html}
    </div>"""


def section_label(text: str) -> str:
    return (f"<div style='font-size:.7rem;color:var(--txt-dim);"
            f"letter-spacing:.08em;text-transform:uppercase;"
            f"font-weight:500;margin:18px 0 6px 0;'>{esc(text)}</div>")
