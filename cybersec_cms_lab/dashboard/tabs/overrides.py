"""Tab Overrides. Marcar hits como wontfix / falso positivo / aceptado."""
import streamlit as st

from attacks.cms_attacker import CMSAttacker
from dashboard.components import posture_color, severity_badge, tab_header
from lab import persistence as P
from lab.catalog import CATALOG, KEYS

STATE_LABELS = {
    "wontfix": "wontfix",
    "false_positive": "falso positivo",
    "accepted": "riesgo aceptado",
}
STATE_CHIPS = {
    "wontfix": "warning",
    "false_positive": "info",
    "accepted": "success",
}


def render(ss):
    st.markdown(tab_header(
        "Excepciones", "Overrides de hits",
        "Excluir hits del calculo del posture: vulns intencionales "
        "(wontfix), falsos positivos o riesgos aceptados."),
        unsafe_allow_html=True)

    overrides = P.list_overrides(ss.cms_url)
    ov_map = {o["attack_key"]: o for o in overrides}

    posture_real = None
    posture_with_overrides = None
    if ss.attack_results:
        attacker = CMSAttacker(ss.cms_url)
        attacker.results = ss.attack_results
        posture_real = attacker.security_posture_score()
        ignored = {k for k, o in ov_map.items()
                   if o["status"] in ("wontfix", "false_positive", "accepted")}
        posture_with_overrides = attacker.security_posture_score(
            ignored_keys=ignored)

    if posture_real is not None:
        delta = posture_with_overrides - posture_real
        st.markdown(f"""
        <div class='card' style='display:flex;justify-content:space-around;
                                  align-items:center;text-align:center;'>
          <div>
            <div class='label'>Posture observada</div>
            <div style='font-size:1.8rem;font-weight:600;
                        color:{posture_color(posture_real)};margin-top:4px;'>
              {posture_real:.0f}
            </div>
          </div>
          <div>
            <div class='label'>Posture con overrides</div>
            <div style='font-size:1.8rem;font-weight:600;
                        color:{posture_color(posture_with_overrides)};margin-top:4px;'>
              {posture_with_overrides:.0f}
            </div>
          </div>
          <div>
            <div class='label'>Diferencia</div>
            <div style='font-size:1.8rem;font-weight:600;color:var(--txt-mid);
                        margin-top:4px;'>
              +{delta:.1f}
            </div>
          </div>
        </div>""", unsafe_allow_html=True)

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown("##### Vulnerabilidades del catalogo")

    for key in KEYS:
        v = CATALOG[key]
        ov = ov_map.get(key)
        # Determinar si esta hitteada en la sesion actual
        is_hit = any(r.success and r.key == key
                     for r in ss.attack_results)
        cl, cm, cr = st.columns([4, 3, 1])
        with cl:
            current_state_chip = ""
            if ov:
                cls = STATE_CHIPS.get(ov["status"], "")
                current_state_chip = (
                    f"<span class='chip {cls}'>{STATE_LABELS[ov['status']]}</span>")
            st.markdown(f"""
            <div class='card' style='margin:4px 0;'>
              <div class='label'>{v.owasp} · {v.cwe}</div>
              <div class='value'>{v.name}</div>
              <div style='margin-top:4px;'>
                {severity_badge(v.severity)}
                {'<span class="chip danger">hit ahora</span>' if is_hit else ''}
                {current_state_chip}
              </div>
            </div>""", unsafe_allow_html=True)
        with cm:
            new_state = st.selectbox(
                " ", ["(sin override)"] + list(STATE_LABELS.values()),
                index=(0 if not ov
                       else 1 + list(STATE_LABELS.keys()).index(ov["status"])),
                key=f"ovsel_{key}", label_visibility="collapsed")
            reason = st.text_input(
                " ", value=ov["reason"] if ov else "",
                placeholder="Motivo (opcional)",
                key=f"ovrea_{key}", label_visibility="collapsed")
        with cr:
            if st.button("Guardar", key=f"ovbtn_{key}",
                         use_container_width=True):
                if new_state == "(sin override)":
                    if ov:
                        P.clear_override(ss.cms_url, key)
                else:
                    inv = {v_: k_ for k_, v_ in STATE_LABELS.items()}
                    P.set_override(ss.cms_url, key, inv[new_state], reason)
                st.rerun()
