"""Tab Posture. Score 0-100 + baselines + evolucion."""
import streamlit as st

from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import (
    posture_color,
    posture_ring,
    tab_header,
)
from lab import persistence as P


def render(ss):
    st.markdown(tab_header(
        "Vista ejecutiva", "Postura de seguridad",
        "Score 0-100 ponderado por severidad. "
        "Comparable contra baseline guardado."),
        unsafe_allow_html=True)

    if not ss.attack_results:
        st.info("Ejecuta ataques para calcular el score.")
        return

    attacker = CMSAttacker(ss.cms_url)
    attacker.results = ss.attack_results
    score = attacker.security_posture_score()
    summary = attacker.get_summary()

    col_g, col_m = st.columns([1, 2])
    with col_g:
        st.markdown(posture_ring(score), unsafe_allow_html=True)
    with col_m:
        mm1, mm2 = st.columns(2)
        mm1.metric("Hits", summary["successful"])
        mm2.metric("Critical", summary["by_severity"]["CRITICAL"])
        mm1.metric("Requests", summary["total_requests"])
        mm2.metric("Duration", f"{summary['total_duration_ms']}ms")

        if score >= 80:
            verdict = ("Aceptable",
                       "El sistema resiste la mayoria de los vectores. "
                       "Refinar puntos pendientes.")
            vchip = "success"
        elif score >= 60:
            verdict = ("Mejorable",
                       "Hay vulnerabilidades importantes. "
                       "Priorizar las criticas.")
            vchip = "warning"
        elif score >= 40:
            verdict = ("Preocupante",
                       "Multiples ataques exitosos. "
                       "Frenar despliegue hasta parchar.")
            vchip = "warning"
        else:
            verdict = ("Critica",
                       "Estado de defensa nulo. "
                       "Bloquear cualquier exposicion publica.")
            vchip = "danger"
        st.markdown(f"""
        <div class='card'>
          <div class='label'>Veredicto</div>
          <div style='display:flex;align-items:center;gap:10px;margin-top:6px;'>
            <span class='chip {vchip}'>{verdict[0]}</span>
          </div>
          <div style='color:var(--txt-mid);font-size:.85rem;
                      margin-top:8px;line-height:1.5;'>
            {verdict[1]}
          </div>
        </div>""", unsafe_allow_html=True)

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    c1, c2 = st.columns(2)
    with c1:
        label = st.text_input("Etiqueta del baseline (opcional)",
                              value="pre-fix",
                              help="Ej. 'pre-fix', 'post-parche-rce'")
        if st.button("Guardar baseline", use_container_width=True):
            bid = P.save_baseline(ss.cms_url, score, label)
            C.invalidate()
            st.success(f"Baseline #{bid}: {score:.0f}/100 [{label}]")
    with c2:
        baselines = C.list_baselines(ss.cms_url)
        if baselines:
            st.markdown("##### Baselines")
            for b in baselines[:5]:
                delta = score - b["posture"]
                delta_sign = "+" if delta >= 0 else ""
                st.markdown(f"""
                <div class='card' style='display:flex;
                                          justify-content:space-between;
                                          align-items:center;'>
                  <div>
                    <div class='label'>{b['ts']}</div>
                    <div class='value'>{b.get('label') or '(sin etiqueta)'}</div>
                  </div>
                  <div style='text-align:right;'>
                    <div style='color:{posture_color(b["posture"])};
                                font-weight:600;font-size:1.4rem;'>
                      {b['posture']:.0f}
                    </div>
                    <div style='color:var(--txt-dim);font-size:.7rem;'>
                      delta {delta_sign}{delta:.1f}
                    </div>
                  </div>
                </div>""", unsafe_allow_html=True)

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown("##### Evolucion historica")
    evo = C.posture_evolution(ss.cms_url, limit=30)
    if not evo:
        st.caption("Sin corridas previas para este target.")
        return

    try:
        import plotly.graph_objects as go
    except Exception as e:
        st.warning(f"Plotly no disponible: {e}")
        return

    fig = go.Figure(data=[go.Scatter(
        x=[r["ts"] for r in evo],
        y=[r["posture"] for r in evo],
        mode="lines+markers",
        line=dict(color="#adb4bd", width=2, shape="spline"),
        marker=dict(size=8,
                    color=[posture_color(r["posture"]) for r in evo],
                    line=dict(color="#0d1014", width=1)),
        hovertext=[f"#{r['id']} · hits {r['hits']}/{r['total']}"
                   for r in evo],
        hoverinfo="text+y",
    )])
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif",
                  color="#a8aeb8", size=12),
        title=dict(text="Posture evolution",
                   font=dict(color="#e6e8eb", size=13), x=0.02),
        xaxis=dict(showgrid=False, color="#6c727d"),
        yaxis=dict(range=[0, 105],
                   gridcolor="#262c34", color="#6c727d"),
        margin=dict(l=20, r=20, t=50, b=30),
    )
    st.plotly_chart(fig, use_container_width=True)
