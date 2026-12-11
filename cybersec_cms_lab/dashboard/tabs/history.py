"""Tab Historial. Persistencia de corridas y stats globales."""
import streamlit as st

from dashboard import cache as C
from dashboard.components import posture_color, severity_badge, tab_header
from lab import persistence as P


def render(ss):
    st.markdown(tab_header(
        "Archivo", "Historial de corridas",
        "Todas las corridas ejecutadas, persistidas en SQLite."),
        unsafe_allow_html=True)

    stats = C.global_stats()
    sm1, sm2, sm3, sm4 = st.columns(4)
    sm1.metric("Corridas", stats["total_runs"])
    sm2.metric("Total hits", stats["total_hits"])
    sm3.metric("Posture promedio",
               f"{stats['avg_posture']:.0f}"
               if stats["avg_posture"] else "-")
    sm4.metric("Parches OK",
               f"{stats['patches_ok']}/{stats['total_patches']}"
               if stats["total_patches"] else "0")

    f1, f2 = st.columns([3, 1])
    with f1:
        target_filter = st.selectbox(
            "Target",
            options=["Todos", "http://localhost:5000",
                     "http://localhost:8000"],
            index=0)
    with f2:
        if st.button("Reset DB", use_container_width=True,
                     help="Borra todo el historial"):
            P.reset_db()
            P.init_db()
            C.invalidate()
            st.success("Historial reiniciado")
            st.rerun()

    runs = C.list_runs(
        target=None if target_filter == "Todos" else target_filter,
        limit=50)
    if not runs:
        st.info("Sin corridas registradas aun.")
        return

    st.markdown(f"##### Ultimas {len(runs)} corridas")
    for r in runs:
        score = r["posture"]
        color = posture_color(score)
        cl, cr = st.columns([8, 1])
        with cl:
            st.markdown(f"""
            <div class='card'
                 style='display:flex;justify-content:space-between;
                        align-items:center;
                        border-left:3px solid {color};'>
              <div>
                <div class='label'>Run #{r['id']} · {r['ts']}</div>
                <div class='value'>
                  <code>{r['target']}</code>
                  &nbsp;<span class='chip'>{r['hits']}/{r['total']} hits</span>
                  <span class='chip'>{r['duration_ms']}ms</span>
                </div>
              </div>
              <div style='text-align:right;'>
                <div style='color:{color};font-weight:600;font-size:1.4rem;'>
                  {score:.0f}
                </div>
                <div style='color:var(--txt-dim);font-size:.65rem;
                            letter-spacing:.08em;'>POSTURE</div>
              </div>
            </div>""", unsafe_allow_html=True)
        with cr:
            if st.button("X", key=f"del_run_{r['id']}",
                         help="Eliminar esta corrida",
                         use_container_width=True):
                P.delete_run(r["id"])
                st.rerun()

        with st.expander(f"Ver hits run #{r['id']}"):
            detail = P.get_run(r["id"])
            if detail and detail.get("hits"):
                for h in detail["hits"]:
                    st.markdown(f"""
                    - {severity_badge(h['severity'])} **{h['attack_type']}**
                      &middot; <span class='chip'>{h.get('owasp', '-')}</span>
                      <span class='chip'>{h.get('cwe', '-')}</span>
                      <br/>&nbsp;&nbsp;<code>{h.get('payload', '')[:120]}</code>
                    """, unsafe_allow_html=True)
            else:
                st.caption("Sin hits en esta corrida.")
            summary_json = detail.get("summary_json") if detail else None
            if summary_json:
                st.markdown("**Summary JSON**")
                st.code(summary_json, language="json")
