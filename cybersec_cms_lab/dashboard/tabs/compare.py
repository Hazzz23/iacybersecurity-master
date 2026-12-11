"""Tab Comparativa. Diff entre dos corridas + replay."""
import streamlit as st

from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import severity_badge, tab_header
from lab import persistence as P


def render(ss):
    st.markdown(tab_header(
        "Analisis comparativo", "Comparar corridas",
        "Diff entre dos corridas: que se resolvio, que apareció nuevo, "
        "delta de posture."), unsafe_allow_html=True)

    runs = C.list_runs(limit=50)
    if len(runs) < 2:
        st.info("Necesitas al menos 2 corridas para comparar. "
                "Ejecuta el pipeline al menos dos veces.")
        return

    options = [f"#{r['id']}  ·  {r['ts']}  ·  "
               f"{r['hits']}/{r['total']} hits  ·  "
               f"posture {r['posture']:.0f}"
               for r in runs]

    c1, c2 = st.columns(2)
    with c1:
        sel_a = st.selectbox("Corrida A (antes)", options, index=1)
    with c2:
        sel_b = st.selectbox("Corrida B (despues)", options, index=0)

    id_a = runs[options.index(sel_a)]["id"]
    id_b = runs[options.index(sel_b)]["id"]

    if id_a == id_b:
        st.warning("Selecciona dos corridas distintas.")
        return

    diff = P.diff_runs(id_a, id_b)
    if diff.get("error"):
        st.error(diff["error"])
        return

    delta = diff["delta_posture"]
    delta_color = ("#6a9c78" if delta > 0
                   else "#c97064" if delta < 0
                   else "#a8aeb8")
    sign = "+" if delta >= 0 else ""

    st.markdown(f"""
    <div class='card' style='display:flex;justify-content:space-around;
                              align-items:center;text-align:center;'>
      <div>
        <div class='label'>Delta posture</div>
        <div style='font-size:2rem;font-weight:600;color:{delta_color};
                    margin-top:4px;'>
          {sign}{delta:.1f}
        </div>
      </div>
      <div>
        <div class='label'>Resueltas</div>
        <div style='font-size:2rem;font-weight:600;color:#8bb89a;
                    margin-top:4px;'>{len(diff['fixed'])}</div>
      </div>
      <div>
        <div class='label'>Nuevas</div>
        <div style='font-size:2rem;font-weight:600;color:#d49185;
                    margin-top:4px;'>{len(diff['new'])}</div>
      </div>
      <div>
        <div class='label'>Persistentes</div>
        <div style='font-size:2rem;font-weight:600;color:var(--txt);
                    margin-top:4px;'>{len(diff['persisted'])}</div>
      </div>
    </div>""", unsafe_allow_html=True)

    cl, cr = st.columns(2)
    with cl:
        st.markdown("##### Resueltas tras el cambio")
        if not diff["fixed"]:
            st.caption("Ninguna.")
        for h in diff["fixed"]:
            st.markdown(f"""
            <div class='card' style='border-left:3px solid #6a9c78;'>
              <div class='label'>{h.get('owasp', '-')}</div>
              <div class='value'>{h['attack_type']}</div>
              <div style='color:var(--txt-dim);font-size:.75rem;margin-top:4px;'>
                <code>{(h.get('payload') or '')[:120]}</code>
              </div>
            </div>""", unsafe_allow_html=True)
    with cr:
        st.markdown("##### Nuevas vulnerabilidades")
        if not diff["new"]:
            st.caption("Ninguna.")
        for h in diff["new"]:
            st.markdown(f"""
            <div class='card' style='border-left:3px solid #c97064;'>
              <div class='label'>{h.get('owasp', '-')}</div>
              <div class='value'>{h['attack_type']}</div>
              <div style='color:var(--txt-dim);font-size:.75rem;margin-top:4px;'>
                <code>{(h.get('payload') or '')[:120]}</code>
              </div>
            </div>""", unsafe_allow_html=True)

    if diff["persisted"]:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Persistentes (siguen siendo hit)")
        for entry in diff["persisted"]:
            h = entry["b"]
            st.markdown(f"""
            <div class='card' style='display:flex;
                                      justify-content:space-between;
                                      align-items:center;'>
              <div>{severity_badge(h['severity'])}
                <span style='margin-left:8px;'>{h['attack_type']}</span>
              </div>
              <span class='chip warning'>persistente</span>
            </div>""", unsafe_allow_html=True)

    # Replay de la corrida B
    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown("##### Replay")
    st.caption("Re-ejecuta los mismos vectores de la corrida B contra el "
               "target actual (util para validar parches).")

    if st.button("Re-ejecutar B contra target actual",
                 use_container_width=True):
        run_b = P.get_run(id_b)
        if not run_b:
            st.error("No se encontro la corrida B.")
            return
        with st.spinner("Re-ejecutando..."):
            target_file = ("../tienda_kirby/app.py"
                           if "8000" in ss.cms_url else "cms/app.py")
            attacker = CMSAttacker(ss.cms_url, target_file=target_file)
            keys = [h.get("attack_key") for h in run_b.get("hits", [])
                    if h.get("attack_key")]
            results = []
            for k in keys:
                r = attacker.run_attack_by_name(k)
                if r:
                    results.append(r)
            if results:
                summary = attacker.get_summary()
                rid = P.save_run(ss.cms_url, results, summary)
                C.invalidate()
                hits = sum(1 for r in results if r.success)
                st.success(f"Replay #{rid}: {hits}/{len(results)} hits")
                ss.attack_results = results + ss.attack_results
            else:
                st.warning("La corrida B no tenia hits que replicar.")
