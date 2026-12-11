"""Tab Ataques. Manual ops: ejecucion en lote o individual + log filtrable."""
import json

import streamlit as st

from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import (
    diff_view,
    severity_badge,
    severity_icon,
    tab_header,
)
from lab import exporters as X
from lab import persistence as P
from lab.catalog import CATALOG, KEYS


def render(ss):
    st.markdown(tab_header(
        "Operacion manual", "Ataques",
        "12 vectores OWASP. Ejecutables en lote o individualmente."),
        unsafe_allow_html=True)

    target_file = ("../tienda_kirby/app.py"
                   if "8000" in ss.cms_url else "cms/app.py")

    c1, c2, c3 = st.columns(3)
    with c1:
        if st.button("Ejecutar todos", use_container_width=True,
                     type="primary"):
            with st.spinner("Ejecutando matriz..."):
                attacker = CMSAttacker(ss.cms_url, target_file=target_file)
                results = attacker.run_all_attacks()
                ss.attack_results = results
                wins = len([r for r in results if r.success])
                ss.last_run_id = P.save_run(
                    ss.cms_url, results, attacker.get_summary())
                C.invalidate()
                st.success(f"{wins} hits / {len(results)} · "
                           f"corrida #{ss.last_run_id}")
                st.rerun()
    with c2:
        if st.button("Vector individual", use_container_width=True):
            ss.show_specific_attack = True
    with c3:
        if st.button("Limpiar log", use_container_width=True):
            ss.attack_results = []
            ss.analyses = []
            st.rerun()

    if ss.get("show_specific_attack"):
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Seleccionar vector")
        labels = [f"{severity_icon(CATALOG[k].severity)}  "
                  f"{CATALOG[k].name}  ·  {CATALOG[k].severity}"
                  for k in KEYS]
        choice = st.selectbox(" ", labels, label_visibility="collapsed")
        idx = labels.index(choice)
        attack_key = KEYS[idx]
        attack_name = CATALOG[attack_key].name

        col_exec, col_persist = st.columns([2, 1])
        with col_exec:
            exec_btn = st.button("Ejecutar vector",
                                  use_container_width=True, type="primary")
        with col_persist:
            persist_single = st.checkbox("Persistir en DB", value=True,
                                          key="persist_single")
        if exec_btn:
            with st.spinner(f"{attack_name}..."):
                attacker = CMSAttacker(ss.cms_url, target_file=target_file)
                result = attacker.run_attack_by_name(attack_key)
                if result is not None:
                    ss.attack_results.append(result)
                    if persist_single:
                        rid = P.save_single_attack(ss.cms_url, result)
                        ss.last_run_id = rid
                    if result.success:
                        st.success(f"{attack_name}: hit · "
                                   f"{result.duration_ms}ms / "
                                   f"{result.request_count} req")
                    else:
                        st.warning(f"{attack_name}: miss")

    if ss.attack_results:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        f1, f2, f3 = st.columns([2, 2, 1])
        with f1:
            sev_filter = st.multiselect(
                "Severidad", ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with f2:
            outcome_filter = st.radio(
                "Resultado", ["Todos", "Solo hits", "Solo miss"],
                horizontal=True)
        with f3:
            search = st.text_input("Buscar",
                                    placeholder="sql, payload, evidencia...")

        filtered = []
        for r in reversed(ss.attack_results):
            if r.severity not in sev_filter:
                continue
            if outcome_filter == "Solo hits" and not r.success:
                continue
            if outcome_filter == "Solo miss" and r.success:
                continue
            if search:
                # Buscar en attack_type, payload, descripcion y evidencia
                blob = " ".join([
                    r.attack_type or "", r.payload or "",
                    r.description or "",
                    r.response_snippet or "",
                    json.dumps(r.evidence or {}, default=str),
                ]).lower()
                if search.lower() not in blob:
                    continue
            filtered.append(r)

        st.markdown(
            f"##### Log de ataques &nbsp;"
            f"<span class='chip'>{len(filtered)} resultados</span>",
            unsafe_allow_html=True)

        try:
            attacker = CMSAttacker(ss.cms_url)
            attacker.results = ss.attack_results
            summary = attacker.get_summary()
        except Exception:
            summary = {}

        e1, e2, e3, e4 = st.columns(4)
        with e1:
            st.download_button("Export JSON",
                               X.export_results_json(ss.attack_results),
                               file_name="attack_results.json",
                               mime="application/json",
                               use_container_width=True)
        with e2:
            st.download_button("Export CSV",
                               X.export_results_csv(ss.attack_results),
                               file_name="attack_results.csv",
                               mime="text/csv",
                               use_container_width=True)
        with e3:
            st.download_button("Export Markdown",
                               X.export_markdown(ss.attack_results,
                                                 ss.analyses, summary),
                               file_name="attack_report.md",
                               mime="text/markdown",
                               use_container_width=True)
        with e4:
            if X.pdf_available():
                try:
                    pdf_bytes = X.export_pdf(ss.attack_results,
                                             ss.analyses, summary)
                    st.download_button("Export PDF", pdf_bytes,
                                       file_name="attack_report.pdf",
                                       mime="application/pdf",
                                       use_container_width=True)
                except Exception as e:
                    st.button("PDF no disponible", disabled=True,
                              help=str(e), use_container_width=True)
            else:
                st.button("PDF no disponible", disabled=True,
                          help="pip install reportlab",
                          use_container_width=True)

        for result in filtered:
            outcome = "hit" if result.success else "miss"
            outcome_chip = "success" if result.success else ""
            conf = getattr(result, "confidence", "high")
            conf_chip = ""
            if result.success and conf in ("medium", "low"):
                # confianza < high => posible falso positivo a revisar
                conf_chip = (
                    f"<span class='chip' title='Confianza de la "
                    f"deteccion' style='margin-left:8px;'>conf: "
                    f"{conf}</span>")
            st.markdown(f"""
            <div class='card'>
              <div style='display:flex;justify-content:space-between;
                          align-items:center;'>
                <div>
                  <span class='chip {outcome_chip}'>{outcome}</span>
                  <span style='font-size:.95rem;color:var(--txt);
                               font-weight:500;margin-left:8px;'>
                    {result.attack_type}
                  </span>
                  {conf_chip}
                  <span style='color:var(--txt-dim);font-size:.75rem;
                               margin-left:10px;'>
                    {result.duration_ms}ms · {result.request_count} req
                  </span>
                </div>
                <div>{severity_badge(result.severity)}</div>
              </div>
            </div>""", unsafe_allow_html=True)

            with st.expander("Ver detalles"):
                ca, cb = st.columns([1, 1])
                with ca:
                    st.markdown(f"**Target**\n\n`{result.target_url}`")
                    st.markdown(f"**Endpoint** &nbsp;`{result.endpoint or '-'}`")
                    st.markdown("**Payload**")
                    st.code(result.payload, language="text")
                with cb:
                    st.markdown(
                        f"**Severidad** &nbsp; {severity_badge(result.severity)}",
                        unsafe_allow_html=True)
                    st.markdown(
                        f"<span class='chip'>{result.owasp or '-'}</span>"
                        f"<span class='chip'>{result.cwe or '-'}</span>"
                        f"<span class='chip'>conf: "
                        f"{getattr(result, 'confidence', 'high')}</span>",
                        unsafe_allow_html=True)
                    st.markdown(f"**Timestamp**\n\n`{result.timestamp}`")
                    st.markdown(f"**Descripcion**\n\n{result.description}")
                if result.success and result.response_snippet:
                    st.markdown("**Evidencia**")
                    st.code(result.response_snippet, language="text")
                if result.evidence:
                    st.markdown("**Metadata**")
                    st.code(json.dumps(result.evidence, indent=2,
                                       default=str),
                            language="json")
                if result.success and result.vulnerable_code:
                    diff_view(result.vulnerable_code, "vuln",
                              "Codigo vulnerable")
