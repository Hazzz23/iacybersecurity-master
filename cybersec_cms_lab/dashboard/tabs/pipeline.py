"""Tab Pipeline. Ciclo end-to-end: ataque + analisis + reporte + persistencia."""
from datetime import datetime
from pathlib import Path

import streamlit as st

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import (
    is_port_open,
    severity_badge,
    tab_header,
)
from lab import persistence as P

REPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "reports"


def _deep_health(url: str) -> dict:
    try:
        return CMSAttacker(url).health_check()
    except Exception as e:
        return {"target": url, "alive": False, "errors": [str(e)]}


def render(ss):
    target_port = 8000 if "8000" in ss.cms_url else 5000
    target_alive = is_port_open("localhost", target_port)
    chip_class = "success" if target_alive else "danger"
    chip_text = "target online" if target_alive else "target offline"
    aside = (
        f"<span class='chip {chip_class}'>{chip_text}</span>"
        f"<div style='color:var(--txt-dim);font-size:.75rem;margin-top:8px;'>"
        f"<code>{ss.cms_url}</code></div>"
    )
    st.markdown(tab_header(
        "Ciclo completo", "Pipeline end-to-end",
        "Ataque, analisis, reporte y persistencia en una sola corrida.",
        aside=aside,
    ), unsafe_allow_html=True)

    if not target_alive:
        st.error(f"El target en puerto {target_port} no responde. "
                 "Levantalo con `python start.py`.")

    with st.expander("Health check HTTP"):
        if st.button("Inspeccionar endpoints", key="hc_btn"):
            with st.spinner("Inspeccionando..."):
                hc = _deep_health(ss.cms_url)
            if hc.get("alive"):
                st.success(f"Alive · {hc.get('latency_ms', '?')}ms · "
                           f"root={hc.get('root_status', '?')}")
                for path, info in hc.get("endpoints", {}).items():
                    if info.get("ok"):
                        st.markdown(
                            f"<span class='chip success'>{path} · "
                            f"{info.get('status', '?')} · "
                            f"{info.get('size', 0)}B</span>",
                            unsafe_allow_html=True)
                    else:
                        st.markdown(
                            f"<span class='chip danger'>{path} · "
                            f"{info.get('status') or info.get('error', 'err')}"
                            f"</span>",
                            unsafe_allow_html=True)
            else:
                st.error("Target offline")
                for e in hc.get("errors", []):
                    st.code(e)

    col_opts, col_run = st.columns([3, 1])
    with col_opts:
        run_analysis = st.checkbox("Analisis con IA (Groq · Llama 3.3)",
                                   value=True)
        gen_report = st.checkbox("Generar reporte HTML descargable",
                                 value=True)
        save_run_db = st.checkbox("Persistir corrida en DB del lab",
                                  value=True)
    with col_run:
        st.markdown("&nbsp;", unsafe_allow_html=True)
        run_btn = st.button("Ejecutar pipeline", type="primary",
                            use_container_width=True,
                            disabled=not target_alive)

    if run_btn:
        progress = st.progress(0, text="Iniciando...")
        log_box = st.empty()
        logs = []

        def _log(msg):
            ts = datetime.now().strftime("%H:%M:%S")
            logs.append(f"[{ts}]  {msg}")
            log_box.markdown(
                "<div class='term-box'><div class='term-content'>"
                + "\n".join(logs[-26:])
                + "<span class='caret'></span></div></div>",
                unsafe_allow_html=True)

        _log(f"target = {ss.cms_url}")
        _log("payload corpus cargado (12 vectores)")
        progress.progress(10, text="Preparando motor...")

        attacker = CMSAttacker(ss.cms_url,
                               target_file=("../tienda_kirby/app.py"
                                            if "8000" in ss.cms_url
                                            else "cms/app.py"))
        try:
            results = attacker.run_all_attacks()
            ss.attack_results = results
            successful = [r for r in results if r.success]
            for r in results:
                tag = "hit " if r.success else "miss"
                _log(f"  [{tag}] {r.attack_type:<32} "
                     f"{r.severity:<8} {r.duration_ms:>5}ms")
            _log(f"hits = {len(successful)}/{len(results)} · "
                 f"posture = {attacker.security_posture_score():.0f}/100")
            progress.progress(40, text=f"Ataques: {len(successful)} hits")
        except Exception as e:
            _log(f"error: {e}")
            st.error(f"Error en ataques: {e}")
            st.stop()

        if run_analysis and successful:
            progress.progress(45, text="Analizando...")
            analyzer = LLMSecurityAnalyzer(ss.api_key)
            analyses = []
            for idx, result in enumerate(successful):
                try:
                    analysis = analyzer.analyze_vulnerability(result)
                    analyses.append(analysis)
                    _log(f"  > {analysis.vulnerability_name:<32} "
                         f"cvss={analysis.cvss_score} "
                         f"src={analysis.source}")
                except Exception as e:
                    _log(f"  ! {result.attack_type}: {e}")
                progress.progress(
                    45 + int(30 * (idx + 1) / max(1, len(successful))),
                    text=f"Analizando ({idx+1}/{len(successful)})")
            ss.analyses = analyses
            progress.progress(76, text=f"Analisis: {len(analyses)} dossiers")
        elif not successful:
            _log("sin hits, se omite analisis")

        if gen_report and ss.analyses:
            progress.progress(82, text="Generando reporte...")
            try:
                analyzer = LLMSecurityAnalyzer(ss.api_key)
                REPORTS_DIR.mkdir(exist_ok=True)
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                report_path = REPORTS_DIR / f"report_{ts}.html"
                analyzer.generate_report(ss.analyses, str(report_path))
                with open(report_path, "r", encoding="utf-8") as f:
                    ss["_demo_report_html"] = f.read()
                ss["_demo_report_name"] = report_path.name
                _log(f"reporte generado: {report_path.name}")
            except Exception as e:
                _log(f"  ! error reporte: {e}")

        if save_run_db:
            progress.progress(92, text="Persistiendo...")
            try:
                summary = attacker.get_summary()
                run_id = P.save_run(ss.cms_url, results, summary)
                C.invalidate()
                ss.last_run_id = run_id
                _log(f"corrida #{run_id} guardada")
            except Exception as e:
                _log(f"  ! error persistencia: {e}")

        progress.progress(100, text="Pipeline completado")
        _log("-" * 56)

    if ss.attack_results:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Resultados")
        successful = [r for r in ss.attack_results if r.success]
        critical = len([r for r in successful if r.severity == "CRITICAL"])
        high = len([r for r in successful if r.severity == "HIGH"])
        medium = len([r for r in successful if r.severity == "MEDIUM"])

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Total", len(ss.attack_results))
        m2.metric("Hits", len(successful))
        m3.metric("Critical", critical)
        m4.metric("High", high)
        m5.metric("Medium", medium)

        st.markdown("&nbsp;")
        for r in successful:
            st.markdown(f"""
            <div class='card' style='display:flex;justify-content:space-between;
                                      align-items:center;'>
              <div>
                <div class='label'>{r.duration_ms}ms · {r.request_count} req</div>
                <div class='value'>{r.attack_type}</div>
              </div>
              <div>{severity_badge(r.severity)}</div>
            </div>""", unsafe_allow_html=True)

        report_html = ss.get("_demo_report_html")
        if report_html:
            name = ss.get("_demo_report_name", "report.html")
            st.download_button("Descargar reporte HTML", report_html,
                                file_name=name, mime="text/html",
                                use_container_width=True)
