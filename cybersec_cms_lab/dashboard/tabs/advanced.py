"""Tab Avanzado: exploit chains + fuzzer DAST generico.

Tecnicas de pentest real:
  - Exploit chains: encadena vulnerabilidades (SSTI/leak -> SECRET_KEY
    -> forja de sesion Flask -> /admin sin login; disclosure -> takeover)
  - Fuzzer: spider + param mining + inyeccion automatica en cualquier
    target (no solo el lab)

Gate de autorizacion obligatorio para hosts externos.
"""
from urllib.parse import urlparse

import streamlit as st

from attacks.chains import run_all_chains
from attacks.fuzzer import run_fuzzer
from dashboard.components import severity_badge, tab_header
from lab import target_policy


def _authorized(target: str) -> bool:
    """Casilla de autorizacion para hosts externos.

    La regla de que es "local" vive en lab.target_policy, que es tambien
    la que aplican los motores; aqui solo se pide la confirmacion.
    """
    if target_policy.is_local(target):
        return True
    host = target_policy.hostname_of(target)
    st.warning(f"Target externo: {host}. Atacar sin autorizacion es ilegal.")
    return st.checkbox(
        "Confirmo que tengo autorizacion explicita y por escrito "
        "para auditar este host", key="adv_auth")


def render(ss):
    st.markdown(tab_header(
        "Tecnicas avanzadas", "Exploit chains + Fuzzer",
        "Encadenado de vulnerabilidades y escaneo dinamico de cualquier "
        "URL. Uso solo con autorizacion."), unsafe_allow_html=True)

    st.warning("Estas tecnicas son agresivas. Usar SOLO contra labs "
               "propios o sistemas con permiso explicito por escrito.")

    target = st.text_input(
        "URL del target",
        value=ss.get("adv_url", ss.get("cms_url", "http://localhost:5000")),
        placeholder="http://localhost:5000  ·  http://mi-sitio.lab")
    if target:
        ss["adv_url"] = target.strip().rstrip("/")
    target = ss.get("adv_url", "")
    if not target or not urlparse(target).scheme:
        st.info("Introduce una URL valida (http:// o https://).")
        return
    authorized = _authorized(target)
    if not authorized:
        return

    tab_ch, tab_fz = st.tabs(["Exploit chains", "Fuzzer DAST"])

    # ===================== EXPLOIT CHAINS =====================
    with tab_ch:
        st.markdown(
            "Encadena varias vulnerabilidades para demostrar **impacto "
            "real**: no 'existe SSTI' sino 'con SSTI robo el SECRET_KEY, "
            "forjo una sesion de admin y tomo control total'.")
        if st.button("Ejecutar exploit chains", type="primary",
                     use_container_width=True):
            with st.spinner("Encadenando vulnerabilidades..."):
                ss["adv_chains"] = [c.to_dict()
                                    for c in run_all_chains(target,
                                                            authorized=authorized)]
        for cr in ss.get("adv_chains", []):
            ok = cr["success"]
            head_cls = "danger" if ok else ""
            st.markdown(f"""
            <div class='card' style='border-left:3px solid
                 {"#c97064" if ok else "var(--border-soft)"};'>
              <div style='display:flex;justify-content:space-between;'>
                <b>{cr['chain']}</b>
                <span class='chip {head_cls}'>
                  {"EXPLOTADO" if ok else "no explotable"}</span>
              </div>
            </div>""", unsafe_allow_html=True)
            for s in cr["steps"]:
                mark = "ok" if s["ok"] else "x"
                cls = "success" if s["ok"] else "danger"
                st.markdown(
                    f"<div style='margin:2px 0 2px 14px;font-size:.85rem;'>"
                    f"<span class='chip {cls}'>{mark}</span> "
                    f"{s['name']} — {s['detail']}</div>",
                    unsafe_allow_html=True)
            if cr.get("impact"):
                st.markdown(
                    f"<div style='margin:4px 0 10px 14px;color:#d49185;"
                    f"font-size:.85rem;'><b>Impacto:</b> "
                    f"{cr['impact']}</div>", unsafe_allow_html=True)

    # ===================== FUZZER DAST =====================
    with tab_fz:
        st.markdown(
            "Spider + minado de parametros + inyeccion automatica "
            "(SQLi error/boolean/time, XSS, command injection, path "
            "traversal, SSTI, open redirect) en **cualquier** sitio.")
        c1, c2, c3 = st.columns(3)
        with c1:
            max_pages = st.number_input("Max paginas a crawlear",
                                        5, 100, 25, step=5)
        with c2:
            fast = st.checkbox("Rapido (sin time-based)", value=True)
        with c3:
            go = st.button("Lanzar fuzzer", type="primary",
                           use_container_width=True)
        c4, c5 = st.columns(2)
        with c4:
            delay = st.slider("Pausa entre requests (s)", 0.0, 2.0,
                              0.0, step=0.1,
                              help="Throttling cortes para no saturar "
                                   "el target.")
        with c5:
            respect_robots = st.checkbox(
                "Respetar robots.txt", value=False,
                help="Omite las rutas Disallow del robots.txt del sitio.")
        if go:
            log = st.empty()
            steps = []

            def _cb(m):
                steps.append(m)
                log.markdown(
                    "<div class='term-box'><div class='term-content'>"
                    + "\n".join(f"[fuzz] {s}" for s in steps[-14:])
                    + "</div></div>", unsafe_allow_html=True)

            with st.spinner("Fuzzeando target..."):
                rep = run_fuzzer(target, max_pages=int(max_pages),
                                 fast=fast, delay=float(delay),
                                 respect_robots=respect_robots,
                                 progress_cb=_cb,
                                 authorized=authorized)
            ss["adv_fuzz"] = rep.to_dict()
            log.empty()

        rep = ss.get("adv_fuzz")
        if rep and rep.get("target") == target:
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Paginas", rep["pages_crawled"])
            m2.metric("Params probados", rep["params_tested"])
            m3.metric("Requests", rep["requests_sent"])
            m4.metric("Hallazgos", len(rep["findings"]))
            if rep["findings"]:
                st.markdown("##### Vulnerabilidades encontradas")
                for f in rep["findings"]:
                    st.markdown(f"""
                    <div class='card'>
                      <div style='display:flex;justify-content:space-between;
                           align-items:center;'>
                        <div>
                          <b>{f['vuln']}</b>
                          <span style='color:var(--txt-dim);'>
                            · param <code>{f['param']}</code>
                            · {f['technique']}</span>
                        </div>
                        {severity_badge(f['severity'])}
                      </div>
                      <div style='font-size:.8rem;color:var(--txt-dim);
                           margin-top:4px;'>
                        {f['url']}<br/>payload: <code>{f['payload']}</code>
                        <br/>evidencia: {f['evidence']}
                      </div>
                    </div>""", unsafe_allow_html=True)
            else:
                st.success("Sin vulnerabilidades detectadas por el "
                           "fuzzer en la superficie crawleada.")
            if rep.get("crawled_urls"):
                with st.expander(
                        f"URLs crawleadas ({len(rep['crawled_urls'])})"):
                    st.code("\n".join(rep["crawled_urls"]),
                            language="text")
