"""Tab Recon externo: reconocimiento de pentest sobre una URL.

Fingerprint, auditoria de cabeceras, cookies, metodos HTTP, directory
busting, archivos sensibles, fuga de info, WAF, CORS y score de
exposicion. Opcionalmente lanza la bateria de ataques despues.
"""
from urllib.parse import urlparse

import streamlit as st

from attacks.cms_attacker import CMSAttacker
from attacks.recon import run_recon
from dashboard import cache as C
from dashboard.components import severity_badge, tab_header
from lab import persistence as P
from lab import target_policy


def _bar(pct: int, color: str) -> str:
    pct = max(0, min(100, int(pct)))
    return (f"<div style='height:8px;background:var(--bg-input);"
            f"border:1px solid var(--border-soft);border-radius:4px;"
            f"overflow:hidden;'><div style='height:100%;width:{pct}%;"
            f"background:{color};'></div></div>")


def render(ss):
    st.markdown(tab_header(
        "Reconocimiento", "Recon externo",
        "Inspeccion estilo pentest: tecnologia, cabeceras, archivos "
        "expuestos, WAF, CORS y score de exposicion. SOLO con "
        "autorizacion."), unsafe_allow_html=True)

    st.warning("Atacar/escanear sistemas sin autorizacion es ilegal. "
               "Usar solo contra labs propios o hosts con permiso.")

    url_input = st.text_input(
        "URL del target", value=ss.get("recon_url", ""),
        placeholder="http://localhost:5000  ·  http://localhost:8000  ·  http://target.lab")
    if url_input:
        ss["recon_url"] = url_input.strip().rstrip("/")
    if not ss.get("recon_url"):
        st.info("Introduce una URL para empezar el recon.")
        return

    target = ss["recon_url"]
    parsed = urlparse(target)
    if not parsed.scheme:
        st.error("URL invalida. Debe incluir http:// o https://")
        return
    authorized = target_policy.is_local(target)
    if not authorized:
        st.warning(f"Target externo: {parsed.hostname}.")
        authorized = st.checkbox(
            "Confirmo autorizacion explicita para este host")
        if not authorized:
            return

    c1, c2, c3 = st.columns(3)
    with c1:
        deep = st.checkbox("Recon profundo (directory busting)", value=True)
    with c2:
        do_recon = st.button("Ejecutar recon", use_container_width=True,
                             type="primary")
    with c3:
        do_attack = st.button("Lanzar bateria de ataques",
                              use_container_width=True)

    if do_recon:
        log = st.empty()
        steps = []

        def _cb(m):
            steps.append(m)
            log.markdown(
                "<div class='term-box'><div class='term-content'>"
                + "\n".join(f"[recon] {s}" for s in steps[-12:])
                + "</div></div>", unsafe_allow_html=True)

        with st.spinner("Reconociendo target..."):
            rep = run_recon(target, deep=deep, progress_cb=_cb,
                            authorized=authorized)
        ss["recon_rep"] = rep.to_dict()
        log.empty()

    rep = ss.get("recon_rep")
    if rep and rep.get("target") == target:
        _render_report(rep)

    if do_attack:
        # Los 12 vectores del catalogo estan escritos contra los endpoints
        # del lab y solo corren contra el objetivo local (R-04). El recon,
        # que si acepta hosts autorizados, no habilita la bateria.
        if not target_policy.is_local(target):
            st.error("La bateria de los 12 vectores solo corre contra el "
                     "objetivo local del laboratorio. Para un host "
                     "externo autorizado usa el fuzzer de la pestana "
                     "Avanzado.")
        else:
            with st.spinner("Atacando..."):
                attacker = CMSAttacker(target, target_file="(target externo)")
                results = attacker.run_all_attacks()
                ss.attack_results = results
                ss.cms_url = target
                wins = len([r for r in results if r.success])
                ss.last_run_id = P.save_run(target, results,
                                            attacker.get_summary())
                C.invalidate()
                st.success(f"{wins} hits / {len(results)} · "
                           f"corrida #{ss.last_run_id}")
                st.rerun()

    if ss.attack_results and ss.cms_url == target:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Resultados de la bateria")
        for r in ss.attack_results:
            cls = "success" if r.success else ""
            st.markdown(f"""
            <div class='card' style='display:flex;
                 justify-content:space-between;align-items:center;'>
              <div><span class='chip {cls}'>
                {"hit" if r.success else "miss"}</span>
                <span style='margin-left:8px;'>{r.attack_type}</span></div>
              {severity_badge(r.severity)}
            </div>""", unsafe_allow_html=True)


def _render_report(rep: dict):
    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)

    # --- Resumen: scores ---
    exp = rep.get("exposure_score", 0)
    sec = rep.get("security_score", 0)
    exp_color = ("#6a9c78" if exp < 25 else "#c2a26a" if exp < 55
                 else "#c97064")
    sec_color = ("#c97064" if sec < 35 else "#c2a26a" if sec < 70
                 else "#6a9c78")
    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(f"""
        <div class='card'><div class='label'>Exposure score</div>
          <div class='value' style='font-size:1.6rem;color:{exp_color};'>
            {exp}/100</div>{_bar(exp, exp_color)}</div>""",
                    unsafe_allow_html=True)
    with m2:
        st.markdown(f"""
        <div class='card'><div class='label'>Security headers</div>
          <div class='value' style='font-size:1.6rem;color:{sec_color};'>
            {sec}/100</div>{_bar(sec, sec_color)}</div>""",
                    unsafe_allow_html=True)
    with m3:
        st.markdown(f"""
        <div class='card'><div class='label'>Latencia · estado</div>
          <div class='value'>{rep.get('latency_ms','?')} ms ·
            {'vivo' if rep.get('alive') else 'caido'}</div>
          <div style='color:var(--txt-dim);font-size:.75rem;
               margin-top:4px;'>{rep.get('scheme','http')}</div></div>""",
                    unsafe_allow_html=True)

    # --- Findings (lo mas importante arriba) ---
    findings = rep.get("findings", [])
    if findings:
        st.markdown("##### Hallazgos")
        for f in findings:
            crit = ("CRITICA" in f or "critico" in f.lower()
                    or "Fuga" in f)
            cls = "danger" if crit else "warning"
            st.markdown(f"<span class='chip {cls}'>{f}</span>",
                        unsafe_allow_html=True)

    # --- Fingerprint ---
    st.markdown("##### Fingerprint")
    fc1, fc2 = st.columns(2)
    with fc1:
        st.markdown(f"""
        <div class='card'><div class='label'>Server / Powered-By</div>
          <div class='value'>{rep.get('server') or 'oculto'}</div>
          <div style='color:var(--txt-dim);font-size:.78rem;'>
            {rep.get('powered_by') or ''}</div>
          <div style='color:var(--txt-dim);font-size:.78rem;
               margin-top:4px;'>{rep.get('title') or ''}</div></div>""",
                    unsafe_allow_html=True)
    with fc2:
        tech = rep.get("technology") or ["desconocido"]
        chips = "".join(f"<span class='chip'>{t}</span>" for t in tech)
        waf = rep.get("waf")
        wchip = (f"<span class='chip danger'>WAF: {waf}</span>"
                 if waf else "<span class='chip success'>sin WAF</span>")
        st.markdown(f"""
        <div class='card'><div class='label'>Stack · WAF</div>
          <div style='margin-top:6px;'>{chips}</div>
          <div style='margin-top:8px;'>{wchip}</div></div>""",
                    unsafe_allow_html=True)

    # --- CVEs conocidos por version de software ---
    cves = rep.get("known_cves", [])
    if cves:
        st.markdown("##### CVEs conocidos (por version detectada)")
        for c in cves:
            st.markdown(
                f"<div class='card' style='border-left:3px solid "
                f"#c97064;'><b style='color:#d49185;'>{c['cve']}</b> "
                f"· {c['software']} {c['version']} · {c['severity']} "
                f"· CVSS {c['cvss']}<div style='color:var(--txt-dim);"
                f"font-size:.8rem;margin-top:2px;'>{c['title']}</div>"
                f"</div>", unsafe_allow_html=True)

    # --- Archivos sensibles expuestos (lo mas grave) ---
    sens = rep.get("sensitive_exposed", [])
    if sens:
        st.markdown("##### Archivos sensibles EXPUESTOS")
        for s in sens:
            st.markdown(
                f"<div class='card' style='border-left:3px solid "
                f"#c97064;'><b style='color:#d49185;'>{s['path']}</b> "
                f"· HTTP {s['status']} · {s['size']}B · "
                f"{s.get('ctype','')}</div>", unsafe_allow_html=True)

    # --- Fuga de informacion ---
    leaks = rep.get("info_leaks", [])
    if leaks:
        st.markdown("##### Fuga de informacion")
        for lk in leaks:
            st.markdown(
                f"<span class='chip danger'>{lk['type']} · "
                f"HTTP {lk['status']}</span>", unsafe_allow_html=True)

    # --- Metodos HTTP ---
    methods = rep.get("http_methods", [])
    dang = rep.get("dangerous_methods", [])
    if methods:
        st.markdown("##### Metodos HTTP")
        ch = "".join(
            f"<span class='chip {'danger' if m in dang else ''}'>{m}"
            f"</span>" for m in methods)
        st.markdown(ch, unsafe_allow_html=True)

    # --- Cabeceras de seguridad ---
    with st.expander("Cabeceras de seguridad (detalle)"):
        for hk, val in rep.get("security_headers", {}).items():
            ok = val is not None
            cls = "success" if ok else "danger"
            txt = (val[:60] if ok else "AUSENTE")
            st.markdown(
                f"<span class='chip {cls}'>{hk}: {txt}</span>",
                unsafe_allow_html=True)

    # --- Cookies ---
    cookies = rep.get("cookies", [])
    if cookies:
        with st.expander(f"Cookies ({len(cookies)})"):
            for c in cookies:
                bad = (not c["httponly"]) or (not c["secure"])
                cls = "danger" if bad else "success"
                st.markdown(
                    f"<span class='chip {cls}'>{c['name']} · "
                    f"HttpOnly={c['httponly']} · Secure={c['secure']} · "
                    f"SameSite={c['samesite']}</span>",
                    unsafe_allow_html=True)

    # --- Paths descubiertos + robots ---
    paths = rep.get("paths_found", [])
    if paths:
        with st.expander(f"Paths descubiertos ({len(paths)})"):
            for pf in paths:
                cls = ("success" if 200 <= pf["status"] < 300
                       else "warning" if 300 <= pf["status"] < 400
                       else "danger")
                st.markdown(
                    f"<span class='chip {cls}'>{pf['path']} · "
                    f"{pf['status']} · {pf['size']}B</span>",
                    unsafe_allow_html=True)
    robots = rep.get("robots_paths", [])
    if robots:
        with st.expander(f"Rutas declaradas en robots/sitemap "
                         f"({len(robots)})"):
            st.code("\n".join(robots), language="text")

    # --- CORS ---
    cors = rep.get("cors", {})
    if cors:
        with st.expander("CORS"):
            st.code(
                f"Access-Control-Allow-Origin: "
                f"{cors.get('allow_origin') or '(none)'}\n"
                f"Access-Control-Allow-Credentials: "
                f"{cors.get('allow_credentials') or '(none)'}",
                language="text")
