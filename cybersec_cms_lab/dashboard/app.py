"""Punto de entrada del dashboard. Compone tema, sidebar y tabs."""
import os
import sys
from pathlib import Path

import streamlit as st

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))


from attacks.cms_attacker import CMSAttacker  # noqa: E402
from dashboard.components import (  # noqa: E402
    is_port_open,
    led,
    posture_color,
)
from dashboard.tabs import (  # noqa: E402
    advanced,
    ai_analysis,
    attacks,
    compare,
    guided,
    history,
    overrides,
    patches,
    pipeline,
    playbook,
    posture,
    recon,
    report,
    validation,
)
from dashboard.theme import css  # noqa: E402
from lab import persistence as P  # noqa: E402

st.set_page_config(
    page_title="CyberSec CMS Lab",
    page_icon=":shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)
P.init_db()
st.markdown(css(), unsafe_allow_html=True)


# ---- estado ----
ss = st.session_state
ss.setdefault("attack_results", [])
ss.setdefault("analyses", [])
ss.setdefault("cms_url", "http://localhost:5000")
ss.setdefault("api_key", os.getenv("GROQ_API_KEY", ""))
ss.setdefault("last_run_id", None)


# ---- header ----
st.markdown("""
<div style='display:flex;align-items:center;gap:14px;padding:8px 0;'>
  <div style='width:38px;height:38px;border-radius:8px;
              background:linear-gradient(135deg,var(--bg-elev-2),var(--bg-elev));
              border:1px solid var(--border-hi);
              display:flex;align-items:center;justify-content:center;
              font-family:"Inter",sans-serif;font-weight:700;color:var(--txt);'>
    CS
  </div>
  <div>
    <h1 class='app-title'>CyberSec  ·  CMS Lab</h1>
    <div class='app-sub'>Vulnerable CMS  ·  Attack engine  ·  Patcher</div>
  </div>
</div>
""", unsafe_allow_html=True)
st.markdown('<div class="divider"></div>', unsafe_allow_html=True)


# ---- sidebar ----
with st.sidebar:
    st.markdown("""
    <div style='padding:4px 0 16px 0;'>
      <div style='font-size:.95rem;font-weight:600;color:var(--txt);'>
        Panel de control
      </div>
      <div style='color:var(--txt-dim);font-size:.72rem;
                  letter-spacing:.06em;margin-top:2px;'>
        Workspace del operador
      </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin-bottom:6px;'>Target</div>",
                unsafe_allow_html=True)
    target_options = ["CMS (5000)", "Tienda Kirby (8000)"]
    # 127.0.0.1 y no localhost: en Windows el segundo resuelve primero a
    # ::1 y agrega ~2 s a CADA peticion (ver lab.target_policy.normalize).
    target_url_map = {
        "CMS (5000)": "http://127.0.0.1:5000",
        "Tienda Kirby (8000)": "http://127.0.0.1:8000",
    }
    default_target = ("Tienda Kirby (8000)" if "8000" in ss.cms_url
                      else "CMS (5000)")
    selected_target = st.radio(" ", target_options,
                               index=target_options.index(default_target),
                               label_visibility="collapsed")
    ss.cms_url = target_url_map[selected_target]

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin:18px 0 6px 0;'>Estado</div>",
                unsafe_allow_html=True)
    cms_up = is_port_open("localhost", 5000)
    kirby_up = is_port_open("localhost", 8000)
    st.markdown(led("CMS Flask", cms_up, "5000"), unsafe_allow_html=True)
    st.markdown(led("Kirby store", kirby_up, "8000"), unsafe_allow_html=True)
    groq_ok = bool(ss.api_key)
    st.markdown(led("Groq", groq_ok,
                    "llama-3.3" if groq_ok else "fallback"),
                unsafe_allow_html=True)

    if st.button("Refrescar estado", use_container_width=True):
        # `is_port_open` no esta cacheada a proposito (ver components.py):
        # llamar .clear() sobre ella tiraba el dashboard con AttributeError.
        st.rerun()

    # ---- Reset lab: vuelve a vulnerable para re-atacar ----
    from lab import snapshots as _snap
    cms_patched = _snap.is_patched("cms")
    kirby_patched = _snap.is_patched("kirby")
    if cms_patched or kirby_patched:
        flags = []
        if cms_patched:
            flags.append("CMS parcheado")
        if kirby_patched:
            flags.append("Kirby parcheado")
        st.markdown(
            f"<div style='font-size:.72rem;color:var(--warning,#c2a26a);"
            f"margin:6px 0;'>&#9888; {' / '.join(flags)}</div>",
            unsafe_allow_html=True)
    if st.button("Reset lab (volver a vulnerable)",
                 use_container_width=True,
                 help="Restaura el codigo vulnerable y limpia datos para "
                      "poder atacar de nuevo."):
        from lab.reset import reset_lab
        with st.spinner("Restaurando codigo vulnerable y limpiando datos..."):
            rep = reset_lab()
        ss.attack_results = []
        ss.analyses = []
        ss.last_run_id = None
        from dashboard import cache as _C
        _C.invalidate()
        if rep.get("ok"):
            st.success("Lab reseteado. Codigo vulnerable restaurado y "
                       "datos limpios. Ya puedes atacar de nuevo.")
        else:
            st.warning(f"Reset parcial: {rep}")
        st.rerun()

    with st.expander("Endpoint personalizado"):
        manual_url = st.text_input("URL", value=ss.cms_url, key="custom_url")
        if manual_url and manual_url != ss.cms_url:
            ss.cms_url = manual_url

    api_key_input = st.text_input(
        "Groq API key", value=ss.api_key, type="password",
        help="Sin key se usa el analizador local.")
    if api_key_input:
        ss.api_key = api_key_input
        os.environ["GROQ_API_KEY"] = api_key_input

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin:18px 0 6px 0;'>Sesion</div>",
                unsafe_allow_html=True)
    a, b = st.columns(2)
    a.metric("Ataques", len(ss.attack_results))
    b.metric("Hits", len([r for r in ss.attack_results if r.success]))
    a, b = st.columns(2)
    a.metric("Dossiers", len(ss.analyses))
    b.metric("Critical",
             len([a for a in ss.analyses if a.severity == "CRITICAL"]))

    if ss.attack_results:
        try:
            tmp = CMSAttacker(ss.cms_url)
            tmp.results = ss.attack_results
            score = tmp.security_posture_score()
            st.markdown(f"""
            <div style='margin-top:14px;padding:12px 14px;
                        background:var(--bg-input);
                        border:1px solid var(--border-soft);
                        border-radius:6px;
                        display:flex;justify-content:space-between;
                        align-items:center;'>
              <div>
                <div style='font-size:.65rem;color:var(--txt-dim);
                            letter-spacing:.08em;text-transform:uppercase;
                            font-weight:500;'>Posture</div>
                <div style='font-size:.75rem;color:var(--txt-mid);
                            margin-top:2px;'>Security score</div>
              </div>
              <div style='font-size:1.6rem;font-weight:600;
                          color:{posture_color(score)};'>
                {score:.0f}<span style='font-size:.65rem;color:var(--txt-dim);
                                          font-weight:400;margin-left:2px;'>/100</span>
              </div>
            </div>""", unsafe_allow_html=True)
        except Exception:
            pass

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin:18px 0 6px 0;'>Accesos</div>",
                unsafe_allow_html=True)
    st.markdown(
        f"<div style='display:flex;flex-wrap:wrap;gap:4px;'>"
        f"<a class='chip' href='{ss.cms_url}' target='_blank'>Home</a>"
        f"<a class='chip' href='{ss.cms_url}/login' target='_blank'>Login</a>"
        f"<a class='chip' href='{ss.cms_url}/admin' target='_blank'>Admin</a>"
        f"</div>",
        unsafe_allow_html=True)


# ---- tabs ----
# Agrupadas por fase del flujo: cada grupo es una pestana de primer
# nivel con sub-pestanas. Reduce la fila de 12 tabs planos a 4 grupos.
GROUPS = [
    ("Operacion", [
        ("Pipeline", pipeline), ("Guiado", guided),
        ("Ataques", attacks), ("Analisis IA", ai_analysis),
        ("Parches", patches),
    ]),
    ("Analisis", [
        ("Validacion", validation), ("Reporte", report),
        ("Posture", posture), ("Comparar", compare),
        ("Historial", history),
    ]),
    ("Pentest", [
        ("Recon externo", recon), ("Avanzado", advanced),
        ("Playbook", playbook),
    ]),
    ("Config", [
        ("Overrides", overrides),
    ]),
]

for group_tab, (_, members) in zip(
        st.tabs([g[0] for g in GROUPS]), GROUPS):
    with group_tab:
        if len(members) == 1:
            members[0][1].render(ss)
        else:
            for sub_tab, (_, mod) in zip(
                    st.tabs([m[0] for m in members]), members):
                with sub_tab:
                    mod.render(ss)


# ---- footer ----
st.markdown("""
<div class='footer-band'>
  <b>CyberSec  ·  CMS Lab</b> &nbsp; uso exclusivamente educativo
</div>
""", unsafe_allow_html=True)
