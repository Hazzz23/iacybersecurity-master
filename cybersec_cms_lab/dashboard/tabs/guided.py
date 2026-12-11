"""Tab Guiado. Walkthrough paso a paso del ciclo atacar->parchear->verificar.

Tres niveles de dificultad cambian cuanta ayuda se revela: Principiante
muestra el payload y la explicacion por adelantado; Avanzado los oculta
para que el usuario razone primero. No reimplementa logica: orquesta el
attacker, el catalogo y el analyzer existentes.
"""
from pathlib import Path

import streamlit as st

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import diff_view, severity_badge, tab_header
from lab import persistence as P
from lab import snapshots
from lab.catalog import CATALOG, KEYS, patch_for

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent

_LEVELS = {
    "Principiante": {
        "show_payload": True, "show_explanation": True,
        "show_fix_before_patch": True,
        "tip": "Se muestran el payload y la explicacion antes de atacar.",
    },
    "Intermedio": {
        "show_payload": True, "show_explanation": False,
        "show_fix_before_patch": True,
        "tip": "Ves el payload, pero deduces tu el impacto antes de leerlo.",
    },
    "Avanzado": {
        "show_payload": False, "show_explanation": False,
        "show_fix_before_patch": False,
        "tip": "Sin pistas: atacas a ciegas y razonas el fix por tu cuenta.",
    },
}

_STEPS = ["1 · Contexto", "2 · Atacar", "3 · Entender",
          "4 · Parchear", "5 · Verificar"]


def _resolve_target_file(cms_url: str) -> str:
    return "../tienda_kirby/app.py" if "8000" in cms_url else "cms/app.py"


def _resolve_path(cms_url: str) -> Path:
    """Path absoluto del archivo del target. Delega en lab.snapshots,
    que es la fuente unica de verdad de donde vive cada app.py."""
    return snapshots.resolve_target_path(
        "kirby" if "8000" in cms_url else "cms")


def render(ss):
    st.markdown(tab_header(
        "Aprendizaje", "Modo guiado",
        "Recorre una vulnerabilidad de principio a fin con el nivel de "
        "ayuda que elijas."),
        unsafe_allow_html=True)

    c1, c2 = st.columns([1, 2])
    with c1:
        level = st.radio("Nivel", list(_LEVELS.keys()),
                         key="guided_level")
    cfg = _LEVELS[level]
    with c2:
        st.markdown(
            f"<div class='card'><div class='label'>Nivel: {level}</div>"
            f"<div style='color:var(--txt-dim);font-size:.82rem;"
            f"margin-top:4px;'>{cfg['tip']}</div></div>",
            unsafe_allow_html=True)

    # ---- seleccion de vulnerabilidad ----
    labels = [f"{CATALOG[k].name}  ·  {CATALOG[k].severity}" for k in KEYS]
    choice = st.selectbox("Vulnerabilidad a estudiar", labels,
                          key="guided_choice")
    key = KEYS[labels.index(choice)]
    v = CATALOG[key]

    # progreso por vuln (resetea si cambias de vuln)
    if ss.get("guided_key") != key:
        ss["guided_key"] = key
        ss["guided_step"] = 0
        ss["guided_result"] = None
        ss["guided_verified"] = None

    step = ss.get("guided_step", 0)
    # barra de pasos
    chips = []
    for i, label in enumerate(_STEPS):
        cls = "success" if i < step else ("" if i != step else "danger")
        chips.append(f"<span class='chip {cls}'>{label}</span>")
    st.markdown("<div style='margin:8px 0;'>" + " ".join(chips)
                + "</div>", unsafe_allow_html=True)
    st.markdown(
        f"#### {v.name} {severity_badge(v.severity)}",
        unsafe_allow_html=True)

    target_file = _resolve_target_file(ss.cms_url)

    # ========================== PASO 1: CONTEXTO =====================
    st.markdown("##### 1 · Contexto")
    st.markdown(
        f"<span class='chip'>{v.owasp}</span>"
        f"<span class='chip'>{v.cwe}</span>"
        f"<span class='chip'>CVSS {v.cvss}</span>"
        f"<span class='chip'>{v.endpoint}</span>",
        unsafe_allow_html=True)
    if cfg["show_explanation"]:
        st.markdown(f"**Que es:** {v.explanation}")
        st.markdown(f"**Impacto:** {v.impact}")
    else:
        with st.expander("Pista: que es y por que importa"):
            st.markdown(f"**Que es:** {v.explanation}")
            st.markdown(f"**Impacto:** {v.impact}")

    # ========================== PASO 2: ATACAR =======================
    st.markdown("##### 2 · Atacar")
    if cfg["show_payload"] and v.payloads:
        st.caption("Payload de ejemplo:")
        st.code(str(v.payloads[0]), language="text")
    elif not cfg["show_payload"]:
        st.caption("Nivel avanzado: el payload esta oculto. Lanza el "
                   "vector y observa la evidencia.")

    if st.button("Lanzar este ataque", type="primary",
                 key="guided_attack"):
        with st.spinner(f"Atacando {v.endpoint}..."):
            attacker = CMSAttacker(ss.cms_url, target_file=target_file)
            result = attacker.run_attack_by_name(key)
            ss["guided_result"] = result.to_dict() if result else None
            if result is not None:
                ss.attack_results.append(result)
                P.save_single_attack(ss.cms_url, result)
                C.invalidate()
                ss["guided_step"] = max(step, 2)

    res = ss.get("guided_result")
    if res is not None:
        if res.get("success"):
            st.success(
                f"Ataque exitoso: el vector funciona. "
                f"{res.get('description', '')}")
            if res.get("response_snippet"):
                st.code(res["response_snippet"], language="text")
        else:
            st.info("El ataque no tuvo exito (target ya parcheado o no "
                    "alcanzable). Resetea el lab para volver a vulnerable.")

    # ========================== PASO 3: ENTENDER =====================
    st.markdown("##### 3 · Entender")
    st.markdown("**Mitigacion recomendada:**")
    for m in v.mitigation:
        st.markdown(f"- {m}")
    if v.references:
        with st.expander("Referencias"):
            for ref in v.references:
                st.markdown(f"- {ref}")
    if st.button("Entendido, ir a parchear", key="guided_understood"):
        ss["guided_step"] = max(ss.get("guided_step", 0), 3)

    # ========================== PASO 4: PARCHEAR =====================
    st.markdown("##### 4 · Parchear")
    target_kind = "kirby" if "8000" in ss.cms_url else "cms"
    pattern, fix = patch_for(key, target_kind)
    if cfg["show_fix_before_patch"]:
        cl, cr = st.columns(2)
        with cl:
            diff_view(pattern, "vuln", "Antes · vulnerable")
        with cr:
            diff_view(fix, "fix", "Despues · seguro")
    else:
        with st.expander("Ver el fix propuesto"):
            cl, cr = st.columns(2)
            with cl:
                diff_view(pattern, "vuln", "Antes · vulnerable")
            with cr:
                diff_view(fix, "fix", "Despues · seguro")

    if st.button("Aplicar parche", key="guided_patch"):
        file_path = _resolve_path(ss.cms_url)
        with st.spinner("Aplicando parche con backup..."):
            analyzer = LLMSecurityAnalyzer(ss.api_key)
            ok = analyzer.apply_patch(
                str(file_path), pattern, fix,
                project_root=str(PROJECT_ROOT))
            # El fix del modo guiado viene del catalogo, no del modelo:
            # source="fallback" lo deja explicito en la bitacora.
            ss["guided_patch_id"] = P.save_patch(
                v.name, str(file_path), ok,
                before=pattern, after=fix,
                attack_key=key, owasp=v.owasp, cvss=v.cvss,
                source="fallback",
                backup_path=analyzer.last_backup_path)
            C.invalidate()
        if ok:
            st.success(f"Parche aplicado. Backup en "
                       f"`{analyzer.last_backup_path}`")
            ss["guided_step"] = max(ss.get("guided_step", 0), 4)
        else:
            reason = analyzer.last_patch_report.get("reason", "")
            st.error(f"No se pudo aplicar: {reason or 'motivo desconocido'}. "
                     "Si el bloque vulnerable ya fue modificado, resetea "
                     "el lab.")

    # ========================== PASO 5: VERIFICAR ====================
    st.markdown("##### 5 · Verificar")
    st.caption("Re-lanza el mismo vector tras esperar el reload de Flask. "
               "Debe fallar si el parche es efectivo.")
    if st.button("Verificar cierre", key="guided_verify"):
        with st.spinner(f"Verificando {key}..."):
            out = LLMSecurityAnalyzer(ss.api_key).verify_patch_closes(
                key, ss.cms_url, target_file=target_file)
        ss["guided_verified"] = out
        if out["closed"] or out["still_vulnerable"]:
            # RF-07: el veredicto queda en la bitacora de auditoria.
            P.update_patch_verification(ss.get("guided_patch_id", 0),
                                        out["closed"])
            C.invalidate()
        if out["closed"]:
            ss["guided_step"] = 5

    ver = ss.get("guided_verified")
    if ver is not None:
        if ver["closed"]:
            st.success("Vulnerabilidad CERRADA. Has completado el ciclo "
                       "atacar -> parchear -> verificar.")
        elif ver["still_vulnerable"]:
            st.error("Sigue abierta: el ataque aun funciona. Revisa el "
                     "parche o resetea el lab.")
        else:
            st.warning("No se pudo verificar (vector no disponible).")
