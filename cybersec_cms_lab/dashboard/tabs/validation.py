"""Tab Validacion. Muestra la ultima medicion del ciclo completo.

Es la evidencia del Capitulo IV: tasa de deteccion, tasa de mitigacion,
preservacion funcional, tiempos y matriz de confusion, todo generado por
`python -m lab.validation` y no escrito a mano.

La medicion no se lanza desde aqui: levanta y apaga los targets varias
veces y tarda minutos, asi que corre por CLI y esta pestana lee el
ultimo reporte. Eso tambien evita que un clic accidental durante una
demostracion reescriba `cms/app.py`.
"""
import json
from pathlib import Path

import streamlit as st

from dashboard.components import tab_header

REPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "reports"


def _latest() -> tuple:
    """Ultimo reporte de validacion. -> (datos, path) | (None, None)"""
    if not REPORTS_DIR.is_dir():
        return None, None
    files = sorted(REPORTS_DIR.glob("validacion_*.json"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    for path in files:
        try:
            return json.loads(path.read_text(encoding="utf-8")), path
        except (OSError, json.JSONDecodeError):
            continue
    return None, None


def _si_no(hits: int, reps: int) -> str:
    if hits == reps:
        return "Si"
    return "No" if hits == 0 else f"Parcial ({hits}/{reps})"


def render(ss):
    st.markdown(tab_header(
        "Resultados", "Validacion del ciclo",
        "Deteccion, mitigacion y preservacion funcional medidas sobre "
        "los targets reales."), unsafe_allow_html=True)

    data, path = _latest()
    if not data:
        st.info("Aun no hay ninguna medicion. Generala con:")
        st.code("python -m lab.validation --reps 3", language="bash")
        st.caption("Levanta cada target en estado vulnerable, lo ataca, "
                   "aplica los 12 parches, lo vuelve a atacar y escribe "
                   "las tablas en `reports/`. Tarda varios minutos.")
        return

    ind = data.get("indicadores", {})
    if not ind:
        st.warning("El ultimo reporte no tiene corridas validas. "
                   "Revisa que los puertos 5000 y 8000 esten libres y "
                   "vuelve a medir.")
        st.code("python -m lab.validation --reps 3", language="bash")
        return

    st.caption(f"Fuente: `{path.name}`  ·  {data.get('timestamp', '?')}  ·  "
               f"{data.get('reps', '?')} repeticiones  ·  "
               f"targets: {', '.join(data.get('targets', []))}")

    c1, c2, c3 = st.columns(3)
    c1.metric("Tasa de deteccion", f"{ind.get('tasa_deteccion', 0)} %",
              help=f"{ind.get('detectados', 0)} de "
                   f"{ind.get('escenarios_evaluados', 0)} escenarios "
                   f"confirmados explotables antes de intervenir.")
    c2.metric("Tasa de mitigacion", f"{ind.get('tasa_mitigacion', 0)} %",
              help=f"{ind.get('mitigados', 0)} de "
                   f"{ind.get('parches_aplicados', 0)} parches aplicados "
                   f"dejaron de ser explotables.")
    c3.metric("Preservacion funcional",
              f"{ind.get('preservacion_funcional', 0)} %",
              help="El target parcheado arranca y sus endpoints "
                   "legitimos siguen respondiendo.")

    c4, c5, c6 = st.columns(3)
    c4.metric("Ataque (deteccion)",
              f"{ind.get('ms_ataque_medio', 0) / 1000:.2f} s",
              help="Termina en cuanto un payload confirma la vuln. "
                   "Umbral RNF-05: 5 s.")
    c5.metric("Verificacion del cierre",
              f"{ind.get('ms_verificacion_medio', 0) / 1000:.2f} s",
              help="Debe agotar todos los payloads para afirmar que "
                   "ninguno funciona: probar un negativo cuesta mas.")
    c6.metric("Analisis", f"{ind.get('ms_analisis_medio', 0) / 1000:.2f} s",
              help="Generar el dossier. Umbral RNF-05: 20 s.")

    if ind.get("parches_aplicados") and not ind.get("origen_ia"):
        st.caption("Sin clave de API en esta medicion: el 100 % de los "
                   "parches vino del catalogo local, asi que el tiempo "
                   "de analisis no refleja latencia del modelo.")

    conf = data.get("confusion", {})
    tp, fp = conf.get("tp", 0), conf.get("fp", 0)
    fn, tn = conf.get("fn", 0), conf.get("tn", 0)
    if tp + fp + fn + tn:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Matriz de confusion del detector")
        st.caption("Ground-truth: los escenarios vulnerables son los "
                   "positivos; los mismos ya parcheados, los negativos.")
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Precision", f"{prec:.3f}")
        m2.metric("Recall", f"{rec:.3f}")
        m3.metric("F1-score", f"{f1:.3f}")
        m4.metric("Falsos positivos", f"{fp}")
        st.code(
            "                      | Realmente vuln | Realmente sano |\n"
            f"  detecta  (hit)      |   TP = {tp:<8}|   FP = {fp:<8}|\n"
            f"  no detecta (miss)   |   FN = {fn:<8}|   TN = {tn:<8}|",
            language=None)

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown("##### Matriz de resultados por escenario")
    reps = int(data.get("reps", 1)) or 1
    agg = {}
    for run in data.get("runs", []):
        if not run.get("ok"):
            continue
        for s in run.get("scenarios", []):
            row = agg.setdefault((s["target"], s["key"]), {
                "Target": s["target"], "ID": s["key"],
                "Escenario": s["name"], "OWASP": s["owasp"],
                "_expl": 0, "_apl": 0, "_mit": 0, "_n": 0})
            row["_n"] += 1
            row["_expl"] += int(s["explotable_antes"])
            row["_apl"] += int(s["parche_aplicado"])
            row["_mit"] += int(s["mitigado_despues"])
    if agg:
        st.dataframe(
            [{"Target": r["Target"], "ID": r["ID"],
              "Escenario": r["Escenario"], "OWASP": r["OWASP"],
              "Explotable antes": _si_no(r["_expl"], r["_n"]),
              "Parche aplicado": _si_no(r["_apl"], r["_n"]),
              "Mitigado despues": _si_no(r["_mit"], r["_n"])}
             for r in agg.values()],
            use_container_width=True, hide_index=True)
        st.caption(f"Cada fila agrega {reps} repeticion(es). "
                   "\"Parcial\" = el resultado no fue igual en todas.")

    failed = [r for r in data.get("runs", []) if not r.get("ok")]
    if failed:
        with st.expander(f"Corridas descartadas ({len(failed)})"):
            for r in failed:
                st.markdown(f"- **{r['target']}** rep {r['rep']}: "
                            f"{r.get('error', '?')}")

    md_path = path.with_suffix(".md")
    if md_path.is_file():
        st.download_button("Descargar reporte (Markdown)",
                           md_path.read_text(encoding="utf-8"),
                           file_name=md_path.name, mime="text/markdown")
