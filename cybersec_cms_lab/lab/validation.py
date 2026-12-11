"""Arnes de validacion: mide el ciclo completo con datos reales.

Responde, con evidencia reproducible, a las preguntas del Capitulo IV:

  - Tasa de deteccion    - de los escenarios del catalogo, cuantos se
                           confirman explotables antes de intervenir.
  - Tasa de mitigacion   - de los parcheados, cuantos dejan de ser
                           explotables al relanzar el MISMO vector.
  - Preservacion funcional - si el target parcheado sigue arrancando y
                           sirviendo sus endpoints legitimos.
  - Tiempos              - ataque+verificacion y analisis, en ms.
  - Matriz de confusion  - precision / recall / F1 del detector, usando
                           la corrida vulnerable como positivos y la
                           parcheada como negativos (ver lab.metrics).

Metodologia, por target y repeticion:

  Fase A (positivos)  target VULNERABLE  -> los 12 vectores deben pegar
  Fase B (negativos)  target PARCHEADO   -> los 12 deben fallar

Cada fase levanta una copia del target en un puerto libre, ataca, y se
apaga. El codigo original se restaura SIEMPRE en el `finally`.

Uso:

    python -m lab.validation                 # cms + kirby, 3 repeticiones
    python -m lab.validation --reps 1        # corrida rapida
    python -m lab.validation --target cms
    python -m lab.validation --out reports/

Genera `validacion_<ts>.md`, `.json` y `.csv` en `reports/`.
"""
from __future__ import annotations

import ast
import json
import statistics
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from lab import procutil, snapshots
from lab.catalog import CATALOG, KEYS, patch_for
from lab.metrics import DetectionMetrics, confusion_from_runs

BASE_DIR = Path(__file__).resolve().parent.parent

# Puerto por defecto que cada target fija en su `__main__`, y donde vive
# su estado (DB + uploads) que hay que limpiar entre fases para que un
# comentario XSS o un shell subido en la fase A no genere un falso hit
# en la fase B.
TARGETS: Dict[str, Dict[str, Any]] = {
    "cms": {
        "default_port": 5000,
        "preferred_port": 5061,
        "db": BASE_DIR / "cms" / "database" / "cms.db",
        "uploads": BASE_DIR / "cms" / "static" / "uploads",
        "target_file": "cms/app.py",
        "label": "CMS",
    },
    "kirby": {
        "default_port": 8000,
        "preferred_port": 8061,
        "db": BASE_DIR.parent / "tienda_kirby" / "kirby.db",
        "uploads": BASE_DIR.parent / "tienda_kirby" / "static" / "uploads",
        "target_file": "../tienda_kirby/app.py",
        "label": "Tienda Kirby",
    },
}


@dataclass
class ScenarioResult:
    """Un escenario, en un target, en una repeticion."""
    target: str
    key: str
    name: str
    severity: str
    owasp: str
    cwe: str
    rep: int
    explotable_antes: bool = False
    parche_aplicado: bool = False
    mitigado_despues: bool = False
    origen_parche: str = ""          # "ia" | "catalogo"
    ms_ataque: int = 0               # ataque en la fase vulnerable
    ms_verificacion: int = 0         # el mismo vector tras parchear
    ms_analisis: int = 0             # generar el dossier


@dataclass
class TargetRun:
    target: str
    rep: int
    ok: bool = True
    error: str = ""
    parches_aplicados: List[str] = field(default_factory=list)
    funcional_ok: bool = False
    endpoints_ok: int = 0
    endpoints_total: int = 0
    scenarios: List[ScenarioResult] = field(default_factory=list)
    metrics: Optional[Dict[str, Any]] = None


@dataclass
class ValidationReport:
    timestamp: str
    reps: int
    targets: List[str]
    runs: List[TargetRun] = field(default_factory=list)

    # ---------- indicadores globales (Tabla 10) ----------
    def indicators(self) -> Dict[str, Any]:
        scen = [s for r in self.runs if r.ok for s in r.scenarios]
        if not scen:
            return {}

        det = [s for s in scen if s.explotable_antes]
        aplicados = [s for s in scen if s.parche_aplicado]
        mitigados = [s for s in aplicados if s.mitigado_despues]
        ia = [s for s in aplicados if s.origen_parche == "ia"]

        ok_runs = [r for r in self.runs if r.ok]
        func_ok = [r for r in ok_runs if r.funcional_ok]

        def _mean(xs):
            return round(statistics.mean(xs), 1) if xs else 0.0

        # Ataque y verificacion se miden por separado a proposito: no son
        # la misma operacion. Detectar termina en cuanto UN payload pega;
        # verificar el cierre obliga a agotar TODOS los payloads del
        # vector para poder afirmar que ninguno funciona. Probar un
        # negativo cuesta mas que encontrar un positivo, y sumarlos en un
        # solo numero esconde justamente eso.
        ms_ataque = [s.ms_ataque for s in det]
        ms_verif = [s.ms_verificacion for s in aplicados]
        ms_analisis = [s.ms_analisis for s in scen if s.explotable_antes]

        return {
            "escenarios_evaluados": len(scen),
            "tasa_deteccion": _pct(len(det), len(scen)),
            "detectados": len(det),
            "parches_aplicados": len(aplicados),
            "tasa_aplicacion_parche": _pct(len(aplicados), len(det)),
            "mitigados": len(mitigados),
            "tasa_mitigacion": _pct(len(mitigados), len(aplicados)),
            "preservacion_funcional": _pct(len(func_ok), len(ok_runs)),
            "origen_ia": _pct(len(ia), len(aplicados)),
            "origen_catalogo": _pct(len(aplicados) - len(ia), len(aplicados)),
            "ms_ataque_medio": _mean(ms_ataque),
            "ms_ataque_max": max(ms_ataque) if ms_ataque else 0,
            "ms_verificacion_medio": _mean(ms_verif),
            "ms_verificacion_max": max(ms_verif) if ms_verif else 0,
            "ms_analisis_medio": _mean(ms_analisis),
            "ms_analisis_max": max(ms_analisis) if ms_analisis else 0,
        }

    def confusion(self) -> Dict[str, int]:
        """Suma las matrices de confusion de todas las corridas."""
        total = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
        for r in self.runs:
            if r.ok and r.metrics:
                for k in total:
                    total[k] += int(r.metrics.get(k, 0))
        return total

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "reps": self.reps,
            "targets": self.targets,
            "indicadores": self.indicators(),
            "confusion": self.confusion(),
            "runs": [asdict(r) for r in self.runs],
        }


def _pct(num: int, den: int) -> float:
    return round((num / den) * 100, 1) if den else 0.0


def _clean_state(cfg: Dict[str, Any]) -> None:
    """Borra DB y uploads del target.

    Sin esto, un comentario XSS almacenado o un archivo subido en la fase
    vulnerable sobrevive a la fase parcheada y produce un hit que parece
    un parche que no cerro.
    """
    db = cfg["db"]
    if db.exists():
        try:
            db.unlink()
        except OSError:
            pass
    uploads = cfg["uploads"]
    if uploads.is_dir():
        for f in uploads.iterdir():
            if f.is_file():
                try:
                    f.unlink()
                except OSError:
                    pass


def _build_patched(original: str, target: str) -> tuple:
    """Aplica los 12 fixes del catalogo en memoria. -> (source, aplicados)"""
    patched = original
    applied = []
    for key in KEYS:
        pattern, fix = patch_for(key, target)
        if pattern and pattern in patched:
            patched = patched.replace(pattern, fix, 1)
            applied.append(key)
    ast.parse(patched)          # el archivo completo debe compilar
    return patched, applied


def _run_one(target: str, rep: int, analyze: bool,
             say: Callable[[str], None], fast: bool = True) -> TargetRun:
    from attacks.cms_attacker import CMSAttacker

    cfg = TARGETS[target]
    run = TargetRun(target=target, rep=rep)
    path = snapshots.TARGETS[target]
    default_port = cfg["default_port"]
    port = procutil.free_port(cfg["preferred_port"])

    if procutil.port_open(default_port):
        run.ok = False
        run.error = (f"el puerto {default_port} esta ocupado: apaga la "
                     f"instancia de desarrollo antes de medir")
        return run

    # El pristine es la referencia del estado vulnerable. Si el archivo
    # vivo trae parches de una sesion anterior, la fase A mediria un
    # target ya reparado y la linea base saldria mal.
    original = path.read_text(encoding="utf-8")
    if snapshots.has_pristine(target) and snapshots.is_patched(target):
        say(f"  {target}: el target esta parcheado, uso el .pristine")
        original = snapshots._pristine_path(target).read_text(
            encoding="utf-8")

    try:
        patched_src, applied = _build_patched(original, target)
    except SyntaxError as e:
        run.ok = False
        run.error = f"el target parcheado no compila: {e}"
        return run
    run.parches_aplicados = applied

    scen: Dict[str, ScenarioResult] = {}
    for key in KEYS:
        v = CATALOG[key]
        scen[key] = ScenarioResult(
            target=target, key=key, name=v.name, severity=v.severity,
            owasp=v.owasp, cwe=v.cwe, rep=rep,
            parche_aplicado=key in applied,
        )

    proc = None
    try:
        # ---------------- Fase A: vulnerable (positivos) -------------
        say(f"  {target} rep {rep}: fase A (vulnerable) en :{port}")
        _clean_state(cfg)
        proc, up = procutil.launch_source(path, original, port,
                                          default_port, cwd=path.parent)
        if not up:
            run.ok = False
            run.error = f"el target vulnerable no levanto en :{port}"
            return run

        atk = CMSAttacker(f"http://127.0.0.1:{port}",
                          target_file=cfg["target_file"], fast=fast)
        vuln_results = atk.run_all_attacks()
        for r in vuln_results:
            if r.key in scen:
                scen[r.key].explotable_antes = bool(r.success)
                scen[r.key].ms_ataque = int(r.duration_ms or 0)
        say(f"  {target} rep {rep}: "
            f"{sum(1 for r in vuln_results if r.success)}/{len(vuln_results)} "
            f"explotables")

        # Analisis: mide cuanto tarda producir el dossier y de donde
        # salio el fix (modelo vs catalogo de respaldo).
        if analyze:
            from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
            analyzer = LLMSecurityAnalyzer()
            for r in vuln_results:
                if not r.success or r.key not in scen:
                    continue
                t0 = time.time()
                analysis = analyzer.analyze_vulnerability(r)
                scen[r.key].ms_analisis = int((time.time() - t0) * 1000)
                scen[r.key].origen_parche = (
                    "ia" if analysis.source == "ai" else "catalogo")
        else:
            for s in scen.values():
                s.origen_parche = "catalogo"

        procutil.kill_process_tree(proc)
        proc = None

        # ---------------- Fase B: parcheado (negativos) --------------
        say(f"  {target} rep {rep}: fase B (parcheado) en :{port}")
        _clean_state(cfg)
        proc, up = procutil.launch_source(path, patched_src, port,
                                          default_port, cwd=path.parent)
        if not up:
            run.ok = False
            run.error = f"el target parcheado no levanto en :{port}"
            return run

        atk2 = CMSAttacker(f"http://127.0.0.1:{port}",
                           target_file=cfg["target_file"], fast=fast)

        # Preservacion funcional: el target parcheado arranca y sus
        # endpoints legitimos siguen respondiendo. Es una comprobacion
        # de disponibilidad, no una bateria de flujos de negocio.
        health = atk2.health_check()
        eps = health.get("endpoints", {})
        run.endpoints_total = len(eps)
        run.endpoints_ok = sum(1 for e in eps.values() if e.get("ok"))
        run.funcional_ok = bool(health.get("alive")) and (
            run.endpoints_ok == run.endpoints_total)

        patched_results = atk2.run_all_attacks()
        for r in patched_results:
            if r.key in scen:
                scen[r.key].mitigado_despues = (
                    scen[r.key].parche_aplicado and not r.success)
                scen[r.key].ms_verificacion = int(r.duration_ms or 0)
        say(f"  {target} rep {rep}: "
            f"{sum(1 for r in patched_results if r.success)}/"
            f"{len(patched_results)} siguen explotables")

        m: DetectionMetrics = confusion_from_runs(
            vuln_results, patched_results, keys=KEYS)
        run.metrics = m.to_dict()
    except Exception as e:                       # noqa: BLE001
        run.ok = False
        run.error = f"{type(e).__name__}: {e}"
    finally:
        if proc is not None:
            procutil.kill_process_tree(proc)
        # Restaurar SIEMPRE el codigo original del target.
        path.write_text(original, encoding="utf-8")
        _clean_state(cfg)

    run.scenarios = [scen[k] for k in KEYS]
    return run


def run_validation(targets=("cms", "kirby"), reps: int = 3,
                   analyze: bool = True,
                   progress: Optional[Callable[[str], None]] = None,
                   fast: bool = True) -> ValidationReport:
    """Ejecuta el arnes completo y devuelve el reporte.

    `fast=False` activa el corpus completo: todos los payloads, las olas
    de evasion y los refuerzos blind time-based. Es la corrida que prueba
    que ampliar el ataque no introduce falsos positivos — la matriz de
    confusion debe seguir dando FP = 0 contra el objetivo parcheado.
    """
    say = progress or (lambda m: None)
    report = ValidationReport(
        timestamp=datetime.now().isoformat(timespec="seconds"),
        reps=reps, targets=list(targets))
    for target in targets:
        if target not in TARGETS:
            continue
        for rep in range(1, reps + 1):
            run = _run_one(target, rep, analyze, say, fast=fast)
            if not run.ok:
                say(f"  ! {target} rep {rep}: {run.error}")
            report.runs.append(run)
    return report


# ================================================================
# EXPORTADORES
# ================================================================
def _tabla9_rows(report: ValidationReport) -> List[Dict[str, Any]]:
    """Agrega las repeticiones por (target, escenario) -> una fila."""
    rows: Dict[tuple, Dict[str, Any]] = {}
    for run in report.runs:
        if not run.ok:
            continue
        for s in run.scenarios:
            k = (s.target, s.key)
            row = rows.setdefault(k, {
                "target": s.target, "id": s.key, "escenario": s.name,
                "severidad": s.severity, "owasp": s.owasp, "cwe": s.cwe,
                "reps": 0, "explotable": 0, "aplicado": 0, "mitigado": 0,
                "ms_ataque": [], "ms_verificacion": [], "ms_analisis": [],
            })
            row["reps"] += 1
            row["explotable"] += int(s.explotable_antes)
            row["aplicado"] += int(s.parche_aplicado)
            row["mitigado"] += int(s.mitigado_despues)
            if s.explotable_antes:
                row["ms_ataque"].append(s.ms_ataque)
                row["ms_analisis"].append(s.ms_analisis)
            if s.parche_aplicado:
                row["ms_verificacion"].append(s.ms_verificacion)
    out = []
    for row in rows.values():
        for col in ("ms_ataque", "ms_verificacion", "ms_analisis"):
            row[f"{col}_medio"] = (round(statistics.mean(row[col]), 1)
                                   if row[col] else 0.0)
        out.append(row)
    order = {k: i for i, k in enumerate(KEYS)}
    out.sort(key=lambda r: (r["target"], order.get(r["id"], 99)))
    return out


def _si_no(hits: int, reps: int) -> str:
    if hits == reps:
        return "Si"
    if hits == 0:
        return "No"
    return f"Parcial ({hits}/{reps})"


def export_markdown(report: ValidationReport) -> str:
    ind = report.indicators()
    conf = report.confusion()
    rows = _tabla9_rows(report)

    # Si todos los parches vinieron del catalogo, el tiempo de analisis
    # no mide la latencia del modelo: mide un lookup local. Decirlo evita
    # presentar un 0.00 s como si fuera merito de la IA.
    origen_nota = ""
    if ind.get("parches_aplicados") and not ind.get("origen_ia"):
        origen_nota = (" — sin clave de API: el analisis se resolvio "
                       "integramente con el catalogo local")

    lines = [
        "# Validacion del CyberSec CMS Lab",
        "",
        f"Generado: {report.timestamp}  ·  "
        f"Repeticiones por escenario: **{report.reps}**  ·  "
        f"Targets: {', '.join(report.targets)}",
        "",
        "Metodologia: por cada target y repeticion se levanta una copia "
        "del objetivo en estado vulnerable y se lanzan los 12 vectores "
        "(fase A, positivos); despues se aplican los 12 parches del "
        "catalogo, se relanza exactamente el mismo conjunto de vectores "
        "(fase B, negativos) y se comprueba que el objetivo sigue "
        "sirviendo sus endpoints legitimos.",
        "",
        "## Tabla 9. Matriz de resultados por escenario",
        "",
        "| Target | ID | Escenario | OWASP | Explotable antes | "
        "Parche aplicado | Mitigado despues | Ataque (ms) | "
        "Verificacion (ms) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['target']} | {r['id']} | {r['escenario']} | "
            f"{r['owasp']} | {_si_no(r['explotable'], r['reps'])} | "
            f"{_si_no(r['aplicado'], r['reps'])} | "
            f"{_si_no(r['mitigado'], r['reps'])} | "
            f"{r['ms_ataque_medio']:.0f} | "
            f"{r['ms_verificacion_medio']:.0f} |")

    lines += [
        "",
        "Nota. \"Parcial (n/N)\" indica que el resultado no fue igual en "
        "todas las repeticiones.",
        "",
        "## Tabla 10. Indicadores globales",
        "",
        "| Indicador | Meta | Resultado |",
        "|---|---|---|",
        f"| Tasa de deteccion de vulnerabilidades | >= 80 % | "
        f"**{ind.get('tasa_deteccion', 0)} %** "
        f"({ind.get('detectados', 0)} de "
        f"{ind.get('escenarios_evaluados', 0)}) |",
        f"| Tasa de mitigacion tras aplicar el parche | >= 80 % | "
        f"**{ind.get('tasa_mitigacion', 0)} %** "
        f"({ind.get('mitigados', 0)} de "
        f"{ind.get('parches_aplicados', 0)}) |",
        f"| Preservacion funcional del objetivo | 100 % | "
        f"**{ind.get('preservacion_funcional', 0)} %** |",
        f"| Parches provenientes del modelo | -- | "
        f"{ind.get('origen_ia', 0)} % |",
        f"| Parches del catalogo de respaldo | minimizar | "
        f"{ind.get('origen_catalogo', 0)} % |",
        f"| Tiempo medio de ataque (deteccion) | < 5 s | "
        f"**{ind.get('ms_ataque_medio', 0) / 1000:.2f} s** "
        f"(max {ind.get('ms_ataque_max', 0) / 1000:.2f} s) |",
        f"| Tiempo medio de verificacion del cierre | -- | "
        f"**{ind.get('ms_verificacion_medio', 0) / 1000:.2f} s** "
        f"(max {ind.get('ms_verificacion_max', 0) / 1000:.2f} s) |",
        f"| Tiempo medio de analisis | < 20 s | "
        f"**{ind.get('ms_analisis_medio', 0) / 1000:.2f} s** "
        f"(max {ind.get('ms_analisis_max', 0) / 1000:.2f} s){origen_nota} |",
        "",
        "Nota sobre los tiempos. El ataque termina en cuanto un payload "
        "confirma la vulnerabilidad; la verificacion posterior debe "
        "agotar todos los payloads del vector para poder afirmar que "
        "ninguno funciona. Por eso se reportan por separado: probar un "
        "negativo cuesta mas que encontrar un positivo, y el umbral de "
        "cinco segundos del RNF-05 aplica a la deteccion.",
        "",
        "## Matriz de confusion del detector",
        "",
        "Ground-truth: los escenarios en estado vulnerable son los "
        "positivos; los mismos, ya parcheados, son los negativos.",
        "",
        "```",
        "                      | Realmente vuln | Realmente sano |",
        f"  detecta  (hit)      |   TP = {conf['tp']:<8}|   "
        f"FP = {conf['fp']:<8}|",
        f"  no detecta (miss)   |   FN = {conf['fn']:<8}|   "
        f"TN = {conf['tn']:<8}|",
        "```",
        "",
    ]

    tp, fp, fn, tn = conf["tp"], conf["fp"], conf["fn"], conf["tn"]
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    acc = (tp + tn) / max(1, tp + fp + fn + tn)
    lines += [
        "| Metrica | Valor |",
        "|---|---|",
        f"| Precision | {prec:.3f} |",
        f"| Recall (sensibilidad) | {rec:.3f} |",
        f"| F1-score | {f1:.3f} |",
        f"| Accuracy | {acc:.3f} |",
        "",
    ]

    failed = [r for r in report.runs if not r.ok]
    if failed:
        lines += ["## Corridas descartadas", ""]
        for r in failed:
            lines.append(f"- {r.target} rep {r.rep}: {r.error}")
        lines.append("")
    return "\n".join(lines)


def export_csv(report: ValidationReport) -> str:
    import csv
    import io

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "id", "escenario", "severidad", "owasp", "cwe",
                "reps", "explotable_antes", "parche_aplicado",
                "mitigado_despues", "ms_ataque_medio",
                "ms_verificacion_medio", "ms_analisis_medio"])
    for r in _tabla9_rows(report):
        w.writerow([r["target"], r["id"], r["escenario"], r["severidad"],
                    r["owasp"], r["cwe"], r["reps"], r["explotable"],
                    r["aplicado"], r["mitigado"], r["ms_ataque_medio"],
                    r["ms_verificacion_medio"], r["ms_analisis_medio"]])
    return buf.getvalue()


def write_reports(report: ValidationReport,
                  out_dir: Optional[Path] = None) -> Dict[str, Path]:
    out = Path(out_dir) if out_dir else (BASE_DIR / "reports")
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {
        "md": out / f"validacion_{ts}.md",
        "json": out / f"validacion_{ts}.json",
        "csv": out / f"validacion_{ts}.csv",
    }
    paths["md"].write_text(export_markdown(report), encoding="utf-8")
    paths["json"].write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8")
    paths["csv"].write_text(export_csv(report), encoding="utf-8")
    return paths


def main(argv=None) -> int:
    import argparse

    p = argparse.ArgumentParser(
        prog="python -m lab.validation",
        description="Mide el ciclo atacar -> parchear -> verificar y "
                    "emite las tablas de resultados.")
    p.add_argument("--reps", type=int, default=3,
                   help="repeticiones por escenario (default: 3)")
    p.add_argument("--target", choices=sorted(TARGETS), action="append",
                   help="target a medir (repetible; default: todos)")
    p.add_argument("--no-analysis", action="store_true",
                   help="omite el analisis con IA (mas rapido)")
    p.add_argument("--full", action="store_true",
                   help="corpus completo: todos los payloads, evasion y "
                        "blind time-based (mas lento, mas exigente)")
    p.add_argument("--out", help="directorio de salida (default: reports/)")
    a = p.parse_args(argv)

    targets = a.target or list(TARGETS)
    modo = "completo (evasion + blind)" if a.full else "rapido"
    print(f"Validacion: targets={','.join(targets)} reps={a.reps} "
          f"modo={modo}")
    t0 = time.time()
    report = run_validation(targets=targets, reps=a.reps,
                            analyze=not a.no_analysis,
                            progress=print, fast=not a.full)
    paths = write_reports(report, Path(a.out) if a.out else None)

    ind = report.indicators()
    print()
    print(f"  deteccion   {ind.get('tasa_deteccion', 0)} %")
    print(f"  mitigacion  {ind.get('tasa_mitigacion', 0)} %")
    print(f"  funcional   {ind.get('preservacion_funcional', 0)} %")
    print(f"  ataque      {ind.get('ms_ataque_medio', 0) / 1000:.2f} s")
    print(f"  verificar   {ind.get('ms_verificacion_medio', 0) / 1000:.2f} s")
    print(f"  analisis    {ind.get('ms_analisis_medio', 0) / 1000:.2f} s")
    print(f"  duracion    {time.time() - t0:.0f} s")
    print()
    for kind, path in paths.items():
        print(f"  {kind:<5} {path}")

    failed = [r for r in report.runs if not r.ok]
    if failed:
        print()
        for r in failed:
            print(f"  ! {r.target} rep {r.rep}: {r.error}")
    return 1 if not report.runs or all(not r.ok for r in report.runs) else 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
