"""Arnes de validacion: agregacion de indicadores y exportadores.

Se prueban con corridas sinteticas (sin levantar targets) para fijar la
aritmetica de las Tablas 9 y 10. La medicion real contra los targets
vive en `python -m lab.validation`.
"""
import json

import pytest

from lab.validation import (
    ScenarioResult,
    TargetRun,
    ValidationReport,
    _tabla9_rows,
    export_csv,
    export_markdown,
    write_reports,
)


def _scen(key, rep=1, target="cms", explotable=True, aplicado=True,
          mitigado=True, ms_ataque=1000, ms_verif=4000, ms_analisis=500,
          origen="catalogo"):
    return ScenarioResult(
        target=target, key=key, name=f"Vuln {key}", severity="HIGH",
        owasp="A03:2021", cwe="CWE-1", rep=rep,
        explotable_antes=explotable, parche_aplicado=aplicado,
        mitigado_despues=mitigado, origen_parche=origen,
        ms_ataque=ms_ataque, ms_verificacion=ms_verif,
        ms_analisis=ms_analisis)


def _run(scenarios, target="cms", rep=1, ok=True, funcional=True,
         metrics=None):
    return TargetRun(target=target, rep=rep, ok=ok, funcional_ok=funcional,
                     endpoints_ok=5, endpoints_total=5,
                     scenarios=scenarios, metrics=metrics)


def _report(runs, reps=1):
    return ValidationReport(timestamp="2026-01-01T00:00:00", reps=reps,
                            targets=["cms"], runs=list(runs))


def test_indicators_all_green():
    r = _report([_run([_scen("sql"), _scen("xss_stored")])])
    ind = r.indicators()
    assert ind["escenarios_evaluados"] == 2
    assert ind["tasa_deteccion"] == 100.0
    assert ind["tasa_mitigacion"] == 100.0
    assert ind["preservacion_funcional"] == 100.0


def test_mitigation_rate_counts_only_applied_patches():
    """Un escenario sin parche aplicado no cuenta contra la mitigacion."""
    r = _report([_run([
        _scen("sql", mitigado=True),
        _scen("idor", mitigado=False),
        _scen("csrf", aplicado=False, mitigado=False),   # no se aplico
    ])])
    ind = r.indicators()
    assert ind["parches_aplicados"] == 2
    assert ind["mitigados"] == 1
    assert ind["tasa_mitigacion"] == 50.0


def test_detection_rate_counts_all_scenarios():
    r = _report([_run([
        _scen("sql", explotable=True),
        _scen("idor", explotable=False, aplicado=False, mitigado=False),
    ])])
    assert _report([_run([])]).indicators() == {}
    assert r.indicators()["tasa_deteccion"] == 50.0


def test_attack_and_verification_times_are_reported_separately():
    """No deben promediarse juntos: miden operaciones distintas."""
    r = _report([_run([_scen("sql", ms_ataque=800, ms_verif=9000)])])
    ind = r.indicators()
    assert ind["ms_ataque_medio"] == 800
    assert ind["ms_verificacion_medio"] == 9000


def test_analysis_time_only_counts_detected_scenarios():
    r = _report([_run([
        _scen("sql", ms_analisis=400),
        _scen("idor", explotable=False, aplicado=False, ms_analisis=0),
    ])])
    assert r.indicators()["ms_analisis_medio"] == 400


def test_patch_origin_split():
    r = _report([_run([_scen("sql", origen="ia"),
                       _scen("idor", origen="catalogo")])])
    ind = r.indicators()
    assert ind["origen_ia"] == 50.0
    assert ind["origen_catalogo"] == 50.0


def test_failed_runs_are_excluded_from_indicators():
    """Una corrida que no levanto no debe contaminar las cifras."""
    good = _run([_scen("sql")])
    bad = _run([_scen("sql", mitigado=False)], rep=2, ok=False)
    bad.error = "el target no levanto"
    ind = _report([good, bad]).indicators()
    assert ind["escenarios_evaluados"] == 1
    assert ind["tasa_mitigacion"] == 100.0


def test_confusion_sums_across_runs():
    m = {"tp": 12, "fp": 0, "tn": 12, "fn": 0}
    r = _report([_run([_scen("sql")], metrics=m),
                 _run([_scen("sql", rep=2)], rep=2, metrics=m)])
    assert r.confusion() == {"tp": 24, "fp": 0, "tn": 24, "fn": 0}


def test_tabla9_aggregates_repetitions():
    """Tres repeticiones del mismo escenario -> una fila."""
    runs = [_run([_scen("sql", rep=i, mitigado=(i != 2))], rep=i)
            for i in (1, 2, 3)]
    rows = _tabla9_rows(_report(runs, reps=3))
    assert len(rows) == 1
    assert rows[0]["reps"] == 3
    assert rows[0]["mitigado"] == 2       # fallo en la repeticion 2


def test_markdown_flags_partial_results():
    runs = [_run([_scen("sql", rep=i, mitigado=(i == 1))], rep=i)
            for i in (1, 2)]
    md = export_markdown(_report(runs, reps=2))
    assert "Parcial (1/2)" in md
    assert "Tabla 9" in md and "Tabla 10" in md


def test_markdown_discloses_when_no_ai_was_used():
    """Un 0.00 s de analisis sin clave de API no puede parecer merito."""
    md = export_markdown(_report([_run([_scen("sql", origen="catalogo",
                                              ms_analisis=0)])]))
    assert "catalogo local" in md


def test_markdown_omits_disclosure_when_ai_was_used():
    md = export_markdown(_report([_run([_scen("sql", origen="ia")])]))
    assert "catalogo local" not in md


def test_markdown_lists_discarded_runs():
    bad = _run([_scen("sql")], ok=False)
    bad.error = "puerto ocupado"
    md = export_markdown(_report([_run([_scen("sql")]), bad]))
    assert "Corridas descartadas" in md
    assert "puerto ocupado" in md


def test_csv_has_one_row_per_scenario():
    rows = export_csv(_report([_run([_scen("sql"), _scen("idor")])]))
    lines = [ln for ln in rows.splitlines() if ln.strip()]
    assert len(lines) == 3          # cabecera + 2
    assert "ms_verificacion_medio" in lines[0]


def test_write_reports_emits_three_files(tmp_path):
    paths = write_reports(_report([_run([_scen("sql")])]), tmp_path)
    assert set(paths) == {"md", "json", "csv"}
    for p in paths.values():
        assert p.is_file() and p.stat().st_size > 0
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["indicadores"]["tasa_mitigacion"] == 100.0
    assert data["confusion"] == {"tp": 0, "fp": 0, "tn": 0, "fn": 0}


@pytest.mark.parametrize("num,den,expected", [
    (1, 2, 50.0), (0, 3, 0.0), (3, 3, 100.0), (1, 0, 0.0),
])
def test_pct_never_divides_by_zero(num, den, expected):
    from lab.validation import _pct
    assert _pct(num, den) == expected


# ---------------------------------------------------------------
# Tab del dashboard
# ---------------------------------------------------------------
def test_dashboard_tab_reads_latest_report(tmp_path, monkeypatch):
    """La pestana toma el reporte mas reciente, no el primero."""
    from dashboard.tabs import validation as tab

    monkeypatch.setattr(tab, "REPORTS_DIR", tmp_path)
    old = tmp_path / "validacion_20260101_000000.json"
    new = tmp_path / "validacion_20260202_000000.json"
    old.write_text(json.dumps({"timestamp": "viejo"}), encoding="utf-8")
    new.write_text(json.dumps({"timestamp": "nuevo"}), encoding="utf-8")
    import os
    import time
    now = time.time()
    os.utime(old, (now - 1000, now - 1000))
    os.utime(new, (now, now))

    data, path = tab._latest()
    assert data["timestamp"] == "nuevo"
    assert path == new


def test_dashboard_tab_skips_corrupt_report(tmp_path, monkeypatch):
    """Un JSON truncado no debe tumbar la pestana."""
    from dashboard.tabs import validation as tab

    monkeypatch.setattr(tab, "REPORTS_DIR", tmp_path)
    bad = tmp_path / "validacion_20260303_000000.json"
    bad.write_text("{ esto no es json", encoding="utf-8")
    good = tmp_path / "validacion_20260101_000000.json"
    good.write_text(json.dumps({"timestamp": "ok"}), encoding="utf-8")
    import os
    import time
    now = time.time()
    os.utime(good, (now - 1000, now - 1000))
    os.utime(bad, (now, now))

    data, _ = tab._latest()
    assert data["timestamp"] == "ok"


def test_dashboard_tab_without_reports(tmp_path, monkeypatch):
    from dashboard.tabs import validation as tab
    monkeypatch.setattr(tab, "REPORTS_DIR", tmp_path)
    assert tab._latest() == (None, None)


def test_dashboard_tab_is_registered():
    """La pestana debe estar enlazada en el dashboard, no solo existir."""
    app = (__import__("pathlib").Path(__file__).resolve().parent.parent
           / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert "validation," in app
    assert '("Validacion", validation)' in app
