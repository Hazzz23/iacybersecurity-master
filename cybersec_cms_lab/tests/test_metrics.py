"""Tests de lab/metrics.py (matriz de confusion + precision/recall/F1).

Usa resultados sinteticos (dicts con key/success) para verificar la
matematica sin levantar el CMS.
"""
from lab.metrics import (
    confusion_from_runs,
    format_confusion_matrix,
    format_metrics_markdown,
)

KEYS = ["sql", "xss_stored", "rce", "idor"]


def _run(success_by_key):
    return [{"key": k, "success": s} for k, s in success_by_key.items()]


def test_perfect_detector():
    """Detecta todas las vulns y no levanta falsas alarmas tras parchear."""
    vuln = _run({k: True for k in KEYS})
    patched = _run({k: False for k in KEYS})
    m = confusion_from_runs(vuln, patched, keys=KEYS)

    assert (m.tp, m.fp, m.tn, m.fn) == (4, 0, 4, 0)
    assert m.precision == 1.0
    assert m.recall == 1.0
    assert m.f1 == 1.0
    assert m.accuracy == 1.0
    assert m.specificity == 1.0
    assert m.fpr == 0.0
    assert m.support_pos == 4 and m.support_neg == 4


def test_one_false_negative_lowers_recall():
    """Un ataque que no detecta una vuln real baja el recall, no la precision."""
    vuln = _run({"sql": True, "xss_stored": True, "rce": False, "idor": True})
    patched = _run({k: False for k in KEYS})
    m = confusion_from_runs(vuln, patched, keys=KEYS)

    assert (m.tp, m.fn) == (3, 1)
    assert m.recall == 0.75
    assert m.precision == 1.0  # sin falsos positivos
    assert m.per_case["rce@vuln"] == "FN"


def test_one_false_positive_lowers_precision():
    """Una falsa alarma tras parchear baja la precision y la especificidad."""
    vuln = _run({k: True for k in KEYS})
    patched = _run({"sql": False, "xss_stored": True, "rce": False,
                    "idor": False})
    m = confusion_from_runs(vuln, patched, keys=KEYS)

    assert (m.fp, m.tn) == (1, 3)
    assert m.precision == 0.8          # 4 / (4+1)
    assert m.recall == 1.0
    assert m.specificity == 0.75       # 3 / (3+1)
    assert m.fpr == 0.25
    assert m.per_case["xss_stored@patched"] == "FP"


def test_f1_is_harmonic_mean():
    vuln = _run({"sql": True, "xss_stored": True, "rce": False, "idor": True})
    patched = _run({"sql": False, "xss_stored": True, "rce": False,
                    "idor": False})
    m = confusion_from_runs(vuln, patched, keys=KEYS)
    expected = 2 * m.precision * m.recall / (m.precision + m.recall)
    assert abs(m.f1 - expected) < 1e-9


def test_empty_runs_are_safe():
    m = confusion_from_runs([], [])
    assert m.total == 0
    assert m.precision == 0.0 and m.recall == 0.0 and m.f1 == 0.0


def test_accepts_attackresult_like_objects():
    """Acepta objetos con atributos .key/.success, no solo dicts."""
    class R:
        def __init__(self, key, success):
            self.key = key
            self.success = success

    vuln = [R("sql", True), R("rce", True)]
    patched = [R("sql", False), R("rce", False)]
    m = confusion_from_runs(vuln, patched, keys=["sql", "rce"])
    assert (m.tp, m.tn) == (2, 2)
    assert m.f1 == 1.0


def test_formatters_emit_expected_tokens():
    vuln = _run({k: True for k in KEYS})
    patched = _run({k: False for k in KEYS})
    m = confusion_from_runs(vuln, patched, keys=KEYS)

    cm = format_confusion_matrix(m)
    assert "TP = 4" in cm and "TN = 4" in cm

    md = format_metrics_markdown(m)
    assert "| F1-score | 1.000 |" in md
    assert "TP=4 FP=0 FN=0 TN=4" in md


def test_to_dict_roundtrip():
    m = confusion_from_runs(_run({"sql": True}), _run({"sql": False}),
                            keys=["sql"])
    d = m.to_dict()
    assert d["tp"] == 1 and d["tn"] == 1 and d["total"] == 2
    assert "per_case" in d
