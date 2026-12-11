"""E2E: mide precision/recall/F1 del detector contra un ground-truth real.

Dos fases sobre el MISMO target (puerto alterno):
  Fase A (positivos):  CMS vulnerable      -> los 12 ataques deberian dar hit
  Fase B (negativos):  CMS parcheado       -> los 12 ataques deberian fallar

Cruza ambas corridas con `lab.metrics.confusion_from_runs` y exporta la
tabla a `logs/detection_metrics.md` + `.json` para la memoria.

Marcado `slow`. Skip si el CMS original esta corriendo en :5000.
"""
import ast
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests._procutil import free_port, kill_process_tree

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parent.parent
CMS_PATH = ROOT / "cms" / "app.py"
CMS_BACKUP = ROOT / "cms" / "app.py.metrics_backup"
PORT = free_port(5053)   # distinto a 5000 (dev) y a los otros e2e


def _port_open(port, timeout=0.4):
    try:
        with socket.create_connection(("localhost", port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def _wait_port(port, total=20):
    t0 = time.time()
    while time.time() - t0 < total:
        if _port_open(port):
            return True
        time.sleep(0.25)
    return False


def _force_port(src: str, port: int) -> str:
    return (src.replace("app.run(host='0.0.0.0', port=5000",
                        f"app.run(host='0.0.0.0', port={port}")
               .replace('app.run(host="0.0.0.0", port=5000',
                        f'app.run(host="0.0.0.0", port={port}'))


def _launch(src_text: str):
    """Escribe el source dado en cms/app.py y lo levanta en PORT."""
    CMS_PATH.write_text(_force_port(src_text, PORT), encoding="utf-8")
    env = {**os.environ, "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    proc = subprocess.Popen(
        [sys.executable, str(CMS_PATH)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=env,
    )
    return proc


def _stop(proc):
    kill_process_tree(proc)


def _clean_state():
    cms_db = ROOT / "cms" / "database" / "cms.db"
    if cms_db.exists():
        cms_db.unlink()
    uploads = ROOT / "cms" / "static" / "uploads"
    if uploads.is_dir():
        for f in uploads.iterdir():
            if f.is_file():
                try:
                    f.unlink()
                except OSError:
                    pass


@pytest.fixture(scope="module")
def detection_metrics():
    from attacks.cms_attacker import CMSAttacker
    from lab.catalog import KEYS, patch_for
    from lab.metrics import confusion_from_runs

    if _port_open(5000):
        pytest.skip("CMS original en :5000 corriendo. Apagalo o corre "
                    "aislado: pytest tests/test_metrics_e2e.py -m slow")

    original = CMS_PATH.read_text(encoding="utf-8")
    CMS_BACKUP.write_text(original, encoding="utf-8")

    # Construir la version parcheada (en memoria) y validar AST.
    patched = original
    for k in KEYS:
        pat, fix = patch_for(k, "cms")
        if pat and pat in patched:
            patched = patched.replace(pat, fix, 1)
    ast.parse(patched)

    vuln_results = patched_results = None
    proc = None
    try:
        # --- Fase A: vulnerable (positivos) ---
        _clean_state()
        proc = _launch(original)
        if not _wait_port(PORT):
            pytest.skip(f"CMS vulnerable no levanto en :{PORT}")
        a = CMSAttacker(f"http://localhost:{PORT}", fast=True)
        assert a.health_check()["alive"]
        vuln_results = a.run_all_attacks()
        _stop(proc)
        proc = None

        # --- Fase B: parcheado (negativos) ---
        _clean_state()
        proc = _launch(patched)
        if not _wait_port(PORT):
            pytest.skip(f"CMS parcheado no levanto en :{PORT}")
        b = CMSAttacker(f"http://localhost:{PORT}", fast=True)
        assert b.health_check()["alive"]
        patched_results = b.run_all_attacks()
        _stop(proc)
        proc = None
    finally:
        if proc is not None:
            _stop(proc)
        CMS_PATH.write_text(original, encoding="utf-8")
        if CMS_BACKUP.exists():
            CMS_BACKUP.unlink()

    m = confusion_from_runs(vuln_results, patched_results, keys=KEYS)
    return m


def test_export_metrics_report(detection_metrics):
    """Exporta la tabla de metricas a logs/ para la memoria."""
    from lab.metrics import format_confusion_matrix, format_metrics_markdown

    m = detection_metrics
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)

    md = (
        "# Metricas de deteccion del CyberSec CMS Lab\n\n"
        "Ground-truth: 12 endpoints vulnerables (positivos) y los mismos "
        "12 tras aplicar los parches (negativos).\n\n"
        f"```\n{format_confusion_matrix(m)}\n```\n\n"
        f"{format_metrics_markdown(m)}\n"
    )
    (logs / "detection_metrics.md").write_text(md, encoding="utf-8")
    (logs / "detection_metrics.json").write_text(
        json.dumps(m.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8")

    print("\n" + format_confusion_matrix(m))
    print("\n" + format_metrics_markdown(m))
    assert (logs / "detection_metrics.md").exists()


def test_recall_is_high(detection_metrics):
    """El detector debe encontrar el grueso de las vulns reales (recall alto)."""
    m = detection_metrics
    assert m.support_pos == 12, "Se esperaban 12 casos positivos"
    assert m.recall >= 0.80, (
        f"Recall {m.recall:.2f} bajo: el detector se pierde demasiadas "
        f"vulns reales {m.per_case}")


def test_false_positive_rate_is_low(detection_metrics):
    """Tras parchear, casi nada deberia seguir disparando (FPR bajo)."""
    m = detection_metrics
    assert m.support_neg == 12, "Se esperaban 12 casos negativos"
    assert m.fpr <= 0.20, (
        f"FPR {m.fpr:.2f} alto: demasiadas falsas alarmas post-parche "
        f"{m.per_case}")
