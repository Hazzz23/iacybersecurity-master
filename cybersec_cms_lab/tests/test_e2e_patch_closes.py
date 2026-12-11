"""E2E: aplicar los 12 parches al CMS y demostrar que los ataques fallan.

Estrategia (rapida y predecible):
  1. Backup de cms/app.py
  2. Aplicar los 12 fixes contra una copia + verificar AST valido
  3. Levantar el CMS parcheado en un puerto alterno
  4. Lanzar los 12 ataques y verificar que los hits >= 8 antes desaparecen

Marcado `slow`. Skip si el CMS original esta corriendo en :5000.
"""
import ast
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
CMS_BACKUP = ROOT / "cms" / "app.py.test_backup"
# Puerto distinto al 5000 para no chocar con un CMS dev. Si esta
# tomado se cae a uno efimero, en vez de hacer skip del test.
PATCHED_PORT = free_port(5051)


def _port_open(port, timeout=0.4):
    try:
        with socket.create_connection(("localhost", port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def _wait_port(port, total=15):
    t0 = time.time()
    while time.time() - t0 < total:
        if _port_open(port):
            return True
        time.sleep(0.25)
    return False


@pytest.fixture(scope="module")
def patched_cms():
    """Aplica los 12 fixes a una copia de cms/app.py y levanta el CMS."""
    from lab.catalog import KEYS

    # Si el CMS vulnerable original esta corriendo en :5000 lo mas seguro
    # es skip este test (puede tener locks de archivo en Windows).
    if _port_open(5000):
        pytest.skip("CMS original en :5000 esta corriendo. Apagalo o "
                    "corre este test aislado: "
                    "pytest tests/test_e2e_patch_closes.py -m slow")

    # 0) limpiar state: DB del CMS y uploads viejos. Sin esto, comentarios
    #    XSS y shells PHP de runs anteriores generan falsos positivos.
    cms_db = ROOT / "cms" / "database" / "cms.db"
    if cms_db.exists():
        cms_db.unlink()
    uploads_dir = ROOT / "cms" / "static" / "uploads"
    if uploads_dir.is_dir():
        for f in uploads_dir.iterdir():
            if f.is_file():
                try:
                    f.unlink()
                except OSError:
                    pass

    # 1) backup
    original = CMS_PATH.read_text(encoding="utf-8")
    CMS_BACKUP.write_text(original, encoding="utf-8")

    # 2) parchar en memoria, validar y escribir (target=cms)
    from lab.catalog import patch_for
    patched = original
    applied = []
    for k in KEYS:
        pat, fix = patch_for(k, "cms")
        if pat and pat in patched:
            patched = patched.replace(pat, fix, 1)
            applied.append(k)

    # ast.parse antes de tocar el archivo
    ast.parse(patched)

    # 3) escribir y forzar puerto alterno
    patched_port_src = patched.replace(
        "app.run(host='0.0.0.0', port=5000",
        f"app.run(host='0.0.0.0', port={PATCHED_PORT}",
    ).replace(
        'app.run(host="0.0.0.0", port=5000',
        f'app.run(host="0.0.0.0", port={PATCHED_PORT}',
    )
    CMS_PATH.write_text(patched_port_src, encoding="utf-8")

    # 4) lanzar subprocess
    env = {**os.environ, "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    proc = subprocess.Popen(
        [sys.executable, str(CMS_PATH)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=env,
    )
    if not _wait_port(PATCHED_PORT, total=20):
        proc.kill()
        CMS_PATH.write_text(original, encoding="utf-8")
        if CMS_BACKUP.exists():
            CMS_BACKUP.unlink()
        pytest.skip(f"CMS parcheado no levanto en :{PATCHED_PORT}")

    yield {"applied": applied, "port": PATCHED_PORT}

    # teardown
    kill_process_tree(proc)
    # restaurar archivo original
    CMS_PATH.write_text(original, encoding="utf-8")
    if CMS_BACKUP.exists():
        CMS_BACKUP.unlink()


def test_patches_close_critical_attacks(patched_cms):
    """Los ataques CRITICAL y HIGH deben dejar de funcionar tras el parche."""
    from attacks.cms_attacker import CMSAttacker

    port = patched_cms["port"]
    a = CMSAttacker(f"http://localhost:{port}", target_file="cms/app.py", fast=True)
    health = a.health_check()
    assert health["alive"], "CMS parcheado no responde"

    results = a.run_all_attacks()
    successful = [r for r in results if r.success]

    # Los CRITICAL/HIGH son el grueso del riesgo. Deben caer.
    high_hits = [r for r in successful
                 if r.severity in ("CRITICAL", "HIGH")]
    print(f"\n  patches aplicados: {patched_cms['applied']}")
    print(f"  hits post-patch: {len(successful)}/{len(results)}")
    for r in successful:
        print(f"    STILL HIT: {r.attack_type} ({r.severity})")

    # Aceptamos hasta 1 hit no critico (margen para flakiness HTTP)
    assert len(high_hits) == 0, (
        f"Esperaba 0 hits CRITICAL/HIGH tras parchear, hubo {len(high_hits)}: "
        f"{[r.attack_type for r in high_hits]}")


def test_patches_improve_posture(patched_cms):
    """El posture score tras parchear debe ser >= 85."""
    from attacks.cms_attacker import CMSAttacker

    port = patched_cms["port"]
    a = CMSAttacker(f"http://localhost:{port}", fast=True)
    a.run_all_attacks()
    score = a.security_posture_score()
    print(f"\n  posture post-patch: {score:.1f}/100")
    assert score >= 85, (
        f"Posture {score} demasiado bajo tras parchear; se esperaba >= 85")
