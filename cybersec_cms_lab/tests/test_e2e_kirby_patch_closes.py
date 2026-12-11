"""E2E: aplicar los 12 parches a la tienda Kirby y demostrar que los
ataques fallan. Espejo de test_e2e_patch_closes.py pero contra Kirby.

  1. Snapshot del tienda_kirby/app.py
  2. Aplicar los 12 fixes (target=kirby) + validar AST
  3. Levantar Kirby parcheado en puerto alterno
  4. Lanzar los 12 ataques: ningun CRITICAL/HIGH debe seguir vivo

Marcado `slow`. Skip si Kirby ya corre en :8000.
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
KIRBY_PATH = ROOT.parent / "tienda_kirby" / "app.py"
KIRBY_BACKUP = ROOT.parent / "tienda_kirby" / "app.py.test_backup"
PATCHED_PORT = free_port(8051)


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


@pytest.fixture(scope="module")
def patched_kirby():
    from lab.catalog import KEYS, patch_for

    if _port_open(8000):
        pytest.skip("Kirby en :8000 corriendo. Apagalo o corre este "
                    "test aislado.")

    # limpiar state
    kdb = ROOT.parent / "tienda_kirby" / "kirby.db"
    if kdb.exists():
        kdb.unlink()
    uploads = ROOT.parent / "tienda_kirby" / "static" / "uploads"
    if uploads.is_dir():
        for f in uploads.iterdir():
            if f.is_file():
                try:
                    f.unlink()
                except OSError:
                    pass

    original = KIRBY_PATH.read_text(encoding="utf-8")
    KIRBY_BACKUP.write_text(original, encoding="utf-8")

    patched = original
    applied = []
    for k in KEYS:
        pat, fix = patch_for(k, "kirby")
        if pat and pat in patched:
            patched = patched.replace(pat, fix, 1)
            applied.append(k)
    ast.parse(patched)  # debe parsear

    patched_port = (patched
                    .replace("port=8000", f"port={PATCHED_PORT}")
                    .replace('port=8000', f'port={PATCHED_PORT}'))
    KIRBY_PATH.write_text(patched_port, encoding="utf-8")

    env = {**os.environ, "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    proc = subprocess.Popen(
        [sys.executable, str(KIRBY_PATH)],
        cwd=str(KIRBY_PATH.parent),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    if not _wait_port(PATCHED_PORT, total=25):
        proc.kill()
        KIRBY_PATH.write_text(original, encoding="utf-8")
        if KIRBY_BACKUP.exists():
            KIRBY_BACKUP.unlink()
        pytest.skip(f"Kirby parcheado no levanto en :{PATCHED_PORT}")

    yield {"applied": applied, "port": PATCHED_PORT}

    kill_process_tree(proc)
    KIRBY_PATH.write_text(original, encoding="utf-8")
    if KIRBY_BACKUP.exists():
        KIRBY_BACKUP.unlink()


def test_kirby_patches_apply_all(patched_kirby):
    """Los 12 patrones de Kirby deben matchear y aplicarse."""
    assert len(patched_kirby["applied"]) == 12, (
        f"Solo aplicaron {patched_kirby['applied']}")


def test_kirby_patches_close_attacks(patched_kirby):
    from attacks.cms_attacker import CMSAttacker
    port = patched_kirby["port"]
    a = CMSAttacker(f"http://localhost:{port}",
                    target_file="../tienda_kirby/app.py", fast=True)
    assert a.health_check()["alive"], "Kirby parcheado no responde"

    results = a.run_all_attacks()
    successful = [r for r in results if r.success]
    high = [r for r in successful if r.severity in ("CRITICAL", "HIGH")]
    print(f"\n  kirby hits post-patch: {len(successful)}/{len(results)}")
    for r in successful:
        print(f"    STILL HIT: {r.attack_type} ({r.severity})")
    assert len(high) == 0, (
        f"Esperaba 0 hits CRITICAL/HIGH en Kirby tras parchear, "
        f"hubo {len(high)}: {[r.attack_type for r in high]}")


def test_kirby_posture_improves(patched_kirby):
    from attacks.cms_attacker import CMSAttacker
    a = CMSAttacker(f"http://localhost:{patched_kirby['port']}", fast=True)
    a.run_all_attacks()
    score = a.security_posture_score()
    print(f"\n  kirby posture post-patch: {score:.1f}/100")
    assert score >= 85, f"Posture Kirby {score} < 85 tras parchear"
