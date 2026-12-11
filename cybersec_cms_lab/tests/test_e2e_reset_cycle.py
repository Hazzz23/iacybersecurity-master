"""E2E del ciclo completo y la regla inquebrantable del lab:

    atacar -> 12 hits
      -> parchear -> 0 hits
      -> RESET (volver a vulnerable) -> 12 hits otra vez

Demuestra que tras reparar se puede volver a atacar. Usa el
auto-reloader de Flask (debug=True): al reescribir app.py el proceso
recarga el codigo nuevo.

Marcado `slow`. Skip si el CMS corre en :5000.
"""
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
BK = ROOT / "cms" / "app.py.reset_cycle_bak"
PORT = free_port(5052)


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


def _hits(port):
    from attacks.cms_attacker import CMSAttacker
    a = CMSAttacker(f"http://localhost:{port}", target_file="cms/app.py", fast=True)
    a.run_all_attacks()
    return len([r for r in a.results if r.success]), a


def _clean_state():
    db = ROOT / "cms" / "database" / "cms.db"
    if db.exists():
        db.unlink()
    up = ROOT / "cms" / "static" / "uploads"
    if up.is_dir():
        for f in up.iterdir():
            if f.is_file():
                try:
                    f.unlink()
                except OSError:
                    pass


@pytest.fixture(scope="module")
def cms_proc():
    if _port_open(5000):
        pytest.skip("CMS en :5000 corriendo; corre este test aislado.")
    _clean_state()
    original = CMS_PATH.read_text(encoding="utf-8")
    BK.write_text(original, encoding="utf-8")
    CMS_PATH.write_text(
        original.replace("port=5000", f"port={PORT}"), encoding="utf-8")

    env = {**os.environ, "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    proc = subprocess.Popen(
        [sys.executable, str(CMS_PATH)], cwd=str(ROOT),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    if not _wait_port(PORT, total=25):
        proc.kill()
        CMS_PATH.write_text(original, encoding="utf-8")
        BK.unlink(missing_ok=True)
        pytest.skip(f"CMS no levanto en :{PORT}")

    yield {"port": PORT, "original": original}

    kill_process_tree(proc)
    CMS_PATH.write_text(original, encoding="utf-8")
    BK.unlink(missing_ok=True)


def _purge(port):
    """Limpia datos envenenados via /lab/reset SIN tocar el archivo de
    DB (evita WinError 32 file-lock con el proceso Flask corriendo).
    La remediacion real de XSS almacenado = parchear codigo + purgar
    los datos ya envenenados; el boton Reset del dashboard hace esto."""
    import requests
    try:
        requests.post(f"http://localhost:{port}/lab/reset", timeout=5)
    except requests.RequestException:
        pass


def test_attack_patch_reset_cycle(cms_proc):
    from lab.catalog import KEYS, patch_for

    port = cms_proc["port"]
    original = cms_proc["original"]

    # base con puerto alterno (lo que esta corriendo ahora)
    running_src = original.replace("port=5000", f"port={port}")

    # 1) VULNERABLE -> debe haber muchos hits
    _purge(port)
    h1, _ = _hits(port)
    print(f"\n  [1] vulnerable: {h1}/12 hits")
    assert h1 >= 8, f"Esperaba >=8 hits en vulnerable, hubo {h1}"

    # 2) PARCHEAR -> reescribir app.py con los 12 fixes, esperar reload
    patched = running_src
    for k in KEYS:
        pat, fix = patch_for(k, "cms")
        if pat and pat in patched:
            patched = patched.replace(pat, fix, 1)
    CMS_PATH.write_text(patched, encoding="utf-8")
    time.sleep(5)  # Flask debug reloader recarga
    # esperar a que el reload tome efecto. Purgamos datos envenenados
    # en cada intento (XSS almacenado persiste el payload).
    h2 = 12
    for _ in range(6):
        _purge(port)
        h2, _ = _hits(port)
        if h2 == 0:
            break
        time.sleep(2)
    print(f"  [2] parcheado: {h2}/12 hits")
    assert h2 == 0, f"Tras parchear esperaba 0 hits, hubo {h2}"

    # 3) RESET -> restaurar codigo vulnerable, esperar reload
    CMS_PATH.write_text(running_src, encoding="utf-8")
    time.sleep(5)
    h3 = 0
    for _ in range(6):
        _purge(port)
        h3, _ = _hits(port)
        if h3 >= 8:
            break
        time.sleep(2)
    print(f"  [3] reset -> vulnerable de nuevo: {h3}/12 hits")
    assert h3 >= 8, (
        f"Tras reset esperaba volver a >=8 hits, hubo {h3}. "
        f"El ciclo atacar->parchear->reset->atacar no cierra.")
