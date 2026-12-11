"""End-to-end: levanta el CMS, lo ataca, parchea SQL injection, re-ataca.

Marcado `slow`. Skip si el CMS no esta disponible o si se invoca con
`pytest -m "not slow"`.
"""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests._procutil import kill_process_tree

pytestmark = pytest.mark.slow


ROOT = Path(__file__).resolve().parent.parent
CMS_PATH = ROOT / "cms" / "app.py"


def _port_open(port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection(("localhost", port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


@pytest.fixture(scope="module")
def cms_server():
    """Levanta el CMS en background, lo apaga al final."""
    if _port_open(5000):
        # Ya hay algo en 5000, asumimos que es el CMS y no lo tocamos
        yield "running-elsewhere"
        return

    env = {**os.environ,
           "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8",
           "PYTHONUTF8": "1"}
    proc = subprocess.Popen(
        [sys.executable, str(CMS_PATH)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    # esperar hasta 15s
    for _ in range(60):
        if _port_open(5000):
            break
        time.sleep(0.25)
    else:
        kill_process_tree(proc)
        pytest.skip("CMS no levanto en 15s")

    yield "spawned"
    kill_process_tree(proc)


def test_e2e_attack_chain(cms_server):
    """Levanta el CMS y ejecuta la cadena completa de ataques."""
    from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
    from attacks.cms_attacker import CMSAttacker

    attacker = CMSAttacker("http://localhost:5000", fast=True,
                           target_file="cms/app.py")
    health = attacker.health_check()
    assert health["alive"], "CMS no responde a /"

    results = attacker.run_all_attacks()
    assert len(results) == 12

    successful = [r for r in results if r.success]
    assert len(successful) >= 6, (
        f"Esperaba al menos 6 hits, obtuve {len(successful)}: "
        f"{[r.attack_type for r in successful]}")

    # SQL injection en particular debe disparar (es el lab vulnerable)
    sql_hits = [r for r in results if r.key == "sql" and r.success]
    assert sql_hits, "SQL injection no disparo en el lab vulnerable"

    # El analyzer fallback debe poder analizar todos los hits
    analyzer = LLMSecurityAnalyzer(api_key="")
    analyzer.client = None
    for r in successful:
        analysis = analyzer.analyze_vulnerability(r)
        assert analysis.fixed_code.strip()
        assert analysis.cvss_score > 0


def test_e2e_posture_score(cms_server):
    """El posture score debe estar entre 0 y 100 tras la corrida."""
    from attacks.cms_attacker import CMSAttacker
    attacker = CMSAttacker("http://localhost:5000", fast=True)
    attacker.run_all_attacks()
    score = attacker.security_posture_score()
    assert 0 <= score <= 100
    # En un lab deliberadamente vulnerable, esperamos un score bajo
    assert score < 80, f"Score {score} demasiado alto para CMS vulnerable"
