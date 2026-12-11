"""Regresion de reduccion de falsos positivos.

Fija el comportamiento de los detectores endurecidos en recon.py y
fuzzer.py: deben RECHAZAR los casos benignos clasicos (documentacion,
links, numeros sueltos) y seguir DETECTANDO los casos reales.
"""
import re

import pytest

from attacks import fuzzer
from attacks.recon import _LEAK_PATTERNS

_BS = chr(92)   # backslash, para evitar escaping en literales
_Q = chr(34)


@pytest.fixture(scope="module")
def leak():
    pats = {tag: re.compile(p, re.IGNORECASE) for p, tag in _LEAK_PATTERNS}
    return lambda tag, text: bool(pats[tag].search(text))


# ---------------- recon: secret-leak ----------------
def test_secret_leak_rejects_docs(leak):
    assert not leak("secret-leak", "Configura tu API_KEY en ajustes")
    assert not leak("secret-leak",
                    "The SECRET_KEY setting is required by Django")


def test_secret_leak_detects_real_value(leak):
    assert leak("secret-leak", 'SECRET_KEY = "a8f3kd92ifjs0xZ"')
    assert leak("secret-leak", '{"API_KEY": "sk_live_8273hdkapwo"}')


# ---------------- recon: filesystem-path-leak ----------------
def test_path_leak_rejects_links_and_prose(leak):
    assert not leak("filesystem-path-leak", '<a href="/home/index">Inicio</a>')
    assert not leak("filesystem-path-leak", "Visita /var/www para mas info")


def test_path_leak_detects_real_traces(leak):
    unix = "File " + _Q + "/home/deploy/app/views.py" + _Q + ", line 42"
    win = "Server Error at " + _BS.join(
        ["C:", "inetpub", "wwwroot", "Web.config"])
    win_json = "path: C:" + _BS + _BS + "inetpub" + _BS + _BS + "app.py"
    assert leak("filesystem-path-leak", unix)
    assert leak("filesystem-path-leak", win)
    assert leak("filesystem-path-leak", win_json)


# ---------------- fuzzer: reflejo en contexto ejecutable ----------------
def test_reflect_executable_true_in_body():
    html = "<html><body>hola <xFz9X7> mundo</body></html>"
    assert fuzzer._reflect_executable(html, "<xFz9X7>")


def test_reflect_executable_false_inside_textarea():
    html = "<textarea>previo <xFz9X7> dentro</textarea>"
    assert not fuzzer._reflect_executable(html, "<xFz9X7>")


def test_reflect_executable_false_inside_script_text():
    html = "<script>var x = '<xFz9X7>';</script>"
    assert not fuzzer._reflect_executable(html, "<xFz9X7>")


def test_reflect_executable_false_when_absent():
    assert not fuzzer._reflect_executable("<html></html>", "<xFz9X7>")


# ---------------- fuzzer: mediana para time-based ----------------
def test_median_basic():
    assert fuzzer._median([1.0, 3.0, 2.0]) == 2.0
    assert fuzzer._median([1.0, 2.0, 3.0, 4.0]) == 2.5
    assert fuzzer._median([]) == 0.0


def test_median_ignores_single_outlier():
    # un pico aislado no mueve la mediana (clave anti-FP del time-based)
    assert fuzzer._median([0.1, 0.1, 9.0]) == 0.1


# ---------------- fuzzer: probe SSTI de 8 digitos ----------------
def test_ssti_probe_is_high_entropy():
    # el resultado esperado no debe ser un numero comun (49, 100, anios)
    assert fuzzer._SSTI_EXPECT == "78996544"
    assert len(fuzzer._SSTI_EXPECT) == 8
