"""Criterios de exito: cada test fija un falso positivo real ya visto.

Los cuatro casos de aqui aparecieron al medir con el corpus completo
(`python -m lab.validation --full`): marcaban como vulnerable a un
objetivo correctamente parcheado. Un criterio laxo es peor que un vector
debil, porque destruye la confianza en todo el reporte.
"""
import pytest

from attacks.vectors.cmd import _confirmed
from attacks.vectors.rce import _EXECUTABLE_EXT, _served_extension
from attacks.vectors.redirect import _escapes_origin

BASE = "http://127.0.0.1:5000"


# ---------------------------------------------------------------
# cmd: el eco del formulario vuelve HTML-escapado
# ---------------------------------------------------------------
def test_cmd_ignores_html_escaped_echo():
    """`&` vuelve como `&amp;`: borrar solo la forma cruda dejaba el
    token del propio payload y lo contabamos como ejecucion."""
    payload = "127.0.0.1 & echo CMDINJECTED_TOKEN"
    echo_only = '<input value="127.0.0.1 &amp; echo CMDINJECTED_TOKEN">'
    assert _confirmed(echo_only, payload) == []


def test_cmd_still_detects_real_execution():
    payload = "127.0.0.1 & echo CMDINJECTED_TOKEN"
    page = ('<input value="127.0.0.1 &amp; echo CMDINJECTED_TOKEN">'
            "<pre>CMDINJECTED_TOKEN</pre>")
    assert _confirmed(page, payload) == ["CMDINJECTED_TOKEN"]


def test_cmd_ignores_raw_echo_too():
    payload = "127.0.0.1; uid=0"
    assert _confirmed(f"<p>{payload}</p>", payload) == []


def test_cmd_weak_indicator_needs_ping_output():
    """'root' solo cuenta con salida real de ping (descarta ':root {')."""
    assert _confirmed("<style>:root { --x: 1 }</style>", "1.2.3.4") == []
    assert "root" in _confirmed(
        "Respuesta desde 1.2.3.4 ... root", "1.2.3.4")


# ---------------------------------------------------------------
# redirect: el host puede aparecer dentro del propio path
# ---------------------------------------------------------------
@pytest.mark.parametrize("location,expected", [
    ("https://evil.example.com", "evil.example.com"),
    ("//evil.example.com", "evil.example.com"),
    ("http://attacker.test/path", "attacker.test"),
])
def test_redirect_detects_real_external(location, expected):
    assert _escapes_origin(BASE, location) == expected


@pytest.mark.parametrize("location", [
    "/%5C/evil.example.com",   # backslash percent-encodeado: sigue en origen
    "/home",
    "/buscar?q=evil.example.com",
    "",
])
def test_redirect_ignores_same_origin(location):
    """El host aparece en el Location pero el navegador no sale del sitio."""
    assert _escapes_origin(BASE, location) == ""


# ---------------------------------------------------------------
# rce: recuperar el archivo es el comportamiento normal
# ---------------------------------------------------------------
@pytest.mark.parametrize("url,ext", [
    ("http://h/static/uploads/shell.php", "php"),
    ("http://h/download/a.phtml", "phtml"),
    ("http://h/download/x.jsp", "jsp"),
])
def test_rce_flags_executable_extensions(url, ext):
    assert _served_extension(url) == ext
    assert ext in _EXECUTABLE_EXT


@pytest.mark.parametrize("url", [
    "http://h/download/20260831_170731_b50d28d9.jpg",   # renombrado por el fix
    "http://h/static/uploads/foto.png",
    "http://h/download/doc.pdf",
])
def test_rce_ignores_inert_extensions(url):
    """Un .jpg con bytes PHP dentro no ejecuta: subir y recuperar es lo
    que hace cualquier gestor de archivos que funciona bien."""
    assert _served_extension(url) not in _EXECUTABLE_EXT


def test_rce_handles_url_without_extension():
    assert _served_extension("http://h/download/sinpunto") == ""


# ---------------------------------------------------------------
# xss reflejado: el payload codificado no prueba nada por si mismo
# ---------------------------------------------------------------
def test_xss_encoded_payload_is_not_evidence_by_itself():
    """`%3Cscript%3E` reflejado tal cual no tiene `<` que escapar, asi
    que un objetivo parcheado tambien lo devuelve intacto. El criterio
    debe exigir el markup ORIGINAL en la respuesta."""
    from attacks._reflect import reflect_executable

    markup = "<script>alert('XSS')</script>"
    encoded = "%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E"
    patched_response = f"<p>No hay resultados para {encoded}</p>"

    assert encoded in patched_response       # el literal vuelve...
    assert markup not in patched_response    # ...pero no hay markup real
    assert not reflect_executable(patched_response, markup)
