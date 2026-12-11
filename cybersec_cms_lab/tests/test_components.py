"""Helpers de presentacion del dashboard (sin Streamlit en juego)."""
import pytest

from dashboard.components import cvss_band


@pytest.mark.parametrize("score,band", [
    (0.0, "Ninguna"),
    (0.1, "Baja"),
    (3.9, "Baja"),
    (4.0, "Media"),
    (6.9, "Media"),
    (7.0, "Alta"),
    (8.9, "Alta"),
    (9.0, "Critica"),
    (10.0, "Critica"),
])
def test_cvss_band_matches_v31_ranges(score, band):
    assert cvss_band(score) == band


def test_cvss_band_clamps_out_of_range():
    assert cvss_band(-5) == "Ninguna"
    assert cvss_band(99) == "Critica"


def test_no_cache_api_calls_on_uncached_helpers():
    """Regresion: `is_port_open.clear()` tumbaba el dashboard.

    `is_port_open` esta deliberadamente SIN `@st.cache_data` (ver el
    comentario en components.py), asi que no tiene `.clear()`. Dos
    call sites en app.py habian quedado de cuando si estaba cacheada:
    el boton "Refrescar estado" y el de "Reset lab" morian con
    AttributeError, y en el segundo caso el reset corria pero nunca
    llegaba a invalidar el cache.
    """
    import re
    from pathlib import Path

    from dashboard.components import is_port_open

    assert not hasattr(is_port_open, "clear"), (
        "is_port_open volvio a cachearse; revisa los call sites")

    dashboard_dir = Path(__file__).resolve().parent.parent / "dashboard"
    offenders = []
    for py in dashboard_dir.rglob("*.py"):
        for n, line in enumerate(py.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\bis_port_open\s*\.\s*(clear|cache_clear)\s*\(", line):
                offenders.append(f"{py.name}:{n}")
    assert not offenders, f"llamada de cache sobre funcion sin cache: {offenders}"
