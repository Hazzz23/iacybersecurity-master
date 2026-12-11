"""Carga del CSS del dashboard desde theme.css.

`css()` relee el archivo cuando cambia su fecha de modificacion. Antes
era una constante de modulo: como Streamlit cachea los modulos
importados entre reruns, editar `theme.css` no tenia ningun efecto hasta
reiniciar el servidor, lo que hace imposible iterar sobre el diseno.

El coste es un `stat()` por rerun —microsegundos— y el archivo solo se
relee cuando de verdad cambio.
"""
from pathlib import Path

_CSS_FILE = Path(__file__).resolve().parent / "theme.css"
_cache: dict = {"mtime": None, "css": "<style></style>"}


def css() -> str:
    """CSS del tema, releido si el archivo cambio."""
    try:
        mtime = _CSS_FILE.stat().st_mtime
    except OSError:
        return _cache["css"]
    if mtime != _cache["mtime"]:
        try:
            body = _CSS_FILE.read_text(encoding="utf-8")
        except OSError:
            return _cache["css"]
        _cache["mtime"] = mtime
        _cache["css"] = f"<style>\n{body}\n</style>"
    return _cache["css"]
