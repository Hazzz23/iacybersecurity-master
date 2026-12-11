"""Codigo corregido por vulnerabilidad y target. Carga lazy desde disco.

  lab/fixes/<key>.py          -> fix para cms/app.py (compat)
  lab/fixes/kirby/<key>.py    -> fix para tienda_kirby/app.py

El fix debe encajar contextualmente con el bloque que reemplaza
(mismas variables, APIs e indentacion).
"""
from pathlib import Path

_DIR = Path(__file__).resolve().parent


def load(key: str, target: str = "cms") -> str:
    if target in ("", "cms"):
        f = _DIR / f"{key}.py"
    else:
        f = _DIR / target / f"{key}.py"
    if f.exists():
        return f.read_text(encoding="utf-8")
    return ""
