"""Bloques vulnerables EXACTOS por target.

  lab/vulns/<key>.py          -> patron para cms/app.py (compat)
  lab/vulns/kirby/<key>.py    -> patron para tienda_kirby/app.py

Cada archivo contiene el texto literal (whitespace incluido) que el
patcher busca para reemplazarlo por el fix correspondiente. Si tocas
cms/app.py o tienda_kirby/app.py, regenera estos patrones.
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
