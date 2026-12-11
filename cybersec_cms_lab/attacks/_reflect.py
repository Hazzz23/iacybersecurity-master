"""Utilidad compartida: decidir si un payload reflejado cae en un
contexto HTML donde realmente ejecutaria (no dentro de textarea/title/
script/style, donde el navegador lo trata como texto)."""
from __future__ import annotations


def reflect_executable(html: str, marker: str) -> bool:
    """True si `marker` aparece en `html` en un contexto donde el '<'
    inyectado abriria un tag real. Heuristica conservadora: si el ultimo
    contenedor abierto antes del marcador es textarea/title/script/style
    (sin cerrar), NO ejecuta."""
    idx = html.find(marker)
    if idx == -1:
        return False
    before = html[:idx].lower()
    for tag in ("textarea", "title", "script", "style"):
        o = before.rfind(f"<{tag}")
        c = before.rfind(f"</{tag}>")
        if o > c:
            return False
    return True
