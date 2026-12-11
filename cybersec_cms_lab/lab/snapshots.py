"""Snapshots inmutables del codigo vulnerable.

Guarda una copia de referencia (`<archivo>.pristine`) del estado
vulnerable de cms/app.py y tienda_kirby/app.py. El boton "Reset lab"
restaura desde aqui para volver a poder atacar tras parchear.

El .pristine se crea UNA sola vez (cuando el codigo aun esta vulnerable)
y nunca se sobreescribe, para que un parche aplicado no contamine la
referencia.
"""
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Dict

_BASE = Path(__file__).resolve().parent.parent          # cybersec_cms_lab/
_PROJECT = _BASE.parent                                  # repo root

TARGETS: Dict[str, Path] = {
    "cms":   _BASE / "cms" / "app.py",
    "kirby": _PROJECT / "tienda_kirby" / "app.py",
}


def resolve_target_path(target_or_path: str) -> Path:
    """Path absoluto del archivo a parchar para un target o ruta.

    Fuente unica de verdad: TARGETS. Acepta la clave del target
    ("cms" | "kirby"), un path relativo tal como aparece en el catalogo
    ("cms/app.py", "../tienda_kirby/app.py") o un path absoluto.

    Existe porque el proyecto vive en un directorio anidado
    (<repo>/cybersec_cms_lab/) y resolver "../cms/app.py" a mano desde
    el dashboard apuntaba fuera del paquete, a un archivo inexistente.
    """
    raw = (target_or_path or "").strip()
    if raw in TARGETS:
        return TARGETS[raw]
    if not raw:
        return TARGETS["cms"]
    p = Path(raw)
    if p.is_absolute():
        return p.resolve()
    # Relativo: decidir por contenido, no por los ".." del string.
    kind = "kirby" if "kirby" in raw.lower() else "cms"
    return TARGETS[kind]


def _pristine_path(target: str) -> Path:
    src = TARGETS[target]
    return src.with_suffix(src.suffix + ".pristine")


def is_fully_vulnerable(target: str, path: Path = None) -> bool:
    """True si el archivo contiene los 12 patrones vulnerables del target.

    Es la prueba de que el codigo esta en estado de partida: un archivo
    parcheado pierde al menos un patron, asi que nunca puede pasar este
    filtro. Sirve para decidir si es seguro refrescar el .pristine.
    """
    src = Path(path) if path is not None else TARGETS.get(target)
    if src is None or not src.exists():
        return False
    try:
        from lab.catalog import KEYS, patch_for
        code = src.read_text(encoding="utf-8")
    except Exception:
        return False
    for key in KEYS:
        pattern = (patch_for(key, target)[0] or "").strip("\n")
        if not pattern or pattern not in code:
            return False
    return True


def ensure_pristine(target: str) -> Path:
    """Crea o refresca el .pristine. Devuelve su path.

    Se crea si no existe. Y se refresca cuando el archivo vivo sigue
    teniendo los 12 patrones vulnerables pero difiere del snapshot: eso
    solo pasa cuando el target recibio cambios legitimos (una funcion
    nueva, una plantilla) despues de haberse tomado el snapshot.

    Sin ese refresco el snapshot se queda atras para siempre —
    `ensure_pristine` nunca sobreescribia—, con dos efectos: `is_patched`
    reporta True de forma permanente aunque no haya ningun parche
    aplicado, y `reset_lab` revierte el target a una version vieja.

    Sigue siendo imposible pisar el snapshot con codigo parcheado: a un
    archivo parcheado le falta al menos un patron.
    """
    src = TARGETS[target]
    dst = _pristine_path(target)
    if not src.exists():
        return dst
    if not dst.exists():
        shutil.copy2(src, dst)
        return dst
    if _sha(src) != _sha(dst) and is_fully_vulnerable(target, src):
        shutil.copy2(src, dst)
    return dst


def ensure_all() -> Dict[str, bool]:
    out = {}
    for t in TARGETS:
        try:
            p = ensure_pristine(t)
            out[t] = p.exists()
        except Exception:
            out[t] = False
    return out


def has_pristine(target: str) -> bool:
    return _pristine_path(target).exists()


def _sha(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_patched(target: str) -> bool:
    """True si el archivo vivo difiere del pristine (hay parches aplicados)."""
    src = TARGETS[target]
    pri = _pristine_path(target)
    if not pri.exists() or not src.exists():
        return False
    return _sha(src) != _sha(pri)


def restore(target: str) -> bool:
    """Restaura el archivo vivo desde el .pristine (vuelve a vulnerable).

    Tocar el archivo dispara el auto-reloader de Flask (debug=True), asi
    el proceso recarga el codigo vulnerable sin reiniciar a mano.
    """
    src = TARGETS[target]
    pri = _pristine_path(target)
    if not pri.exists():
        return False
    shutil.copy2(pri, src)
    return True


def restore_all() -> Dict[str, bool]:
    return {t: restore(t) for t in TARGETS if has_pristine(t)}


# Al importar el modulo, asegurar los pristine si el codigo esta vulnerable.
# (Idempotente: no sobreescribe si ya existen.)
try:
    ensure_all()
except Exception:
    pass
