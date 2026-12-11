"""Motor de evasion: deriva variantes de un payload para saltar filtros.

Un filtro que bloquea por lista negra —"si contiene UNION, rechaza"—
cae ante la misma carga escrita de otra forma. Cada transformacion de
aqui existe porque hay una clase concreta de filtro que la deja pasar:

    url_encode        el filtro inspecciona la cadena cruda, pero el
                      framework decodifica despues de filtrar
    double_url_encode hay dos decodificaciones (proxy + app) y el filtro
                      corre entre ambas
    case_toggle       la lista negra compara en minusculas o distingue
                      mayusculas
    sql_comment       el filtro busca "UNION SELECT" con el espacio
                      literal; el motor SQL trata /**/ como separador
    sql_whitespace    igual, con tabulador / salto de linea / %0a
    html_entity       el filtro busca "<script"; el navegador decodifica
                      entidades antes de parsear
    null_byte         el filtro lee hasta el %00, la capa de abajo no
    path_variants     el filtro normaliza "../" pero no "....//" ni la
                      version codificada

El motor NO relaja el criterio de exito: solo cambia como se escribe el
payload. Si el objetivo esta parcheado —consulta parametrizada, escape
de salida, regex de IP— ninguna variante funciona, porque la correccion
elimina la interpretacion, no el patron textual. Esa propiedad se
verifica en `lab.validation`: con evasion activada la matriz de
confusion debe seguir dando FP = 0.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import quote

# Palabras cuya alternancia de mayusculas tiene sentido probar.
_KEYWORDS = re.compile(
    r"\b(union|select|from|where|or|and|script|alert|img|svg|onerror|"
    r"onload|iframe|etc|passwd|cat|whoami|id|ping|echo)\b",
    re.IGNORECASE)

# Caracteres que un filtro suele vigilar y que conviene codificar.
_SPECIALS = "'\"<>()/\\;|&`{}$ "


def _url_encode(p: str) -> str:
    return quote(p, safe="")


def _double_url_encode(p: str) -> str:
    return quote(quote(p, safe=""), safe="")


def _partial_url_encode(p: str) -> str:
    """Codifica solo los caracteres vigilados; el resto queda legible."""
    return "".join(f"%{ord(c):02X}" if c in _SPECIALS else c for c in p)


def _case_toggle(p: str) -> str:
    def _alt(m):
        w = m.group(0)
        return "".join(c.upper() if i % 2 else c.lower()
                       for i, c in enumerate(w))
    return _KEYWORDS.sub(_alt, p)


def _sql_comment(p: str) -> str:
    """Sustituye espacios por comentarios inline (validos en MySQL/SQLite)."""
    return p.replace(" ", "/**/") if " " in p else p


def _sql_whitespace(p: str) -> str:
    return p.replace(" ", "\t") if " " in p else p


def _newline_whitespace(p: str) -> str:
    return p.replace(" ", "%0a") if " " in p else p


def _html_entity(p: str) -> str:
    """Entidades decimales para los caracteres estructurales de HTML."""
    out = []
    for c in p:
        out.append(f"&#{ord(c)};" if c in "<>\"'/" else c)
    return "".join(out)


def _null_byte(p: str) -> str:
    return p + "%00"


def _path_dot_variants(p: str) -> str:
    """`....//` sobrevive a un filtro que borra `../` una sola vez."""
    return p.replace("../", "....//") if "../" in p else p


def _path_encoded_traversal(p: str) -> str:
    return p.replace("../", "%2e%2e%2f") if "../" in p else p


def _path_backslash(p: str) -> str:
    return p.replace("../", "..\\") if "../" in p else p


TRANSFORMS: Dict[str, Callable[[str], str]] = {
    "url_encode": _url_encode,
    "double_url_encode": _double_url_encode,
    "partial_url_encode": _partial_url_encode,
    "case_toggle": _case_toggle,
    "sql_comment": _sql_comment,
    "sql_whitespace": _sql_whitespace,
    "newline_whitespace": _newline_whitespace,
    "html_entity": _html_entity,
    "null_byte": _null_byte,
    "path_dots": _path_dot_variants,
    "path_encoded": _path_encoded_traversal,
    "path_backslash": _path_backslash,
}

# Que transformaciones tienen sentido por familia de vector. Aplicar
# `sql_comment` a un payload de path traversal solo gasta peticiones.
PROFILES: Dict[str, List[str]] = {
    "sql": ["case_toggle", "sql_comment", "sql_whitespace",
            "partial_url_encode", "url_encode", "double_url_encode"],
    "xss": ["case_toggle", "html_entity", "partial_url_encode",
            "url_encode", "double_url_encode", "null_byte"],
    "path": ["path_dots", "path_encoded", "path_backslash",
             "url_encode", "double_url_encode", "null_byte"],
    "cmd": ["case_toggle", "partial_url_encode", "newline_whitespace",
            "url_encode"],
    "ssti": ["partial_url_encode", "url_encode", "double_url_encode"],
    "generic": ["url_encode", "double_url_encode", "partial_url_encode",
                "case_toggle"],
}


def mutate(payload: str, profile: str = "generic",
           limit: Optional[int] = None) -> List[str]:
    """Variantes de `payload` para el perfil dado.

    No incluye el payload original (quien llama ya lo probo) ni
    duplicados, y conserva el orden del perfil: las transformaciones mas
    probables van primero.
    """
    raw = str(payload)
    names = PROFILES.get(profile, PROFILES["generic"])
    seen = {raw}
    out: List[str] = []
    for name in names:
        try:
            variant = TRANSFORMS[name](raw)
        except Exception:
            continue
        if variant and variant not in seen:
            seen.add(variant)
            out.append(variant)
        if limit is not None and len(out) >= limit:
            break
    return out


def mutate_all(payloads: Iterable, profile: str = "generic",
               limit_per_payload: Optional[int] = None) -> List[str]:
    """Variantes de una lista de payloads, sin duplicados globales."""
    seen = set()
    out: List[str] = []
    for p in payloads:
        for variant in mutate(p, profile, limit_per_payload):
            if variant not in seen:
                seen.add(variant)
                out.append(variant)
    return out
