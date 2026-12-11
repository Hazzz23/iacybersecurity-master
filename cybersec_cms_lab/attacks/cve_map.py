"""Mapa estatico software+version -> CVEs conocidos (educativo).

NO consulta ninguna base de datos en linea ni hace red: es una tabla
curada de CVEs famosos y bien documentados, pensada para enriquecer el
fingerprint del recon ("este Apache 2.4.49 es vulnerable a
CVE-2021-41773"). La lista es deliberadamente corta y verificable; no
pretende ser un escaner de vulnerabilidades completo.

Uso:
    from attacks.cve_map import match_cves
    match_cves("Apache/2.4.49 (Unix)")
    -> [{"cve": "CVE-2021-41773", "software": "Apache", ...}]
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

# Cada entrada: clave = software (minuscula) tal cual aparece en el
# header Server/X-Powered-By. Cada CVE declara o bien `versions` (lista
# de versiones exactas afectadas) o un rango [`min_incl`, `max_excl`).
_CVE_DB: Dict[str, List[dict]] = {
    "apache": [
        {"versions": ["2.4.49"], "cve": "CVE-2021-41773",
         "cvss": 7.5, "severity": "HIGH",
         "title": "Path traversal en mod_cgi (con CGI -> RCE)"},
        {"versions": ["2.4.50"], "cve": "CVE-2021-42013",
         "cvss": 9.8, "severity": "CRITICAL",
         "title": "Bypass del fix de path traversal (RCE)"},
    ],
    "nginx": [
        {"max_excl": "1.21.0", "cve": "CVE-2021-23017",
         "cvss": 7.7, "severity": "HIGH",
         "title": "Off-by-one en el resolver DNS"},
    ],
    "openssh": [
        {"min_incl": "8.5", "max_excl": "9.8", "cve": "CVE-2024-6387",
         "cvss": 8.1, "severity": "HIGH",
         "title": "regreSSHion: race condition en sshd (RCE pre-auth)"},
    ],
    "php": [
        {"min_incl": "8.1.0", "max_excl": "8.1.13", "cve": "CVE-2022-31628",
         "cvss": 7.5, "severity": "HIGH",
         "title": "phar: bucle infinito / consumo de recursos"},
    ],
    "werkzeug": [
        {"max_excl": "2.2.3", "cve": "CVE-2023-25577",
         "cvss": 7.5, "severity": "HIGH",
         "title": "DoS por parseo de multipart con muchos campos"},
    ],
    "openssl": [
        {"min_incl": "3.0.0", "max_excl": "3.0.7", "cve": "CVE-2022-3602",
         "cvss": 7.5, "severity": "HIGH",
         "title": "Buffer overflow en verificacion de cert X.509 (punycode)"},
    ],
}

# Server: "Apache/2.4.49 (Unix) OpenSSL/3.0.1 PHP/8.1.2"
# captura pares software/version.
_TOKEN_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]*?)/(\d+(?:\.\d+){0,3})")

# Alias: como aparece en el header -> clave en _CVE_DB.
_ALIAS = {
    "apache": "apache", "httpd": "apache",
    "nginx": "nginx",
    "openssh": "openssh", "openssh_for_windows": "openssh",
    "php": "php",
    "werkzeug": "werkzeug",
    "openssl": "openssl",
}


def _parse_version(v: str) -> Tuple[int, ...]:
    parts = []
    for chunk in v.split("."):
        m = re.match(r"\d+", chunk)
        parts.append(int(m.group()) if m else 0)
    return tuple(parts)


def _ver_ge(a: str, b: str) -> bool:
    return _parse_version(a) >= _parse_version(b)


def _ver_lt(a: str, b: str) -> bool:
    return _parse_version(a) < _parse_version(b)


def _affected(version: str, entry: dict) -> bool:
    if "versions" in entry:
        return version in entry["versions"]
    ok = True
    if "min_incl" in entry:
        ok = ok and _ver_ge(version, entry["min_incl"])
    if "max_excl" in entry:
        ok = ok and _ver_lt(version, entry["max_excl"])
    return ok


def extract_tokens(*headers: Optional[str]) -> List[Tuple[str, str]]:
    """Devuelve [(software, version)] de uno o varios headers."""
    out: List[Tuple[str, str]] = []
    seen = set()
    for h in headers:
        if not h:
            continue
        for sw, ver in _TOKEN_RE.findall(h):
            key = (sw.lower(), ver)
            if key not in seen:
                seen.add(key)
                out.append((sw, ver))
    return out


def match_cves(*headers: Optional[str]) -> List[dict]:
    """Mapea los pares software/version de los headers a CVEs conocidos.

    Acepta uno o varios strings (ej. Server y X-Powered-By). Devuelve
    una lista de dicts ordenada por CVSS descendente. Lista vacia si no
    hay coincidencias (lo normal: la tabla es corta y curada).
    """
    findings: List[dict] = []
    for sw, ver in extract_tokens(*headers):
        key = _ALIAS.get(sw.lower())
        if key is None:
            continue
        for entry in _CVE_DB.get(key, []):
            if _affected(ver, entry):
                findings.append({
                    "software": sw,
                    "version": ver,
                    "cve": entry["cve"],
                    "cvss": entry["cvss"],
                    "severity": entry["severity"],
                    "title": entry["title"],
                })
    findings.sort(key=lambda f: f["cvss"], reverse=True)
    return findings
