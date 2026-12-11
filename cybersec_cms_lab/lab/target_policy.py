"""Politica de destino: contra que hosts puede correr el laboratorio.

RNF-02 del SRS: el sistema rechaza cualquier objetivo que no sea el
servidor local, para que la herramienta no pueda usarse contra sistemas
de terceros. Antes esa regla vivia solo en dos pestanas del dashboard,
asi que llamar a los modulos directamente (`python -m attacks.fuzzer
https://ajeno.com`) la saltaba por completo. Aqui esta la regla, y los
motores la aplican en su punto de entrada.

Dos niveles:

- Los 12 vectores del catalogo (`CMSAttacker`) solo corren contra el
  objetivo incluido en el paquete. Es la restriccion R-04 y no admite
  excepcion: el CMS y la tienda son los unicos targets con codigo
  vulnerable conocido y con `.pristine` para restaurarlos.
- Las herramientas genericas de la pestana Avanzado (recon, fuzzer,
  chains) si aceptan un host externo, pero solo con `authorized=True`
  pasado explicitamente por quien llama. El dashboard lo pasa cuando el
  usuario marca la casilla de autorizacion; la CLI exige `--authorized`.

`.lab` se considera local porque es el sufijo convenido para hosts del
laboratorio en la red del plantel.
"""
from __future__ import annotations

import ipaddress
from typing import Optional
from urllib.parse import urlparse, urlunparse

LOCAL_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
LOCAL_SUFFIXES = (".lab", ".localhost")


class TargetNotAllowed(ValueError):
    """El destino no esta permitido por la politica del laboratorio."""


def hostname_of(url: str) -> str:
    try:
        return (urlparse(url or "").hostname or "").strip().lower()
    except ValueError:
        return ""


def is_local(url: str) -> bool:
    """True si la URL apunta al equipo propio o a un host `.lab`."""
    host = hostname_of(url)
    if not host:
        return False
    if host in LOCAL_HOSTNAMES or host.endswith(LOCAL_SUFFIXES):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check(url: str, authorized: bool = False,
          what: str = "el objetivo") -> None:
    """Valida un destino. Lanza `TargetNotAllowed` si no se permite.

    `authorized=True` habilita hosts externos y solo debe pasarlo quien
    ya obtuvo la confirmacion explicita del usuario.
    """
    host = hostname_of(url)
    if not host:
        raise TargetNotAllowed(
            f"URL invalida para {what}: {url!r}. Se espera "
            f"http://host:puerto")
    if is_local(url) or authorized:
        return
    raise TargetNotAllowed(
        f"Destino externo no permitido: {host}. El laboratorio solo "
        f"ataca el objetivo local (RNF-02). Para auditar un host propio "
        f"con permiso por escrito, confirma la autorizacion en la "
        f"pestana Avanzado o pasa --authorized en la CLI.")


def check_lab_target(url: str) -> None:
    """Politica estricta de los 12 vectores: solo el objetivo local.

    No admite `authorized`: los vectores del catalogo estan escritos
    contra el CMS y la tienda incluidos (R-04).
    """
    host = hostname_of(url)
    if not host:
        raise TargetNotAllowed(
            f"URL invalida: {url!r}. Se espera http://host:puerto")
    if not is_local(url):
        raise TargetNotAllowed(
            f"Destino externo no permitido: {host}. Los 12 vectores del "
            f"catalogo solo corren contra el objetivo incluido en el "
            f"paquete (RNF-02 / R-04).")


def cli_target(argv: list, default: str = "http://localhost:5000",
               what: str = "el objetivo") -> str:
    """Lee el target de `sys.argv` aplicando la politica.

    Uso: `python -m attacks.recon <url> [--authorized]`.
    """
    args = [a for a in argv[1:] if not a.startswith("-")]
    authorized = "--authorized" in argv[1:]
    target: Optional[str] = args[0] if args else default
    check(target, authorized=authorized, what=what)
    return target


# En Windows, `localhost` resuelve primero a ::1 (IPv6). Los targets del
# lab bindean 0.0.0.0, que es solo IPv4, asi que cada conexion intenta
# ::1, espera a que el intento expire (~2 s) y recien entonces cae a
# 127.0.0.1. Medido en este proyecto: 2.03 s por peticion contra
# localhost frente a 0.01 s contra 127.0.0.1 — 200x, y lo paga CADA
# request del motor de ataques.
#
# Normalizar el host de entrada evita ese coste sin cambiar la semantica:
# 127.0.0.1 sigue siendo local para la politica de destino.
_LOOPBACK_ALIASES = frozenset({"localhost"})


def normalize(url: str) -> str:
    """Reescribe `localhost` a `127.0.0.1` conservando el resto de la URL.

    Cualquier otro host se devuelve intacto.
    """
    raw = (url or "").strip()
    if not raw:
        return raw
    try:
        parts = urlparse(raw)
    except ValueError:
        return raw
    if (parts.hostname or "").lower() not in _LOOPBACK_ALIASES:
        return raw
    netloc = "127.0.0.1"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    if parts.username:
        cred = parts.username
        if parts.password:
            cred = f"{cred}:{parts.password}"
        netloc = f"{cred}@{netloc}"
    return urlunparse(parts._replace(netloc=netloc))
