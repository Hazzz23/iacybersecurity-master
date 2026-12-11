r"""Open redirect en /redirect: el parametro `next` no se valida.

Criterio: la redireccion debe SALIR del origen. Se resuelve el Location
contra la URL del objetivo y se compara el host resultante, que es lo
que hace el navegador.

Comprobar `"evil.example.com" in location` era mas laxo y producia
falsos positivos: con el parche aplicado, `/\/evil.example.com` sale
como `Location: /%5C/evil.example.com`, donde el host viaja
percent-encodeado DENTRO del path. El navegador se queda en el origen
—no hay redireccion abierta—, pero la subcadena estaba ahi igual.
"""
from urllib.parse import urljoin, urlparse

KEY = "redirect"
SHARED_SESSION = False

_EXTERNAL_HOSTS = ("evil.example.com", "attacker.test")


def _escapes_origin(base_url: str, location: str) -> str:
    """Devuelve el host externo alcanzado, o "" si no sale del origen."""
    if not location:
        return ""
    # urljoin replica como resuelve el navegador un Location relativo.
    final = urljoin(base_url, location)
    host = (urlparse(final).hostname or "").lower()
    if not host or host == (urlparse(base_url).hostname or "").lower():
        return ""
    return host if any(h in host for h in _EXTERNAL_HOSTS) else ""


def run(attacker):
    attacker._start_clock()
    url = f"{attacker.base_url}/redirect"
    payloads = attacker.payloads(KEY)
    for payload in payloads:
        r = attacker._get(url, params={"next": payload},
                          allow_redirects=False)
        if r is None:
            continue
        location = r.headers.get("Location", "")
        host = _escapes_origin(attacker.base_url, location)
        if host:
            return attacker._ok(
                KEY, f"{url}?next={payload}",
                payload=payload, snippet=f"Location: {location}",
                description="Redireccion a URL externa no validada.",
                evidence={"redirect_to": location,
                          "host_externo": host,
                          "http_status": r.status_code},
            )
    return attacker._fail(KEY, url, payload=payloads[0],
                          description="Ninguna carga saco la redireccion "
                                      "fuera del origen.")
