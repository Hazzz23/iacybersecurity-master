"""XSS reflejado en /search: el parametro q se pinta sin escapar.

Criterio: el MARKUP debe volver intacto. Si el motor de plantillas
escapo, `&lt;script&gt;` no coincide con `<script>` y no dispara — que es
exactamente lo que debe pasar tras el parche.

Sobre las variantes de evasion: se envia la version codificada, pero se
exige ver el markup ORIGINAL en la respuesta. Es la unica lectura que
prueba algo. Enviar `%3Cscript%3E` y encontrarlo devuelto tal cual no
demuestra nada: esa cadena no tiene `<` que escapar, asi que un objetivo
correctamente parcheado tambien la refleja. Comprobarlo contra el markup
decodificado evita ese falso positivo.
"""
from attacks._reflect import reflect_executable
from attacks.mutations import mutate

KEY = "xss_reflected"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    payloads = attacker.payloads(KEY)
    url = f"{attacker.base_url}/search"

    def _probe(candidates, via):
        """`candidates` es [(enviado, markup_esperado)]."""
        for sent, expected in candidates:
            r = attacker._get(url, params={"q": sent})
            if r is None or expected not in r.text:
                continue
            executable = reflect_executable(r.text, expected)
            return attacker._ok(
                KEY, f"{url}?q={sent}",
                payload=sent,
                snippet="Markup reflejado sin sanitizar.",
                description="El parametro q no se escapa al renderizar.",
                evidence={"http_status": r.status_code,
                          "executable_context": executable,
                          "markup_confirmado": expected[:80], "via": via},
                confidence="high" if executable else "medium",
            )
        return None

    hit = _probe([(p, p) for p in payloads], "payload directo")
    if hit is not None:
        return hit

    # Segunda ola: se envia codificado/ofuscado, pero el criterio sigue
    # siendo ver el markup original de vuelta. Omitida en modo fast.
    if not getattr(attacker, "fast", False):
        variants = []
        for p in payloads:
            variants.extend((v, p) for v in mutate(p, "xss"))
        hit = _probe(variants, "evasion")
        if hit is not None:
            return hit

    return attacker._fail(KEY, url, payload=payloads[0])
