KEY = "info"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    url = f"{attacker.base_url}/api/users"
    r = attacker._get(url)
    if r is None or r.status_code != 200:
        return attacker._fail(KEY, url)
    try:
        data = r.json()
    except Exception:
        data = {}
    users = data.get("users") if isinstance(data, dict) else None
    if isinstance(users, list) and users and any("password" in u for u in users):
        sample = ({k: ("***" if "pass" in k.lower() else v)
                   for k, v in users[0].items()}
                  if isinstance(users[0], dict) else users[0])
        return attacker._ok(
            KEY, url, payload="GET /api/users",
            snippet=str(users[0])[:200],
            description="La API expone contrasenas sin autenticacion.",
            evidence={"users_count": len(users),
                      "sample_redacted": sample},
        )
    return attacker._fail(KEY, url)
