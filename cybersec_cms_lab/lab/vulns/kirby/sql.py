    # VULNERABLE: concatenacion directa
    query = ("SELECT * FROM user WHERE username = '" + str(user)
             + "' AND password = '" + str(password) + "'")
    print(f"[Kirby] CONSULTA INSEGURA: {query}")
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(query)
        row = c.fetchone()
