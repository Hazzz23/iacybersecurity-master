    # FIX: parametros preparados (placeholders ?) en vez de concatenar
    query = "SELECT * FROM user WHERE username = ? AND password = ?"
    print(f"[Kirby] consulta segura parametrizada")
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(query, (str(user), str(password)))
        row = c.fetchone()
