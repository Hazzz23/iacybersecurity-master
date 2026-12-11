        # FIX: Parametros preparados (placeholders ?) en lugar de f-string
        query = "SELECT * FROM user WHERE username = ? AND password = ?"

        try:
            cursor.execute(query, (username, password))
            user_data = cursor.fetchone()
