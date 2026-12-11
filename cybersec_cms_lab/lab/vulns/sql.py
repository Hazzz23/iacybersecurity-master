        # VULNERABLE: Concatenación de strings en SQL
        query = f"SELECT * FROM user WHERE username='{username}' AND password='{password}'"
        
        try:
            cursor.execute(query)
            user_data = cursor.fetchone()
