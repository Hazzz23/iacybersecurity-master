    """Information Disclosure: expone passwords sin auth."""
    conn = db()
    rows = conn.execute(
        "SELECT id,username,email,password,role FROM user").fetchall()
    conn.close()
    return jsonify({
        "users": [
            {"id": r['id'], "username": r['username'], "email": r['email'],
             "password": r['password'], "role": r['role']}
            for r in rows
        ]
    })
