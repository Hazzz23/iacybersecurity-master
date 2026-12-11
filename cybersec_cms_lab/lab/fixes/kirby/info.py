    """Information Disclosure: requiere auth y no expone password."""
    if 'user_id' not in session:
        from flask import abort as _abort
        return _abort(401)
    conn = db()
    rows = conn.execute(
        "SELECT id,username,email,role FROM user").fetchall()
    conn.close()
    return jsonify({
        "users": [
            {"id": r['id'], "username": r['username'], "email": r['email'],
             "role": r['role']}
            for r in rows
        ]
    })
