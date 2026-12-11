    # FIX: requerir auth y NO exponer el campo password
    if 'user_id' not in session:
        from flask import abort as _abort
        return _abort(401)
    users = User.query.all()
    return {
        'users': [
            {
                'id': u.id,
                'username': u.username,
                'email': u.email,
                'role': u.role
            }
            for u in users
        ]
    }
