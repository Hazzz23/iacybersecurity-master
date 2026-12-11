    # Vulnerable: Expone información sensible sin autenticación
    users = User.query.all()
    return {
        'users': [
            {
                'id': u.id,
                'username': u.username,
                'email': u.email,
                'role': u.role,
                'password': u.password  # Vulnerable: expone contraseñas
            }
            for u in users
        ]
    }
