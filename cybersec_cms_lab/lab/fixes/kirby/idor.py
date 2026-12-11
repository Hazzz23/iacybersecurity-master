    """IDOR: verifica propiedad/rol antes de exponer la pagina."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    conn = db()
    _pg = conn.execute("SELECT is_private FROM page WHERE id=?",
                        (id,)).fetchone()
    if (_pg and _pg['is_private']
            and session.get('role') not in ('admin', 'super_admin')):
        conn.close()
        from flask import abort as _abort
        return _abort(403)
