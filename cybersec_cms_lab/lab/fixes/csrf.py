    """Crear nueva página"""
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        # FIX: validar Origin/Referer contra el host actual
        _host = request.host_url.rstrip('/')
        _src = request.headers.get('Origin') or request.headers.get('Referer') or ''
        if not _src or not _src.startswith(_host):
            from flask import abort as _abort
            return _abort(403)
