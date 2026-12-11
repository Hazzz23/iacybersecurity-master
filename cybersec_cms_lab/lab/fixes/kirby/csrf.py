    """CSRF: valida Origin/Referer contra el host actual."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        _host = request.host_url.rstrip('/')
        _src = (request.headers.get('Origin')
                or request.headers.get('Referer') or '')
        if not _src or not _src.startswith(_host):
            from flask import abort as _abort
            return _abort(403)
        title = request.form.get('title', '')
