def _serve_unsafe(filename):
    """FIX: resolver el path y verificar contencion dentro de UPLOAD_FOLDER."""
    from pathlib import Path as _Path
    upload_root = _Path(app.config['UPLOAD_FOLDER']).resolve()
    target = (upload_root / filename).resolve()
    # Rechazar cualquier path que escape del directorio permitido
    try:
        target.relative_to(upload_root)
    except ValueError:
        from flask import abort as _abort
        return _abort(403)
    if not target.is_file():
        flash('Archivo no encontrado', 'error')
        return redirect(url_for('home'))
    try:
        with open(target, 'rb') as fh:
            data = fh.read()
        from flask import make_response
        resp = make_response(data)
        resp.headers['Content-Type'] = 'application/octet-stream'
        return resp
    except (OSError, IOError):
        flash('Archivo no encontrado', 'error')
        return redirect(url_for('home'))
