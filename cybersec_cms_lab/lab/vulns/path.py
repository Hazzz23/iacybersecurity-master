def _serve_unsafe(filename):
    """Sirve un archivo sin sanitizar el path. Compartido por
    /download/<filename> y /download/?file=<path>."""
    candidates = [
        os.path.join(app.config['UPLOAD_FOLDER'], filename),
        os.path.normpath(os.path.join(app.config['UPLOAD_FOLDER'], filename)),
        os.path.join(BASE_DIR, filename),
        os.path.normpath(os.path.join(BASE_DIR, filename)),
    ]
    for p in candidates:
        try:
            with open(p, 'rb') as fh:
                data = fh.read()
            from flask import make_response
            resp = make_response(data)
            resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
            return resp
        except (OSError, IOError):
            continue
    flash('Archivo no encontrado', 'error')
    return redirect(url_for('home'))
