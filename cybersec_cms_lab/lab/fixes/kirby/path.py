def _serve_unsafe(filename: str):
    """FIX: resolver el path y verificar contencion dentro de UPLOAD_FOLDER."""
    from pathlib import Path as _Path
    upload_root = _Path(UPLOAD_FOLDER).resolve()
    target = (upload_root / filename).resolve()
    try:
        target.relative_to(upload_root)
    except ValueError:
        from flask import abort as _abort
        return _abort(403)
    if not target.is_file():
        return f"<p>Error: archivo no encontrado: {filename}</p>", 404
    try:
        with open(target, 'rb') as fh:
            data = fh.read()
        resp = make_response(data)
        resp.headers['Content-Type'] = 'application/octet-stream'
        return resp
    except (OSError, IOError):
        return f"<p>Error: archivo no encontrado: {filename}</p>", 404
