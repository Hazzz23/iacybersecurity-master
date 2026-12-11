def _serve_unsafe(filename: str):
    """Sirve un archivo sin sanitizar el path. Compartido por
    /download/<path> y /download?file=<path>."""
    candidates = [
        os.path.join(UPLOAD_FOLDER, filename),
        os.path.normpath(os.path.join(UPLOAD_FOLDER, filename)),
        os.path.join(BASE_DIR, filename),
        os.path.normpath(os.path.join(BASE_DIR, filename)),
    ]
    for p in candidates:
        try:
            with open(p, 'rb') as fh:
                data = fh.read()
            resp = make_response(data)
            resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
            return resp
        except (OSError, IOError):
            continue
    return f"<p>Error: archivo no encontrado: {filename}</p>", 404
