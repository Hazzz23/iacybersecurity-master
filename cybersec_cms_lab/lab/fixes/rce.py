    # FIX: whitelist estricta de extensiones permitidas. Cualquier otra
    # se rechaza. Tambien renombramos el archivo con uuid para evitar
    # colisiones y filename injection.
    _ALLOWED_EXT = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt'}
    filename = secure_filename(file.filename)
    _ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    if _ext not in _ALLOWED_EXT:
        flash('Tipo de archivo no permitido', 'error')
        return redirect(url_for('admin_files'))

    import uuid as _uuid
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_')
    final_filename = timestamp + _uuid.uuid4().hex[:8] + '.' + _ext

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], final_filename)
    file.save(file_path)
