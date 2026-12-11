    # FIX: whitelist estricta de extensiones + rename con uuid
    import uuid as _uuid
    _ALLOWED = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt'}
    name = secure_filename(f.filename)
    _ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
    if _ext not in _ALLOWED:
        return render_template('admin/upload.html',
                               error='Tipo de archivo no permitido',
                               files=[], current_user=current_user()), 400
    final_name = (datetime.now().strftime('%Y%m%d_%H%M%S_')
                  + _uuid.uuid4().hex[:8] + '.' + _ext)
    final_path = os.path.join(UPLOAD_FOLDER, final_name)
    f.save(final_path)
