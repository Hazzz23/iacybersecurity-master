    # VULNERABLE: No valida extensión de archivo
    # VULNERABLE: No verifica MIME type real
    # VULNERABLE: Permite subir .php, .py, .sh, etc.
    
    filename = secure_filename(file.filename)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_')
    final_filename = timestamp + filename
    
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], final_filename)
    file.save(file_path)
