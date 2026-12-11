    name = secure_filename(f.filename)
    final_name = datetime.now().strftime('%Y%m%d_%H%M%S_') + name
    final_path = os.path.join(UPLOAD_FOLDER, final_name)
    f.save(final_path)
