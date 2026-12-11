    name = request.form.get('author_name', '')
    email = request.form.get('author_email', '')
    content = request.form.get('content', '')
    conn = db()
    conn.execute(
        "INSERT INTO comment (page_id,author_name,author_email,content,created_at) "
        "VALUES (?,?,?,?,?)",
        (page_id, name, email, content, datetime.now().isoformat()))
