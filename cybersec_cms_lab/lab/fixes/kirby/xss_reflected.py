    q = request.args.get('q', '')
    # FIX: escapar el query antes de pasarlo al template (search.html
    # lo renderiza con |safe heredado)
    from markupsafe import escape as _esc
    q_safe = str(_esc(q))
    conn = db()
    products = conn.execute(
        "SELECT * FROM product WHERE name LIKE ?",
        (f'%{q}%',)).fetchall() if q else []
    conn.close()
    return render_template('search.html', q=q_safe, products=products,
