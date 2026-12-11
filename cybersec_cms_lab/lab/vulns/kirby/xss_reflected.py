    q = request.args.get('q', '')
    conn = db()
    products = conn.execute(
        "SELECT * FROM product WHERE name LIKE ?",
        (f'%{q}%',)).fetchall() if q else []
    conn.close()
    # Render con render_template_string para refletar el query SIN escape
    return render_template('search.html', q=q, products=products,
