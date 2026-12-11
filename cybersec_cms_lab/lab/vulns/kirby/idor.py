    """IDOR: no verifica propiedad ni rol antes de exponer la pagina."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    conn = db()
