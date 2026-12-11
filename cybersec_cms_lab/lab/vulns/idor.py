    """Editar página - Vulnerable a IDOR"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Vulnerable: No verifica que el usuario sea el autor o admin
    page = Page.query.get_or_404(id)
