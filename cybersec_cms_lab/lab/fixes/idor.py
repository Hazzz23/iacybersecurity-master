    """Editar página - Vulnerable a IDOR"""
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # FIX: verificar propiedad o rol admin
    page = Page.query.get_or_404(id)
    if (page.author_id != session.get('user_id')
            and session.get('role') not in ('admin', 'super_admin')):
        from flask import abort as _abort
        return _abort(403)
