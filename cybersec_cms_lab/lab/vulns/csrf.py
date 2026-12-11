    """Crear nueva página"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
