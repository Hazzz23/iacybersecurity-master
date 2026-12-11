    target = request.args.get('next') or request.args.get('url') or request.args.get('redirect')
    if not target:
        return redirect(url_for('home'))
    # VULNERABLE: no valida que el destino sea interno
    return redirect(target)
