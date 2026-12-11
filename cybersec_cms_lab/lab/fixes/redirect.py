    target = request.args.get('next') or request.args.get('url') or request.args.get('redirect')
    if not target:
        return redirect(url_for('home'))
    # FIX: solo permitir paths relativos al sitio (sin scheme ni host)
    from urllib.parse import urlparse as _urlp
    _p = _urlp(target)
    if _p.scheme or _p.netloc:
        return redirect(url_for('home'))
    if not target.startswith('/'):
        target = '/' + target
    return redirect(target)
