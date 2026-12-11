    target = (request.args.get('next') or request.args.get('url')
              or request.args.get('redirect'))
    if not target:
        return redirect(url_for('home'))
    # FIX: solo permitir paths relativos (sin scheme ni host)
    from urllib.parse import urlparse as _urlp
    _pp = _urlp(target)
    if _pp.scheme or _pp.netloc:
        return redirect(url_for('home'))
    if not target.startswith('/'):
        target = '/' + target
    return redirect(target)
