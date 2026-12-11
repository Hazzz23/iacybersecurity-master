    target = request.args.get('url', '')
    if not target:
        return render_template('tools/fetch.html', target='', body='',
                               current_user=current_user())
    # FIX: validar esquema y bloquear hosts internos / file://
    import ipaddress as _ip
    import socket as _sock
    from urllib.parse import urlparse as _urlp
    _p = _urlp(target)
    if _p.scheme not in ('http', 'https'):
        return jsonify({"url": target, "error": "esquema no permitido"}), 400
    try:
        _addr = _ip.ip_address(_sock.gethostbyname(_p.hostname or ''))
        if _addr.is_private or _addr.is_loopback or _addr.is_link_local:
            return jsonify({"url": target, "error": "host interno"}), 400
    except Exception:
        return jsonify({"url": target, "error": "host invalido"}), 400
    try:
        from urllib.request import urlopen
        with urlopen(target, timeout=5) as resp:
            body = resp.read(8192).decode('utf-8', errors='replace')
        return jsonify({"url": target, "body": body})
    except Exception as e:
        return jsonify({"url": target, "error": str(e)}), 500
