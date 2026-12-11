    target = request.args.get('url', '')
    if not target:
        return {'error': 'Falta el parámetro url'}, 400

    # FIX: validar esquema y bloquear hosts internos / file://
    import ipaddress as _ip
    import socket as _sock
    from urllib.parse import urlparse as _urlp
    p = _urlp(target)
    if p.scheme not in ('http', 'https'):
        return {'url': target, 'error': 'esquema no permitido'}, 400
    try:
        _addr = _ip.ip_address(_sock.gethostbyname(p.hostname or ''))
        if _addr.is_private or _addr.is_loopback or _addr.is_link_local:
            return {'url': target, 'error': 'host interno bloqueado'}, 400
    except Exception:
        return {'url': target, 'error': 'host invalido'}, 400
    try:
        from urllib.request import urlopen
        with urlopen(target, timeout=5) as resp:
            body = resp.read(8192).decode('utf-8', errors='replace')
        return {'url': target, 'body': body}
    except Exception as e:
        return {'url': target, 'error': str(e)}, 500
