    target = request.args.get('url', '')
    if not target:
        return {'error': 'Falta el parámetro url'}, 400

    # VULNERABLE: ningún filtro de host/esquema
    try:
        # Soporta file:// gracias a urllib
        from urllib.request import urlopen
        with urlopen(target, timeout=5) as resp:
            body = resp.read(8192).decode('utf-8', errors='replace')
        return {'url': target, 'body': body}
    except Exception as e:
        return {'url': target, 'error': str(e)}, 500
