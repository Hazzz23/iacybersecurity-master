        host = request.form.get('host', '')
        host_input = host
        # FIX: validar IP con regex y ejecutar sin shell. El try/except
        # del bloque original sigue activo: IP invalida -> ValueError
        # -> cae en `except` y output queda con el mensaje de error.
        import re as _re
        _IP = _re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
        flag = '-n' if os.name == 'nt' else '-c'
        try:
            if not _IP.match(host or ''):
                raise ValueError('IP invalida')
            proc = subprocess.run(['ping', flag, '3', host],
                                   shell=False,
                                   capture_output=True, text=True,
                                   timeout=10)
