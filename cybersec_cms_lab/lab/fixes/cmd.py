        host = request.form.get('host', '')
        # FIX: validar IP con regex y ejecutar sin shell. La lista de
        # argumentos evita que metacharacteres (; | && `) abran un
        # subshell.
        import re as _re
        _IP = _re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
        if not _IP.match(host or ''):
            output = 'IP invalida'
        else:
            flag = '-n' if os.name == 'nt' else '-c'
            try:
                proc = subprocess.run(['ping', flag, '3', host],
                                       shell=False,
                                       capture_output=True, text=True,
                                       timeout=10)
                output = (proc.stdout or '') + (proc.stderr or '')
            except Exception as e:
                output = str(e)
