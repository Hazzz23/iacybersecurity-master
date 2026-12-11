        host = request.form.get('host', '')
        flag = '-n' if os.name == 'nt' else '-c'
        cmd = f"ping {flag} 3 {host}"
        # VULNERABLE: shell=True con input del usuario sin sanitizar
        try:
            proc = subprocess.run(cmd, shell=True,
                                   capture_output=True, text=True,
                                   timeout=10)
            output = (proc.stdout or '') + (proc.stderr or '')
        except Exception as e:
            output = str(e)
