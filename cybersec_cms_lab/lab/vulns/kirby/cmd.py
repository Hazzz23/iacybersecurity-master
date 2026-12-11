        host = request.form.get('host', '')
        host_input = host
        flag = '-n' if os.name == 'nt' else '-c'
        cmd = f"ping {flag} 3 {host}"
        try:
            proc = subprocess.run(cmd, shell=True,
                                   capture_output=True, text=True,
                                   timeout=10)
