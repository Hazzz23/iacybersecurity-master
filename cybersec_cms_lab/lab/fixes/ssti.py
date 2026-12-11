    template = request.args.get('template', 'Hola {{ name }}')
    name = request.args.get('name', 'visitante')
    # FIX: mostrar el template como texto plano escapado. Nunca evaluar
    # Jinja2 con input del usuario; eso permite leer config y ejecutar
    # Python via filtros.
    from markupsafe import escape as _esc
    safe = str(_esc(template)).replace('{{', '{ {').replace('}}', '} }')
    safe = safe.replace(str(_esc('{{ name }}')), str(_esc(name)))
    return f"<h2>Vista previa</h2><pre>{safe}</pre>"
