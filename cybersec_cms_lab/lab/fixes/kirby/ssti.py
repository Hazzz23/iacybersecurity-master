    template = request.args.get('template', 'Hola {{ name }}!')
    name = request.args.get('name', 'visitante')
    # FIX: nunca evaluar Jinja2 con input del usuario. Mostrar como
    # texto escapado; solo sustituir el placeholder {{ name }}.
    from markupsafe import escape as _esc
    rendered = str(_esc(template)).replace(
        str(_esc('{{ name }}')), str(_esc(name)))
    return render_template('tools/preview.html', template=template,
