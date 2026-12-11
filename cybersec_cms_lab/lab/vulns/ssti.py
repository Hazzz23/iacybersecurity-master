    template = request.args.get('template', 'Hola {{ name }}')
    name = request.args.get('name', 'visitante')
    try:
        # VULNERABLE: render_template_string con input directo del usuario
        rendered = render_template_string(template, name=name)
        return f"<h2>Vista previa</h2><div>{rendered}</div>"
    except Exception as e:
        return f"<h2>Error renderizando plantilla</h2><pre>{e}</pre>", 500
