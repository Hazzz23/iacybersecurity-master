    template = request.args.get('template', 'Hola {{ name }}!')
    name = request.args.get('name', 'visitante')
    try:
        rendered = render_template_string(template, name=name)
    except Exception as e:
        rendered = f"[error: {e}]"
    return render_template('tools/preview.html', template=template,
