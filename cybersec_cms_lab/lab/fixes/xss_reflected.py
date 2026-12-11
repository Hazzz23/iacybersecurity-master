    query = request.args.get('q', '')
    # FIX: Escapar el query antes de pasarlo al template. El template
    # de busqueda usa `{{ query|safe }}` (heredado), por eso lo hacemos
    # seguro aqui antes de inyectarlo en el HTML.
    from markupsafe import escape as _esc
    query_safe = str(_esc(query))
    if query:
        pages = Page.query.filter(Page.title.contains(query) | Page.content.contains(query)).filter_by(is_published=True).all()
    else:
        pages = []
    return render_template('publico/search.html', query=query_safe, pages=pages)
