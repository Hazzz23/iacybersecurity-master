    query = request.args.get('q', '')
    if query:
        pages = Page.query.filter(Page.title.contains(query) | Page.content.contains(query)).filter_by(is_published=True).all()
    else:
        pages = []
    # CAMBIO AQUÍ: Coincidir con 'publico/search.html'
    return render_template('publico/search.html', query=query, pages=pages)
