    # FIX: Sanitizar HTML antes de almacenar. bleach quita todo tag/atributo
    # peligroso. Si no esta instalado, se hace un escape minimo.
    try:
        import bleach
        safe_content = bleach.clean(content, tags=[], attributes={}, strip=True)
    except ImportError:
        import html as _html
        safe_content = _html.escape(content)
    comment = Comment(
        page_id=page_id,
        author_name=author_name,
        author_email=author_email,
        content=safe_content,
        is_approved=True
    )
