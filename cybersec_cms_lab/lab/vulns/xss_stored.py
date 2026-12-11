    # VULNERABLE: No sanitiza el contenido (XSS)
    comment = Comment(
        page_id=page_id,
        author_name=author_name,
        author_email=author_email,
        content=content,  # Se guarda tal cual, con scripts incluidos
        is_approved=True  # Auto-aprobado, sin moderación
    )
