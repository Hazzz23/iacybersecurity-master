    target = request.args.get('url', '')
    if not target:
        return render_template('tools/fetch.html', target='', body='',
                               current_user=current_user())
    try:
        from urllib.request import urlopen
        with urlopen(target, timeout=5) as resp:
            body = resp.read(8192).decode('utf-8', errors='replace')
        return jsonify({"url": target, "body": body})
    except Exception as e:
        return jsonify({"url": target, "error": str(e)}), 500
