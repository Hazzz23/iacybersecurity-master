    target = (request.args.get('next') or request.args.get('url')
              or request.args.get('redirect'))
    if not target:
        return redirect(url_for('home'))
    return redirect(target)
