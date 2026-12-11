"""Tienda Kirby - aplicacion Flask vulnerable con tematica de peluches.

Espeja las 12 vulnerabilidades de cms/app.py para que el motor de ataques
pueda probar el set completo contra este target alterno. Todas las vistas
usan templates con tema rosado pastel para hacer demostrables los ataques.
"""
import os
import sqlite3
import subprocess
import time
from datetime import datetime

from flask import (Flask, abort, flash, jsonify, make_response, redirect,
                   render_template, render_template_string, request, send_file,
                   session, url_for)
from werkzeug.utils import secure_filename


app = Flask(__name__)
app.config['SECRET_KEY'] = 'kirby-shop-secret-2024'

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'kirby.db')
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER


# ==================== INIT BD ====================

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS user (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        email TEXT,
        password TEXT,
        role TEXT DEFAULT 'customer'
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS page (
        id INTEGER PRIMARY KEY,
        title TEXT,
        slug TEXT UNIQUE,
        content TEXT,
        author_id INTEGER,
        is_private INTEGER DEFAULT 0
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS comment (
        id INTEGER PRIMARY KEY,
        page_id INTEGER,
        author_name TEXT,
        author_email TEXT,
        content TEXT,
        created_at TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS product (
        id INTEGER PRIMARY KEY,
        name TEXT,
        price REAL,
        emoji TEXT,
        description TEXT
    )""")

    c.execute("SELECT COUNT(*) FROM user")
    if c.fetchone()[0] == 0:
        c.execute("INSERT INTO user (username,email,password,role) VALUES (?,?,?,?)",
                  ('admin', 'admin@kirby.shop', 'admin123', 'super_admin'))
        c.execute("INSERT INTO user (username,email,password,role) VALUES (?,?,?,?)",
                  ('user', 'user@kirby.shop', 'password123', 'customer'))
        c.execute("INSERT INTO user (username,email,password,role) VALUES (?,?,?,?)",
                  ('cliente1', 'c1@kirby.shop', 'user789', 'customer'))

    c.execute("SELECT COUNT(*) FROM page")
    if c.fetchone()[0] == 0:
        c.execute("INSERT INTO page (id,title,slug,content,author_id,is_private) "
                  "VALUES (?,?,?,?,?,?)",
                  (1, 'Bienvenido a Kirby Shop', 'home',
                   '<h2>Kirby Shop</h2><p>La mejor tienda de peluches del universo. '
                   'Encuentra a Kirby, Waddle Dee, Meta Knight y mas.</p>', 1, 0))
        c.execute("INSERT INTO page (id,title,slug,content,author_id,is_private) "
                  "VALUES (?,?,?,?,?,?)",
                  (2, 'Catalogo', 'catalogo',
                   '<h2>Catalogo de peluches</h2><p>Mira nuestros productos abajo.</p>',
                   1, 0))
        c.execute("INSERT INTO page (id,title,slug,content,author_id,is_private) "
                  "VALUES (?,?,?,?,?,?)",
                  (3, 'Pagina Privada Admin', 'admin-notes',
                   '<h2>Notas privadas del Admin</h2>'
                   '<p><b>API_KEY</b>=sk-kirby-12345<br>'
                   '<b>DB_PASSWORD</b>=secret_kirby<br>'
                   '<b>STRIPE_SECRET</b>=sk_live_KIRBY_42</p>',
                   1, 1))

    c.execute("SELECT COUNT(*) FROM product")
    if c.fetchone()[0] == 0:
        products = [
            ('Kirby clasico',     299.0, '(>^_^)>',  'Peluche redondito de 25cm.'),
            ('Waddle Dee',        249.0, '(o_o)',    'Tu mejor amigo Waddle Dee.'),
            ('Meta Knight',       399.0, '<(o_o<)',  'Edicion coleccionable con espada.'),
            ('King Dedede',       449.0, 'D(>_<)D',  'El rey en martillo gigante.'),
            ('Kirby Sleep',       279.0, '(-.-)Zzz', 'Edicion durmiendo, 30cm.'),
        ]
        for n, p, e, d in products:
            c.execute("INSERT INTO product (name,price,emoji,description) "
                      "VALUES (?,?,?,?)", (n, p, e, d))

    conn.commit()
    conn.close()

    # Sembrar archivos "sensibles" del sistema dentro del lab para que
    # Path Traversal y SSRF sean demostrables sin depender de la
    # presencia de /etc/passwd o C:/Windows/win.ini en la maquina real.
    lab_etc = os.path.join(BASE_DIR, 'lab_etc')
    os.makedirs(lab_etc, exist_ok=True)
    passwd_path = os.path.join(lab_etc, 'passwd')
    if not os.path.isfile(passwd_path):
        with open(passwd_path, 'w', encoding='utf-8') as f:
            f.write("root:x:0:0:root:/root:/bin/bash\n"
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                    "kirby:x:1000:1000:Kirby Mascota:/home/kirby:/bin/bash\n"
                    "admin:x:42:42:Admin del lab:/home/admin:/bin/bash\n")


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ==================== PUBLICO ====================

@app.route('/')
def home():
    conn = db()
    products = conn.execute("SELECT * FROM product").fetchall()
    pages = conn.execute("SELECT * FROM page WHERE is_private=0").fetchall()
    conn.close()
    return render_template('index.html',
                           products=products, pages=pages,
                           current_user=current_user())


@app.route('/page/<slug>')
def view_page(slug):
    """XSS Almacenado: comentarios renderizados con |safe."""
    conn = db()
    page = conn.execute("SELECT * FROM page WHERE slug=?", (slug,)).fetchone()
    if not page:
        conn.close()
        return render_template('404.html'), 404
    comments = conn.execute(
        "SELECT * FROM comment WHERE page_id=? ORDER BY id DESC",
        (page['id'],)).fetchall()
    conn.close()
    return render_template('page.html', page=page, comments=comments,
                           current_user=current_user())


@app.route('/search')
def search():
    """XSS Reflejado: el query se inyecta en el HTML sin escapar."""
    q = request.args.get('q', '')
    conn = db()
    products = conn.execute(
        "SELECT * FROM product WHERE name LIKE ?",
        (f'%{q}%',)).fetchall() if q else []
    conn.close()
    # Render con render_template_string para refletar el query SIN escape
    return render_template('search.html', q=q, products=products,
                           current_user=current_user())


# ==================== AUTH (SQL Injection) ====================

@app.route('/login', methods=['GET', 'POST'])
def login():
    """SQL Injection en login (concatenacion directa)."""
    if request.method == 'GET':
        return render_template('login.html', current_user=current_user())

    user = request.form.get('username', '')
    password = request.form.get('password', '')
    # VULNERABLE: concatenacion directa
    query = ("SELECT * FROM user WHERE username = '" + str(user)
             + "' AND password = '" + str(password) + "'")
    print(f"[Kirby] CONSULTA INSEGURA: {query}")
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(query)
        row = c.fetchone()
        conn.close()
    except Exception as e:
        return render_template('login.html', error=str(e),
                               db_query=query,
                               current_user=current_user()), 500

    if row:
        session['user_id'] = row[0]
        session['username'] = row[1]
        session['role'] = row[4]
        # Si la consulta tiene un comentario o "OR" -> SQLi detectada
        sqli_detected = ("'--" in user or "/*" in user
                         or "or" in user.lower()
                         or 'or' in password.lower())
        return render_template('login_success.html',
                               username=row[1],
                               db_query=query,
                               sqli=sqli_detected,
                               current_user=current_user())
    return render_template('login.html',
                           error='Usuario o contrasena invalidos',
                           db_query=query,
                           current_user=current_user()), 401


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))


def current_user():
    if 'user_id' not in session:
        return None
    return {
        'id': session.get('user_id'),
        'username': session.get('username'),
        'role': session.get('role'),
    }


# ==================== ADMIN VULNERABLE ====================

@app.route('/admin')
def admin_dashboard():
    """Solo verifica user_id, no rol.

    Devuelve 200 con la palabra 'dashboard' para que
    `_is_admin_accessible` del attacker confirme acceso.
    """
    if 'user_id' not in session:
        return redirect(url_for('login'))
    conn = db()
    pages = conn.execute("SELECT * FROM page ORDER BY id").fetchall()
    products = conn.execute("SELECT * FROM product").fetchall()
    files = []
    if os.path.isdir(UPLOAD_FOLDER):
        for f in sorted(os.listdir(UPLOAD_FOLDER)):
            files.append(f)
    comments = conn.execute(
        "SELECT * FROM comment ORDER BY id DESC LIMIT 10").fetchall()
    conn.close()
    return render_template('admin/dashboard.html', pages=pages,
                           products=products, files=files,
                           comments=comments,
                           current_user=current_user())


@app.route('/admin/pages')
def admin_pages_list():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    conn = db()
    pages = conn.execute("SELECT * FROM page ORDER BY id").fetchall()
    conn.close()
    return render_template('admin/pages.html', pages=pages,
                           current_user=current_user())


@app.route('/admin/pages/edit/<int:id>', methods=['GET', 'POST'])
def admin_edit_page(id):
    """IDOR: no verifica propiedad ni rol antes de exponer la pagina."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    conn = db()
    if request.method == 'POST':
        title = request.form.get('title', '')
        content = request.form.get('content', '')
        conn.execute("UPDATE page SET title=?, content=? WHERE id=?",
                     (title, content, id))
        conn.commit()
    page = conn.execute("SELECT * FROM page WHERE id=?", (id,)).fetchone()
    conn.close()
    if not page:
        return render_template('404.html'), 404
    return render_template('admin/edit_page.html', page=page,
                           current_user=current_user())


@app.route('/admin/pages/new', methods=['GET', 'POST'])
def admin_new_page():
    """CSRF: form sin token."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        title = request.form.get('title', '')
        slug = request.form.get('slug', f'page-{int(time.time())}')
        content = request.form.get('content', '')
        is_published = request.form.get('is_published')
        conn = db()
        try:
            conn.execute(
                "INSERT INTO page (title,slug,content,author_id,is_private) "
                "VALUES (?,?,?,?,?)",
                (title, slug, content, session.get('user_id', 1), 0))
            conn.commit()
            return render_template('admin/new_page_success.html',
                                   slug=slug, title=title,
                                   is_published=is_published,
                                   current_user=current_user())
        except Exception as e:
            return render_template('admin/new_page.html',
                                   error=str(e),
                                   current_user=current_user()), 400
        finally:
            conn.close()
    return render_template('admin/new_page.html',
                           current_user=current_user())


@app.route('/admin/upload', methods=['GET', 'POST'])
def admin_upload():
    """File Upload sin validar extension ni MIME."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'GET':
        files = (sorted(os.listdir(UPLOAD_FOLDER))
                 if os.path.isdir(UPLOAD_FOLDER) else [])
        return render_template('admin/upload.html', files=files,
                               current_user=current_user())

    if 'file' not in request.files:
        return render_template('admin/upload.html', error='Sin archivo',
                               files=[], current_user=current_user()), 400
    f = request.files['file']
    if not f.filename:
        return render_template('admin/upload.html', error='Sin filename',
                               files=[], current_user=current_user()), 400
    name = secure_filename(f.filename)
    final_name = datetime.now().strftime('%Y%m%d_%H%M%S_') + name
    final_path = os.path.join(UPLOAD_FOLDER, final_name)
    f.save(final_path)
    public_url = f"/static/uploads/{final_name}"
    return render_template('admin/upload_success.html',
                           original=name, final_name=final_name,
                           public_url=public_url,
                           current_user=current_user())


def _serve_unsafe(filename: str):
    """Sirve un archivo sin sanitizar el path. Compartido por
    /download/<path> y /download?file=<path>."""
    candidates = [
        os.path.join(UPLOAD_FOLDER, filename),
        os.path.normpath(os.path.join(UPLOAD_FOLDER, filename)),
        os.path.join(BASE_DIR, filename),
        os.path.normpath(os.path.join(BASE_DIR, filename)),
    ]
    for p in candidates:
        try:
            with open(p, 'rb') as fh:
                data = fh.read()
            resp = make_response(data)
            resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
            return resp
        except (OSError, IOError):
            continue
    return f"<p>Error: archivo no encontrado: {filename}</p>", 404


@app.route('/download/', defaults={'filename': ''})
@app.route('/download/<path:filename>')
def download_file(filename):
    """Path Traversal: concatena directamente.

    Tambien acepta `?file=...` como fallback porque Flask normaliza
    `..` en el segmento del path. Vulnerable: no valida que el path
    final este contenido en uploads.
    """
    target = request.args.get('file') or filename
    if not target:
        return "<p>Especifica un archivo</p>", 400
    return _serve_unsafe(target)


# ==================== COMMENTS ====================

@app.route('/comment/<int:page_id>', methods=['POST'])
def add_comment(page_id):
    """Stored XSS: guarda contenido sin sanitizar.

    Despues de guardar, redirige a /page/home (que el attacker consulta).
    """
    name = request.form.get('author_name', '')
    email = request.form.get('author_email', '')
    content = request.form.get('content', '')
    conn = db()
    conn.execute(
        "INSERT INTO comment (page_id,author_name,author_email,content,created_at) "
        "VALUES (?,?,?,?,?)",
        (page_id, name, email, content, datetime.now().isoformat()))
    conn.commit()
    # Redirigir a home para que el attacker vea el payload reflejado
    target = conn.execute("SELECT slug FROM page WHERE id=1").fetchone()
    conn.close()
    slug = target['slug'] if target else 'home'
    return redirect(url_for('view_page', slug=slug))


# ==================== TOOLS / API ====================

@app.route('/tools/ping', methods=['GET', 'POST'])
def tools_ping():
    """Command Injection en /tools/ping.

    Vulnerable: el host se concatena directamente al comando shell.
    Captura stdout+stderr siempre asi se ve la salida del comando
    inyectado (despues de | o &) aunque ping retorne != 0.
    """
    output = ''
    host_input = ''
    if request.method == 'POST':
        host = request.form.get('host', '')
        host_input = host
        flag = '-n' if os.name == 'nt' else '-c'
        cmd = f"ping {flag} 3 {host}"
        try:
            proc = subprocess.run(cmd, shell=True,
                                   capture_output=True, text=True,
                                   timeout=10)
            output = (proc.stdout or '') + (proc.stderr or '')
        except Exception as e:
            output = str(e)
    return render_template('tools/ping.html', output=output,
                           host_input=host_input,
                           current_user=current_user())


@app.route('/api/users')
def api_users():
    """Information Disclosure: expone passwords sin auth."""
    conn = db()
    rows = conn.execute(
        "SELECT id,username,email,password,role FROM user").fetchall()
    conn.close()
    return jsonify({
        "users": [
            {"id": r['id'], "username": r['username'], "email": r['email'],
             "password": r['password'], "role": r['role']}
            for r in rows
        ]
    })


# ==================== SSRF / SSTI / OPEN REDIRECT ====================

@app.route('/fetch')
def fetch_url():
    """SSRF: hace GET al URL del usuario sin validar destino."""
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


@app.route('/preview')
def preview_template():
    """SSTI: render_template_string con input del usuario."""
    template = request.args.get('template', 'Hola {{ name }}!')
    name = request.args.get('name', 'visitante')
    try:
        rendered = render_template_string(template, name=name)
    except Exception as e:
        rendered = f"[error: {e}]"
    return render_template('tools/preview.html', template=template,
                           rendered=rendered, current_user=current_user())


@app.route('/redirect')
def open_redirect():
    """Open Redirect: confia en el parametro `next`."""
    target = (request.args.get('next') or request.args.get('url')
              or request.args.get('redirect'))
    if not target:
        return redirect(url_for('home'))
    return redirect(target)


# ==================== UTILIDADES ====================

@app.route('/lab/reset', methods=['POST'])
def lab_reset():
    """Re-siembra datos de prueba. Solo localhost."""
    if request.remote_addr not in ('127.0.0.1', 'localhost', '::1'):
        return jsonify(error='solo localhost'), 403
    conn = db()
    conn.execute("DELETE FROM comment")
    conn.execute("DELETE FROM page WHERE id > 3")
    conn.commit()
    conn.close()
    if os.path.isdir(UPLOAD_FOLDER):
        for f in os.listdir(UPLOAD_FOLDER):
            try:
                os.remove(os.path.join(UPLOAD_FOLDER, f))
            except OSError:
                pass
    return jsonify(ok=True, message='lab reset ok')


@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404


if __name__ == '__main__':
    init_db()
    print("[Kirby] Levantando Kirby Shop vulnerable en http://localhost:8000")
    app.run(host='0.0.0.0', port=8000, debug=True)
