#!/usr/bin/env python3
"""
CyberSec CMS Lab - CMS Vulnerable para Pruebas de Seguridad
Inspirado en Kirby CMS - Con vulnerabilidades intencionales
"""

from flask import Flask, render_template, request, redirect, url_for, flash, session, make_response, send_file, render_template_string, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import sqlite3
import subprocess
import json
import hashlib
import requests as http_requests

app = Flask(__name__)
app.config['SECRET_KEY'] = 'super-secret-key-12345'  # Vulnerable: clave débil

# Base de datos: archivo persistente para que el SQLi vulnerable contra
# sqlite3.connect() trabaje sobre la misma BD que el ORM.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(BASE_DIR, 'database')
os.makedirs(DB_DIR, exist_ok=True)
DB_PATH = os.path.join(DB_DIR, 'cms.db')

app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max

# Asegurar que existe carpeta de uploads
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db = SQLAlchemy(app)

# ==================== MODELOS ====================

class User(db.Model):
    """Modelo de usuario - Vulnerable a SQL Injection"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)  # Vulnerable: sin hash en algunos casos
    role = db.Column(db.String(20), default='user')  # admin, user, editor
    avatar = db.Column(db.String(200), default='default.png')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

class Page(db.Model):
    """Modelo de página - Vulnerable a IDOR y XSS"""
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    slug = db.Column(db.String(200), unique=True, nullable=False)
    content = db.Column(db.Text, nullable=False)  # Vulnerable: sin sanitización XSS
    author_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    is_published = db.Column(db.Boolean, default=False)
    is_private = db.Column(db.Boolean, default=False)  # Vulnerable: no verifica acceso
    views = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    author = db.relationship('User', backref='pages')

class File(db.Model):
    """Modelo de archivo - Vulnerable a File Upload RCE"""
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200), nullable=False)
    original_name = db.Column(db.String(200), nullable=False)
    file_path = db.Column(db.String(500), nullable=False)
    file_size = db.Column(db.Integer)
    mime_type = db.Column(db.String(100))
    uploaded_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_public = db.Column(db.Boolean, default=True)
    
    uploader = db.relationship('User', backref='files')

class Comment(db.Model):
    """Modelo de comentario - Vulnerable a XSS"""
    id = db.Column(db.Integer, primary_key=True)
    page_id = db.Column(db.Integer, db.ForeignKey('page.id'), nullable=False)
    author_name = db.Column(db.String(100), nullable=False)
    author_email = db.Column(db.String(120), nullable=False)
    content = db.Column(db.Text, nullable=False)  # Vulnerable: XSS almacenado
    is_approved = db.Column(db.Boolean, default=True)  # Vulnerable: sin moderación
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    page = db.relationship('Page', backref='comments')

class Setting(db.Model):
    """Configuraciones del CMS"""
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False)
    value = db.Column(db.Text, nullable=False)

# ==================== FUNCIONES AUXILIARES ====================

def init_db():
    """Inicializa la base de datos con datos de prueba"""
    with app.app_context():
        db.create_all()
        
        # Crear usuario admin si no existe
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                email='admin@cybersec.local',
                password='admin123',  # Vulnerable: contraseña débil en texto plano
                role='admin'
            )
            db.session.add(admin)
        
        # Crear usuario normal
        if not User.query.filter_by(username='user').first():
            user = User(
                username='user',
                email='user@cybersec.local',
                password='password123',  # Vulnerable: contraseña débil
                role='user'
            )
            db.session.add(user)
        
        # Crear páginas de ejemplo
        if not Page.query.first():
            pages = [
                Page(
                    title='Bienvenido a CyberSec CMS',
                    slug='home',
                    content='<h1>Bienvenido</h1><p>Este es un CMS vulnerable para pruebas de seguridad.</p>',
                    author_id=1,
                    is_published=True
                ),
                Page(
                    title='Acerca de Nosotros',
                    slug='about',
                    content='<h2>Sobre el Proyecto</h2><p>Aprendiendo seguridad web de forma práctica.</p>',
                    author_id=1,
                    is_published=True
                ),
                Page(
                    title='Página Privada - Solo Admin',
                    slug='admin-notes',
                    content='<h2>Notas del Admin</h2><p>API_KEY=sk-123456789<br>DB_PASSWORD=secret123</p>',
                    author_id=1,
                    is_published=True,
                    is_private=True  # Vulnerable: no se verifica acceso
                )
            ]
            for page in pages:
                db.session.add(page)
        
        # Configuraciones
        if not Setting.query.first():
            settings = [
                Setting(key='site_name', value='CyberSec CMS Lab'),
                Setting(key='site_description', value='Laboratorio de Seguridad Web'),
                Setting(key='allow_registration', value='true'),
                Setting(key='max_upload_size', value='16777216')
            ]
            for setting in settings:
                db.session.add(setting)
        
        db.session.commit()
        # Sembrar archivo "sensible" para que Path Traversal sea
        # demostrable independiente del SO.
        lab_etc = os.path.join(BASE_DIR, 'lab_etc')
        os.makedirs(lab_etc, exist_ok=True)
        passwd_path = os.path.join(lab_etc, 'passwd')
        if not os.path.isfile(passwd_path):
            with open(passwd_path, 'w', encoding='utf-8') as f:
                f.write("root:x:0:0:root:/root:/bin/bash\n"
                        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                        "admin:x:42:42:Admin del lab:/home/admin:/bin/bash\n")
        print("[ok] Base de datos inicializada")

# ==================== RUTAS PÚBLICAS ====================

@app.route('/')
def home():
    """Página de inicio"""
    pages = Page.query.filter_by(is_published=True).order_by(Page.created_at.desc()).limit(5).all()
    settings = {s.key: s.value for s in Setting.query.all()}
    # CAMBIO AQUÍ: Coincidir con carpeta 'publico' y archivo 'inicio.html'
    return render_template('publico/inicio.html', pages=pages, settings=settings)

@app.route('/page/<slug>')
def view_page(slug):
    """Ver página - Vulnerable a IDOR"""
    page = Page.query.filter_by(slug=slug).first_or_404()
    page.views += 1
    db.session.commit()
    comments = Comment.query.filter_by(page_id=page.id, is_approved=True).all()
    # CAMBIO AQUÍ: Coincidir con 'publico/page.html' (o el nombre que tengas)
    return render_template('publico/page.html', page=page, comments=comments)

@app.route('/blog')
def blog():
    """Listado de páginas/blog"""
    pages = Page.query.filter_by(is_published=True).order_by(Page.created_at.desc()).all()
    # CAMBIO AQUÍ: Coincidir con 'publico/blog.html'
    return render_template('publico/blog.html', pages=pages)

@app.route('/search')
def search():
    """Búsqueda - Vulnerable a XSS"""
    query = request.args.get('q', '')
    if query:
        pages = Page.query.filter(Page.title.contains(query) | Page.content.contains(query)).filter_by(is_published=True).all()
    else:
        pages = []
    # CAMBIO AQUÍ: Coincidir con 'publico/search.html'
    return render_template('publico/search.html', query=query, pages=pages)

# ==================== AUTENTICACIÓN (VULNERABLE) ====================

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login - Vulnerable a SQL Injection"""
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        # VULNERABLE: SQL Injection directa
        # No usa ORM, construye query manualmente
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # VULNERABLE: Concatenación de strings en SQL
        query = f"SELECT * FROM user WHERE username='{username}' AND password='{password}'"
        
        try:
            cursor.execute(query)
            user_data = cursor.fetchone()
            conn.close()
            
            if user_data:
                session['user_id'] = user_data[0]
                session['username'] = user_data[1]
                session['role'] = user_data[4]
                flash('Login exitoso!', 'success')
                return redirect(url_for('admin_dashboard'))
            else:
                flash('Credenciales inválidas', 'error')
        except Exception as e:
            # Vulnerable: Revela información del error
            flash(f'Error: {str(e)}', 'error')
            conn.close()
    
    return render_template('publico/login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Registro de usuarios"""
    if request.method == 'POST':
        username = request.form.get('username', '')
        email = request.form.get('email', '')
        password = request.form.get('password', '')
        
        # Vulnerable: No valida fortaleza de contraseña
        # Vulnerable: No verifica si el usuario ya existe (race condition)
        
        user = User(
            username=username,
            email=email,
            password=password,  # Vulnerable: guardado en texto plano
            role='user'
        )
        db.session.add(user)
        db.session.commit()
        
        flash('Usuario registrado exitosamente!', 'success')
        return redirect(url_for('login'))
    
    return render_template('publico/register.html')

@app.route('/logout')
def logout():
    """Cerrar sesión"""
    session.clear()
    flash('Sesión cerrada', 'info')
    return redirect(url_for('home'))

# ==================== PANEL DE ADMIN (VULNERABLE) ====================

@app.route('/admin')
def admin_dashboard():
    """Panel de administración - Vulnerable a Auth Bypass"""
    # Vulnerable: Solo verifica que exista user_id, no el rol
    if 'user_id' not in session:
        flash('Acceso denegado', 'error')
        return redirect(url_for('login'))
    
    stats = {
        'total_users': User.query.count(),
        'total_pages': Page.query.count(),
        'total_files': File.query.count(),
        'total_comments': Comment.query.count()
    }
    
    return render_template('admin/dashboard.html', stats=stats)

@app.route('/admin/pages')
def admin_pages():
    """Gestión de páginas"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    pages = Page.query.all()
    return render_template('admin/pages.html', pages=pages)

@app.route('/admin/pages/new', methods=['GET', 'POST'])
def admin_new_page():
    """Crear nueva página"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        title = request.form.get('title', '')
        slug = request.form.get('slug', '')
        content = request.form.get('content', '')
        is_published = request.form.get('is_published') == 'on'
        is_private = request.form.get('is_private') == 'on'
        
        page = Page(
            title=title,
            slug=slug,
            content=content,  # Vulnerable: XSS almacenado (no sanitiza HTML)
            author_id=session['user_id'],
            is_published=is_published,
            is_private=is_private
        )
        db.session.add(page)
        db.session.commit()
        
        flash('Página creada exitosamente!', 'success')
        return redirect(url_for('admin_pages'))
    
    return render_template('admin/page_form.html')

@app.route('/admin/pages/edit/<int:id>', methods=['GET', 'POST'])
def admin_edit_page(id):
    """Editar página - Vulnerable a IDOR"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Vulnerable: No verifica que el usuario sea el autor o admin
    page = Page.query.get_or_404(id)
    
    if request.method == 'POST':
        page.title = request.form.get('title', '')
        page.slug = request.form.get('slug', '')
        page.content = request.form.get('content', '')
        page.is_published = request.form.get('is_published') == 'on'
        page.is_private = request.form.get('is_private') == 'on'
        page.updated_at = datetime.utcnow()
        
        db.session.commit()
        flash('Página actualizada!', 'success')
        return redirect(url_for('admin_pages'))
    
    return render_template('admin/page_form.html', page=page)

@app.route('/admin/pages/delete/<int:id>')
def admin_delete_page(id):
    """Eliminar página - Vulnerable a IDOR"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Vulnerable: No verifica propiedad
    page = Page.query.get_or_404(id)
    db.session.delete(page)
    db.session.commit()
    
    flash('Página eliminada', 'success')
    return redirect(url_for('admin_pages'))

# ==================== GESTOR DE ARCHIVOS (VULNERABLE) ====================

@app.route('/admin/files')
def admin_files():
    """Gestor de archivos"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    files = File.query.order_by(File.uploaded_at.desc()).all()
    return render_template('admin/files.html', files=files)

@app.route('/admin/upload', methods=['POST'])
def admin_upload():
    """Subida de archivos - Vulnerable a RCE"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if 'file' not in request.files:
        flash('No se seleccionó archivo', 'error')
        return redirect(url_for('admin_files'))
    
    file = request.files['file']
    
    if file.filename == '':
        flash('No se seleccionó archivo', 'error')
        return redirect(url_for('admin_files'))
    
    # VULNERABLE: No valida extensión de archivo
    # VULNERABLE: No verifica MIME type real
    # VULNERABLE: Permite subir .php, .py, .sh, etc.
    
    filename = secure_filename(file.filename)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_')
    final_filename = timestamp + filename
    
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], final_filename)
    file.save(file_path)
    
    # Guardar en BD
    file_record = File(
        filename=final_filename,
        original_name=filename,
        file_path=file_path,
        file_size=os.path.getsize(file_path),
        mime_type=file.content_type,  # Vulnerable: se puede spoofear
        uploaded_by=session['user_id']
    )
    db.session.add(file_record)
    db.session.commit()
    
    flash(f'Archivo {filename} subido exitosamente!', 'success')
    return redirect(url_for('admin_files'))

def _serve_unsafe(filename):
    """Sirve un archivo sin sanitizar el path. Compartido por
    /download/<filename> y /download/?file=<path>."""
    candidates = [
        os.path.join(app.config['UPLOAD_FOLDER'], filename),
        os.path.normpath(os.path.join(app.config['UPLOAD_FOLDER'], filename)),
        os.path.join(BASE_DIR, filename),
        os.path.normpath(os.path.join(BASE_DIR, filename)),
    ]
    for p in candidates:
        try:
            with open(p, 'rb') as fh:
                data = fh.read()
            from flask import make_response
            resp = make_response(data)
            resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
            return resp
        except (OSError, IOError):
            continue
    flash('Archivo no encontrado', 'error')
    return redirect(url_for('home'))


@app.route('/download/', defaults={'filename': ''})
@app.route('/download/<path:filename>')
def download_file(filename):
    """Descarga de archivos - Vulnerable a Path Traversal.

    Acepta tambien `?file=` como fallback porque Flask normaliza
    `..` en el segmento de ruta. VULNERABLE: no sanitiza filename.
    """
    target = request.args.get('file') or filename
    if not target:
        flash('Especifica un archivo', 'error')
        return redirect(url_for('home'))
    return _serve_unsafe(target)

# ==================== COMENTARIOS (VULNERABLE) ====================

@app.route('/comment/<int:page_id>', methods=['POST'])
def add_comment(page_id):
    """Añadir comentario - Vulnerable a XSS Almacenado"""
    page = Page.query.get_or_404(page_id)
    
    author_name = request.form.get('author_name', '')
    author_email = request.form.get('author_email', '')
    content = request.form.get('content', '')
    
    # VULNERABLE: No sanitiza el contenido (XSS)
    comment = Comment(
        page_id=page_id,
        author_name=author_name,
        author_email=author_email,
        content=content,  # Se guarda tal cual, con scripts incluidos
        is_approved=True  # Auto-aprobado, sin moderación
    )
    db.session.add(comment)
    db.session.commit()
    
    flash('Comentario añadido!', 'success')
    return redirect(url_for('view_page', slug=page.slug))

# ==================== FUNCIONALIDAD EXTRA (VULNERABLE) ====================

@app.route('/tools/ping', methods=['GET', 'POST'])
def tools_ping():
    """Herramienta ping - Vulnerable a Command Injection.

    Captura stdout+stderr siempre, asi la salida del comando inyectado
    (despues de | o &) se ve aunque ping retorne != 0. Adapta el flag
    a Windows / Unix manteniendo la concatenacion shell vulnerable.
    """
    output = ''

    if request.method == 'POST':
        host = request.form.get('host', '')
        flag = '-n' if os.name == 'nt' else '-c'
        cmd = f"ping {flag} 3 {host}"
        # VULNERABLE: shell=True con input del usuario sin sanitizar
        try:
            proc = subprocess.run(cmd, shell=True,
                                   capture_output=True, text=True,
                                   timeout=10)
            output = (proc.stdout or '') + (proc.stderr or '')
        except Exception as e:
            output = str(e)

    return render_template('publico/ping.html', output=output)

@app.route('/api/users')
def api_users():
    """API de usuarios - Vulnerable a Information Disclosure"""
    # Vulnerable: Expone información sensible sin autenticación
    users = User.query.all()
    return {
        'users': [
            {
                'id': u.id,
                'username': u.username,
                'email': u.email,
                'role': u.role,
                'password': u.password  # Vulnerable: expone contraseñas
            }
            for u in users
        ]
    }

@app.route('/api/pages')
def api_pages():
    """API de páginas"""
    pages = Page.query.all()
    return {
        'pages': [
            {
                'id': p.id,
                'title': p.title,
                'slug': p.slug,
                'content': p.content,
                'author_id': p.author_id,
                'is_private': p.is_private
            }
            for p in pages
        ]
    }

# ==================== SSRF / SSTI / OPEN REDIRECT (VULNERABLE) ====================

@app.route('/fetch')
def fetch_url():
    """SSRF - Server-Side Request Forgery
    VULNERABLE: hace petición a cualquier URL sin validar destino.
    Permite acceder a recursos internos (127.0.0.1, metadata cloud, file://).
    """
    target = request.args.get('url', '')
    if not target:
        return {'error': 'Falta el parámetro url'}, 400

    # VULNERABLE: ningún filtro de host/esquema
    try:
        # Soporta file:// gracias a urllib
        from urllib.request import urlopen
        with urlopen(target, timeout=5) as resp:
            body = resp.read(8192).decode('utf-8', errors='replace')
        return {'url': target, 'body': body}
    except Exception as e:
        return {'url': target, 'error': str(e)}, 500


@app.route('/preview')
def preview_template():
    """SSTI - Server-Side Template Injection
    VULNERABLE: renderiza una plantilla Jinja2 con input del usuario.
    Permite leer config, variables internas y ejecutar Python.
    """
    template = request.args.get('template', 'Hola {{ name }}')
    name = request.args.get('name', 'visitante')
    try:
        # VULNERABLE: render_template_string con input directo del usuario
        rendered = render_template_string(template, name=name)
        return f"<h2>Vista previa</h2><div>{rendered}</div>"
    except Exception as e:
        return f"<h2>Error renderizando plantilla</h2><pre>{e}</pre>", 500


@app.route('/redirect')
def open_redirect():
    """Open Redirect
    VULNERABLE: redirige a cualquier URL pasada por parámetro sin validar.
    """
    target = request.args.get('next') or request.args.get('url') or request.args.get('redirect')
    if not target:
        return redirect(url_for('home'))
    # VULNERABLE: no valida que el destino sea interno
    return redirect(target)


# ==================== DEBUG (VULNERABLE) ====================

@app.route('/debug')
def debug_info():
    """Página de debug - Vulnerable a Information Disclosure"""
    info = {
        'environment': dict(os.environ),
        'config': {
            'SECRET_KEY': app.config['SECRET_KEY'],
            'UPLOAD_FOLDER': app.config['UPLOAD_FOLDER'],
            'DATABASE': app.config['SQLALCHEMY_DATABASE_URI']
        },
        'session': dict(session),
        'request_headers': dict(request.headers),
        'python_version': os.sys.version
    }
    return render_template('publico/debug.html', info=info)

# ==================== ERROR HANDLERS (VULNERABLE) ====================

@app.errorhandler(404)
def not_found(e):
    """404 - Vulnerable a XSS"""
    path = request.path
    # Vulnerable: XSS reflejado en página de error
    return f"<h1>404 - Página no encontrada</h1><p>La ruta '{path}' no existe.</p>", 404

@app.errorhandler(500)
def server_error(e):
    """500 - Vulnerable a Information Disclosure"""
    # Vulnerable: Revela stack trace completo
    import traceback
    return f"""
    <h1>500 - Error del Servidor</h1>
    <pre>{traceback.format_exc()}</pre>
    """, 500

# ==================== UTILIDADES DEL LAB ====================

@app.route('/lab/reset', methods=['POST'])
def lab_reset():
    """Re-siembra datos de prueba sin tocar el archivo de DB.

    Solo accesible desde localhost. Util entre demos para limpiar
    comentarios spam y volver a un estado conocido.
    """
    if request.remote_addr not in ('127.0.0.1', 'localhost', '::1'):
        return jsonify(error='solo localhost'), 403

    with app.app_context():
        Comment.query.delete()
        # mantener users y pages base, borrar lo que se creo despues
        Page.query.filter(Page.id > 3).delete()
        File.query.delete()

        # uploads en disco
        upload_dir = app.config['UPLOAD_FOLDER']
        if os.path.isdir(upload_dir):
            for f in os.listdir(upload_dir):
                try:
                    os.remove(os.path.join(upload_dir, f))
                except OSError:
                    pass

        db.session.commit()

    return jsonify(ok=True, message='lab reset ok')


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
