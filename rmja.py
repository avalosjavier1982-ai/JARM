#!/usr/bin/env python3
"""JURISDI Central - servidor con cifrado de credenciales TSJ, Google Sign-In y Google Calendar.

* Administrador unico: usuario "admin" (por contraseña o correo de Google autorizado).
* Abogados: los da de alta el administrador autorizando su correo de Google (o contraseña temporal).
* TSJ: diagnostico de conexion, descarga de acuerdos/promociones y sincronizacion con credenciales cifradas.
* Google Calendar: sincronizacion de audiencias, citas y vencimientos con alertas.
"""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, sys, threading, time, unicodedata
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from urllib.parse import urlencode, urlparse

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, jsonify, redirect, request, send_file, session, abort, g
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import firebase_admin
    from firebase_admin import auth as fb_auth, credentials as fb_credentials, firestore as fb_firestore
except ImportError:
    firebase_admin = fb_auth = fb_credentials = fb_firestore = None

import tsj_sync

FIREBASE_PROJECT_ID = os.environ.get('FIREBASE_PROJECT_ID') or 'jarm26'
ADMIN_EMAILS = {'08fiz0030g@gmail.com', 'avalos.javier1982@gmail.com'}
_extra_admins = os.environ.get('ADMIN_GOOGLE_EMAIL', '')
for _adm in re.split(r'[,;\s]+', _extra_admins):
    if _adm.strip():
        ADMIN_EMAILS.add(_adm.strip().lower())

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get('JURISDI_DATA_DIR') or os.environ.get('JARM_DATA_DIR') or BASE / 'datos')
DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / 'jurisdi_central.db'
DOCS = DATA / 'documentos'
TSJ_CFG = DATA / 'tsj_config.json'
GOOGLE_CFG = DATA / 'google_oauth.json'
HOST = os.environ.get('JURISDI_HOST') or os.environ.get('JARM_HOST') or '127.0.0.1'
HTTPS = (os.environ.get('JURISDI_HTTPS') or os.environ.get('JARM_HTTPS')) == '1'
HASH_METHOD = 'pbkdf2:sha256:600000'


def _secreto(nombre, env):
    v = os.environ.get(env)
    if not v and env.startswith('JARM_'):
        v = os.environ.get('JURISDI_' + env[5:])
    if v:
        return v
    f = DATA / nombre
    if not f.exists():
        f.write_text(secrets.token_urlsafe(48))
        try:
            f.chmod(0o600)
        except Exception:
            pass
    return f.read_text().strip()


app = Flask(__name__)
@app.after_request
def _add_cors(r):
    origen = request.headers.get('Origin')
    r.headers['Access-Control-Allow-Origin'] = origen or '*'
    if origen:
        r.headers['Access-Control-Allow-Credentials'] = 'true'
    r.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
    r.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
    if request.headers.get('Access-Control-Request-Private-Network') == 'true':
        r.headers['Access-Control-Allow-Private-Network'] = 'true'
    return r

app.secret_key = _secreto('secret.key', 'JARM_SECRET_KEY')
app.config.update(SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE=os.environ.get('JURISDI_COOKIE_SAMESITE') or ('None' if HTTPS else 'Lax'),
                  SESSION_COOKIE_SECURE=HTTPS,
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=12), MAX_CONTENT_LENGTH=60 * 1024 * 1024)
SYNC_KEY = _secreto('sync_key.txt', 'JARM_SYNC_KEY')
_ENC_SECRET = _secreto('tsj.key', 'JARM_TSJ_KEY')
_FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(_ENC_SECRET.encode('utf-8')).digest()))


def _cifrar(valor):
    s = str(valor or '')
    if not s:
        return ''
    if s.startswith('enc:'):
        return s
    return 'enc:' + _FERNET.encrypt(s.encode('utf-8')).decode('ascii')


def _descifrar(valor):
    s = str(valor or '')
    if not s:
        return ''
    if not s.startswith('enc:'):
        return s
    try:
        return _FERNET.decrypt(s[4:].encode('ascii')).decode('utf-8')
    except InvalidToken:
        return ''


# ------------------------------------------------------------------ base de datos
def db():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def _cols(c, tabla):
    return [r['name'] for r in c.execute('PRAGMA table_info(%s)' % tabla)]


def init_db():
    with db() as c:
        c.execute('PRAGMA journal_mode=WAL')
        # Bases de la version con Google: se conservan renombradas.
        if 'email' in _cols(c, 'users'):
            c.execute('ALTER TABLE users RENAME TO users_google_old')
        if 'owner_email' in _cols(c, 'contestaciones'):
            c.execute('ALTER TABLE contestaciones RENAME TO contestaciones_google_old')
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(
          usuario TEXT PRIMARY KEY, nombre TEXT NOT NULL, telefono TEXT DEFAULT '',
          google_email TEXT DEFAULT '',
          role TEXT NOT NULL CHECK(role IN('admin','abogado')),
          pass_hash TEXT, must_change INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
          failed INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
          epoch INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS google_tokens(
          usuario TEXT PRIMARY KEY,
          access_token_enc TEXT DEFAULT '',
          refresh_token_enc TEXT DEFAULT '',
          expires_at REAL NOT NULL DEFAULT 0,
          scope TEXT DEFAULT '',
          updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS app_state(key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_by TEXT,
          updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS contestaciones(id INTEGER PRIMARY KEY AUTOINCREMENT, exp_key TEXT NOT NULL,
          owner TEXT NOT NULL, nombre TEXT NOT NULL, contenido TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
          updated_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(exp_key, owner));
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, usuario TEXT, action TEXT NOT NULL,
          detail TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS tsj_results(id INTEGER PRIMARY KEY AUTOINCREMENT, exp_key TEXT NOT NULL,
          content_hash TEXT NOT NULL, payload TEXT NOT NULL, consumed INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(exp_key, content_hash));
        ''')
        # Migracion de claves de estado jarm_* -> jurisdi_*
        for _viejo, _nuevo in (('jarm_expedientes','jurisdi_expedientes'), ('jarm_abogados','jurisdi_abogados'),
                               ('jarm_citas','jurisdi_citas'), ('jarm_eventos_ia','jurisdi_eventos_ia'),
                               ('jarm_reuniones_internas','jurisdi_reuniones_internas')):
            c.execute("UPDATE app_state SET key=? WHERE key=? AND NOT EXISTS(SELECT 1 FROM app_state WHERE key=?)",
                      (_nuevo, _viejo, _nuevo))
            c.execute("DELETE FROM app_state WHERE key=?", (_viejo,))
        if 'google_email' not in _cols(c, 'users'):
            c.execute("ALTER TABLE users ADD COLUMN google_email TEXT DEFAULT ''")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_email ON users(lower(google_email)) "
                  "WHERE google_email IS NOT NULL AND google_email != ''")
        c.execute("INSERT OR IGNORE INTO users(usuario,nombre,role,pass_hash,must_change) "
                  "VALUES('admin','Administrador','admin',NULL,0)")
        admin_raw = os.environ.get('ADMIN_GOOGLE_EMAIL', 'avalos.javier1982@gmail.com')
        admin_google = norm_email(admin_raw) if 'norm_email' in globals() else str(admin_raw).strip().lower()
        if admin_google:
            c.execute("UPDATE users SET google_email=? WHERE usuario='admin' AND (google_email IS NULL OR google_email='')", (admin_google,))
        seed_file = DATA / 'expedientes_iniciales.json'
        if seed_file.exists():
            try:
                nuevos = json.loads(seed_file.read_text(encoding='utf-8'))
                if isinstance(nuevos, list) and nuevos:
                    row = c.execute("SELECT value_json FROM app_state WHERE key='jurisdi_expedientes'").fetchone()
                    actuales = json.loads(row['value_json']) if row else []
                    if not isinstance(actuales, list):
                        actuales = []
                    vistos = {
                        (re.sub(r'\D', '', str(x.get('juzgadoCodigo', ''))),
                         str(x.get('cuadernillo', 'E')).strip().upper(),
                         str(x.get('numero', '')).strip())
                        for x in actuales if isinstance(x, dict)
                    }
                    agregados = 0
                    for x in nuevos:
                        if not isinstance(x, dict):
                            continue
                        k = (re.sub(r'\D', '', str(x.get('juzgadoCodigo', ''))),
                             str(x.get('cuadernillo', 'E')).strip().upper(),
                             str(x.get('numero', '')).strip())
                        if k[2] and k not in vistos:
                            vistos.add(k)
                            actuales.append(x)
                            agregados += 1
                    if agregados or not row:
                        c.execute(
                            "INSERT INTO app_state(key,value_json,updated_by,updated_at) VALUES('jurisdi_expedientes',?,'system',CURRENT_TIMESTAMP) "
                            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_by='system', updated_at=CURRENT_TIMESTAMP",
                            (json.dumps(actuales, ensure_ascii=False),)
                        )
            except Exception:
                pass


init_db()

# ------------------------------------------------------------------ contrasenas
PASS_COMUNES = ['password', 'contrasena', 'contraseña', 'qwerty', 'admin', 'abc123', 'letmein', 'welcome', 'chihuahua']
_DUMMY = generate_password_hash('x-no-existe', method=HASH_METHOD)


def validar_politica(pw, usuario=''):
    e = []
    if len(pw) < 12:
        e.append('Mínimo 12 caracteres')
    if not re.search(r'[a-z]', pw):
        e.append('Una letra minúscula')
    if not re.search(r'[A-Z]', pw):
        e.append('Una letra mayúscula')
    if not re.search(r'[0-9]', pw):
        e.append('Un número')
    if not re.search(r'[^A-Za-z0-9]', pw):
        e.append('Un símbolo (ej. ! @ # $ %)')
    if re.search(r'\s', pw):
        e.append('Sin espacios')
    l = pw.lower()
    if (re.search(r'(.)\1{2,}', pw) or re.search(r'(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf)', pw, re.I)
            or any(c in l for c in PASS_COMUNES)):
        e.append('Sin secuencias, repeticiones ni claves comunes')
    if 'jurisdi' in l:
        e.append('No debe contener "jurisdi"')
    if usuario and len(usuario) >= 3 and usuario.lower() in l:
        e.append('No debe contener su usuario')
    return e


def hashear(pw):
    return generate_password_hash(pw, method=HASH_METHOD)


def verificar(stored, pw):
    if not stored:
        return False
    if stored.startswith('legacy$'):  # cuentas de la version anterior (PBKDF2 del navegador)
        try:
            _, salt, h = stored.split('$', 2)
            dk = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), base64.b64decode(salt), 210000, 32)
            return hmac.compare_digest(base64.b64encode(dk).decode(), h)
        except Exception:
            return False
    return check_password_hash(stored, pw)


def generar_temporal():
    A, B, C, D = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%&*?'
    r = secrets.SystemRandom()
    while True:
        out = [r.choice(A), r.choice(B), r.choice(C), r.choice(D)] + [r.choice(A + B + C + D) for _ in range(10)]
        r.shuffle(out)
        p = ''.join(out)
        if not validar_politica(p):
            return p


def norm_usuario(x):
    return str(x or '').strip().lower()


# ------------------------------------------------------------------ sesion y bloqueo
_fallos_mem = {}
_lock_mem = threading.Lock()
MAX_FALLOS, BLOQUEO_SEG = 5, 300


def _mem_bloqueado(k):
    with _lock_mem:
        r = _fallos_mem.get(k)
        return (r['hasta'] - time.time()) if r and r['hasta'] > time.time() else 0


def _mem_fallo(k):
    with _lock_mem:
        r = _fallos_mem.setdefault(k, {'n': 0, 'hasta': 0})
        r['n'] += 1
        if r['n'] >= MAX_FALLOS:
            r['n'], r['hasta'] = 0, time.time() + BLOQUEO_SEG


# ------------------------------------------------------------------ Firebase Admin / Firestore
_fb_lock = threading.Lock()
_fb_app = None
_fs_db = None


def _init_firebase_app():
    global _fb_app
    if firebase_admin is None:
        return None
    if _fb_app is not None:
        return _fb_app
    with _fb_lock:
        if _fb_app is not None:
            return _fb_app
        if firebase_admin._apps:
            _fb_app = firebase_admin.get_app()
            return _fb_app
        cred = None
        sa_env = (os.environ.get('FIREBASE_SERVICE_ACCOUNT_JSON') or '').strip()
        if sa_env:
            try:
                if sa_env.startswith('{'):
                    cred = fb_credentials.Certificate(json.loads(sa_env))
                elif Path(sa_env).is_file():
                    cred = fb_credentials.Certificate(sa_env)
            except Exception as exc:
                print('Error leyendo FIREBASE_SERVICE_ACCOUNT_JSON:', exc, flush=True)
        if cred is None:
            for cand in (
                os.environ.get('GOOGLE_APPLICATION_CREDENTIALS', '').strip(),
                str(DATA / 'serviceAccountKey.json'),
                str(BASE / 'serviceAccountKey.json'),
                str(BASE.parent / 'serviceAccountKey.json'),
            ):
                if cand and Path(cand).is_file():
                    try:
                        cred = fb_credentials.Certificate(cand)
                        break
                    except Exception as exc:
                        print('Error leyendo credenciales %s: %s' % (cand, exc), flush=True)
        try:
            opts = {'projectId': FIREBASE_PROJECT_ID}
            if cred is not None:
                _fb_app = firebase_admin.initialize_app(cred, opts)
            else:
                _fb_app = firebase_admin.initialize_app(options=opts)
        except Exception as exc:
            print('No se pudo inicializar firebase_admin:', exc, flush=True)
            _fb_app = None
        return _fb_app


def _get_fs():
    global _fs_db
    if _fs_db is not None:
        return _fs_db
    if fb_firestore is None:
        return None
    app_fb = _init_firebase_app()
    if app_fb is None:
        return None
    with _fb_lock:
        if _fs_db is not None:
            return _fs_db
        try:
            client = fb_firestore.client(app=app_fb)
            _fs_db = client
        except Exception as exc:
            print('Firestore no disponible (modo SQLite local):', exc, flush=True)
            _fs_db = None
        return _fs_db


def _verificar_token_firebase():
    auth_hdr = request.headers.get('Authorization', '')
    if not auth_hdr.lower().startswith('bearer '):
        return None
    token = auth_hdr.split(None, 1)[1].strip()
    if not token or fb_auth is None:
        print('[AUTH] Sin token o fb_auth no disponible', flush=True)
        return None
    app_fb = _init_firebase_app()
    if app_fb is None:
        print('[AUTH] _init_firebase_app devolvio None (revisar FIREBASE_SERVICE_ACCOUNT_JSON en Render)', flush=True)
        return None
    try:
        decoded = fb_auth.verify_id_token(token, app=app_fb)
    except Exception as exc:
        print('[AUTH] Error en verify_id_token:', exc, flush=True)
        return None
    uid = decoded.get('uid') or decoded.get('sub') or ''
    email = str(decoded.get('email') or '').strip().lower()
    email_verified = bool(decoded.get('email_verified'))
    name = decoded.get('name') or email or uid
    role = None
    usuario = email or uid
    telefono = ''

    if (email_verified and email in ADMIN_EMAILS) or decoded.get('role') == 'admin':
        role = 'admin'
    else:
        fs = _get_fs()
        if fs is not None:
            try:
                usnap = fs.collection('users').document(uid).get()
                if usnap.exists:
                    ud = usnap.to_dict() or {}
                    if ud.get('active') is False:
                        return None
                    if ud.get('role') == 'admin':
                        role = 'admin'
                        name = ud.get('nombre') or name
                        usuario = ud.get('usuario') or usuario
                        telefono = ud.get('telefono') or ''
            except Exception:
                pass
            if role is None and email:
                try:
                    q = fs.collection('jurisdi_abogados').where('google_email', '==', email).limit(1).get()
                    if q:
                        ab = q[0].to_dict() or {}
                        if ab.get('activo') is False:
                            return None
                        role = 'abogado'
                        name = ab.get('nombre') or name
                        usuario = ab.get('usuario') or usuario
                        telefono = ab.get('telefono') or ''
                except Exception:
                    pass
    if role is None:
        return None
    u = {
        'uid': uid,
        'usuario': usuario,
        'nombre': name,
        'role': role,
        'telefono': telefono,
        'google_email': email,
        'must_change': 0,
        'auth_source': 'firebase',
    }
    try:
        g.audit_uid = email or uid
    except Exception:
        pass
    return u


def usuario_actual(permitir_pendiente=False):
    uid = session.get('uid')
    if uid:
        with db() as c:
            u = c.execute('SELECT * FROM users WHERE usuario=? AND active=1', (uid,)).fetchone()
        if u and u['epoch'] == session.get('epoch'):
            if u['must_change'] and not permitir_pendiente:
                return None
            return u
        session.clear()
    return _verificar_token_firebase()


def abrir_sesion(u):
    session.clear()
    session.permanent = True
    session['uid'], session['epoch'] = u['usuario'], u['epoch']


def auth(fn):
    @wraps(fn)
    def w(*a, **k):
        if not usuario_actual():
            return jsonify(error='No autenticado'), 401
        return fn(*a, **k)
    return w


def solo_admin(fn):
    @wraps(fn)
    def w(*a, **k):
        u = usuario_actual()
        if not u:
            return jsonify(error='No autenticado'), 401
        if u['role'] != 'admin':
            return jsonify(error='Solo administrador'), 403
        return fn(*a, **k)
    return w


def con_clave_sync(fn):
    @wraps(fn)
    def w(*a, **k):
        if not hmac.compare_digest(request.headers.get('X-JURISDI-SYNC-KEY') or request.headers.get('X-JARM-SYNC-KEY', ''), SYNC_KEY):
            return jsonify(error='Clave de sincronización inválida'), 403
        return fn(*a, **k)
    return w


def auditar(accion, detalle='', usuario=None):
    actor = usuario or session.get('uid') or getattr(g, 'audit_uid', None)
    with db() as c:
        c.execute('INSERT INTO audit(usuario,action,detail) VALUES(?,?,?)',
                  (actor, accion, str(detalle)[:1000]))


def _origen_permitido(origin):
    netloc = urlparse(origin).netloc.lower()
    if netloc == request.host.lower():
        return True
    host_only = netloc.split(':')[0]
    if host_only in ('localhost', '127.0.0.1', 'jurisdi-325.web.app', 'jurisdi-325.firebaseapp.com', 'jarm26.web.app', 'jarm26.firebaseapp.com'):
        return True
    extra = os.environ.get('JURISDI_ALLOWED_ORIGINS', '')
    for item in re.split(r'[,;\s]+', extra):
        if item.strip() and urlparse(item.strip()).netloc.lower() == netloc:
            return True
    pub = _public_url()
    if pub and urlparse(pub).netloc.lower() == netloc:
        return True
    return False


@app.before_request
def _proteger():
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
        origin = request.headers.get('Origin')
        has_bearer = request.headers.get('Authorization', '').lower().startswith('bearer ')
        if origin and not has_bearer and not _origen_permitido(origin):
            return jsonify(error='Origen no permitido'), 403
        if not request.is_json and request.content_length:
            return jsonify(error='Se esperaba JSON'), 415


@app.after_request
def _cabeceras(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['X-Frame-Options'] = 'DENY'
    r.headers['Referrer-Policy'] = 'no-referrer'
    if request.path == '/' or request.path.startswith('/api/'):
        r.headers['Cache-Control'] = 'no-store'
    return r


# ------------------------------------------------------------------ codigo de configuracion inicial
def _exige_codigo():
    return bool(os.environ.get('JURISDI_SETUP_CODE') or os.environ.get('JARM_SETUP_CODE')) or HOST not in ('127.0.0.1', 'localhost', '::1') or HTTPS


SETUP_CODE = None


def _admin_sin_clave():
    with db() as c:
        r = c.execute("SELECT pass_hash FROM users WHERE usuario='admin'").fetchone()
    return bool(r) and not r['pass_hash']


def preparar_codigo_inicial():
    global SETUP_CODE
    if _admin_sin_clave() and _exige_codigo():
        SETUP_CODE = os.environ.get('JURISDI_SETUP_CODE') or os.environ.get('JARM_SETUP_CODE') or secrets.token_hex(3).upper()
        f = DATA / 'codigo_inicial.txt'
        f.write_text(SETUP_CODE)
        print('\n  Código de configuración inicial del administrador: %s  (también en %s)\n' % (SETUP_CODE, f), flush=True)
    else:
        SETUP_CODE = None


# ------------------------------------------------------------------ autenticacion
def _norm_email(x):
    return str(x or '').strip().lower()


def _sesion_json(u):
    return {'authenticated': True, 'usuario': u['usuario'], 'name': u['nombre'], 'role': u['role'],
            'telefono': u['telefono'] or '', 'google_email': u['google_email'] or '',
            'must_change': bool(u['must_change'])}


def _public_url():
    """URL pública del frontend (Firebase Hosting u otro dominio). Vacío = mismo servidor."""
    return (os.environ.get('JURISDI_PUBLIC_URL') or os.environ.get('PUBLIC_URL') or '').rstrip('/')


def _google_cfg():
    file_cfg = {}
    try:
        if GOOGLE_CFG.exists():
            file_cfg = json.loads(GOOGLE_CFG.read_text())
    except Exception:
        file_cfg = {}
    cid = (os.environ.get('GOOGLE_CLIENT_ID') or file_cfg.get('client_id') or '').strip()
    csec = (os.environ.get('GOOGLE_CLIENT_SECRET') or file_cfg.get('client_secret') or '').strip()
    redir = (os.environ.get('GOOGLE_REDIRECT_URI') or file_cfg.get('redirect_uri') or '').strip()
    return {'client_id': cid, 'client_secret': csec, 'redirect_uri': redir, 'enabled': bool(cid and csec)}


def _buscar_usuario_por_google(email):
    em = _norm_email(email)
    if not em:
        return None
    with db() as c:
        u = c.execute('SELECT * FROM users WHERE lower(google_email)=? AND active=1', (em,)).fetchone()
        if u:
            return u
        admin_env = _norm_email(os.environ.get('ADMIN_GOOGLE_EMAIL', 'avalos.javier1982@gmail.com'))
        if admin_env and em == admin_env:
            c.execute("UPDATE users SET google_email=? WHERE usuario='admin'", (em,))
            return c.execute("SELECT * FROM users WHERE usuario='admin' AND active=1").fetchone()
    return None


def _guardar_tokens_google(usuario, tok):
    access = tok.get('access_token') or ''
    refresh = tok.get('refresh_token') or ''
    expires_in = int(tok.get('expires_in') or 3600)
    expires_at = time.time() + max(60, expires_in - 60)
    scope = str(tok.get('scope') or '')
    with db() as c:
        prev = c.execute('SELECT refresh_token_enc FROM google_tokens WHERE usuario=?', (usuario,)).fetchone()
        ref_enc = _cifrar(refresh) if refresh else (prev['refresh_token_enc'] if prev else '')
        c.execute(
            'INSERT INTO google_tokens(usuario,access_token_enc,refresh_token_enc,expires_at,scope,updated_at) '
            'VALUES(?,?,?,?,?,CURRENT_TIMESTAMP) '
            'ON CONFLICT(usuario) DO UPDATE SET access_token_enc=excluded.access_token_enc, '
            'refresh_token_enc=excluded.refresh_token_enc, expires_at=excluded.expires_at, '
            'scope=excluded.scope, updated_at=CURRENT_TIMESTAMP',
            (usuario, _cifrar(access), ref_enc, expires_at, scope),
        )


def _obtener_access_token_google(usuario):
    import requests as _rq
    with db() as c:
        row = c.execute('SELECT * FROM google_tokens WHERE usuario=?', (usuario,)).fetchone()
    if not row:
        return None
    access = _descifrar(row['access_token_enc'])
    refresh = _descifrar(row['refresh_token_enc'])
    if access and row['expires_at'] > time.time():
        return access
    cfg = _google_cfg()
    if not refresh or not cfg['enabled']:
        return None
    r = _rq.post('https://oauth2.googleapis.com/token', data={
        'client_id': cfg['client_id'],
        'client_secret': cfg['client_secret'],
        'refresh_token': refresh,
        'grant_type': 'refresh_token',
    }, timeout=15)
    if r.status_code != 200:
        return None
    tok = r.json()
    _guardar_tokens_google(usuario, tok)
    return tok.get('access_token')


@app.get('/api/auth/google/config')
def api_google_config():
    cfg = _google_cfg()
    return jsonify(enabled=cfg['enabled'], client_id=cfg['client_id'], calendar_enabled=cfg['enabled'])


@app.get('/api/auth/google/login')
def api_google_login():
    cfg = _google_cfg()
    if not cfg['enabled']:
        return jsonify(error='Google OAuth no está configurado en el servidor (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET).'), 503
    state = secrets.token_urlsafe(24)
    session['google_oauth_state'] = state
    con_calendar = request.args.get('calendar') == '1'
    con_drive = request.args.get('drive') == '1'
    scopes = ['openid', 'email', 'profile']
    if con_calendar:
        scopes.append('https://www.googleapis.com/auth/calendar.events')
    if con_drive:
        scopes.append('https://www.googleapis.com/auth/drive.file')
    offline = con_calendar or con_drive
    redirect_uri = cfg['redirect_uri'] or (request.host_url.rstrip('/') + '/api/auth/google/callback')
    params = {
        'client_id': cfg['client_id'],
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': ' '.join(scopes),
        'state': state,
        'access_type': 'offline' if offline else 'online',
        'prompt': 'consent' if offline else 'select_account',
    }
    return redirect('https://accounts.google.com/o/oauth2/v2/auth?' + urlencode(params))


@app.get('/api/auth/google/callback')
def api_google_callback():
    import requests as _rq
    cfg = _google_cfg()
    if not cfg['enabled']:
        return redirect((_public_url() or '') + '/?auth_error=google_no_configurado')
    state = request.args.get('state', '')
    expected = session.pop('google_oauth_state', None)
    if not state or not expected or not hmac.compare_digest(state, expected):
        return redirect((_public_url() or '') + '/?auth_error=estado_invalido')
    code = request.args.get('code', '')
    if not code:
        return redirect((_public_url() or '') + '/?auth_error=acceso_denegado')
    redirect_uri = cfg['redirect_uri'] or (request.host_url.rstrip('/') + '/api/auth/google/callback')
    tr = _rq.post('https://oauth2.googleapis.com/token', data={
        'code': code,
        'client_id': cfg['client_id'],
        'client_secret': cfg['client_secret'],
        'redirect_uri': redirect_uri,
        'grant_type': 'authorization_code',
    }, timeout=15)
    if tr.status_code != 200:
        return redirect((_public_url() or '') + '/?auth_error=token_invalido')
    tok = tr.json()
    ur = _rq.get('https://openidconnect.googleapis.com/v1/userinfo',
                 headers={'Authorization': 'Bearer ' + str(tok.get('access_token', ''))}, timeout=15)
    if ur.status_code != 200:
        return redirect((_public_url() or '') + '/?auth_error=perfil_no_disponible')
    info = ur.json()
    if not info.get('email_verified'):
        return redirect((_public_url() or '') + '/?auth_error=correo_no_verificado')
    u = _buscar_usuario_por_google(info.get('email'))
    if not u:
        auditar('login.google.rechazado', _norm_email(info.get('email')), 'system')
        return redirect((_public_url() or '') + '/?auth_error=correo_no_autorizado')
    _guardar_tokens_google(u['usuario'], tok)
    abrir_sesion(u)
    auditar('login.google', u['google_email'] or u['usuario'], u['usuario'])
    return redirect(_public_url() or '/')


@app.post('/api/auth/google/token')
def api_google_token():
    """Verifica un ID token (credential) emitido por Google Identity Services."""
    import requests as _rq
    cfg = _google_cfg()
    if not cfg['client_id']:
        return jsonify(error='Google Sign-In no está configurado en el servidor.'), 503
    d = request.get_json(silent=True) or {}
    id_token = str(d.get('credential') or '').strip()
    if not id_token:
        return jsonify(error='Falta el token de Google.'), 400
    r = _rq.get('https://oauth2.googleapis.com/tokeninfo', params={'id_token': id_token}, timeout=15)
    if r.status_code != 200:
        return jsonify(error='Token de Google inválido o expirado.'), 401
    info = r.json()
    if info.get('aud') != cfg['client_id'] or str(info.get('email_verified')).lower() != 'true':
        return jsonify(error='Cuenta de Google no verificada para esta aplicación.'), 403
    u = _buscar_usuario_por_google(info.get('email'))
    if not u:
        auditar('login.google.rechazado', _norm_email(info.get('email')), 'system')
        return jsonify(error='Su correo de Google no está autorizado. Solicite acceso al administrador.'), 403
    abrir_sesion(u)
    auditar('login.google', u['google_email'] or u['usuario'], u['usuario'])
    return jsonify(ok=True, **_sesion_json(u))


@app.get('/api/calendar/google/status')
@auth
def api_google_calendar_status():
    u = usuario_actual()
    with db() as c:
        row = c.execute('SELECT scope, refresh_token_enc FROM google_tokens WHERE usuario=?', (u['usuario'],)).fetchone()
    scopes = (row['scope'] or '') if row else ''
    has_cal = 'calendar' in scopes
    return jsonify(connected=bool(row and has_cal), has_refresh_token=bool(row and row['refresh_token_enc']),
                   google_email=u['google_email'] or '')


@app.post('/api/calendar/google/sync')
@auth
def api_google_calendar_sync():
    """Sincroniza citas, audiencias y reuniones visibles para el usuario con su Google Calendar."""
    import requests as _rq
    u = usuario_actual()
    token = _obtener_access_token_google(u['usuario'])
    if not token:
        return jsonify(error='calendar_no_conectado',
                       mensaje='Conecte primero su cuenta de Google con permisos de calendario.'), 401
    eventos = []
    with db() as c:
        for key in ('jurisdi_citas', 'jurisdi_reuniones_internas', 'jurisdi_eventos_ia'):
            r = c.execute('SELECT value_json FROM app_state WHERE key=?', (key,)).fetchone()
            if not r:
                continue
            try:
                lista = json.loads(r['value_json'])
            except Exception:
                lista = []
            if u['role'] != 'admin':
                lista = _filtrar_para_abogado(key, lista, u)
            for item in (lista if isinstance(lista, list) else []):
                if isinstance(item, dict):
                    eventos.append((key, item))
    creados, omitidos = 0, 0
    headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
    for key, ev in eventos[:50]:
        fecha = str(ev.get('fecha') or ev.get('date') or '').strip()
        if not re.match(r'^\d{4}-\d{2}-\d{2}', fecha):
            omitidos += 1
            continue
        hora = str(ev.get('hora') or ev.get('time') or '09:00').strip()
        if not re.match(r'^\d{2}:\d{2}', hora):
            hora = '09:00'
        titulo = str(ev.get('titulo') or ev.get('asunto') or ev.get('cliente') or 'Evento JURISDI').strip()
        desc = str(ev.get('notas') or ev.get('descripcion') or ev.get('juzgado') or '').strip()
        rmja_id = hashlib.sha256(('%s|%s|%s|%s' % (key, fecha, hora, titulo)).encode()).hexdigest()[:24]
        chk = _rq.get('https://www.googleapis.com/calendar/v3/calendars/primary/events',
                      headers=headers, params={'privateExtendedProperty': 'rmja_id=' + rmja_id, 'maxResults': 1}, timeout=15)
        if chk.status_code == 200 and (chk.json().get('items') or []):
            omitidos += 1
            continue
        start_dt = '%sT%s:00' % (fecha[:10], hora[:5])
        end_hour = (int(hora[:2]) + 1) % 24
        end_dt = '%sT%02d:%s:00' % (fecha[:10], end_hour, hora[3:5])
        body = {
            'summary': titulo,
            'description': desc,
            'start': {'dateTime': start_dt, 'timeZone': 'America/Chihuahua'},
            'end': {'dateTime': end_dt, 'timeZone': 'America/Chihuahua'},
            'extendedProperties': {'private': {'rmja_id': rmja_id}},
            'reminders': {'useDefault': False, 'overrides': [{'method': 'popup', 'minutes': 60}, {'method': 'popup', 'minutes': 1440}]},
        }
        ins = _rq.post('https://www.googleapis.com/calendar/v3/calendars/primary/events',
                       headers=headers, json=body, timeout=15)
        if ins.status_code in (200, 201):
            creados += 1
    auditar('calendar.google.sync', 'creados=%d,omitidos=%d' % (creados, omitidos))
    return jsonify(ok=True, creados=creados, omitidos=omitidos)


def _drive_folder_id(token, folder_name='RMJA_Respaldos'):
    import requests as _rq
    headers = {'Authorization': 'Bearer ' + token}
    q = "name='%s' and mimeType='application/vnd.google-apps.folder' and trashed=false" % folder_name
    r = _rq.get('https://www.googleapis.com/drive/v3/files', headers=headers,
                params={'q': q, 'fields': 'files(id,name)', 'pageSize': 1}, timeout=15)
    if r.status_code == 200 and (r.json().get('files') or []):
        return r.json()['files'][0]['id']
    cr = _rq.post('https://www.googleapis.com/drive/v3/files',
                  headers={**headers, 'Content-Type': 'application/json'},
                  json={'name': folder_name, 'mimeType': 'application/vnd.google-apps.folder'}, timeout=15)
    if cr.status_code in (200, 201):
        return cr.json()['id']
    return None


@app.get('/api/drive/status')
@solo_admin
def api_drive_status():
    with db() as c:
        row = c.execute("SELECT scope, updated_at FROM google_tokens WHERE usuario='admin'").fetchone()
    scopes = (row['scope'] or '') if row else ''
    return jsonify(connected=bool(row and 'drive.file' in scopes), updated_at=row['updated_at'] if row else None)


@app.post('/api/drive/backup')
@solo_admin
def api_drive_backup():
    """Genera una copia consistente de jurisdi_central.db y la sube a Google Drive (carpeta RMJA_Respaldos)."""
    import requests as _rq, tempfile
    token = _obtener_access_token_google('admin')
    if not token:
        return jsonify(error='drive_no_conectado',
                       mensaje='Conecte su cuenta de Google de administrador con permisos de Google Drive.'), 401
    folder_id = _drive_folder_id(token)
    if not folder_id:
        return jsonify(error='No se pudo acceder o crear la carpeta RMJA_Respaldos en Google Drive.'), 502
    tmp_path = Path(tempfile.gettempdir()) / ('jurisdi_backup_%s.db' % secrets.token_hex(6))
    try:
        src = sqlite3.connect(DB, timeout=30)
        dst = sqlite3.connect(tmp_path)
        src.backup(dst)
        dst.close()
        src.close()
        nombre = 'jurisdi_central_%s.db' % datetime.now().strftime('%Y-%m-%d_%H-%M')
        meta = json.dumps({'name': nombre, 'parents': [folder_id]}).encode('utf-8')
        boundary = 'jurisdi_' + secrets.token_hex(8)
        db_bytes = tmp_path.read_bytes()
        body = (
            ('--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n' % boundary).encode('utf-8')
            + meta + b'\r\n'
            + ('--%s\r\nContent-Type: application/x-sqlite3\r\n\r\n' % boundary).encode('utf-8')
            + db_bytes + b'\r\n'
            + ('--%s--\r\n' % boundary).encode('utf-8')
        )
        up = _rq.post('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart',
                      headers={'Authorization': 'Bearer ' + token,
                               'Content-Type': 'multipart/related; boundary=' + boundary},
                      data=body, timeout=60)
        if up.status_code not in (200, 201):
            return jsonify(error='Error al subir respaldo a Google Drive (%s).' % up.status_code), 502
        info = up.json()
        auditar('drive.backup', info.get('name', nombre))
        return jsonify(ok=True, file_id=info.get('id'), name=info.get('name', nombre))
    finally:
        try:
            tmp_path.unlink()
        except Exception:
            pass


@app.post('/api/drive/restore')
@solo_admin
def api_drive_restore():
    """Restaura el respaldo más reciente de RMJA_Respaldos en Google Drive."""
    import requests as _rq, tempfile
    token = _obtener_access_token_google('admin')
    if not token:
        return jsonify(error='drive_no_conectado',
                       mensaje='Conecte su cuenta de Google de administrador con permisos de Google Drive.'), 401
    folder_id = _drive_folder_id(token)
    if not folder_id:
        return jsonify(error='No se encontró la carpeta RMJA_Respaldos en Google Drive.'), 404
    headers = {'Authorization': 'Bearer ' + token}
    r = _rq.get('https://www.googleapis.com/drive/v3/files', headers=headers,
                params={'q': "'%s' in parents and trashed=false" % folder_id,
                        'orderBy': 'createdTime desc', 'pageSize': 1,
                        'fields': 'files(id,name,createdTime)'}, timeout=15)
    files = (r.json().get('files') or []) if r.status_code == 200 else []
    if not files:
        return jsonify(error='No hay respaldos guardados en Google Drive.'), 404
    f_info = files[0]
    dl = _rq.get('https://www.googleapis.com/drive/v3/files/%s?alt=media' % f_info['id'],
                 headers=headers, timeout=60)
    if dl.status_code != 200 or not dl.content.startswith(b'SQLite format 3'):
        return jsonify(error='El archivo descargado no es una base de datos SQLite válida.'), 502
    tmp_path = Path(tempfile.gettempdir()) / ('jurisdi_restore_%s.db' % secrets.token_hex(6))
    try:
        tmp_path.write_bytes(dl.content)
        src = sqlite3.connect(tmp_path)
        dst = sqlite3.connect(DB, timeout=30)
        src.backup(dst)
        dst.close()
        src.close()
        auditar('drive.restore', f_info['name'])
        return jsonify(ok=True, restored=f_info['name'])
    finally:
        try:
            tmp_path.unlink()
        except Exception:
            pass


@app.get('/')
def home():
    return send_file(BASE / next((n for n in ('JURISDI_Central.html', 'Jurisdi_Central.html', 'RMJA_Central.html') if (BASE / n).exists()), 'JURISDI_Central.html'))


@app.get('/vista_de_abogado_restringida/')
@app.get('/vista_de_abogado_restringida')
def vista_abogado():
    p = BASE.parent / 'frontend' / 'public' / 'vista_de_abogado_restringida' / 'index.html'
    if not p.exists():
        abort(404)
    return send_file(p)


@app.get('/api/me')
def api_me():
    u = usuario_actual(permitir_pendiente=True)
    if not u:
        return jsonify(authenticated=False)
    return jsonify(_sesion_json(u))


@app.post('/api/login')
def api_login():
    d = request.get_json(silent=True) or {}
    raw_u = str(d.get('usuario') or '').strip(); usuario = raw_u.lower() if '@' in raw_u else norm_usuario(raw_u); pw = str(d.get('password') or '')
    if not usuario or not pw:
        return jsonify(error='Ingrese usuario y contraseña.'), 400
    espera = _mem_bloqueado('u:' + usuario)
    with db() as c:
        u = c.execute('SELECT * FROM users WHERE (lower(usuario)=? OR lower(google_email)=?) AND active=1', (usuario, usuario)).fetchone()
        if u and u['locked_until'] > time.time():
            espera = max(espera, u['locked_until'] - time.time())
    if espera:
        return jsonify(error='Acceso bloqueado temporalmente. Intente en %d min.' % (int(espera // 60) + 1)), 429
    if not u:
        check_password_hash(_DUMMY, pw)
        _mem_fallo('u:' + usuario)
        return jsonify(error='Credenciales incorrectas.'), 401
    if u['role'] == 'admin' and not u['pass_hash']:
        return jsonify(setup=True, requiere_codigo=SETUP_CODE is not None)
    if not verificar(u['pass_hash'], pw):
        with db() as c:
            n = u['failed'] + 1
            if n >= MAX_FALLOS:
                c.execute('UPDATE users SET failed=0, locked_until=? WHERE usuario=?', (time.time() + BLOQUEO_SEG, u['usuario']))
            else:
                c.execute('UPDATE users SET failed=? WHERE usuario=?', (n, u['usuario']))
        auditar('login.fallido', usuario, usuario)
        return jsonify(error='Credenciales incorrectas.'), 401
    with db() as c:
        c.execute('UPDATE users SET failed=0, locked_until=0 WHERE usuario=?', (usuario,))
    abrir_sesion(u)
    auditar('login', usuario, usuario)
    return jsonify(ok=True, **_sesion_json(u))


@app.post('/api/setup-admin')
def api_setup_admin():
    d = request.get_json(silent=True) or {}
    if not _admin_sin_clave():
        return jsonify(error='El administrador ya tiene contraseña.'), 409
    if _mem_bloqueado('setup'):
        return jsonify(error='Demasiados intentos. Espere unos minutos.'), 429
    if SETUP_CODE is not None and not hmac.compare_digest(str(d.get('codigo', '')).strip().upper(), SETUP_CODE.upper()):
        _mem_fallo('setup')
        return jsonify(error='Código de configuración incorrecto.'), 403
    nueva = str(d.get('nueva') or '')
    faltan = validar_politica(nueva, 'admin')
    if faltan:
        return jsonify(error='La contraseña no cumple las reglas.', faltan=faltan), 400
    with db() as c:
        c.execute("UPDATE users SET pass_hash=?, must_change=0, epoch=epoch+1 WHERE usuario='admin' AND pass_hash IS NULL",
                  (hashear(nueva),))
        u = c.execute("SELECT * FROM users WHERE usuario='admin'").fetchone()
    try:
        (DATA / 'codigo_inicial.txt').unlink()
    except Exception:
        pass
    abrir_sesion(u)
    auditar('admin.setup', '', 'admin')
    return jsonify(ok=True, **_sesion_json(u))


@app.post('/api/change-password')
def api_change_password():
    u = usuario_actual(permitir_pendiente=True)
    if not u:
        return jsonify(error='No autenticado'), 401
    d = request.get_json(silent=True) or {}
    nueva = str(d.get('nueva') or '')
    if not u['must_change'] and not verificar(u['pass_hash'], str(d.get('actual') or '')):
        return jsonify(error='La contraseña actual no es correcta.'), 403
    faltan = validar_politica(nueva, u['usuario'])
    if faltan:
        return jsonify(error='La contraseña no cumple las reglas.', faltan=faltan), 400
    if verificar(u['pass_hash'], nueva):
        return jsonify(error='La contraseña nueva debe ser distinta de la temporal/actual.'), 400
    with db() as c:
        c.execute('UPDATE users SET pass_hash=?, must_change=0, epoch=epoch+1 WHERE usuario=?', (hashear(nueva), u['usuario']))
        u = c.execute('SELECT * FROM users WHERE usuario=?', (u['usuario'],)).fetchone()
    abrir_sesion(u)
    auditar('password.cambio')
    return jsonify(ok=True, **_sesion_json(u))


@app.post('/api/logout')
def api_logout():
    auditar('logout')
    session.clear()
    return jsonify(ok=True)


# ------------------------------------------------------------------ abogados (solo administrador)
def _sin_acentos(t):
    return ''.join(ch for ch in unicodedata.normalize('NFKD', t) if not unicodedata.combining(ch))


def _usuario_libre(nombre):
    base = re.sub(r'[^a-z0-9]', '', _sin_acentos(nombre.split()[0] if nombre.split() else '').lower()) or 'abogado'
    base = base[:12]
    with db() as c:
        while True:
            cand = base + str(secrets.randbelow(900) + 100)
            if cand != 'admin' and not c.execute('SELECT 1 FROM users WHERE usuario=?', (cand,)).fetchone():
                return cand


@app.get('/api/admin/users')
@solo_admin
def admin_users():
    with db() as c:
        return jsonify([dict(x) for x in c.execute(
            "SELECT usuario,nombre,telefono,google_email,active,must_change FROM users WHERE role='abogado' ORDER BY nombre")])


@app.post('/api/admin/abogados')
@solo_admin
def admin_abogado_alta():
    d = request.get_json(silent=True) or {}
    nombre = str(d.get('nombre') or '').strip()
    tel = str(d.get('telefono') or '').strip()
    google_email = _norm_email(d.get('google_email'))
    if not nombre:
        return jsonify(error='El nombre es obligatorio.'), 400
    if google_email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', google_email):
        return jsonify(error='El correo de Google no es válido.'), 400
    usuario = _usuario_libre(nombre)
    pw = '' if google_email else generar_temporal()
    try:
        with db() as c:
            c.execute("INSERT INTO users(usuario,nombre,telefono,google_email,role,pass_hash,must_change) VALUES(?,?,?,?,'abogado',?,?)",
                      (usuario, nombre, tel, google_email, hashear(pw) if pw else None, 0 if google_email else 1))
    except sqlite3.IntegrityError:
        return jsonify(error='Ese correo de Google ya está asignado a otro usuario.'), 409
    auditar('abogado.alta', '%s|%s' % (usuario, google_email))
    return jsonify(ok=True, usuario=usuario, google_email=google_email, password=pw or None)


@app.put('/api/admin/abogados/<usuario>/google')
@solo_admin
def admin_abogado_google(usuario):
    d = request.get_json(silent=True) or {}
    google_email = _norm_email(d.get('google_email'))
    if google_email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', google_email):
        return jsonify(error='El correo de Google no es válido.'), 400
    try:
        with db() as c:
            n = c.execute("UPDATE users SET google_email=?, epoch=epoch+1 WHERE usuario=? AND role='abogado'",
                          (google_email, norm_usuario(usuario))).rowcount
    except sqlite3.IntegrityError:
        return jsonify(error='Ese correo de Google ya está asignado a otro usuario.'), 409
    if not n:
        return jsonify(error='Abogado no encontrado.'), 404
    auditar('abogado.google', '%s|%s' % (usuario, google_email))
    return jsonify(ok=True, usuario=usuario, google_email=google_email)


@app.get('/api/admin/google-email')
@solo_admin
def admin_google_email_get():
    with db() as c:
        row = c.execute("SELECT google_email FROM users WHERE usuario='admin'").fetchone()
    em = (row['google_email'] if row else '') or _norm_email(os.environ.get('ADMIN_GOOGLE_EMAIL', 'avalos.javier1982@gmail.com'))
    return jsonify(google_email=em)


@app.put('/api/admin/google-email')
@solo_admin
def admin_google_email():
    d = request.get_json(silent=True) or {}
    google_email = _norm_email(d.get('google_email'))
    if google_email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', google_email):
        return jsonify(error='El correo de Google no es válido.'), 400
    try:
        with db() as c:
            c.execute("UPDATE users SET google_email=? WHERE usuario='admin'", (google_email,))
    except sqlite3.IntegrityError:
        return jsonify(error='Ese correo de Google ya está asignado a otro usuario.'), 409
    auditar('admin.google', google_email)
    return jsonify(ok=True, google_email=google_email)


@app.post('/api/admin/abogados/<usuario>/reset')
@solo_admin
def admin_abogado_reset(usuario):
    pw = generar_temporal()
    with db() as c:
        n = c.execute("UPDATE users SET pass_hash=?, must_change=1, failed=0, locked_until=0, epoch=epoch+1 "
                      "WHERE usuario=? AND role='abogado'", (hashear(pw), norm_usuario(usuario))).rowcount
    if not n:
        return jsonify(error='Abogado no encontrado.'), 404
    auditar('abogado.reset', usuario)
    return jsonify(ok=True, usuario=usuario, password=pw)


@app.delete('/api/admin/abogados/<usuario>')
@solo_admin
def admin_abogado_baja(usuario):
    with db() as c:
        c.execute("DELETE FROM google_tokens WHERE usuario=?", (norm_usuario(usuario),))
        c.execute("DELETE FROM users WHERE usuario=? AND role='abogado'", (norm_usuario(usuario),))
    auditar('abogado.baja', usuario)
    return jsonify(ok=True)


def _importar_abogados_antiguos(lista):
    """Cuentas guardadas por la version anterior (hash PBKDF2 del navegador): se conservan."""
    nuevos = 0
    with db() as c:
        for a in lista if isinstance(lista, list) else []:
            if not isinstance(a, dict):
                continue
            usuario, nombre = norm_usuario(a.get('usuario')), str(a.get('nombre') or '').strip()
            if not usuario or not nombre or usuario == 'admin':
                continue
            if c.execute('SELECT 1 FROM users WHERE usuario=?', (usuario,)).fetchone():
                continue
            if a.get('hash') and a.get('salt'):
                ph, must = 'legacy$%s$%s' % (a['salt'], a['hash']), 1 if a.get('primerLogin') else 0
            elif a.get('pass') is not None:
                ph, must = hashear(str(a['pass'])), 1
            else:
                continue
            c.execute("INSERT INTO users(usuario,nombre,telefono,role,pass_hash,must_change) VALUES(?,?,?,'abogado',?,?)",
                      (usuario, nombre, str(a.get('telefono') or ''), ph, must))
            nuevos += 1
    return nuevos


# ------------------------------------------------------------------ estado central
CENTRAL_KEYS = {'jurisdi_expedientes', 'jurisdi_abogados', 'jurisdi_citas', 'jurisdi_eventos_ia', 'jurisdi_reuniones_internas'}
CAMPOS_SECRETOS = ('salt', 'hash', 'pass', 'primerLogin')


def _limpiar_abogados(v):
    return [{k: x[k] for k in x if k not in CAMPOS_SECRETOS} for x in v if isinstance(x, dict)] if isinstance(v, list) else v


def _filtrar_para_abogado(key, v, u):
    nombres = {u['nombre'].casefold(), u['usuario'].casefold()}
    if not isinstance(v, list):
        return v
    if key == 'jurisdi_expedientes':
        return [x for x in v if isinstance(x, dict) and str(x.get('abogado', '')).casefold() in nombres]
    if key == 'jurisdi_abogados':
        return [x for x in v if isinstance(x, dict) and str(x.get('usuario', '')).casefold() == u['usuario'].casefold()]
    if key in ('jurisdi_citas', 'jurisdi_eventos_ia', 'jurisdi_reuniones_internas'):
        return [x for x in v if isinstance(x, dict)
                and (str(x.get('abogadoAsignado', '')).casefold() in nombres or str(x.get('abogado', '')).casefold() in nombres)]
    return v


def _guardar_estado(c, key, value, usuario):
    if key == 'jurisdi_abogados':
        _importar_abogados_antiguos(value)
        value = _limpiar_abogados(value)
    c.execute('INSERT INTO app_state(key,value_json,updated_by,updated_at) VALUES(?,?,?,CURRENT_TIMESTAMP) '
              'ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_by=excluded.updated_by, '
              'updated_at=CURRENT_TIMESTAMP', (key, json.dumps(value, ensure_ascii=False), usuario))


@app.get('/api/state')
@auth
def state_get():
    u, out = usuario_actual(), {}
    with db() as c:
        for r in c.execute('SELECT key,value_json FROM app_state'):
            try:
                v = json.loads(r['value_json'])
            except Exception:
                v = []
            if r['key'] == 'jurisdi_abogados':
                v = _limpiar_abogados(v)
            if u['role'] != 'admin':
                v = _filtrar_para_abogado(r['key'], v, u)
            out[r['key']] = v
    # Si SQLite está vacío en Render, leer directo desde Cloud Firestore (jarm26)
    fs = _get_fs()
    if fs is not None:
        if not out.get('jurisdi_expedientes'):
            try:
                docs = [d.to_dict() or {} for d in fs.collection('jarm_expedientes').stream()]
                out['jurisdi_expedientes'] = _filtrar_para_abogado('jurisdi_expedientes', docs, u) if u['role'] != 'admin' else docs
            except Exception as e:
                print('Error leyendo jarm_expedientes en /api/state:', e, flush=True)
        if not out.get('jurisdi_eventos_ia'):
            try:
                docs = [d.to_dict() or {} for d in fs.collection('jarm_eventos_ia').limit(500).stream()]
                out['jurisdi_eventos_ia'] = _filtrar_para_abogado('jurisdi_eventos_ia', docs, u) if u['role'] != 'admin' else docs
            except Exception as e:
                print('Error leyendo jarm_eventos_ia en /api/state:', e, flush=True)
    return jsonify(out)


@app.put('/api/state/<key>')
@solo_admin
def state_put(key):
    if key not in CENTRAL_KEYS:
        return jsonify(error='Clave no permitida'), 400
    value = request.get_json(silent=True)
    if value is None:
        return jsonify(error='JSON inválido'), 400
    with db() as c:
        _guardar_estado(c, key, value, session['uid'])
    auditar('state.update', key)
    return jsonify(ok=True)


@app.post('/api/migrate-local')
@solo_admin
def migrate_local():
    payload, n = request.get_json(silent=True) or {}, 0
    with db() as c:
        for key, val in payload.items():
            if key in CENTRAL_KEYS:
                _guardar_estado(c, key, val, session['uid'])
                n += 1
    auditar('migration.local', str(n))
    return jsonify(ok=True, keys=n)


@app.get('/api/contestaciones/<path:exp_key>')
@auth
def contest_get(exp_key):
    u = usuario_actual()
    with db() as c:
        r = c.execute('SELECT * FROM contestaciones WHERE exp_key=? AND owner=?', (exp_key, u['usuario'])).fetchone()
    return jsonify(dict(r) if r else {})


@app.put('/api/contestaciones/<path:exp_key>')
@auth
def contest_put(exp_key):
    u, d = usuario_actual(), request.get_json(silent=True) or {}
    with db() as c:
        c.execute('INSERT INTO contestaciones(exp_key,owner,nombre,contenido) VALUES(?,?,?,?) '
                  'ON CONFLICT(exp_key,owner) DO UPDATE SET nombre=excluded.nombre, contenido=excluded.contenido, '
                  'version=version+1, updated_at=CURRENT_TIMESTAMP',
                  (exp_key, u['usuario'], str(d.get('nombre', 'Contestacion.txt')), str(d.get('contenido', ''))))
    auditar('contestacion.update', exp_key)
    return jsonify(ok=True)


# ---------- Redaccion de contestaciones con IA (opcional: necesita clave y internet) ----------
IA_KEY_FILE = DATA / 'ia_key.txt'
IA_MODELO_FILE = DATA / 'ia_modelo.txt'


def _config_ia():
    """Devuelve (proveedor, clave, modelo). Clave 'sk-ant...' = Anthropic (Claude); cualquier otra (AIza..., AQ....) = Gemini."""
    key = (os.environ.get('JURISDI_IA_KEY') or os.environ.get('JARM_IA_KEY') or os.environ.get('GEMINI_API_KEY') or os.environ.get('ANTHROPIC_API_KEY') or
           (IA_KEY_FILE.read_text().strip() if IA_KEY_FILE.exists() else ''))
    prov = 'claude' if key.startswith('sk-ant') else 'gemini'
    modelo = (os.environ.get('JURISDI_IA_MODELO') or os.environ.get('JARM_IA_MODELO') or (IA_MODELO_FILE.read_text().strip() if IA_MODELO_FILE.exists() else '')
              or ('gemini-flash-latest' if prov == 'gemini' else 'claude-sonnet-5-5'))
    return prov, key, modelo


SISTEMA_CONTESTACION = (
    "Eres un abogado litigante mexicano con experiencia en tribunales del Estado de Chihuahua. "
    "Vas a redactar el escrito que el abogado presentara ante el juzgado en respuesta a un acuerdo. "
    "REGLAS:\n"
    "1. Lee el acuerdo, identifica exactamente que ordena, requiere o da a conocer, y el plazo.\n"
    "2. Redacta un escrito que RESPONDA de fondo cada punto (desahoga la vista, cumple el requerimiento, "
    "contesta la demanda, ofrece pruebas, etc., segun corresponda). NO copies ni transcribas el acuerdo: "
    "solo refierelo brevemente (fecha y sentido).\n"
    "3. No inventes hechos, fechas, cantidades, nombres, documentos ni pruebas. Todo dato del caso que no conste "
    "en lo que se te da, escribelo como [COMPLETAR: lo que falta].\n"
    "4. Fundamento legal: cita solo ordenamientos y articulos que el propio acuerdo mencione o que conozcas con "
    "certeza; si dudas del numero de articulo, escribe [VERIFICAR ARTICULO]. No inventes jurisprudencia.\n"
    "5. Formato: rubro (expediente, juzgado), destinatario, comparecencia, cuerpo en parrafos numerados "
    "(PRIMERA, SEGUNDA...), puntos petitorios (PRIMERO, SEGUNDO...), 'PROTESTO LO NECESARIO', lugar y fecha, firma. "
    "Tono formal y tecnico, en español. Texto plano, sin markdown ni asteriscos.\n"
    "6. Al final agrega una seccion 'NOTAS PARA EL ABOGADO (no forman parte del escrito)' con lo que debe "
    "completar, verificar o decidir antes de presentarlo, y el plazo detectado."
)


def _prompt_contestacion(d):
    e = d.get('exp') or {}
    lineas = [
        'DATOS DEL EXPEDIENTE',
        'Juzgado: %s' % e.get('juzgado', ''),
        'Distrito: %s' % e.get('distrito', ''),
        'Expediente: %s %s' % (e.get('cuadernillo', ''), e.get('numero', '')),
        'Materia: %s' % e.get('materia', ''),
        'Tipo de juicio: %s' % (e.get('tipo_juicio') or 'no consta'),
        'Parte actora: %s' % (e.get('parte_actora') or 'no consta'),
        'Parte demandada: %s' % (e.get('parte_demandada') or 'no consta'),
        'Cliente / promovente: %s' % (e.get('cliente') or 'no consta'),
        'Abogado responsable: %s' % (e.get('abogado') or 'no consta'),
        'Estado procesal detectado: %s' % (e.get('estado') or 'no consta'),
        'Fecha de publicacion del acuerdo: %s' % (d.get('fecha_publicacion') or 'no consta'),
        'Fecha de hoy: %s' % time.strftime('%d/%m/%Y'),
        '',
        'ACUERDO A CONTESTAR (texto extraido del PDF; puede tener errores de lectura):',
        '"""', str(d.get('acuerdo') or '')[:14000], '"""',
    ]
    instr = str(d.get('instrucciones') or '').strip()
    if instr:
        lineas += ['', 'INDICACIONES DEL ABOGADO (hechos, estrategia o pruebas que debes incorporar):', instr[:3000]]
    lineas += ['', 'Redacta el escrito completo.']
    return '\n'.join(lineas)


def _llamar_ia_una_vez(sistema, prompt, prov, key, modelo, max_tokens):
    import requests as _rq
    if prov == 'gemini':
        r = _rq.post('https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent' % modelo,
                     headers={'x-goog-api-key': key, 'content-type': 'application/json'},
                     json={'system_instruction': {'parts': [{'text': sistema}]},
                           'contents': [{'role': 'user', 'parts': [{'text': prompt}]}],
                           'generationConfig': {'maxOutputTokens': 8192, 'temperature': 0.4}}, timeout=120)
    else:
        r = _rq.post('https://api.anthropic.com/v1/messages',
                     headers={'x-api-key': key, 'anthropic-version': '2023-06-01', 'content-type': 'application/json'},
                     json={'model': modelo, 'max_tokens': max_tokens, 'system': sistema,
                           'messages': [{'role': 'user', 'content': prompt}]}, timeout=120)
    if r.status_code != 200:
        try:
            msg = r.json().get('error', {}).get('message', '')
        except Exception:
            msg = r.text[:150]
        e = RuntimeError('El servicio de IA (%s, %s) respondio %s: %s' % (prov, modelo, r.status_code, msg))
        e.transitorio = r.status_code in (429, 500, 502, 503, 504)
        e.sin_modelo = r.status_code == 404
        raise e
    j = r.json()
    if prov == 'gemini':
        cands = j.get('candidates') or []
        if not cands:
            raise RuntimeError('Gemini no devolvio texto (%s).' % ((j.get('promptFeedback') or {}).get('blockReason') or 'sin candidatos'))
        partes = (cands[0].get('content') or {}).get('parts') or []
        return ''.join(p.get('text', '') for p in partes if not p.get('thought')).strip()
    return ''.join(b.get('text', '') for b in j.get('content', []) if b.get('type') == 'text').strip()


def _llamar_ia(sistema, prompt, prov, key, modelo, max_tokens=3500, espera=3):
    """Reintenta si el servicio esta saturado (503/429) y, con Gemini y modelo por defecto, prueba modelos alternos."""
    candidatos = [modelo]
    if prov == 'gemini' and not (os.environ.get('JURISDI_IA_MODELO') or os.environ.get('JARM_IA_MODELO')) and not IA_MODELO_FILE.exists():
        candidatos += [x for x in ('gemini-3.8-flash', 'gemini-flash-lite-latest') if x != modelo]
    ultimo = None
    for m in candidatos:
        for intento in range(2):
            try:
                return _llamar_ia_una_vez(sistema, prompt, prov, key, m, max_tokens)
            except RuntimeError as e:
                ultimo = e
                if getattr(e, 'sin_modelo', False):
                    break                          # ese modelo ya no existe: pasar al siguiente
                if not getattr(e, 'transitorio', False):
                    raise
                time.sleep(espera)
    raise ultimo


@app.post('/api/contestacion/generar')
@auth
def contest_generar():
    d = request.get_json(silent=True) or {}
    if not str(d.get('acuerdo') or '').strip():
        return jsonify(error='sin_acuerdo', mensaje='Este expediente no tiene texto del acuerdo para contestar.'), 400
    prov, key, modelo = _config_ia()
    if not key:
        return jsonify(error='sin_clave', mensaje='Falta la clave de IA (archivo ia_key.txt en la carpeta datos de JURISDI).'), 400
    try:
        texto = _llamar_ia(SISTEMA_CONTESTACION, _prompt_contestacion(d), prov, key, modelo)
    except Exception as ex:
        return jsonify(error='ia', mensaje=str(ex)[:220]), 502
    if not texto:
        return jsonify(error='ia', mensaje='La IA no devolvio texto.'), 502
    e = d.get('exp') or {}
    auditar('contestacion.ia', '%s|%s|%s' % (e.get('juzgadoCodigo', ''), e.get('cuadernillo', ''), e.get('numero', '')))
    return jsonify(ok=True, texto=texto)


# ------------------------------------------------------------------ TSJ
_tsj_lock = threading.Lock()
_tsj = {'running': False, 'i': 0, 'n': 0, 'msg': '', 'inicio': None, 'fin': None, 'ok': None, 'errores': [], 'nuevos': 0}
ESTADO_TSJ = DATA / 'tsj_estado.json'
TSJ_PROG = DATA / 'tsj_progreso.json'   # ultima vez que cada expediente se sincronizo bien (para continuar donde se quedo)
_prog_lock = threading.Lock()
TSJ_MAX_PASES = 12                       # veces que una sola sincronizacion sigue sola con los pendientes


def _leer_prog():
    try:
        d = json.loads(TSJ_PROG.read_text())
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _marcar_prog(claves):
    ahora = datetime.now().isoformat(timespec='milliseconds')
    with _prog_lock:
        d = _leer_prog()
        for k in claves:
            d[k] = ahora
        tmp = TSJ_PROG.with_suffix('.tmp')
        tmp.write_text(json.dumps(d, ensure_ascii=False))
        tmp.replace(TSJ_PROG)


def _clave_it(it):
    return '%s|%s|%s' % (it['clave_juzgado'], it['cuadernillo'], it['expediente'])


_TSJ_CAMPOS_SECRETOS = ('password', 'cookie')


def leer_cfg_tsj():
    try:
        raw = json.loads(TSJ_CFG.read_text())
        if not isinstance(raw, dict):
            return {}
    except Exception:
        return {}
    migrar = any(raw.get(k) and not str(raw.get(k)).startswith('enc:') for k in _TSJ_CAMPOS_SECRETOS)
    cfg = dict(raw)
    for k in _TSJ_CAMPOS_SECRETOS:
        if cfg.get(k):
            cfg[k] = _descifrar(cfg[k])
    if migrar:
        guardar_cfg_tsj(cfg)
    return cfg


def guardar_cfg_tsj(cfg):
    al_disco = dict(cfg)
    for k in _TSJ_CAMPOS_SECRETOS:
        if al_disco.get(k):
            al_disco[k] = _cifrar(al_disco[k])
    TSJ_CFG.write_text(json.dumps(al_disco, ensure_ascii=False, indent=1))
    try:
        TSJ_CFG.chmod(0o600)
    except Exception:
        pass


def _estado_tsj(**kw):
    try:
        e = json.loads(ESTADO_TSJ.read_text())
    except Exception:
        e = {}
    e.update(kw)
    ESTADO_TSJ.write_text(json.dumps(e, ensure_ascii=False))
    return e


def _cargar_expedientes_fuente():
    fs = _get_fs()
    if fs is not None:
        try:
            docs = [d.to_dict() or {} for d in fs.collection('jarm_expedientes').stream()]
            if docs:
                return docs
        except Exception as exc:
            print('Error leyendo jurisdi_expedientes en Firestore:', exc, flush=True)
    with db() as c:
        r = c.execute("SELECT value_json FROM app_state WHERE key='jurisdi_expedientes'").fetchone()
    return json.loads(r['value_json']) if r else []


def expedientes_para_sync():
    out, vistos = [], set()
    for e in _cargar_expedientes_fuente():
        clave = re.sub(r'\D', '', str(e.get('juzgadoCodigo', '')))
        k = (clave, str(e.get('cuadernillo', 'E')).upper(), str(e.get('numero', '')).strip())
        if not (10 <= len(clave) <= 11 and k[2]) or k in vistos:
            continue
        vistos.add(k)
        out.append({'clave_juzgado': k[0], 'cuadernillo': k[1], 'expediente': k[2], 'distrito': e.get('distritoId')})
    prog = _leer_prog()
    out.sort(key=lambda it: prog.get(_clave_it(it), ''))      # primero los pendientes / mas atrasados
    return out


def guardar_resultados(resultados):
    """Guarda solo lo que cambio desde la ultima vez en SQLite y Firestore (tsj_results)."""
    nuevos = 0
    fs = _get_fs()
    with db() as c:
        for it in resultados:
            juz = str(it.get('clave_juzgado') or '').strip()
            cuad = str(it.get('cuadernillo') or '').strip().upper()
            num = ''.join(ch for ch in str(it.get('numero') or '') if ch.isdigit())
            clave = '%s|%s|%s' % (juz, cuad, num)
            cuerpo = json.dumps(it, ensure_ascii=False, sort_keys=True)
            h = hashlib.sha256(cuerpo.encode()).hexdigest()
            nuevo_local = False
            try:
                c.execute('INSERT INTO tsj_results(exp_key,content_hash,payload) VALUES(?,?,?)', (clave, h, cuerpo))
                nuevo_local = True
            except sqlite3.IntegrityError:
                pass
            nuevo_fs = False
            if fs is not None and fb_firestore is not None:
                doc_id = hashlib.sha256(('%s|%s' % (clave, h)).encode()).hexdigest()[:40]
                try:
                    fs.collection('jarm_tsj_results').document(doc_id).create({
                        'exp_key': clave,
                        'content_hash': h,
                        'payload': it,
                        'consumed': False,
                        'created_at': fb_firestore.SERVER_TIMESTAMP,
                    })
                    nuevo_fs = True
                except Exception:
                    pass
            if nuevo_local or nuevo_fs:
                nuevos += 1
    _marcar_prog(['%s|%s|%s' % (it.get('clave_juzgado'), it.get('cuadernillo'), it.get('numero')) for it in resultados])
    return nuevos


def _hacer_sync(origen):
    global _tsj
    try:
        items = expedientes_para_sync()          # ya viene ordenada: primero los pendientes / mas atrasados
        total = len(items)
        _tsj.update(n=total, i=0, msg='Conectando con el TSJ...')
        if not items:
            raise tsj_sync.TSJError('No hay expedientes con clave de juzgado válida para consultar.')
        inicio = datetime.now().isoformat(timespec='milliseconds')
        acc = {'nuevos': 0, 'hechos': 0}
        errores, pendientes, pase = [], items, 0
        while pendientes and pase < TSJ_MAX_PASES:
            pase += 1
            antes, base_i = acc['hechos'], total - len(pendientes)

            def prog(i, n, et, base_i=base_i):
                _tsj.update(i=base_i + i, n=total, msg='Consultando %s' % et)

            def al_terminar(r):                  # cada expediente se guarda en cuanto termina: si se corta, no se pierde
                acc['nuevos'] += guardar_resultados([r])
                acc['hechos'] += 1
            res, errs = tsj_sync.run_sync(leer_cfg_tsj(), pendientes, DOCS, prog, detalle=lambda m: _tsj.update(msg=m),
                                          por_resultado=al_terminar)
            for e in errs:
                if 'Se acabo el tiempo' not in e and e not in errores:
                    errores.append(e)
            marcas = _leer_prog()
            pendientes = [it for it in items if marcas.get(_clave_it(it), '') < inicio]
            if acc['hechos'] == antes:           # sin avance en esta vuelta: no insistir
                break
        extra = ''
        if pendientes:
            extra = ' Quedan %d por revisar: pulse Sincronizar otra vez para continuar.' % len(pendientes)
        _tsj.update(ok=True, errores=errores[:50], nuevos=acc['nuevos'],
                    msg='Listo: %d de %d expedientes consultados, %d con novedades%s.%s' % (
                        total - len(pendientes), total, acc['nuevos'], (', %d aviso(s)' % len(errores)) if errores else '', extra))
    except Exception as e:
        _tsj.update(ok=False, errores=[], msg='Falló: %s' % e)
    finally:
        _tsj.update(running=False, fin=datetime.now().isoformat(timespec='seconds'))
        _estado_tsj(ultimo_sync=_tsj['fin'], ultimo_ok=_tsj['ok'], ultimo_msg=_tsj['msg'], origen=origen)


def iniciar_sync(origen='manual'):
    with _tsj_lock:
        if _tsj['running']:
            return False
        _tsj.update(running=True, ok=None, errores=[], nuevos=0, i=0, n=0, msg='Iniciando...',
                    inicio=datetime.now().isoformat(timespec='seconds'), fin=None)
    threading.Thread(target=_hacer_sync, args=(origen,), daemon=True).start()
    return True


def _cfg_publica():
    cfg = leer_cfg_tsj()
    est = {}
    try:
        est = json.loads(ESTADO_TSJ.read_text())
    except Exception:
        pass
    return {'base_url': cfg.get('base_url', ''), 'tiene_cookie': bool(cfg.get('cookie')),
            'cookie_guardada': cfg.get('cookie_fecha', ''),
            'tiene_credenciales': tsj_sync.tiene_credenciales(cfg), 'usuario': cfg.get('usuario', ''),
            'login_url': cfg.get('login_url', '') or tsj_sync.LOGIN_URL, 'verify_ssl': cfg.get('verify_ssl', True),
            'auto': cfg.get('auto', True), 'formato_numexp': cfg.get('formato_numexp', 'digitos'),
            'ultimo_check': est.get('ultimo_check'), 'ultimo_sync': est.get('ultimo_sync'),
            'ultimo_msg': est.get('ultimo_msg'), 'expedientes_consultables': len(expedientes_para_sync())}


@app.get('/api/tsj/config')
@solo_admin
def tsj_config_get():
    return jsonify(_cfg_publica())


@app.put('/api/tsj/config')
@solo_admin
def tsj_config_put():
    d, cfg = request.get_json(silent=True) or {}, leer_cfg_tsj()
    if 'base_url' in d:
        u = str(d['base_url']).strip()
        if u and not re.match(r'^https?://[^\s]+$', u):
            return jsonify(error='La dirección debe empezar con http:// o https://'), 400
        cfg['base_url'] = u
    if 'login_url' in d:
        lu = str(d['login_url']).strip()
        if lu and not re.match(r'^https?://[^\s]+$', lu):
            return jsonify(error='La dirección de acceso debe empezar con http:// o https://'), 400
        cfg['login_url'] = lu
    if d.get('borrar_credenciales'):
        cfg.pop('usuario', None)
        cfg.pop('password', None)
    else:
        if 'usuario' in d:
            cfg['usuario'] = str(d['usuario']).strip()
        if str(d.get('password') or ''):
            cfg['password'] = str(d['password'])
    if d.get('borrar_cookie'):
        cfg.pop('cookie', None)
    elif str(d.get('cookie') or '').strip():
        c = re.sub(r'^\s*cookie:\s*', '', str(d['cookie']).strip(), flags=re.I)
        cfg['cookie'], cfg['cookie_fecha'] = c, datetime.now().isoformat(timespec='minutes')
    for k in ('verify_ssl', 'auto'):
        if k in d:
            cfg[k] = bool(d[k])
    if d.get('formato_numexp') in ('digitos', 'tal_cual', 'guion'):
        cfg['formato_numexp'] = d['formato_numexp']
    guardar_cfg_tsj(cfg)
    auditar('tsj.config')
    return jsonify(ok=True, **_cfg_publica())


@app.post('/api/tsj/check')
@solo_admin
def tsj_check():
    items = expedientes_para_sync()
    rep = tsj_sync.check_connection(leer_cfg_tsj(), items[0] if items else None)
    cfg = leer_cfg_tsj()
    if rep.get('formato_numexp') and rep['formato_numexp'] != cfg.get('formato_numexp', 'digitos'):
        cfg['formato_numexp'] = rep['formato_numexp']
        guardar_cfg_tsj(cfg)
        rep['formato_guardado'] = rep['formato_numexp']
    rep['usó_expediente'] = ('%s %s' % (items[0]['cuadernillo'], items[0]['expediente'])) if items else None
    _estado_tsj(ultimo_check={'ok': rep['ok'], 'hora': rep['hora']})
    auditar('tsj.check', 'ok' if rep['ok'] else 'falla')
    return jsonify(rep)


@app.post('/api/tsj/sync')
@solo_admin
def tsj_sync_ahora():
    cfg = leer_cfg_tsj()
    if tsj_sync.rep_cfg_vacia(cfg):
        return jsonify(error='Configure primero la dirección del TSJ y su usuario y contraseña del TSJ.'), 400
    return jsonify(ok=True, iniciado=iniciar_sync('manual'))


@app.get('/api/tsj/status')
@solo_admin
def tsj_status():
    return jsonify({k: _tsj[k] for k in ('running', 'i', 'n', 'msg', 'ok', 'errores', 'nuevos', 'inicio', 'fin')})


@app.get('/api/tsj/health')
def tsj_health():
    return jsonify(ok=True, project=FIREBASE_PROJECT_ID, firestore=bool(_get_fs()))


@app.get('/api/tsj/pending')
@solo_admin
def tsj_pending():
    fs = _get_fs()
    if fs is not None:
        try:
            docs = list(fs.collection('jarm_tsj_results').where('consumed', '==', False).stream())
            if docs:
                return jsonify(
                    ids=[d.id for d in docs],
                    items=[(d.to_dict() or {}).get('payload', {}) for d in docs],
                )
        except Exception as exc:
            print('Error leyendo tsj_results en Firestore:', exc, flush=True)
    with db() as c:
        rows = c.execute('SELECT id,payload FROM tsj_results WHERE consumed=0 ORDER BY id').fetchall()
    return jsonify(ids=[r['id'] for r in rows], items=[json.loads(r['payload']) for r in rows])


@app.post('/api/tsj/ack')
@solo_admin
def tsj_ack():
    raw_ids = (request.get_json(silent=True) or {}).get('ids', [])
    sql_ids = [int(i) for i in raw_ids if str(i).isdigit()]
    fs_ids = [str(i) for i in raw_ids if isinstance(i, str) and i and not i.isdigit()]
    marcados = 0
    if sql_ids:
        with db() as c:
            c.executemany('UPDATE tsj_results SET consumed=1 WHERE id=?', [(i,) for i in sql_ids])
        marcados += len(sql_ids)
    if fs_ids:
        fs = _get_fs()
        if fs is not None:
            for doc_id in fs_ids:
                try:
                    fs.collection('jarm_tsj_results').document(doc_id).update({'consumed': True})
                    marcados += 1
                except Exception:
                    pass
    return jsonify(ok=True, marcados=marcados)


def _puede_ver_expediente(u, clave, cuad, numero):
    if u['role'] == 'admin':
        return True
    nombres = {str(u['nombre']).casefold(), str(u['usuario']).casefold()}
    uid_u = u.get('uid') if isinstance(u, dict) else None
    for e in _cargar_expedientes_fuente():
        if (re.sub(r'\D', '', str(e.get('juzgadoCodigo', ''))) == clave and str(e.get('cuadernillo', '')).upper() == cuad.upper()
                and str(e.get('numero', '')).strip().lower() == numero.strip().lower()
                and (str(e.get('abogado', '')).casefold() in nombres or (uid_u and e.get('abogadoUid') == uid_u))):
            return True
    return False



import base64 as _b64_tsj

def _doc_fs_id(clave, cuad, num, nombre):
    clave_l = re.sub(r'\D', '', str(clave or ''))
    cuad_l = re.sub(r'[^A-Za-z0-9]', '', str(cuad or 'E').upper())
    num_l = re.sub(r'[^A-Za-z0-9_-]', '_', str(num or '').strip())
    nom_l = re.sub(r'[^A-Za-z0-9._-]', '_', str(nombre or '').strip())
    return f"{clave_l}__{cuad_l}__{num_l}__{nom_l}"[:240]

def _respaldar_doc_fs(clave, cuad, num, ruta_archivo):
    fs = _get_fs()
    if not fs or not ruta_archivo or not ruta_archivo.exists():
        return False
    try:
        raw = ruta_archivo.read_bytes()
        if len(raw) > 700_000:  # respetar limite 1 MB de Firestore
            return False
        doc_id = _doc_fs_id(clave, cuad, num, ruta_archivo.name)
        fs.collection('tsj_docs_respaldo').document(doc_id).set({
            'clave': re.sub(r'\D', '', str(clave or '')),
            'cuad': re.sub(r'[^A-Za-z0-9]', '', str(cuad or 'E').upper()),
            'num': str(num or '').strip(),
            'archivo': ruta_archivo.name,
            'b64': _b64_tsj.b64encode(raw).decode('ascii'),
        })
        return True
    except Exception:
        return False

def _listar_docs_fs(clave, cuad, num):
    fs = _get_fs()
    if not fs:
        return []
    try:
        clave_l = re.sub(r'\D', '', str(clave or ''))
        cuad_l = re.sub(r'[^A-Za-z0-9]', '', str(cuad or 'E').upper())
        num_l = str(num or '').strip()
        q = (fs.collection('tsj_docs_respaldo')
               .where('clave', '==', clave_l)
               .where('cuad', '==', cuad_l)
               .where('num', '==', num_l))
        return [d.to_dict().get('archivo') for d in q.stream() if d.to_dict().get('archivo')]
    except Exception:
        return []

def _leer_doc_fs(clave, cuad, num, nombre):
    fs = _get_fs()
    if not fs:
        return None
    try:
        doc_id = _doc_fs_id(clave, cuad, num, nombre)
        snap = fs.collection('tsj_docs_respaldo').document(doc_id).get()
        if not snap.exists:
            return None
        b64 = (snap.to_dict() or {}).get('b64')
        return _b64_tsj.b64decode(b64) if b64 else None
    except Exception:
        return None


def _carpeta_exp(clave, cuad, numero):
    return DOCS / re.sub(r'\D', '', clave) / ('%s_%s' % (re.sub(r'[^A-Za-z0-9]', '', cuad.upper()), tsj_sync._slug(numero)))


@app.get('/api/tsj/docs')
@auth
def tsj_docs():
    u = usuario_actual()
    clave, cuad, num = request.args.get('clave', ''), request.args.get('cuad', 'E'), request.args.get('num', '')
    if not _puede_ver_expediente(u, re.sub(r'\D', '', clave), cuad, num):
        return jsonify(error='Sin acceso'), 403
    carp = _carpeta_exp(clave, cuad, num)
    locales = {p.name for p in carp.glob('*') if p.is_file() and p.suffix != '.txt'} if carp.exists() else set()
    # Respaldar en Firestore cualquier archivo que siga en disco
    for nom in locales:
        _respaldar_doc_fs(clave, cuad, num, carp / nom)
    remotos = set(_listar_docs_fs(clave, cuad, num))
    locales = {p.name for p in carp.glob('*') if p.is_file() and p.suffix != '.txt'} if carp.exists() else set()
    for nom in locales:
        _respaldar_doc_fs(clave, cuad, num, carp / nom)
    remotos = set(_listar_docs_fs(clave, cuad, num))
    archivos = sorted(locales | remotos)
    return jsonify(archivos=archivos)


@app.post('/api/tsj/doc/bajar')
@auth
def tsj_doc_bajar():
    """Baja del TSJ un documento antiguo que no se descargo en la sincronizacion (bajo demanda)."""
    u = usuario_actual()
    d = request.get_json(silent=True) or {}
    clave, cuad, num = (str(d.get(k, '')) for k in ('clave', 'cuad', 'num'))
    if not _puede_ver_expediente(u, re.sub(r'\D', '', clave), cuad, num):
        return jsonify(error='Sin acceso'), 403
    folio = str(d.get('folio', ''))
    if not re.fullmatch(r'\d{1,20}', folio):
        return jsonify(error='Folio no valido'), 400
    try:
        paginas = int(d.get('paginas') or 0)
    except Exception:
        paginas = 0
    mov = {'tipo_doc': 'promocion' if d.get('tipo') == 'promocion' else 'acuerdo', 'folio': folio,
           'url': str(d.get('url', '')), 'paginas': paginas}
    try:
        nombre, _ = tsj_sync.bajar_uno(leer_cfg_tsj(), _carpeta_exp(clave, cuad, num), mov)
    except Exception as e:
        return jsonify(error='No se pudo bajar el documento: %s' % str(e)[:160]), 502
    return jsonify(ok=True, archivo=nombre)


@app.get('/api/tsj/doc')
@auth
def tsj_doc():
    u = usuario_actual()
    clave, cuad, num, nombre = (request.args.get(k, '') for k in ('clave', 'cuad', 'num', 'archivo'))
    if not _puede_ver_expediente(u, re.sub(r'\D', '', clave), cuad, num) or '/' in nombre or '\\' in nombre or nombre.startswith('.'):
        return jsonify(error='Sin acceso'), 403
    f = _carpeta_exp(clave, cuad, num) / nombre
    en_linea = request.args.get('ver') == '1' and f.suffix.lower() in ('.pdf', '.jpg', '.jpeg', '.png')
    if f.is_file():
        _respaldar_doc_fs(clave, cuad, num, f)
        return send_file(f, as_attachment=not en_linea, download_name=nombre)
    raw_fs = _leer_doc_fs(clave, cuad, num, nombre)
    if raw_fs is None:
        abort(404)
    import io, mimetypes
    mime = mimetypes.guess_type(nombre)[0] or 'application/octet-stream'
    return send_file(io.BytesIO(raw_fs), mimetype=mime, as_attachment=not en_linea, download_name=nombre)
    raw_fs = _leer_doc_fs(clave, cuad, num, nombre)
    if raw_fs is None:
        abort(404)
    import io, mimetypes
    mime = mimetypes.guess_type(nombre)[0] or 'application/octet-stream'
    return send_file(io.BytesIO(raw_fs), mimetype=mime, as_attachment=not en_linea, download_name=nombre)


# Sincronizacion remota (script en Termux/PC que empuja a un servidor JURISDI publicado)
@app.get('/api/sync/expedientes')
@con_clave_sync
def sync_expedientes():
    return jsonify(expedientes_para_sync())


@app.post('/api/sync/resultados')
@con_clave_sync
def sync_resultados():
    datos = request.get_json(silent=True)
    if not isinstance(datos, list):
        return jsonify(error='Se esperaba una lista'), 400
    return jsonify(ok=True, nuevos=guardar_resultados(datos))


# ------------------------------------------------------------------ enlaces sin duplicados (TSJ Monitor + PJF)
_STOPWORDS_ENLACE = {
    'del', 'las', 'los', 'por', 'con', 'para', 'lic', 'licenciada', 'licenciado',
    'juzgado', 'familiar', 'civil', 'mercantil', 'audiencias', 'chihuahua',
    'estado', 'distrito', 'morelos', 'bravos', 'juicio', 'ordinario', 'especial',
}


def _norm_txt_enlace(s):
    if not s:
        return ''
    s = str(s)
    if 'onclick=' in s or '<' in s:
        s = re.sub(r'<[^>]+>', ' ', s)
        s = re.sub(r'[a-zA-Z]+="[^"]*"', ' ', s)
        s = re.sub(r'[a-zA-Z]+=[^\s]+', ' ', s)
    s = unicodedata.normalize('NFD', s)
    s = ''.join(ch for ch in s if unicodedata.category(ch) != 'Mn')
    s = re.sub(r'[^a-zA-Z0-9/\s]+', ' ', s.lower())
    return re.sub(r'\s+', ' ', s).strip()


def _norm_num_enlace(s):
    txt = _norm_txt_enlace(s)
    txt = re.sub(r'^[a-z]+\s*', '', txt).strip()
    m = re.search(r'(\d+)(?:\s*/\s*(\d{2,4}))?', txt)
    if not m:
        return txt
    num = str(int(m.group(1)))
    anio = m.group(2) or ''
    if len(anio) == 2:
        anio = '20' + anio
    return f'{num}/{anio}' if anio else num


def _tokens_nombre_enlace(s):
    return {
        t for t in _norm_txt_enlace(s).split()
        if len(t) >= 3 and not t.isdigit() and t not in _STOPWORDS_ENLACE
    }


def _buscar_monitor_db():
    candidatos = [
        os.environ.get('TSJ_MONITOR_DB', ''),
        os.path.join(BASE, 'tsj_independiente.db'),
        os.path.join(BASE, '..', 'tsj_independiente.db'),
        os.path.join(BASE, '..', 'tsj_monitor_standalone', 'tsj_independiente.db'),
        os.path.expanduser('~/tsj_monitor_standalone/tsj_independiente.db'),
        os.path.expanduser('~/Downloads/tsj_monitor_standalone/tsj_independiente.db'),
        os.path.expanduser('~/Desktop/tsj_monitor_standalone/tsj_independiente.db'),
        os.path.expanduser('~/Documents/tsj_monitor_standalone/tsj_independiente.db'),
    ]
    for p in candidatos:
        if p and os.path.isfile(p):
            return p
    return None


def _buscar_pjf_db():
    pjf_dir = os.environ.get('PJF_DIR') or os.path.expanduser('~/pjf_limpio')
    candidatos = [
        os.environ.get('PJF_DB', ''),
        os.path.join(pjf_dir, 'pjf_amparos.db'),
        os.path.join(BASE, 'pjf_amparos.db'),
        os.path.join(BASE, '..', 'pjf_limpio', 'pjf_amparos.db'),
        os.path.expanduser('~/pjf_limpio/pjf_amparos.db'),
        os.path.expanduser('~/Downloads/pjf_limpio/pjf_amparos.db'),
        os.path.expanduser('~/Desktop/pjf_limpio/pjf_amparos.db'),
    ]
    for p in candidatos:
        if p and os.path.isfile(p):
            return p
    return None


def _leer_pjf_registros():
    registros = []
    vistos = set()
    pjf_db = _buscar_pjf_db()
    if pjf_db:
        try:
            with sqlite3.connect(pjf_db) as pc:
                pc.row_factory = sqlite3.Row
                ac_por_neun = {}
                try:
                    for ac in pc.execute(
                        'SELECT neun, fecha_auto, fecha_publicacion, sintesis, resumen_ia, detalle_json '
                        'FROM acuerdos_pjf ORDER BY id DESC'
                    ):
                        neun = str(ac['neun'] or '').strip()
                        if not neun:
                            continue
                        info = ac_por_neun.setdefault(neun, {'ultimo': None, 'texto': []})
                        if info['ultimo'] is None:
                            info['ultimo'] = dict(ac)
                        if len(info['texto']) < 5:
                            info['texto'].append(
                                ' '.join(
                                    str(ac[k] or '')
                                    for k in ('sintesis', 'resumen_ia', 'detalle_json')
                                )
                            )
                except Exception:
                    ac_por_neun = {}

                for row in pc.execute(
                    'SELECT neun, numero_expediente, parte, organo_jurisdiccional '
                    'FROM expedientes_pjf ORDER BY rowid DESC'
                ):
                    neun = str(row['neun'] or '').strip()
                    num_amp = str(row['numero_expediente'] or '').strip()
                    if not neun and not num_amp:
                        continue
                    id_ext = neun or num_amp
                    if id_ext in vistos:
                        continue
                    vistos.add(id_ext)
                    ac_info = ac_por_neun.get(neun, {})
                    ult = ac_info.get('ultimo') or {}
                    fecha_ult = ult.get('fecha_publicacion') or ult.get('fecha_auto') or ''
                    resumen_corto = (ult.get('resumen_ia') or ult.get('sintesis') or '').strip()
                    if len(resumen_corto) > 120:
                        resumen_corto = resumen_corto[:117] + '...'
                    resumen_ui = f"NEUN {neun}" if neun else 'Amparo PJF'
                    if fecha_ult:
                        resumen_ui += f" · Últ. {fecha_ult}"
                    if resumen_corto:
                        resumen_ui += f" · {resumen_corto}"
                    registros.append({
                        'origen': 'PJF Amparo',
                        'idExterno': id_ext,
                        'neun': neun,
                        'numero': num_amp or f"NEUN {neun}",
                        'juzgado': str(row['organo_jurisdiccional'] or 'Órgano PJF'),
                        'partes': str(row['parte'] or ''),
                        'resumen': resumen_ui,
                        'textoAcuerdos': ' '.join(ac_info.get('texto') or []),
                    })
        except Exception:
            pass

    pjf_dir = os.environ.get('PJF_DIR') or os.path.expanduser('~/pjf_limpio')
    if os.path.isdir(pjf_dir):
        for fn in os.listdir(pjf_dir):
            if not fn.endswith('.json'):
                continue
            ruta = os.path.join(pjf_dir, fn)
            try:
                with open(ruta, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                items = data if isinstance(data, list) else (data.get('expedientes') or data.get('items') or [])
                if not isinstance(items, list):
                    continue
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    num = it.get('numero_expediente') or it.get('numero') or it.get('expediente') or it.get('neun') or ''
                    id_ext = str(it.get('neun') or num).strip()
                    if not id_ext or id_ext in vistos:
                        continue
                    vistos.add(id_ext)
                    registros.append({
                        'origen': 'PJF Amparo',
                        'idExterno': id_ext,
                        'neun': str(it.get('neun') or ''),
                        'numero': str(num),
                        'juzgado': str(it.get('organo_jurisdiccional') or it.get('organo') or it.get('juzgado') or 'Órgano PJF'),
                        'partes': ' '.join(str(it.get(k) or '') for k in ('parte', 'quejoso', 'cliente', 'partes', 'actora', 'asunto')),
                        'resumen': str(it.get('tipo') or it.get('asunto') or 'Amparo federal PJF'),
                        'textoAcuerdos': str(it.get('asunto') or ''),
                    })
            except Exception:
                continue
    return registros


def _clave_exp_central(exp):
    return f"{exp.get('cuadernillo','')}|{exp.get('juzgadoCodigo','')}|{exp.get('numero','')}"


@app.get('/api/enlaces/estado')
@auth
def api_enlaces_estado():
    mon_path = _buscar_monitor_db()
    mon_total = 0
    if mon_path:
        try:
            with sqlite3.connect(mon_path) as mc:
                mon_total = mc.execute('SELECT COUNT(*) FROM expedientes').fetchone()[0]
        except Exception:
            mon_total = 0
    pjf_regs = _leer_pjf_registros()
    return jsonify(
        monitor_disponible=bool(mon_path),
        monitor_total=mon_total,
        pjf_disponible=bool(pjf_regs),
        pjf_total=len(pjf_regs),
    )


@app.post('/api/enlaces/sincronizar-monitor')
@solo_admin
def api_enlaces_sincronizar_monitor():
    mon_path = _buscar_monitor_db()
    if not mon_path:
        return jsonify(ok=False, error='No se encontró tsj_independiente.db en la Mac.'), 404
    with db() as c:
        row = c.execute("SELECT value_json FROM app_state WHERE key='jurisdi_expedientes'").fetchone()
        exps = json.loads(row['value_json']) if row else []
        indice_num = {}
        for idx, e in enumerate(exps):
            nk = _norm_num_enlace(e.get('numero'))
            if nk:
                indice_num.setdefault(nk, []).append(idx)

        fusionados = 0
        acuerdos_agregados = 0
        with sqlite3.connect(mon_path) as mc:
            mc.row_factory = sqlite3.Row
            mon_exps = mc.execute('SELECT * FROM expedientes').fetchall()
            mon_acuerdos = mc.execute('SELECT * FROM acuerdos').fetchall()

        acuerdos_por_num = {}
        for ac in mon_acuerdos:
            nk = _norm_num_enlace(ac['numero_expediente'])
            acuerdos_por_num.setdefault(nk, []).append(dict(ac))

        for me in mon_exps:
            nk = _norm_num_enlace(me['numero_expediente'])
            candidatos_idx = indice_num.get(nk, [])
            if not candidatos_idx:
                continue
            juz_mon = _norm_txt_enlace(me['juzgado'])
            target_idx = candidatos_idx[0]
            if len(candidatos_idx) > 1 and juz_mon:
                for ci in candidatos_idx:
                    juz_c = _norm_txt_enlace(exps[ci].get('juzgadoNombre'))
                    if juz_c and (juz_c in juz_mon or juz_mon in juz_c):
                        target_idx = ci
                        break
            exp = exps[target_idx]
            hist = exp.setdefault('historial', [])
            folios_existentes = {str(h.get('folio') or '').strip() for h in hist if h.get('folio')}
            firmas_existentes = {
                (str(h.get('fechaPublicacion') or ''), str(h.get('estadoProcesal') or '').strip().lower())
                for h in hist
            }
            agregados_este = 0
            for ac in acuerdos_por_num.get(nk, []):
                folio = str(ac.get('folio') or '').strip()
                fecha = str(ac.get('fecha_acuerdo') or '').strip()
                extracto = str(ac.get('extracto') or '').strip()
                if folio and folio in folios_existentes:
                    continue
                if not folio and (fecha, extracto.lower()) in firmas_existentes:
                    continue
                hist.append({
                    'folio': folio,
                    'fechaPublicacion': fecha,
                    'estadoProcesal': extracto or 'Acuerdo TSJ Monitor',
                    'origen': 'TSJ Monitor',
                    'archivoLocal': ac.get('archivo_local') or '',
                })
                if folio:
                    folios_existentes.add(folio)
                firmas_existentes.add((fecha, extracto.lower()))
                agregados_este += 1
                acuerdos_agregados += 1
            if agregados_este > 0:
                fusionados += 1
            enlaces = exp.setdefault('enlaces', [])
            clave_mon = f"TSJ_MONITOR:{me['id']}"
            if not any(en.get('clave') == clave_mon for en in enlaces):
                enlaces.append({
                    'clave': clave_mon,
                    'origen': 'TSJ Monitor',
                    'numero': me['numero_expediente'],
                    'juzgado': _norm_txt_enlace(me['juzgado']).title() or 'TSJ Chihuahua',
                    'resumen': f"{me['total_acuerdos'] or 0} acuerdos en Monitor TSJ",
                })
        _guardar_estado(c, 'jurisdi_expedientes', exps, session['uid'])
    auditar('enlaces.sync_monitor', f'{fusionados}:{acuerdos_agregados}')
    return jsonify(ok=True, fusionados=fusionados, acuerdos_agregados=acuerdos_agregados, total_monitor=len(mon_exps))


@app.post('/api/enlaces/sugerencias')
@auth
def api_enlaces_sugerencias():
    body = request.get_json(silent=True) or {}
    num_base = _norm_num_enlace(body.get('numero'))
    tokens_base = (
        _tokens_nombre_enlace(body.get('clienteNombre'))
        | _tokens_nombre_enlace(body.get('parteActora'))
        | _tokens_nombre_enlace(body.get('parteDemandada'))
    )
    enlazados = {en.get('clave') for en in (body.get('enlaces') or []) if isinstance(en, dict)}
    descartados = set(body.get('enlacesDescartados') or [])
    clave_propia = f"{body.get('cuadernillo','')}|{body.get('juzgadoCodigo','')}|{body.get('numero','')}"

    sugerencias = []

    mon_path = _buscar_monitor_db()
    if mon_path:
        try:
            with sqlite3.connect(mon_path) as mc:
                mc.row_factory = sqlite3.Row
                for me in mc.execute('SELECT * FROM expedientes'):
                    clave = f"TSJ_MONITOR:{me['id']}"
                    if clave in enlazados or clave in descartados:
                        continue
                    n_mon = _norm_num_enlace(me['numero_expediente'])
                    score = 0
                    motivo = ''
                    if num_base and n_mon and num_base == n_mon:
                        score += 100
                        motivo = f"Coincide por número ({me['numero_expediente']})"
                    if score > 0:
                        sugerencias.append({
                            'clave': clave,
                            'origen': 'TSJ Monitor',
                            'numero': me['numero_expediente'],
                            'juzgado': re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', str(me['juzgado'] or ''))).strip(),
                            'resumen': f"{me['total_acuerdos'] or 0} acuerdos · Último: {me['fecha_ultimo_acuerdo'] or 'N/D'}",
                            'motivo': motivo,
                            'score': score,
                        })
        except Exception:
            pass

    for pjf in _leer_pjf_registros():
        clave = f"PJF:{pjf['idExterno']}"
        if clave in enlazados or clave in descartados:
            continue
        blob_pjf = _norm_txt_enlace(pjf['partes'] + ' ' + pjf['resumen'] + ' ' + pjf.get('textoAcuerdos', ''))
        t_pjf = _tokens_nombre_enlace(pjf['partes'] + ' ' + pjf['resumen'])
        comunes = sorted(tokens_base & t_pjf)
        score = 0
        motivo = ''
        if num_base and '/' in num_base and num_base in blob_pjf:
            score += 100
            motivo = f"Menciona el expediente {body.get('numero')} en PJF"
        elif len(comunes) >= 2:
            score += 50 + len(comunes) * 10
            motivo = 'Coincide por partes: ' + ', '.join(comunes[:3]).title()
        if score > 0:
            resumen_txt = pjf['resumen']
            if pjf['partes']:
                resumen_txt = f"Quejoso: {pjf['partes']} · {resumen_txt}"
            sugerencias.append({
                'clave': clave,
                'origen': 'PJF Amparo',
                'numero': pjf['numero'],
                'juzgado': pjf['juzgado'],
                'resumen': resumen_txt,
                'motivo': motivo,
                'score': score,
            })

    with db() as c:
        row = c.execute("SELECT value_json FROM app_state WHERE key='jurisdi_expedientes'").fetchone()
        exps = json.loads(row['value_json']) if row else []
        for e in exps:
            if _clave_exp_central(e) == clave_propia:
                continue
            clave = f"TSJ_CENTRAL:{_clave_exp_central(e)}"
            if clave in enlazados or clave in descartados:
                continue
            t_e = (
                _tokens_nombre_enlace(e.get('clienteNombre'))
                | _tokens_nombre_enlace(e.get('parteActora'))
                | _tokens_nombre_enlace(e.get('parteDemandada'))
            )
            comunes = sorted(tokens_base & t_e)
            if len(comunes) >= 2:
                sugerencias.append({
                    'clave': clave,
                    'origen': 'TSJ Relacionado',
                    'numero': f"{e.get('cuadernillo','')} {e.get('numero','')}".strip(),
                    'juzgado': e.get('juzgadoNombre') or '',
                    'resumen': e.get('clienteNombre') or e.get('parteActora') or '',
                    'motivo': 'Mismo cliente / partes: ' + ', '.join(comunes[:3]).title(),
                    'score': 40 + len(comunes) * 10,
                })

    sugerencias.sort(key=lambda x: x['score'], reverse=True)
    return jsonify(ok=True, sugerencias=sugerencias[:8])


@app.post('/api/enlaces/buscar-pjf')
@auth
def api_enlaces_buscar_pjf():
    body = request.get_json(silent=True) or {}
    q = _norm_txt_enlace(body.get('q') or '')
    enlazados = set(body.get('enlazados') or [])
    resultados = []
    for pjf in _leer_pjf_registros():
        clave = f"PJF:{pjf['idExterno']}"
        if clave in enlazados:
            continue
        blob = _norm_txt_enlace(
            f"{pjf['numero']} {pjf.get('neun','')} {pjf['partes']} {pjf['juzgado']} {pjf['resumen']}"
        )
        if q and q not in blob:
            tokens_q = [t for t in q.split() if t]
            if not tokens_q or not all(t in blob for t in tokens_q):
                continue
        resumen_txt = pjf['resumen']
        if pjf['partes']:
            resumen_txt = f"Quejoso: {pjf['partes']} · {resumen_txt}"
        resultados.append({
            'clave': clave,
            'origen': 'PJF Amparo',
            'numero': pjf['numero'],
            'juzgado': pjf['juzgado'],
            'resumen': resumen_txt,
        })
        if len(resultados) >= 15:
            break
    return jsonify(ok=True, resultados=resultados, pjf_disponible=bool(_buscar_pjf_db()))


def _resolver_archivos_locales(raw_val, base_dir=None):
    from urllib.parse import quote
    rutas = []
    if not raw_val:
        return []
    txt = str(raw_val).strip()
    if txt.startswith('['):
        try:
            arr = json.loads(txt)
            if isinstance(arr, list):
                rutas = [str(x).strip() for x in arr if str(x).strip()]
        except Exception:
            rutas = []
    elif txt:
        rutas = [txt]

    salida = []
    vistos = set()
    for r in rutas:
        p = Path(r).expanduser()
        if not p.is_file() and base_dir is not None:
            cand = Path(base_dir) / r
            if cand.is_file():
                p = cand
        if p.is_file():
            rp = str(p.resolve())
            if rp not in vistos:
                vistos.add(rp)
                salida.append({
                    'nombre': p.name,
                    'ruta': rp,
                    'url': f"/api/enlaces/archivo?ruta={quote(rp)}",
                })
    return salida


def _puerto_activo(puerto):
    import socket
    try:
        with socket.create_connection(('127.0.0.1', int(puerto)), timeout=0.35):
            return True
    except Exception:
        return False


@app.post('/api/enlaces/detalle')
@auth
def api_enlaces_detalle():
    body = request.get_json(silent=True) or {}
    clave = str(body.get('clave') or '').strip()
    if not clave:
        return jsonify(ok=False, error='Falta la clave del expediente'), 400

    detalle = {
        'clave': clave,
        'origen': 'Expediente',
        'numero': '',
        'juzgado': '',
        'partes': '',
        'acuerdos': [],
        'archivos': [],
        'appUrl': '',
        'appDisponible': False,
    }

    if clave.startswith('PJF:'):
        id_ext = clave[4:]
        pjf_db = _buscar_pjf_db()
        detalle['appUrl'] = 'http://127.0.0.1:8095'
        detalle['appDisponible'] = _puerto_activo(8095)
        if pjf_db:
            try:
                with sqlite3.connect(pjf_db) as pc:
                    pc.row_factory = sqlite3.Row
                    cols_ac = {r['name'] for r in pc.execute('PRAGMA table_info(acuerdos_pjf)').fetchall()}
                    row = pc.execute(
                        'SELECT neun, numero_expediente, parte, organo_jurisdiccional '
                        'FROM expedientes_pjf WHERE neun = ? OR numero_expediente = ? LIMIT 1',
                        (id_ext, id_ext),
                    ).fetchone()
                    if row:
                        detalle.update({
                            'origen': 'PJF Amparo',
                            'numero': str(row['numero_expediente'] or f"NEUN {row['neun']}"),
                            'juzgado': str(row['organo_jurisdiccional'] or 'Órgano PJF'),
                            'partes': str(row['parte'] or ''),
                        })
                        sel_cols = ['id', 'fecha_publicacion', 'fecha_auto', 'sintesis', 'resumen_ia']
                        if 'ruta_local' in cols_ac:
                            sel_cols.append('ruta_local')
                        if 'texto_ocr' in cols_ac:
                            sel_cols.append('texto_ocr')
                        rutas_vistas = set()
                        for ac in pc.execute(
                            f"SELECT {', '.join(sel_cols)} FROM acuerdos_pjf WHERE neun = ? ORDER BY id DESC LIMIT 12",
                            (str(row['neun'] or ''),),
                        ):
                            archs = _resolver_archivos_locales(ac['ruta_local'] if 'ruta_local' in ac.keys() else '', pjf_db.parent)
                            for a in archs:
                                if a['ruta'] not in rutas_vistas:
                                    rutas_vistas.add(a['ruta'])
                                    detalle['archivos'].append(a)
                            ocr_txt = str(ac['texto_ocr'] or '').strip() if 'texto_ocr' in ac.keys() else ''
                            detalle['acuerdos'].append({
                                'fecha': str(ac['fecha_publicacion'] or ac['fecha_auto'] or 'S/F'),
                                'titulo': str(ac['sintesis'] or 'Acuerdo PJF'),
                                'resumen': str(ac['resumen_ia'] or ''),
                                'textoOcr': ocr_txt[:1200] if ocr_txt else '',
                                'archivos': archs,
                            })
                        return jsonify(ok=True, detalle=detalle)
            except Exception:
                pass
        for pjf in _leer_pjf_registros():
            if pjf['idExterno'] == id_ext:
                detalle.update({
                    'origen': 'PJF Amparo',
                    'numero': pjf['numero'],
                    'juzgado': pjf['juzgado'],
                    'partes': pjf['partes'],
                })
                if pjf['resumen']:
                    detalle['acuerdos'].append({'fecha': '', 'titulo': pjf['resumen'], 'resumen': '', 'archivos': []})
                return jsonify(ok=True, detalle=detalle)

    elif clave.startswith('TSJ_MONITOR:'):
        mon_id = clave.split(':', 1)[1]
        mon_path = _buscar_monitor_db()
        detalle['appUrl'] = 'http://127.0.0.1:5055'
        detalle['appDisponible'] = _puerto_activo(5055)
        if mon_path:
            try:
                with sqlite3.connect(mon_path) as mc:
                    mc.row_factory = sqlite3.Row
                    cols_ac = {r['name'] for r in mc.execute('PRAGMA table_info(acuerdos)').fetchall()}
                    me = mc.execute('SELECT * FROM expedientes WHERE id = ?', (mon_id,)).fetchone()
                    if me:
                        detalle.update({
                            'origen': 'TSJ Monitor',
                            'numero': str(me['numero_expediente'] or ''),
                            'juzgado': re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', str(me['juzgado'] or ''))).strip(),
                            'partes': str(me['actor'] or me['partes'] or '') if 'actor' in me.keys() or 'partes' in me.keys() else '',
                        })
                        sel_cols = ['fecha_acuerdo', 'extracto', 'folio']
                        if 'archivo_local' in cols_ac:
                            sel_cols.append('archivo_local')
                        if 'url_recurso' in cols_ac:
                            sel_cols.append('url_recurso')
                        rutas_vistas = set()
                        for ac in mc.execute(
                            f"SELECT {', '.join(sel_cols)} FROM acuerdos WHERE numero_expediente = ? ORDER BY id DESC LIMIT 12",
                            (me['numero_expediente'],),
                        ):
                            archs = _resolver_archivos_locales(ac['archivo_local'] if 'archivo_local' in ac.keys() else '', mon_path.parent)
                            for a in archs:
                                if a['ruta'] not in rutas_vistas:
                                    rutas_vistas.add(a['ruta'])
                                    detalle['archivos'].append(a)
                            folio_txt = f" · Folio {ac['folio']}" if ac['folio'] else ''
                            detalle['acuerdos'].append({
                                'fecha': str(ac['fecha_acuerdo'] or 'S/F') + folio_txt,
                                'titulo': str(ac['extracto'] or 'Acuerdo TSJ'),
                                'resumen': '',
                                'archivos': archs,
                                'urlRecurso': str(ac['url_recurso'] or '') if 'url_recurso' in ac.keys() else '',
                            })
                        return jsonify(ok=True, detalle=detalle)
            except Exception:
                pass

    elif clave.startswith('TSJ_CENTRAL:'):
        clave_obj = clave.split(':', 1)[1]
        with db() as c:
            row = c.execute("SELECT value_json FROM app_state WHERE key='jurisdi_expedientes'").fetchone()
            exps = json.loads(row['value_json']) if row else []
            for e in exps:
                if _clave_exp_central(e) == clave_obj:
                    detalle.update({
                        'origen': 'TSJ Relacionado',
                        'numero': f"{e.get('cuadernillo','')} {e.get('numero','')}".strip(),
                        'juzgado': e.get('juzgadoNombre') or '',
                        'partes': f"Actora: {e.get('parteActora') or '-'} · Demandada: {e.get('parteDemandada') or '-'}",
                    })
                    for h in reversed((e.get('historial') or [])[-12:]):
                        detalle['acuerdos'].append({
                            'fecha': str(h.get('fechaPublicacion') or 'S/F'),
                            'titulo': str(h.get('estadoProcesal') or h.get('archivoNombre') or 'Acuerdo'),
                            'resumen': '',
                            'archivos': [],
                            'urlRecurso': str(h.get('pdfUrl') or h.get('archivoUrl') or ''),
                        })
                    return jsonify(ok=True, detalle=detalle)

    return jsonify(ok=True, detalle=detalle)


@app.get('/api/enlaces/archivo')
@auth
def api_enlaces_archivo():
    ruta_raw = str(request.args.get('ruta') or '').strip()
    if not ruta_raw:
        abort(400)
    try:
        p = Path(ruta_raw).expanduser().resolve()
    except Exception:
        abort(400)
    if not p.is_file():
        abort(404)
    ext = p.suffix.lower()
    if ext not in {'.pdf', '.html', '.htm', '.txt', '.png', '.jpg', '.jpeg', '.docx'}:
        abort(403)
    home = Path.home().resolve()
    permitidos = [home, BASE.resolve()]
    if not any(str(p).startswith(str(base)) for base in permitidos):
        abort(403)
    mime = 'application/pdf' if ext == '.pdf' else None
    return send_file(p, mimetype=mime, as_attachment=False)


def _validar_ruta_local(ruta_raw):
    if not ruta_raw:
        return None
    try:
        p = Path(str(ruta_raw).strip()).expanduser().resolve()
    except Exception:
        return None
    if not p.exists():
        return None
    home = Path.home().resolve()
    if not any(str(p).startswith(str(base)) for base in [home, BASE.resolve()]):
        return None
    return p


@app.post('/api/enlaces/ejecutar-funcion')
@auth
def api_enlaces_ejecutar_funcion():
    import subprocess, sys, time
    body = request.get_json(silent=True) or {}
    accion = str(body.get('accion') or '').strip()

    if accion in ('mostrar_en_carpeta', 'abrir_archivo_local'):
        p = _validar_ruta_local(body.get('ruta'))
        if not p:
            clave = str(body.get('clave') or '')
            if clave.startswith('PJF:'):
                dbp = _buscar_pjf_db()
                p = dbp.parent if dbp else None
            elif clave.startswith('TSJ_MONITOR:'):
                dbp = _buscar_monitor_db()
                p = dbp.parent if dbp else None
        if not p or not p.exists():
            return jsonify(ok=False, error='No se encontró el archivo o carpeta local'), 404
        if sys.platform == 'darwin':
            if accion == 'mostrar_en_carpeta' and p.is_file():
                subprocess.Popen(['open', '-R', str(p)])
            else:
                subprocess.Popen(['open', str(p)])
            return jsonify(ok=True, mensaje='Mostrando archivo en tu carpeta' if p.is_file() else 'Carpeta abierta en Finder')
        return jsonify(ok=True, mensaje=f'Archivo disponible en: {p}')

    if accion == 'abrir_visor_pjf':
        url = 'http://127.0.0.1:8095'
        if _puerto_activo(8095):
            return jsonify(ok=True, url=url, mensaje='Visor PJF activo')
        pjf_db = _buscar_pjf_db()
        cand_dirs = [pjf_db.parent] if pjf_db else []
        cand_dirs += [Path.home() / 'pjf_limpio', Path.home() / 'Downloads' / 'pjf_limpio', BASE.parent / 'pjf_backend']
        for d in cand_dirs:
            script = Path(d) / 'visor_pjf.py'
            if script.is_file():
                py = Path(d) / '.venv' / 'bin' / 'python3'
                cmd = [str(py if py.is_file() else sys.executable), str(script)]
                subprocess.Popen(cmd, cwd=str(d), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                for _ in range(8):
                    if _puerto_activo(8095):
                        return jsonify(ok=True, url=url, mensaje='Visor PJF iniciado')
                    time.sleep(0.25)
                return jsonify(ok=True, url=url, mensaje='Iniciando Visor PJF…')
        return jsonify(ok=False, error='No se encontró visor_pjf.py en tu carpeta pjf_limpio'), 404

    if accion == 'abrir_tsj_monitor':
        url = 'http://127.0.0.1:5055'
        if _puerto_activo(5055):
            return jsonify(ok=True, url=url, mensaje='TSJ Monitor activo')
        mon_db = _buscar_monitor_db()
        cand_dirs = [mon_db.parent] if mon_db else []
        cand_dirs += [Path.home() / 'tsj_monitor_standalone', Path.home() / 'Downloads' / 'tsj_monitor_standalone']
        for d in cand_dirs:
            script = Path(d) / 'app_monitor.py'
            if script.is_file():
                py = Path(d) / '.venv' / 'bin' / 'python3'
                cmd = [str(py if py.is_file() else sys.executable), str(script)]
                subprocess.Popen(cmd, cwd=str(d), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                for _ in range(8):
                    if _puerto_activo(5055):
                        return jsonify(ok=True, url=url, mensaje='TSJ Monitor iniciado')
                    time.sleep(0.25)
                return jsonify(ok=True, url=url, mensaje='Iniciando TSJ Monitor…')
        return jsonify(ok=False, error='No se encontró app_monitor.py en tu carpeta tsj_monitor_standalone'), 404

    if accion in ('actualizar_pjf', 'descargar_pdfs_pjf', 'extraer_ocr_pjf'):
        mapa = {
            'actualizar_pjf': 'acuerdos_pjf.py',
            'descargar_pdfs_pjf': 'descargar_pdfs.py',
            'extraer_ocr_pjf': 'extraer_ocr.py',
        }
        pjf_db = _buscar_pjf_db()
        cand_dirs = [pjf_db.parent] if pjf_db else []
        cand_dirs += [Path.home() / 'pjf_limpio', Path.home() / 'Downloads' / 'pjf_limpio']
        for d in cand_dirs:
            script = Path(d) / mapa[accion]
            if script.is_file():
                py = Path(d) / '.venv' / 'bin' / 'python3'
                cmd = [str(py if py.is_file() else sys.executable), str(script)]
                subprocess.Popen(cmd, cwd=str(d), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return jsonify(ok=True, mensaje=f"Ejecutando {mapa[accion]} en segundo plano…")
        return jsonify(ok=False, error=f"No se encontró {mapa[accion]} en pjf_limpio"), 404

    return jsonify(ok=False, error='Acción no soportada'), 400


@app.post('/api/enlaces/accion')
@auth
def api_enlaces_accion():
    body = request.get_json(silent=True) or {}
    accion = body.get('accion')
    clave_exp = body.get('claveExp')
    enlace = body.get('enlace') or {}
    clave_enlace = enlace.get('clave') or body.get('claveEnlace')
    if not clave_exp or not clave_enlace or accion not in ('vincular', 'desvincular', 'descartar'):
        return jsonify(error='Parámetros inválidos'), 400
    with db() as c:
        row = c.execute("SELECT value_json FROM app_state WHERE key='jurisdi_expedientes'").fetchone()
        exps = json.loads(row['value_json']) if row else []
        actualizado = None
        for e in exps:
            if _clave_exp_central(e) == clave_exp:
                enlaces = e.setdefault('enlaces', [])
                descartados = e.setdefault('enlacesDescartados', [])
                if accion == 'vincular':
                    if not any(en.get('clave') == clave_enlace for en in enlaces):
                        enlaces.append(enlace)
                    if clave_enlace in descartados:
                        descartados.remove(clave_enlace)
                elif accion == 'desvincular':
                    e['enlaces'] = [en for en in enlaces if en.get('clave') != clave_enlace]
                elif accion == 'descartar':
                    if clave_enlace not in descartados:
                        descartados.append(clave_enlace)
                actualizado = e
                break
        if actualizado is None:
            return jsonify(error='Expediente no encontrado'), 404
        _guardar_estado(c, 'jurisdi_expedientes', exps, session['uid'])
    return jsonify(ok=True, enlaces=actualizado.get('enlaces', []), enlacesDescartados=actualizado.get('enlacesDescartados', []))


def _planificador():
    """Ejecuta la sincronizacion a las 8, 12 y 16 h (hora del equipo) si esta configurada."""
    ultimo = None
    while True:
        time.sleep(30)
        try:
            ahora = datetime.now()
            ranura = (ahora.date(), ahora.hour)
            if ahora.hour in (8, 12, 16) and ranura != ultimo:
                cfg = leer_cfg_tsj()
                if cfg.get('auto', True) and not tsj_sync.rep_cfg_vacia(cfg):
                    ultimo = ranura
                    iniciar_sync('programado')
        except Exception as e:
            print('planificador:', e, flush=True)


def main():
    if '--reset-admin' in sys.argv:
        with db() as c:
            c.execute("UPDATE users SET pass_hash=NULL, must_change=0, failed=0, locked_until=0, epoch=epoch+1 WHERE usuario='admin'")
        print('Contraseña del administrador borrada. En el próximo ingreso se le pedirá crear una nueva.')
        return
    preparar_codigo_inicial()
    if (os.environ.get('JURISDI_SCHEDULER') or os.environ.get('JARM_SCHEDULER') or '1') == '1':
        threading.Thread(target=_planificador, daemon=True).start()
    port = int(os.environ.get('PORT', '5000'))
    print('JURISDI Central en http://%s:%d   (datos en %s)' % (HOST, port, DATA), flush=True)
    app.run(host=HOST, port=port, threaded=True)


def _arranque_pendientes():
    """Al encender la maquina, si hay expedientes que nunca se han sincronizado, sigue solo (sin tocar la pagina)."""
    time.sleep(int(os.environ.get('JURISDI_ARRANQUE_ESPERA') or os.environ.get('JARM_ARRANQUE_ESPERA') or '20'))
    try:
        prog = _leer_prog()
        if any(_clave_it(it) not in prog for it in expedientes_para_sync()):
            iniciar_sync('arranque')
    except Exception:
        pass



@app.route('/api/bigquery/sync', methods=['POST', 'OPTIONS'])
def _bq_sync_route():
    if request.method == 'OPTIONS': return ('', 204)
    import subprocess
    r = subprocess.run(['python3', '/Users/javy/Desktop/rmja-firebase/bigquery_sync.py'], capture_output=True, text=True)
    return jsonify({'ok': r.returncode == 0, 'mensaje': r.stdout.strip() or r.stderr.strip()})


def _leer_pjf_fs():
    fs = _get_fs()
    if not fs:
        return []
    try:
        out = []
        for d in fs.collection('pjf_amparos').stream():
            data = d.to_dict() or {}
            data.setdefault('neun', d.id)
            out.append(data)
        return out
    except Exception:
        return []

def _guardar_pjf_fs(data):
    fs = _get_fs()
    if not fs:
        return False
    try:
        doc_id = re.sub(r'[^A-Za-z0-9_-]', '_', str(data.get('neun') or data.get('numero_expediente') or '').strip())
        if not doc_id:
            return False
        fs.collection('pjf_amparos').document(doc_id).set(data, merge=True)
        return True
    except Exception:
        return False

@app.route('/api/pjf/buscar', methods=['GET'])
def api_pjf_buscar():
    q = (request.args.get('q') or '').strip().lower()
    registros = (_leer_pjf_registros() or []) + _leer_pjf_fs()
    if q:
        filtrados = []
        for r in registros:
            texto = ' '.join(str(r.get(k) or '') for k in (
                'neun', 'numero_expediente', 'parte', 'organo_jurisdiccional', 'sintesis', 'resumen_ia'
            )).lower()
            if q in texto:
                filtrados.append(r)
        registros = filtrados
    return jsonify(ok=True, total=len(registros), items=registros[:50])



try:
    from pjf_routes import pjf_bp, init_pjf_db
    init_pjf_db()
    app.register_blueprint(pjf_bp)
except Exception as _pjf_err:
    print("[PJF] Error cargando pjf_routes:", _pjf_err)


@app.route('/api/pjf/registrar', methods=['POST'])
def api_pjf_registrar():
    body = request.get_json(silent=True) or {}
    num = str(body.get('numero_expediente') or body.get('num') or '').strip()
    neun = str(body.get('neun') or num).strip()
    if not num and not neun:
        return jsonify(ok=False, error='Falta numero_expediente o neun'), 400
    doc = {
        'neun': neun,
        'numero_expediente': num or neun,
        'parte': str(body.get('parte') or '').strip(),
        'organo_jurisdiccional': str(body.get('organo_jurisdiccional') or body.get('organo') or '').strip(),
        'sintesis': str(body.get('sintesis') or '').strip(),
        'resumen_ia': str(body.get('resumen_ia') or '').strip(),
        'fecha_auto': str(body.get('fecha_auto') or '').strip(),
        'fecha_publicacion': str(body.get('fecha_publicacion') or '').strip(),
        'tipo_actuacion': str(body.get('tipo_actuacion') or '').strip(),
        'ultima_actuacion': str(body.get('ultima_actuacion') or body.get('sintesis') or '').strip(),
        'origen': 'manual',
    }
    ok = _guardar_pjf_fs(doc)
    return jsonify(ok=ok, item=doc)

if __name__ == '__main__':
    main()
else:
    preparar_codigo_inicial()
    if (os.environ.get('JURISDI_AUTOARRANQUE') or os.environ.get('JARM_AUTOARRANQUE') or '1') == '1':
        threading.Thread(target=_arranque_pendientes, daemon=True).start()
    if (os.environ.get('JURISDI_SCHEDULER') or os.environ.get('JARM_SCHEDULER') or '1') == '1':
        threading.Thread(target=_planificador, daemon=True).start()
