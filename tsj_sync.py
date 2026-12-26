#!/usr/bin/env python3
"""RMJA - Conexion, descarga y sincronizacion con la consulta del TSJ.

Se usa de dos formas:
  * Desde el servidor RMJA (rmja_server_central.py) con el boton "Sincronizar ahora" o en horario.
  * Por linea de comandos:
      python tsj_sync.py --check                 diagnostico de conexion
      python tsj_sync.py --run                   descarga y guarda en la BD local
      python tsj_sync.py --run --remote URL --key CLAVE   (modo remoto: servidor RMJA en internet)
"""
import json, os, re, sys, time
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse, parse_qs, parse_qsl, urlencode

import requests
from bs4 import BeautifulSoup, Comment
import threading
_OCR_SEM = threading.Semaphore(2)                          # maximo 2 lecturas OCR a la vez (cuida la memoria)
_OCR_PAGINAS = int(os.environ.get('JARM_OCR_PAGINAS', '3'))   # hojas por promocion que se leen con OCR (0 = todas)

UA = ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) '
      'Chrome/124.0.0.0 Mobile Safari/537.36')
LOGIN_URL = 'https://www.tsj.gob.mx/aplicaciones/manager/index.php'


class TSJError(Exception):
    pass


class SesionExpirada(TSJError):
    pass


def log(x):
    print(datetime.now().strftime('%F %T'), x, flush=True)


def clean(s):
    return re.sub(r'\s+', ' ', s or '').strip()


def qv(u, n):
    return {k.lower(): v for k, v in parse_qs(urlparse(u).query).items()}.get(n.lower(), [''])[0]


def iso(s):
    for f in ('%d/%m/%Y', '%d/%m/%y'):
        try:
            return datetime.strptime(clean(s), f).date().isoformat()
        except Exception:
            pass
    return clean(s)


def fld(t, a, b=None):
    m = re.search(re.escape(a) + r'\s*(.*?)' + (('(?=' + re.escape(b) + ')') if b else '$'), t, re.I | re.S)
    return clean(m.group(1)) if m else ''


def decodificar(content, resp=None):
    try:
        return content.decode('utf-8')
    except UnicodeDecodeError:
        return content.decode('latin-1', 'replace')


# ---------- Analisis de paginas (misma logica del script original) ----------
def parse_data(doc):
    s = BeautifulSoup(doc, 'html.parser')
    n = s.select_one('#headerinfo')
    t = clean(n.get_text(' ', strip=True) if n else '')
    return {
        'tipo_juicio': fld(t, 'Juicio:', 'Legajo de archivo:'),
        'legajo': fld(t, 'Legajo de archivo:', 'Parte Actora:'),
        'parte_actora': fld(t, 'Parte Actora:', 'Parte Demandada:'),
        'parte_demandada': fld(t, 'Parte Demandada:'),
    }, s, bool(n)


def _num_paginas(td, hit):
    celda = hit.find_parent('td') if hit else None
    t = clean(celda.get_text(' ', strip=True)) if celda is not None else ''
    m = re.search(r'\[\s*(\d+)\s*p[aá]gina', t, re.I)
    return int(m.group(1)) if m else 0


def _slug_promo(path):
    """EDO/ABRAHAM/AB343438_1  ->  343438 (el folio numerico de la imagen)."""
    nombre = path.strip().rsplit('/', 1)[-1]          # AB343438_1
    m = re.search(r'[A-Z]+(\d+)_\d+$', nombre)
    return m.group(1) if m else ''


def _folio_clave(cvetrib, fecha, consecutivo, desc):
    """Folio sintetico para acuerdos de la nueva version (sin enlace): hash corto reproducible."""
    import hashlib
    datos = '%s|%s|%s|%s' % (cvetrib, fecha, consecutivo, desc[:60])
    return 'NV_' + hashlib.md5(datos.encode()).hexdigest()[:12]


def _descripcion_fila(td_list, hit, celda_directa=None):
    """Extrae la descripcion de texto de la fila, quitando el texto del enlace y la leyenda QR."""
    if celda_directa is not None:
        t = clean(celda_directa.get_text(' ', strip=True))
    elif hit is not None:
        celda = hit.find_parent('td')
        t = clean(celda.get_text(' ', strip=True)) if celda is not None else ''
    else:
        return ''
    t = re.split(r'Generar\s+c[oó]digo\s+QR|Accedido\s+v[ií]a', t, flags=re.I)[0]
    t = re.sub(r'\[\s*\d+\s*p[aá]gina\(s\)\s*\]\.?', '', t, flags=re.I)
    t = re.sub(r'\s+(ver(\s+(acuerdo|documento))?|abrir|descargar)\s*$', '', clean(t), flags=re.I)
    return clean(t)[:300]


def parse_hist(doc, base):
    """Lee el historial del TSJ; soporta la version antigua (con enlaces) y la nueva (sin enlaces, promociones en comentarios HTML)."""
    # El TSJ manda la etiqueta <TABLE ... BORDER=1<TR> sin cerrar (falta el '>' antes de <TR>).
    # Sin repararla, BeautifulSoup se traga la primera fila cuando esta trae un <a href> real.
    doc = re.sub(r'(<table\b[^<>]*)(<tr\b)', r'\1>\2', doc, flags=re.I)
    es_nueva = '<!-- ENTRO A NUEVA VERSION -->' in doc or ('<!-- promocion=' in doc and '<a href' not in doc)
    sp = BeautifulSoup(doc, 'html.parser')

    # cvetrib y numexp para armar URLs de descarga en la nueva version
    m_depto = re.search(r'Depto consulta[:\s]*(\d+)', doc)
    cvetrib_hist = m_depto.group(1).strip() if m_depto else ''
    m_num = re.search(r'[?&]numexp=(\d+)', base)
    numexp_hist = m_num.group(1) if m_num else ''
    base_dir = base[:base.rfind('historia.php')] if 'historia.php' in base else base

    out, seen = [], set()

    for tr in sp.find_all('tr'):
        tds = tr.find_all('td', recursive=False)
        if len(tds) < 3:
            continue

        consecutivo = clean(tds[0].get_text(' ', strip=True))
        fecha_txt = re.sub(r'[*<>b]', '', tds[2].get_text(' ', strip=True)).strip()
        fecha = iso(fecha_txt)

        # --- VERSION ANTIGUA: buscar enlace en cualquier celda ---
        if not es_nueva:
            hit, typ = None, ''
            for td in tds:
                for a in td.find_all('a', href=True):
                    h = a.get('href', '')
                    if 'img2pdf.php' in h or 'muestraimagen.php' in h:
                        hit, typ = a, 'promocion'
                        break
                    if 'textoacr' in h:
                        hit, typ = a, 'acuerdo'
                        break
                if hit:
                    break
            if not hit:
                # Fila sin enlace pero con descripcion: acuerdo sin texto publicado aun
                desc = ''
                for i in range(3, min(len(tds), 6)):
                    t = _descripcion_fila(tds, None, tds[i])
                    if t:
                        desc = t
                        break
                if not desc or not fecha:
                    continue
                fol = _folio_clave('', fecha, consecutivo, desc)
                if fol in seen:
                    continue
                seen.add(fol)
                out.append({'folio': fol, 'fecha': fecha, 'descripcion': desc[:300],
                            'tipo_doc': 'acuerdo', 'url': '', 'paginas': 0})
                continue
            href = hit.get('href', '')
            fol = ''
            for param in ('folio', 'ID_ACUERDO', 'id_acuerdo'):
                v = re.search(r'[?&]%s=([^&]+)' % param, href, re.I)
                if v:
                    fol = v.group(1)
                    break
            if not fol:
                fol = re.search(r'[=&](\d+)', href)
                fol = fol.group(1) if fol else ''
            if not fol or (typ, fol) in seen:
                continue
            seen.add((typ, fol))
            u = urljoin(base, href)
            m_pag = re.search(r'\[(\d+)\s*p[aá]gina', str(tds), re.I)
            out.append({'folio': fol, 'fecha': fecha,
                        'descripcion': _descripcion_fila(tds, hit),
                        'tipo_doc': typ, 'url': u,
                        'paginas': int(m_pag.group(1)) if m_pag else 0})
            continue

        # --- NUEVA VERSION: identificar por comentario <!-- promocion= --> ---
        tr_raw = str(tr)
        promo_m = re.search(r'<!--\s*promocion=\s*(\S+?)\s*-->', tr_raw, re.I)

        if promo_m:
            path = promo_m.group(1)
            fol = _slug_promo(path)
            if not fol or fol in seen:
                continue
            seen.add(fol)
            m_pag = re.search(r'\[(\d+)\s*p[aá]gina', str(tds), re.I)
            paginas = int(m_pag.group(1)) if m_pag else 1
            # URL de descarga: muestraimagen.php?folio=343438&trib=30121000101&pagina=1&numexp=132486&tp=2
            if fol and cvetrib_hist and numexp_hist:
                url_p = urljoin(base_dir, 'muestraimagen.php?folio=%s&trib=%s&pagina=1&numexp=%s&tp=2'
                                % (fol, cvetrib_hist, numexp_hist))
            else:
                url_p = ''
            desc_celdas = clean(tds[3].get_text(' ', strip=True)) if len(tds) > 3 else ''
            desc = re.sub(r'\[\s*\d+\s*p[aá]gina\(s\)\s*\]\.?', '', desc_celdas, flags=re.I).strip() or 'PROMOCION'
            out.append({'folio': fol, 'fecha': fecha, 'descripcion': desc[:300],
                        'tipo_doc': 'promocion', 'url': url_p, 'paginas': paginas})
        else:
            # Acuerdo sin comentario de promocion en la nueva version: puede traer
            # un enlace real a textoacr.php/textoacr2.php (algunos juzgados los siguen mandando asi)
            if len(tds) < 4:
                continue
            hit = None
            for td in tds:
                for a in td.find_all('a', href=True):
                    h = a.get('href', '')
                    if 'textoacr' in h:
                        hit = a
                        break
                if hit is not None:
                    break
            if hit is not None:
                href = hit.get('href', '')
                fol = ''
                for param in ('folio', 'ID_ACUERDO', 'id_acuerdo'):
                    v = re.search(r'[?&]%s=([^&]+)' % param, href, re.I)
                    if v:
                        fol = v.group(1)
                        break
                if not fol:
                    fol = re.search(r'[=&](\d+)', href)
                    fol = fol.group(1) if fol else ''
                if fol and ('acuerdo', fol) not in seen:
                    seen.add(('acuerdo', fol))
                    out.append({'folio': fol, 'fecha': fecha,
                                'descripcion': _descripcion_fila(tds, hit),
                                'tipo_doc': 'acuerdo', 'url': urljoin(base, href), 'paginas': 0})
                    continue
            desc_raw = clean(tds[3].get_text(' ', strip=True))
            desc = re.split(r'Generar\s+c[oó]digo\s+QR|Accedido\s+v[ií]a', desc_raw, flags=re.I)[0]
            desc = re.sub(r'\[\s*\d+\s*p[aá]gina\(s\)\s*\]\.?', '', desc, flags=re.I)
            desc = clean(desc)
            if not desc or not fecha:
                continue
            fol = _folio_clave(cvetrib_hist, fecha, consecutivo, desc)
            if fol in seen:
                continue
            seen.add(fol)
            out.append({'folio': fol, 'fecha': fecha, 'descripcion': desc[:300],
                        'tipo_doc': 'acuerdo', 'url': '', 'paginas': 0})

    return out


# ---------- Conexion ----------
def nueva_sesion(cfg):
    cookie = (os.environ.get('JARM_TSJ_COOKIE') or cfg.get('cookie') or '').strip()
    s = requests.Session()
    s.headers.update({'User-Agent': UA})
    if cookie:
        s.headers['Cookie'] = cookie
    s.verify = bool(cfg.get('verify_ssl', True))
    return s, bool(cookie)


def credenciales(cfg):
    u = (os.environ.get('JARM_TSJ_USER') or cfg.get('usuario') or '').strip()
    p = os.environ.get('JARM_TSJ_PASS') or cfg.get('password') or ''
    return u, p


def tiene_credenciales(cfg):
    u, p = credenciales(cfg)
    return bool(u and p)


def login_url(cfg):
    return (os.environ.get('JARM_TSJ_LOGIN') or cfg.get('login_url') or LOGIN_URL).strip()


def _form_login(soup):
    for f in soup.find_all('form'):
        if f.find('input', attrs={'type': re.compile(r'^password$', re.I)}):
            return f
    return None


def _mensaje_error(soup):
    for el in soup.find_all(True, class_=re.compile(r'alert|error|danger|invalid|msg|mensaje', re.I)):
        t = re.sub(r'\s+', ' ', el.get_text(' ', strip=True))
        if t:
            return t[:160]
    return ''


def _textos_json(o, nivel=0):
    out = []
    if isinstance(o, dict):
        for k, v in o.items():
            if k != 'success':
                out += _textos_json(v, nivel + 1)
    elif isinstance(o, list):
        for v in o:
            out += _textos_json(v, nivel + 1)
    elif isinstance(o, str) and o.strip():
        out.append(o.strip())
    return out


def _login_extjs(s, r, html, usuario, clave):
    """El cuadro 'Acceso a Intranet' del TSJ es ExtJS: no hay <form>; index.js hace un POST por AJAX."""
    base = r.url
    destino, campo_user, campo_pass = None, 'empleado', 'contrasena'
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', html, re.I):
        if src.lower().split('?')[0].endswith('index.js'):
            try:
                js = decodificar(s.get(urljoin(base, src), timeout=30).content)
            except Exception:
                break
            m = re.search(r'url\s*:\s*[\'"]([^\'"]*(?:autoriz|login|entrar|acces|valid)[^\'"]*)[\'"]', js, re.I)
            destino = m.group(1) if m else 'resources/system/autorizar.php'
            nombres = re.findall(r"name\s*:\s*['\"](\w+)['\"]", js)
            campo_user = next((n for n in nombres if re.search(r'empleado|usuario|user', n, re.I)), campo_user)
            campo_pass = next((n for n in nombres if re.search(r'contras|clave|pass', n, re.I)), campo_pass)
            break
    if not destino:
        raise TSJError('No encontre el formulario de inicio de sesion en %s (ni HTML ni ExtJS). '
                       'Revise la direccion de acceso.' % base)
    r2 = s.post(urljoin(base, destino), data={campo_user: usuario, campo_pass: clave},
                headers={'Referer': base, 'X-Requested-With': 'XMLHttpRequest',
                         'Accept': 'application/json, text/javascript, */*'}, timeout=30)
    r2.raise_for_status()
    txt = decodificar(r2.content).strip()
    try:
        res = json.loads(txt)
    except Exception:
        res = None
    if not isinstance(res, dict):
        raise TSJError('Respuesta inesperada del TSJ al iniciar sesion: ' + re.sub(r'\s+', ' ', txt)[:140])
    if res.get('success') not in (True, 'true', 1, '1'):
        msg = ' '.join(_textos_json(res))[:160]
        raise TSJError('El TSJ no acepto el usuario o la contrasena%s.' % ((': ' + msg) if msg else ''))
    for k in ('redirect', 'url', 'location', 'destino', 'page', 'pagina', 'link'):
        v = res.get(k)
        if isinstance(v, str) and v and not v.lower().startswith('javascript'):
            try:
                s.get(urljoin(base, v), timeout=30)
            except Exception:
                pass
            break
    return True


def iniciar_sesion(s, cfg):
    """Entra al TSJ; reintenta si el servidor corta la conexion."""
    for intento in range(4):
        try:
            return _iniciar_sesion_una_vez(s, cfg)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout, requests.exceptions.ChunkedEncodingError):
            if intento >= 3:
                raise
            time.sleep(1.5 * (intento + 1))


def _iniciar_sesion_una_vez(s, cfg):
    """Entra al TSJ con usuario y contrasena (detecta el formulario de acceso).
    Deja las cookies de sesion dentro de `s`. Lanza TSJError si no puede."""
    usuario, clave = credenciales(cfg)
    if not (usuario and clave):
        raise TSJError('Falta el usuario o la contrasena del TSJ.')
    url = login_url(cfg)
    s.headers.pop('Cookie', None)          # sesion nueva: no mezclar con una cookie vieja
    s.cookies.clear()
    r = s.get(url, timeout=30)
    r.raise_for_status()
    soup = BeautifulSoup(decodificar(r.content), 'html.parser')
    form = _form_login(soup)
    if not form:
        return _login_extjs(s, r, decodificar(r.content), usuario, clave)
    datos, candidatos, campo_pass, submit = {}, [], None, None
    for inp in form.find_all(['input', 'select', 'textarea']):
        nombre = inp.get('name')
        if not nombre:
            continue
        tipo = (inp.get('type') or 'text').lower()
        if tipo == 'password':
            campo_pass = campo_pass or nombre
        elif tipo in ('submit', 'image', 'button'):
            if submit is None and tipo == 'submit':
                submit = (nombre, inp.get('value', ''))
        elif tipo in ('checkbox', 'radio'):
            if inp.has_attr('checked'):
                datos[nombre] = inp.get('value', 'on')
        elif tipo == 'hidden':
            datos[nombre] = inp.get('value', '')
        elif tipo in ('text', 'email', 'tel', 'number', 'search'):
            candidatos.append(nombre)
            datos[nombre] = inp.get('value', '')
    if not campo_pass:
        raise TSJError('El formulario de acceso no tiene campo de contrasena reconocible.')
    campo_user = next((c for c in candidatos if re.search(r'usu|user|login|correo|mail|cuenta|nombre', c, re.I)), None) \
        or (candidatos[0] if candidatos else None)
    if not campo_user:
        raise TSJError('El formulario de acceso no tiene campo de usuario reconocible.')
    datos[campo_user], datos[campo_pass] = usuario, clave
    if submit:
        datos[submit[0]] = submit[1]
    destino = urljoin(r.url, form.get('action') or r.url)
    metodo = (form.get('method') or 'get').lower()
    cab = {'Referer': r.url}
    if metodo == 'post':
        r2 = s.post(destino, data=datos, headers=cab, timeout=30, allow_redirects=True)
    else:
        r2 = s.get(destino, params=datos, headers=cab, timeout=30, allow_redirects=True)
    r2.raise_for_status()
    soup2 = BeautifulSoup(decodificar(r2.content), 'html.parser')
    if _form_login(soup2):
        msg = _mensaje_error(soup2)
        raise TSJError('El TSJ no acepto el usuario o la contrasena%s.' % ((': ' + msg) if msg else ''))
    return True


def base_url(cfg):
    u = (os.environ.get('JARM_TSJ_URL') or cfg.get('base_url') or '').strip()
    if not u:
        return ''
    return u.rstrip('/') + '/'


def parece_login(texto, url=''):
    t = (texto or '').lower()
    if '#headerinfo' in t or 'id="headerinfo"' in t or "id='headerinfo'" in t:
        return False
    return bool(re.search(r'type=["\']?password', t)) or 'login' in (url or '').lower() or 'iniciar sesi' in t


def formatos_numexp(numero):
    n = str(numero).strip()
    n = re.sub(r'^(\d+)\s*/\s*(20\d\d)$', lambda m: '%s/%s' % (m.group(1), m.group(2)[2:]), n)   # 574/2025 -> 574/25
    return {
        'digitos': re.sub(r'\D', '', n),
        'tal_cual': n,
        'guion': re.sub(r'\s+', '', n).replace('/', '-'),
    }


def plantilla_query(cfg):
    """Parametros de la direccion de consulta tal como el usuario la pego (p. ej. datos.php?DISTRITO=13&cvetrib=&TRIBUNAL=...).
    Sirve de plantilla: por cada expediente solo cambian DISTRITO, TRIBUNAL, tipocua y numexp."""
    u = (os.environ.get('JARM_TSJ_URL') or cfg.get('base_url') or '').strip()
    return parse_qsl(urlparse(u).query, keep_blank_values=True) if u else []


def armar_params(plantilla, trib, cuad, numexp, distrito=None):
    valores = {'tribunal': trib, 'tipocua': cuad, 'numexp': numexp, 'cvetrib': trib}
    if distrito not in (None, ''):
        valores['distrito'] = str(distrito)
    params, usados = [], set()
    if plantilla:
        for k, v in plantilla:
            kl = k.lower()
            if kl in valores:
                params.append((k, valores[kl]))
                usados.add(kl)
            else:
                params.append((k, v))            # cvetrib y cualquier otro: se respeta lo pegado
    else:
        params = [('cvetrib', trib)]
    nombres = {'tribunal': 'TRIBUNAL', 'tipocua': 'tipocua', 'numexp': 'numexp', 'distrito': 'DISTRITO', 'cvetrib': 'cvetrib'}
    for kl, v in valores.items():
        if kl not in usados:
            params.append((nombres[kl], v))
    if not any(k.lower() == 'btnbuscar' for k, _ in params):
        params.append(('btnBuscar', 'Buscar'))
    return params


def consultar_datos(s, base, trib, cuad, numexp, timeout=60, distrito=None, plantilla=None):
    r = s.get(urljoin(base, 'datos.php'), params=armar_params(plantilla, trib, cuad, numexp, distrito),
              timeout=timeout)
    r.raise_for_status()
    html = decodificar(r.content)
    gen, soup, hay_header = parse_data(html)
    if not hay_header and parece_login(html, r.url):
        raise SesionExpirada('El TSJ pidio iniciar sesion: la sesion vencio o la cookie es incorrecta.')
    return r, gen, soup, hay_header


def check_connection(cfg, muestra=None):
    """Diagnostico paso a paso. Nunca lanza excepciones: devuelve un informe."""
    pasos = []
    rep = {'ok': False, 'pasos': pasos, 'formato_numexp': None, 'hora': datetime.now().isoformat(timespec='seconds')}

    def paso(nombre, ok, detalle, ayuda=''):
        pasos.append({'nombre': nombre, 'ok': ok, 'detalle': detalle, 'ayuda': ayuda})
        return ok

    base = base_url(cfg)
    s, hay_cookie = nueva_sesion(cfg)
    if not paso('Direccion de consulta', bool(base) and base.startswith('http'),
                base or 'No configurada', 'Escriba la direccion base de la consulta del TSJ (termina antes de datos.php).'):
        return rep
    con_login = tiene_credenciales(cfg)
    if con_login:
        try:
            iniciar_sesion(s, cfg)
            paso('Inicio de sesion en el TSJ', True, 'Usuario %s autenticado' % credenciales(cfg)[0])
            hay_cookie = True
        except requests.exceptions.RequestException as e:
            paso('Inicio de sesion en el TSJ', False, 'No se pudo conectar: ' + str(e)[:160],
                 'Revise su internet, la direccion de acceso o si el TSJ requiere VPN.')
            return rep
        except TSJError as e:
            paso('Inicio de sesion en el TSJ', False, str(e), 'Revise usuario, contrasena y la direccion de acceso.')
            return rep
    else:
        paso('Cookie de sesion TSJ', hay_cookie, 'Guardada' if hay_cookie else 'No hay cookie',
             'Escriba usuario y contrasena del TSJ (recomendado) o pegue la cookie de sesion.')
    t0 = time.time()
    try:
        r = s.get(base, timeout=25, allow_redirects=True)
    except requests.exceptions.SSLError as e:
        paso('Conexion segura (HTTPS)', False, 'Error de certificado: ' + str(e)[:160],
             'Si el sitio del TSJ tiene certificado incompleto, desmarque "Verificar certificado SSL" en la configuracion.')
        return rep
    except requests.exceptions.ConnectTimeout:
        paso('Conexion', False, 'Tiempo agotado al conectar',
             'El TSJ puede ser accesible solo desde la red del despacho o por VPN. Pruebe desde esa red.')
        return rep
    except requests.exceptions.ConnectionError as e:
        paso('Conexion', False, 'No se pudo conectar: ' + str(e)[:160],
             'Revise la direccion, su internet o si el TSJ requiere VPN/intranet.')
        return rep
    except Exception as e:
        paso('Conexion', False, 'Error: ' + str(e)[:160])
        return rep
    ms = int((time.time() - t0) * 1000)
    paso('Conexion', True, 'HTTP %s en %d ms (%s)' % (r.status_code, ms, urlparse(r.url).netloc))
    html = decodificar(r.content)
    if r.status_code >= 400:
        paso('Respuesta de la consulta', False, 'El servidor respondio HTTP %s' % r.status_code,
             'Revise la ruta de consulta; probablemente la direccion base no es la correcta.' if r.status_code == 404 else '')
        return rep
    if parece_login(html, r.url):
        paso('Sesion TSJ', False, 'El TSJ muestra pantalla de inicio de sesion',
             'La cookie vencio o no corresponde. Inicie sesion otra vez en el TSJ y copie la cookie nueva.')
    else:
        paso('Sesion TSJ', True, 'La pagina de consulta abre sin pedir inicio de sesion')

    if muestra:
        trib = re.sub(r'\D', '', str(muestra.get('clave_juzgado', '')))
        cuad = str(muestra.get('cuadernillo', 'E')).upper()
        funciono = []
        for nombre, valor in formatos_numexp(muestra.get('expediente', '')).items():
            if not valor:
                continue
            try:
                _, gen, _, hay = consultar_datos(s, base, trib, cuad, valor, timeout=40, distrito=muestra.get('distrito'), plantilla=plantilla_query(cfg))
            except SesionExpirada as e:
                paso('Consulta de expediente de prueba', False, str(e), 'Copie una cookie nueva.')
                return rep
            except Exception as e:
                paso('Consulta de expediente de prueba (%s)' % nombre, False, str(e)[:160])
                continue
            if hay:
                funciono.append(nombre)
                paso('Consulta de expediente de prueba (%s)' % nombre, True,
                     'Encontrado: %s' % (gen.get('tipo_juicio') or 'sin tipo de juicio'))
                break
            else:
                paso('Consulta de expediente de prueba (%s)' % nombre, False, 'La pagina respondio sin datos del expediente')
        if funciono:
            rep['formato_numexp'] = funciono[0]
        else:
            return rep
    rep['ok'] = all(p['ok'] for p in pasos if p['nombre'] != 'Cookie de sesion TSJ') and hay_cookie
    if not hay_cookie and all(p['ok'] for p in pasos if p['nombre'] != 'Cookie de sesion TSJ'):
        rep['ok'] = False
    return rep


# ---------- Descarga de documentos ----------
def _slug(x):
    return re.sub(r'[^A-Za-z0-9._-]+', '-', str(x)).strip('-') or 'x'


def _texto_pdf(data):
    try:
        import io
        from pypdf import PdfReader
        rd = PdfReader(io.BytesIO(data))
        return '\n'.join((p.extract_text() or '') for p in rd.pages).strip()
    except Exception:
        return ''


def _texto_docx(data):
    try:
        import io
        from docx import Document
        doc = Document(io.BytesIO(data))
        return '\n'.join(p.text for p in doc.paragraphs).strip()
    except Exception:
        return ''


def _jpeg_info(data):
    """(ancho, alto, componentes) de un JPEG."""
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        m = data[i + 1]
        if m in (0xC0, 0xC1, 0xC2):
            return int.from_bytes(data[i + 7:i + 9], 'big'), int.from_bytes(data[i + 5:i + 7], 'big'), data[i + 9]
        if m == 0xD8 or m == 0x01 or 0xD0 <= m <= 0xD7 or m == 0xFF:
            i += 2 if m != 0xFF else 1
            continue
        i += 2 + int.from_bytes(data[i + 2:i + 4], 'big')
    raise ValueError('JPEG no valido')


def pdf_de_jpegs(jpegs):
    """Arma un PDF con una hoja por JPEG, sin librerias externas."""
    out, offs = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'), {}
    n = len(jpegs)

    def obj(num, contenido):
        offs[num] = len(out)
        out.extend(b'%d 0 obj\n' % num + contenido + b'\nendobj\n')
    obj(1, b'<< /Type /Catalog /Pages 2 0 R >>')
    obj(2, b'<< /Type /Pages /Kids [' + b' '.join(b'%d 0 R' % (3 + 3 * i) for i in range(n)) + b'] /Count %d >>' % n)
    for i, data in enumerate(jpegs):
        w, h, comp = _jpeg_info(data)
        pw, ph = 595, max(1, round(h * 595 / w))
        cs = {1: b'/DeviceGray', 4: b'/DeviceCMYK'}.get(comp, b'/DeviceRGB')
        pg, ct, im = 3 + 3 * i, 4 + 3 * i, 5 + 3 * i
        obj(pg, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /XObject << /Im0 %d 0 R >> >> /Contents %d 0 R >>' % (pw, ph, im, ct))
        flujo = b'q %d 0 0 %d 0 0 cm /Im0 Do Q' % (pw, ph)
        obj(ct, b'<< /Length %d >>\nstream\n' % len(flujo) + flujo + b'\nendstream')
        obj(im, b'<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n'
            % (w, h, cs, len(data)) + data + b'\nendstream')
    xref = len(out)
    total = 3 + 3 * n
    out.extend(b'xref\n0 %d\n0000000000 65535 f \n' % total)
    for num in range(1, total):
        out.extend(b'%010d 00000 n \n' % offs[num])
    out.extend(b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (total, xref))
    return bytes(out)


def _a_jpeg(data):
    if data[:2] == b'\xff\xd8':
        return data
    try:
        from PIL import Image
        import io
        buf = io.BytesIO()
        Image.open(io.BytesIO(data)).convert('RGB').save(buf, 'JPEG', quality=88)
        return buf.getvalue()
    except ImportError:
        raise RuntimeError('Las hojas no vienen en JPEG y falta Pillow: ejecute  pkg install -y python-pillow')


def _promocion_a_pdf(s, html, url_visor, mov):
    """El TSJ muestra las promociones como imagenes (imagen.php?...&pagina=N). Se bajan todas las hojas y se juntan en un PDF."""
    m = re.search(r'imagen\.php\?[^"\'\s>]+', html, re.I)
    if not m:
        return None
    base_q = {k: v[0] for k, v in parse_qs(urlparse(m.group(0).replace('&amp;', '&')).query).items()}
    visto = [int(x) for x in re.findall(r'pagina=(\d+)', html, re.I)]
    paginas = int(mov.get('paginas') or 0) or max(visto or [1])
    explorar = not mov.get('paginas')                 # sin dato de paginas: seguir hasta que ya no haya hoja
    from concurrent.futures import ThreadPoolExecutor
    def _bajar_hoja(num):
        for tam in ('1200', '900', base_q.get('tam') or '700'):
            q = dict(base_q, pagina=str(num), tam=tam)
            r = s.get(urljoin(url_visor, 'imagen.php?' + urlencode(q)), timeout=(10, 35))
            if r.status_code == 200 and (r.headers.get('Content-Type', '').lower().startswith('image/') or r.content[:2] in (b'\xff\xd8', b'\x89P', b'GI')):
                return num, _a_jpeg(r.content)
        return num, None

    hojas, max_p = [], (60 if explorar else paginas)
    with ThreadPoolExecutor(max_workers=4) as ex:
        if not explorar:
            for num, data in sorted(ex.map(_bajar_hoja, range(1, max_p + 1)), key=lambda x: x[0]):
                if data is None:
                    raise RuntimeError('No se pudo descargar la hoja %d de la promocion.' % num)
                hojas.append(data)
        else:
            k = 1
            while k <= max_p:
                lote = list(range(k, min(k + 4, max_p + 1)))
                res = sorted(ex.map(_bajar_hoja, lote), key=lambda x: x[0])
                fin = False
                for num, data in res:
                    if data is None:
                        if num == 1:
                            raise RuntimeError('No se pudo descargar la hoja 1 de la promocion.')
                        fin = True
                        break
                    hojas.append(data)
                if fin:
                    break
                k += 4
    import shutil, subprocess, tempfile
    txt = ''
    if os.environ.get('JARM_SKIP_OCR', '1') != '1' and shutil.which('tesseract'):
        for b in (hojas[:_OCR_PAGINAS] if _OCR_PAGINAS > 0 else hojas):
            try:
                with tempfile.NamedTemporaryFile(suffix='.jpg') as tmp:
                    tmp.write(b); tmp.flush()
                    with _OCR_SEM:
                        txt += subprocess.run(['tesseract', tmp.name, 'stdout', '-l', 'spa', '--psm', '6'], capture_output=True, text=True,
                                              env=dict(os.environ, OMP_THREAD_LIMIT='1')).stdout + '\n'
            except Exception:
                pass
    return (pdf_de_jpegs(hojas), txt.strip()) if hojas else (None, '')


def descargar_documento(s, mov, carpeta):
    """Descarga un acuerdo/promocion a `carpeta`. Devuelve (ruta_relativa_o_vacio, texto)."""
    carpeta.mkdir(parents=True, exist_ok=True)
    pref = '%s_%s' % (mov['tipo_doc'], _slug(mov['folio']))
    for ext in ('.pdf', '.html', '.jpg', '.png', '.tif', '.bin'):
        f = carpeta / (pref + ext)
        if f.exists():
            if ext == '.html' and mov['tipo_doc'] == 'promocion' and b'imagen.php' in f.read_bytes().lower():
                break                              # visor de imagenes guardado antes: rehacerlo como PDF
            t = carpeta / (pref + '.txt')
            return f.name, (t.read_text(encoding='utf-8') if t.exists() else '')
    r = s.get(mov['url'], timeout=(15, 90))
    r.raise_for_status()
    data, ct = r.content, r.headers.get('Content-Type', '').lower()
    texto = ''
    if data[:4] == b'%PDF':
        ext, texto = '.pdf', _texto_pdf(data)
    elif ct.startswith('image/'):
        ext = {'image/jpeg': '.jpg', 'image/png': '.png', 'image/tiff': '.tif'}.get(ct.split(';')[0], '.bin')
    elif 'wordprocessingml.document' in ct or (data[:4] == b'PK\x03\x04' and b'word/' in data[:4096]):
        ext, texto = '.docx', _texto_docx(data)
    elif 'msword' in ct or data[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        ext, texto = '.doc', ''
    else:
        html = decodificar(data)
        if parece_login(html, r.url):
            raise SesionExpirada('El TSJ pidio iniciar sesion al descargar el documento.')
        pdf, txt_ocr = _promocion_a_pdf(s, html, r.url, mov) if re.search(r'imagen\.php', html, re.I) else (None, '')
        if pdf:
            (carpeta / (pref + '.pdf')).write_bytes(pdf)
            (carpeta / (pref + '.txt')).write_text(txt_ocr, encoding='utf-8')
            for viejo in (carpeta / (pref + '.html'),):
                if viejo.exists():
                    viejo.unlink()
            return pref + '.pdf', txt_ocr
        ext = '.html'
        sp = BeautifulSoup(html, 'html.parser')
        for x in sp(['script', 'style']):
            x.extract()
        texto = re.sub(r'\n{3,}', '\n\n', sp.get_text('\n')).strip()
    (carpeta / (pref + ext)).write_bytes(data)
    (carpeta / (pref + '.txt')).write_text(texto, encoding='utf-8')
    return pref + ext, texto


def bajar_uno(cfg, carpeta, mov):
    """Descarga bajo demanda un solo documento usando las credenciales o cookie configuradas."""
    s, hay = nueva_sesion(cfg)
    if tiene_credenciales(cfg):
        iniciar_sesion(s, cfg)
    elif not hay:
        raise TSJError('Falta el usuario y contrasena (o la cookie) del TSJ.')
    return descargar_documento(s, mov, Path(carpeta))


class _Incompleto(Exception):
    pass


def run_sync(cfg, items, docs_dir, progreso=None, pausa=0.0, detalle=None, por_resultado=None):
    """items: [{clave_juzgado, cuadernillo, expediente, distrito}]. Devuelve (resultados, errores).
    Rapido: expedientes y documentos en paralelo, sin pausas, con tope de tiempo (max_segundos, 100 por defecto)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    import threading
    from requests.adapters import HTTPAdapter
    base = base_url(cfg)
    if not base:
        raise TSJError('Falta la direccion de consulta del TSJ.')
    s, hay = nueva_sesion(cfg)
    con_login = tiene_credenciales(cfg)
    if con_login:
        iniciar_sesion(s, cfg)
    elif not hay:
        raise TSJError('Falta el usuario y contrasena (o la cookie) del TSJ.')
    for pref in ('https://', 'http://'):
        s.mount(pref, HTTPAdapter(pool_connections=4, pool_maxsize=24))
    fmt = cfg.get('formato_numexp') or 'digitos'
    plantilla = plantilla_query(cfg)

    def _n(clave, defecto):
        try:
            return int(cfg.get(clave, defecto))
        except Exception:
            return defecto
    tope = _n('max_docs', 5)                              # primeros N documentos + el ultimo del historial (0 = todos)
    hilos = max(1, min(6, _n('hilos', 6)))                # expedientes a la vez
    hilos_docs = max(1, min(8, _n('hilos_docs', 6)))      # documentos a la vez por expediente
    limite = _n('max_segundos', 280)                      # 0 = sin limite
    max_movs = _n('max_movimientos', 0)                   # 0 = todos los movimientos del historial
    t0 = time.time()
    t_fin = t0 + limite if limite > 0 else None
    avisar = detalle or (lambda m: None)

    n_ses = max(1, min(4, _n('sesiones', int(os.environ.get('JARM_SESIONES', '1') or 1))))   # sesiones del TSJ a la vez (como varias pestanas, cada una con su inicio de sesion)
    sesiones = [s]
    if n_ses > 1:
        if not con_login:
            avisar('Varias sesiones requieren usuario y contrasena; se usa una sola.')
        else:
            for _ in range(n_ses - 1):
                try:
                    si, _c = nueva_sesion(cfg)
                    iniciar_sesion(si, cfg)
                    for pref in ('https://', 'http://'):
                        si.mount(pref, HTTPAdapter(pool_connections=4, pool_maxsize=24))
                    sesiones.append(si)
                except Exception as e:
                    avisar('No se pudo abrir una sesion adicional (%s); se sigue con %d' % (str(e)[:80], len(sesiones)))
                    break
    candados = [threading.Lock() for _ in sesiones]
    versiones = [{'n': 0} for _ in sesiones]
    turno, candado_turno, local = {'n': 0}, threading.Lock(), threading.local()

    def mi_sesion():
        if not hasattr(local, 'idx'):
            with candado_turno:
                local.idx = turno['n'] % len(sesiones)
                turno['n'] += 1
        return local.idx

    def con_sesion(idx, fn, *a, **k):
        """Ejecuta fn; reintenta si el TSJ corta la conexion y, si caduco la sesion, entra de nuevo (una vez para todos los hilos)."""
        relogueado = False
        for intento in range(4):
            ver = versiones[idx]['n']
            try:
                return fn(*a, **k)
            except SesionExpirada:
                if relogueado or not con_login:
                    raise
                relogueado = True
                with candados[idx]:
                    if versiones[idx]['n'] == ver:
                        iniciar_sesion(sesiones[idx], cfg)
                        versiones[idx]['n'] += 1
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout, requests.exceptions.ChunkedEncodingError):
                if intento >= 3:
                    raise
                time.sleep(1.5 * (intento + 1))

    def datos_item(it):
        trib = re.sub(r'\D', '', str(it.get('clave_juzgado', '')))
        cuad = str(it.get('cuadernillo', 'E')).upper()
        original = str(it.get('expediente', '')).strip()
        carpeta = Path(docs_dir) / trib / ('%s_%s' % (cuad, _slug(original))) if trib and original else None
        return trib, cuad, original, '%s %s' % (cuad, original), carpeta

    def procesar(it):
        trib, cuad, original, etiqueta, carpeta = datos_item(it)
        if not trib or not original:
            raise TSJError('Datos incompletos (clave de juzgado o numero).')
        numexp = formatos_numexp(original).get(fmt) or formatos_numexp(original)['digitos']
        idx = mi_sesion()
        ses = sesiones[idx]
        r, gen, soup, hay_header = con_sesion(idx, consultar_datos, ses, base, trib, cuad, numexp,
                                              distrito=it.get('distrito'), plantilla=plantilla)
        if not hay_header:
            raise TSJError('El TSJ no devolvio datos del expediente (revise clave, cuadernillo y numero).')
        iframe = soup.find('iframe', src=re.compile('historia.php', re.I))
        movs = []
        if iframe:
            u = urljoin(r.url, iframe['src'])

            def _hist():
                h = ses.get(u, timeout=(15, 60))
                h.raise_for_status()
                return h
            for historial_intento in (0, 1, 2):
                try:
                    movs = parse_hist(decodificar(con_sesion(idx, _hist).content), u)
                    break
                except SesionExpirada:
                    raise
                except Exception:
                    if historial_intento == 2:
                        raise
                    time.sleep(2 * (historial_intento + 1))          # el TSJ a veces responde 500: se reintenta
        total_movs = len(movs)
        if max_movs > 0:
            movs = movs[:max_movs]                             # el historial viene del mas reciente al mas antiguo
        avisar('%s: %d movimientos%s' % (etiqueta, len(movs), (' (de %d)' % total_movs) if len(movs) < total_movs else ''))
        avisos = []

        con_url = [idx_u for idx_u, m in enumerate(movs, 1) if m.get('url')]
        descargar_indices = set(con_url[:tope] + ([con_url[-1]] if con_url else [])) if tope > 0 else set(con_url)

        def bajar(jm):
            j, m = jm
            if not m.get('url'):
                return '', m.get('descripcion', ''), None
            if j not in descargar_indices:
                return '', '', None                       # solo el dato del movimiento (primeros N con enlace + ultimo)
            if t_fin and time.time() > t_fin:
                raise _Incompleto()
            for intento in (0, 1):
                try:
                    a, t = con_sesion(idx, descargar_documento, ses, m, carpeta)
                    return a, t, None
                except SesionExpirada:
                    raise
                except Exception as e:
                    if intento:
                        return '', '', 'folio %s: no se pudo descargar (%s)' % (m['folio'], str(e)[:100])
        with ThreadPoolExecutor(max_workers=hilos_docs) as ex:
            bajados = list(ex.map(bajar, enumerate(movs, 1)))
        salida = []
        for m, (archivo, texto, err) in zip(movs, bajados):
            if err:
                avisos.append('%s %s' % (etiqueta, err))
            d = {k: m[k] for k in ('folio', 'fecha', 'descripcion', 'tipo_doc')}
            d['texto'], d['archivo'] = texto, archivo
            d['url'] = m.get('url', '')
            d['paginas'] = m.get('paginas', 0)
            salida.append(d)
        latest = salida[0] if salida else None
        res = {'clave_juzgado': trib, 'cuadernillo': cuad, 'numero': original, 'numexp_consulta': numexp,
               **gen, 'acuerdos': salida,
               'estado_procesal': latest['descripcion'] if latest else 'Sin movimientos',
               'ultima_actualizacion': latest['fecha'] if latest else 'Pendiente'}
        return res, avisos

    abortar, fatal = threading.Event(), []

    def tarea(k):
        etiqueta = datos_item(items[k])[3]
        if abortar.is_set():
            return k, etiqueta, None, [], 'omitido'
        if t_fin and time.time() > t_fin:
            return k, etiqueta, None, [], 'tiempo'
        try:
            res, avisos = procesar(items[k])
            return k, etiqueta, res, avisos, 'ok'
        except _Incompleto:
            return k, etiqueta, None, [], 'tiempo'
        except SesionExpirada as e:
            abortar.set()
            fatal.append(e)
            return k, etiqueta, None, [], 'sesion'
        except Exception as e:
            return k, etiqueta, None, ['%s: %s' % (etiqueta, str(e)[:400])], 'error'

    # primero los que nunca se han descargado: si se acaba el tiempo, la siguiente vez avanzan
    orden = sorted(range(len(items)), key=lambda k: bool(datos_item(items[k])[4] and datos_item(items[k])[4].exists()))
    resultados_ix, errores, pendientes, hechos = {}, [], 0, 0
    with ThreadPoolExecutor(max_workers=hilos) as ex:
        for f in as_completed([ex.submit(tarea, k) for k in orden]):
            k, etiqueta, res, avisos, estado = f.result()
            errores += avisos
            if res is not None:
                resultados_ix[k] = res
                if por_resultado:
                    try:
                        por_resultado(res)                  # se guarda al momento
                    except Exception as e:
                        errores.append('%s: no se pudo guardar al momento (%s)' % (etiqueta, str(e)[:80]))
            elif estado == 'tiempo':
                pendientes += 1
            if estado in ('ok', 'error'):
                hechos += 1
                if progreso:
                    progreso(hechos, len(items), etiqueta)
    if fatal:
        raise fatal[0]
    if pendientes:
        errores.append('Se acabo el tiempo (%d s): quedaron %d expediente(s) por revisar. '
                       'Pulse Sincronizar otra vez para continuar.' % (limite, pendientes))
    avisar('Terminado en %.0f s' % (time.time() - t0))
    return [resultados_ix[k] for k in sorted(resultados_ix)], errores


def diagnosticar_historial(cfg, item, n=4):
    """Devuelve lineas con las primeras filas del historial, para calibrar la lectura."""
    base = base_url(cfg)
    s, _ = nueva_sesion(cfg)
    if tiene_credenciales(cfg):
        iniciar_sesion(s, cfg)
    trib = re.sub(r'\D', '', str(item.get('clave_juzgado', '')))
    cuad = str(item.get('cuadernillo', 'E')).upper()
    numexp = formatos_numexp(str(item.get('expediente', '')))[cfg.get('formato_numexp') or 'digitos']
    r, gen, soup, hay = consultar_datos(s, base, trib, cuad, numexp, distrito=item.get('distrito'), plantilla=plantilla_query(cfg))
    iframe = soup.find('iframe', src=re.compile('historia.php', re.I))
    if not iframe:
        return ['La consulta no trae historial (iframe historia.php).']
    u = urljoin(r.url, iframe['src'])
    doc = decodificar(s.get(u, timeout=(15, 60)).content)
    sp = BeautifulSoup(doc, 'html.parser')
    out, k = [], 0
    for tr in sp.find_all('tr'):
        td = tr.find_all('td', recursive=False)
        if len(td) < 4 or not tr.find('a', href=True):
            continue
        k += 1
        out.append('FILA %d: %s' % (k, ' | '.join('[%d] %s' % (i, clean(c.get_text(' ', strip=True))[:90]) for i, c in enumerate(td))))
        if k >= n:
            break
    movs = parse_hist(doc, u)
    out.append('LEIDOS: %d movimientos' % len(movs))
    for m in movs[:n]:
        out.append('  folio %s | %s | %s | %s' % (m['folio'], m['fecha'], m['tipo_doc'], m['descripcion'][:90]))
    return out


# ---------- Linea de comandos ----------
def _cli():
    import argparse
    base = Path(os.environ.get('JARM_DATA_DIR') or Path(__file__).resolve().parent / 'datos')
    ap = argparse.ArgumentParser(description='RMJA - TSJ')
    ap.add_argument('--check', action='store_true', help='diagnostico de conexion')
    ap.add_argument('--run', action='store_true', help='descargar y sincronizar')
    ap.add_argument('--historial', action='store_true', help='mostrar como se lee el historial del primer expediente')
    ap.add_argument('--remote', help='URL del servidor RMJA (modo remoto)')
    ap.add_argument('--key', help='clave de sincronizacion (modo remoto)')
    a = ap.parse_args()
    cfgp = base / 'tsj_config.json'
    cfg = json.loads(cfgp.read_text()) if cfgp.exists() else {}
    items = []
    if a.remote:
        h = {'X-JARM-SYNC-KEY': a.key or os.environ.get('JARM_SYNC_KEY', '')}
        r = requests.get(a.remote.rstrip('/') + '/api/sync/expedientes', headers=h, timeout=30)
        r.raise_for_status()
        items = r.json()
    else:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import rmja_server_central as srv
        items = srv.expedientes_para_sync()
    if a.check:
        rep = check_connection(cfg, items[0] if items else None)
        for p in rep['pasos']:
            print(('[OK]  ' if p['ok'] else '[FALLA] ') + p['nombre'] + ' - ' + p['detalle'])
            if not p['ok'] and p['ayuda']:
                print('       -> ' + p['ayuda'])
        print('RESULTADO:', 'CONEXION CORRECTA' if rep['ok'] else 'REVISE LOS PUNTOS EN FALLA')
        sys.exit(0 if rep['ok'] else 1)
    if a.historial:
        if not items:
            sys.exit('No hay expedientes dados de alta.')
        for linea in diagnosticar_historial(cfg, items[0]):
            print(linea)
        return
    if a.run:
        if rep_cfg_vacia(cfg):
            sys.exit('Configure primero la direccion y el usuario/contrasena del TSJ (desde la pagina o tsj_config.json).')
        hdr = {'X-JARM-SYNC-KEY': a.key or os.environ.get('JARM_SYNC_KEY', '')}
        enviados, fallidos = {'n': 0}, []

        def guardar_lista(lista):
            if a.remote:
                rr = requests.post(a.remote.rstrip('/') + '/api/sync/resultados', headers=hdr, json=lista, timeout=120)
                rr.raise_for_status()
                return int(rr.json().get('nuevos', 0))
            return srv.guardar_resultados(lista)

        def al_terminar(r):                      # cada expediente se guarda en cuanto termina: si se corta, no se pierde
            try:
                enviados['n'] += guardar_lista([r])
            except Exception as e:
                fallidos.append(r)
                log('AVISO no se pudo guardar %s %s ahora (%s); se reintenta al final' % (r.get('cuadernillo'), r.get('numero'), str(e)[:80]))
        res, errs = run_sync(cfg, items, base / 'documentos', lambda i, n, e: log('Terminado %s/%s %s' % (i, n, e)), detalle=log, por_resultado=al_terminar)
        for e in errs:
            log('AVISO ' + e)
        if fallidos:
            enviados['n'] += guardar_lista(fallidos)
        log(('Servidor remoto actualizado: %d con novedades' if a.remote else 'Resultados guardados en la BD local: %d con novedades') % enviados['n'])
        return
    ap.print_help()


def rep_cfg_vacia(cfg):
    return not base_url(cfg) or not (os.environ.get('JARM_TSJ_COOKIE') or cfg.get('cookie') or tiene_credenciales(cfg))


if __name__ == '__main__':
    _cli()
