#!/usr/bin/env python3
"""Conector de solo lectura para Portal de Servicios en Línea del PJF (Juicio en Línea).

Garantías de seguridad y legales:
- Autenticación AJAX real contra /juicioenlinea/Home/Login (JSON {success: true/false}).
- Cierra la sesión en el PJF al terminar cada operación.
- NUNCA llama a ConfirmacionNotificacionFiltradas ni confirma notificaciones (para no
  iniciar términos procesales sin acción expresa del abogado).
- NUNCA almacena ni firma con FIREL/e.firma en el servidor; solo prepara datos y entrega
  la URL oficial del PJF para firma y envío manual con reCAPTCHA/FIREL.
"""
import hashlib
import os
import re
import unicodedata
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

BASE = "https://www.serviciosenlinea.pjf.gob.mx"
LOGIN_URL = f"{BASE}/juicioenlinea/Home/Login"
HOME_AUTH = f"{BASE}/juicioenlinea/Home/OpcionesFirel"
LOGOUT_URL = f"{BASE}/juicioenlinea/OrganoJurisdiccional/LogOut"

URLS_PJF = {
    "login": LOGIN_URL,
    "inicio": HOME_AUTH,
    "demanda_inicial": f"{BASE}/juicioenlinea/Presentacion/RegistroDemandaFirmado",
    "queja_art97": f"{BASE}/juicioenlinea/Presentacion/RegistroQuejaFirmado",
    "promocion_subsecuente": f"{BASE}/juicioenlinea/OrganoJurisdiccional/PresentarPromocionSinOrgano",
    "promocion_masiva": f"{BASE}/juicioenlinea/OrganoJurisdiccional/PresentarPromocionSinOrganoInterconexion",
    "solicitud_acceso": f"{BASE}/juicioenlinea/Solicitudes/SolicitudAccesoExpedienteRadio",
    "notificaciones": f"{BASE}/juicioenlinea/OrganoJurisdiccional/NotificacionesInterconexionFiltroBusqueda",
    "acuerdos_recientes": f"{BASE}/juicioenlinea/OrganoJurisdiccional/VerAcuerdosRecientes",
    "acuerdos_pendientes": f"{BASE}/juicioenlinea/OrganoJurisdiccional/VerAcuerdosPendientes",
    "acuses": f"{BASE}/juicioenlinea/OrganoJurisdiccional/Acuses",
    "consulta_folio": f"{BASE}/juicioenlinea/Presentacion/ConsultaDemanda",
    "vista_global": f"{BASE}/juicioenlinea/OrganoJurisdiccional/Vergeneral",
}

UA = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"

_HONORIFICOS = (
    r"\b(?:lic\.?|ing\.?|dr\.?|dra\.?|mtro\.?|mtra\.?|prof\.?|c\.?|sr\.?|sra\.?|srta\.?|"
    r"s\.?\s*a\.?\s*de\s*c\.?\s*v\.?|s\.?\s*de\s*r\.?\s*l\.?(?:\s*de\s*c\.?\s*v\.?)?|"
    r"s\.?\s*c\.?|a\.?\s*c\.?|s\.?\s*a\.?\s*p\.?\s*i\.?(?:\s*de\s*c\.?\s*v\.?)?)\b"
)


class PJFError(Exception):
    """Error controlado en la comunicación con el Portal PJF."""


def _clean(s):
    return re.sub(r"\s+", " ", str(s or "")).strip()


def normalizar_nombre(txt):
    """Normaliza un nombre de cliente/parte para cruzar expedientes TSJ y PJF."""
    s = unicodedata.normalize("NFKD", str(txt or ""))
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.lower()
    s = re.sub(_HONORIFICOS, " ", s)
    s = re.sub(r"[^a-z0-9\s]", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def nombres_coinciden(nombre_a, nombre_b):
    """Determina si dos nombres de persona/empresa coinciden de forma confiable."""
    a = normalizar_nombre(nombre_a)
    b = normalizar_nombre(nombre_b)
    if not a or not b or len(a) < 4 or len(b) < 4:
        return False
    if a == b:
        return True
    if a in b or b in a:
        return True
    toks_a = set(t for t in a.split() if len(t) > 2)
    toks_b = set(t for t in b.split() if len(t) > 2)
    if len(toks_a) >= 2 and len(toks_b) >= 2:
        comun = toks_a & toks_b
        if len(comun) >= min(len(toks_a), len(toks_b)) and len(comun) >= 2:
            return True
    return False


def _slug(s):
    t = re.sub(r"[^A-Za-z0-9_-]+", "_", _clean(s)).strip("_")
    return (t or "pjf_exp")[:72]


def rep_cfg_vacia(cfg):
    cfg = cfg or {}
    return not (_clean(cfg.get("usuario")) and _clean(cfg.get("password")))


def _parece_login(html, url=""):
    u = (url or "").lower()
    if "/home/login" in u:
        return True
    return ('id="loginForm"' in (html or "") or 'name="UserPassword"' in (html or "")) and "logout" not in (html or "").lower()


def _nueva_sesion(cfg):
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    s.verify = bool(cfg.get("verify_ssl", True))
    return s


def _iniciar_sesion(s, cfg):
    if rep_cfg_vacia(cfg):
        raise PJFError("Configure usuario y contraseña del PJF en Configuración PJF o en el archivo .env.")
    r0 = s.get(LOGIN_URL, timeout=25)
    r0.raise_for_status()
    soup = BeautifulSoup(r0.text, "html.parser")
    fm = soup.find("form", id="loginForm")
    if not fm:
        raise PJFError("No se encontró el formulario de acceso del PJF (#loginForm).")

    data = {}
    for inp in fm.find_all("input"):
        n = inp.get("name")
        if n and inp.get("type", "").lower() != "submit":
            data[n] = inp.get("value", "")

    data["UserName"] = _clean(cfg.get("usuario"))
    data["UserPassword"] = str(cfg.get("password") or "")
    data.setdefault("EntidadExterna", "SinEntidad")
    data.setdefault("tipo", "1")
    data.setdefault("ip", "")

    destinos = [urljoin(r0.url, fm.get("action") or LOGIN_URL)]
    if LOGIN_URL not in destinos:
        destinos.append(LOGIN_URL)

    msg_err = ""
    for dest in destinos:
        r1 = s.post(
            dest,
            data=data,
            allow_redirects=True,
            timeout=30,
            headers={
                "Referer": r0.url,
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json, text/javascript, */*; q=0.01",
            },
        )
        try:
            j = r1.json()
        except Exception:
            j = None
        if isinstance(j, dict):
            if j.get("success") or j.get("Success"):
                data.clear()
                return True
            msg_err = _clean(j.get("error") or j.get("Error") or j.get("message") or "")
            if msg_err:
                break
        elif r1.status_code == 200 and not _parece_login(r1.text, r1.url):
            data.clear()
            return True

    data.clear()
    raise PJFError(msg_err or "El PJF rechazó el inicio de sesión. Verifica tus credenciales o si exige certificado.")


def _cerrar_sesion(s):
    try:
        s.get(LOGOUT_URL, timeout=8)
    except Exception:
        pass
    try:
        s.cookies.clear()
        s.close()
    except Exception:
        pass


def check_connection(cfg):
    s = _nueva_sesion(cfg)
    try:
        _iniciar_sesion(s, cfg)
        r = s.get(HOME_AUTH, timeout=25, allow_redirects=True)
        if _parece_login(r.text, r.url):
            raise PJFError("El PJF aceptó las credenciales pero redirigió al inicio de sesión.")
        return {"ok": True, "mensaje": "Conexión autenticada con el Portal PJF verificada correctamente (solo lectura)."}
    finally:
        _cerrar_sesion(s)


def _extraer_tabla_acuerdos(html, origen):
    soup = BeautifulSoup(html, "html.parser")
    tb = soup.find("table", id="tableOficialia") or soup.find("table")
    if not tb:
        return []
    filas = []
    for tr in tb.find_all("tr"):
        tds = tr.find_all("td")
        if len(tds) < 5:
            continue
        celdas = [_clean(td.get_text(" ", strip=True)) for td in tds]
        expediente = celdas[0] if len(celdas) > 0 else ""
        tipo_asunto = celdas[1] if len(celdas) > 1 else ""
        materia = celdas[2] if len(celdas) > 2 else ""
        organo = celdas[3] if len(celdas) > 3 else ""
        parte = celdas[4] if len(celdas) > 4 else ""
        fecha_det = celdas[5] if len(celdas) > 5 else ""
        sintesis = celdas[6] if len(celdas) > 6 else ""

        doc_url = ""
        for a in tr.find_all("a", href=True):
            href = a["href"].strip()
            if href and not href.startswith(("#", "javascript:")):
                doc_url = urljoin(BASE, href)
                break
        if not doc_url:
            for el in tr.find_all(["a", "button"], attrs={"onclick": True}):
                oc = el.get("onclick") or ""
                m_url = re.search(r'''['"](/juicioenlinea/[^'"\s)]+)['"]''', oc, re.I)
                if m_url:
                    doc_url = urljoin(BASE, m_url.group(1))
                    break
                m = re.search(r"AbrirDocumentoAcuerdo\(([^)]+)\)", oc)
                if m:
                    doc_url = "AbrirDocumentoAcuerdo:" + m.group(1)[:260]
                    break

        filas.append({
            "numero": expediente,
            "tipo_asunto": tipo_asunto,
            "materia": materia,
            "organo": organo,
            "parte": parte,
            "parte_norm": normalizar_nombre(parte),
            "fecha_det": fecha_det,
            "sintesis": sintesis[:600],
            "doc_ref": doc_url,
            "origen": origen,
        })
    return filas


def _extraer_tabla_notificaciones(html):
    soup = BeautifulSoup(html, "html.parser")
    tb = soup.find("table", id="TableNotificacionesPendientesFiltradas") or soup.find("table")
    if not tb:
        return []
    filas = []
    for tr in tb.find_all("tr"):
        tds = tr.find_all("td")
        if len(tds) < 7:
            continue
        celdas = [_clean(td.get_text(" ", strip=True)) for td in tds]
        # Encabezados esperados: Selección, Orden, Autoridad Responsable, Tipo de Asunto,
        # Número de Expediente, Tipo de Cuaderno, Fecha Determinación, Fecha Publicación, Notificada, Síntesis
        autoridad = celdas[2] if len(celdas) > 2 else ""
        tipo_asunto = celdas[3] if len(celdas) > 3 else ""
        expediente = celdas[4] if len(celdas) > 4 else ""
        cuaderno = celdas[5] if len(celdas) > 5 else ""
        fecha_det = celdas[6] if len(celdas) > 6 else ""
        fecha_pub = celdas[7] if len(celdas) > 7 else ""
        notificada = celdas[8] if len(celdas) > 8 else ""
        sintesis = celdas[9] if len(celdas) > 9 else ""

        notif_id = ""
        chk = tr.find("input", attrs={"name": re.compile("checkNotificacion", re.I)})
        if chk and chk.get("value"):
            notif_id = _clean(chk["value"])

        if not expediente and not sintesis:
            continue
        clave_src = f"{expediente}|{cuaderno}|{autoridad}|{fecha_det}|{fecha_pub}|{sintesis[:120]}"
        clave = hashlib.sha256(clave_src.encode("utf-8")).hexdigest()[:32]
        filas.append({
            "clave_unica": clave,
            "expediente": expediente,
            "cuaderno": cuaderno,
            "organo": autoridad,
            "tipo_asunto": tipo_asunto,
            "parte": "",
            "fecha_det": fecha_det,
            "fecha_pub": fecha_pub,
            "estatus_pjf": notificada or "Pendiente",
            "sintesis": sintesis[:600],
            "notif_id_pjf": notif_id,
        })
    return filas


def sincronizar_lectura(cfg):
    """Sincroniza en modo estrictamente de solo lectura acuerdos recientes, pendientes y notificaciones.
    NUNCA confirma notificaciones en el PJF.
    """
    s = _nueva_sesion(cfg)
    try:
        _iniciar_sesion(s, cfg)
        acuerdos = []
        errores = []

        for key, origen in (("acuerdos_recientes", "reciente"), ("acuerdos_pendientes", "pendiente")):
            try:
                r = s.get(URLS_PJF[key], timeout=30, allow_redirects=True)
                if r.status_code == 200 and not _parece_login(r.text, r.url):
                    acuerdos.extend(_extraer_tabla_acuerdos(r.text, origen))
            except Exception as ex:
                errores.append(f"{key}: {str(ex)[:120]}")

        notificaciones = []
        try:
            rn = s.get(URLS_PJF["notificaciones"], timeout=30, allow_redirects=True)
            if rn.status_code == 200 and not _parece_login(rn.text, rn.url):
                notificaciones = _extraer_tabla_notificaciones(rn.text)
        except Exception as ex:
            errores.append(f"notificaciones: {str(ex)[:120]}")

        return {
            "ok": True,
            "acuerdos": acuerdos,
            "notificaciones": notificaciones,
            "errores": errores,
        }
    finally:
        _cerrar_sesion(s)


def _escribir_atomico(destino: Path, data: bytes):
    destino.parent.mkdir(parents=True, exist_ok=True)
    tmp = destino.with_suffix(destino.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, destino)


def descargar_documento(cfg, doc_url, carpeta_destino: Path, nombre_sugerido=""):
    """Descarga un PDF/ZIP desde el PJF hacia carpeta_destino."""
    u = _clean(doc_url)
    if not u or not u.startswith(("https://", "http://")):
        raise PJFError("El documento no tiene una URL HTTP directa descargable desde el PJF.")
    parsed = urlparse(u)
    if parsed.netloc.lower() != urlparse(BASE).netloc.lower():
        raise PJFError("Solo se permiten descargas del dominio oficial del PJF.")
    base_nom_pre = _slug(nombre_sugerido or Path(parsed.path).stem or "documento_pjf")
    for ext_chk in ("", ".pdf", ".zip", ".html", ".jpg", ".png"):
        cand_pre = base_nom_pre if (ext_chk == "" or base_nom_pre.lower().endswith(ext_chk)) else (base_nom_pre + ext_chk)
        f_pre = (carpeta_destino / cand_pre).resolve()
        if f_pre.parent == carpeta_destino.resolve() and f_pre.is_file() and f_pre.stat().st_size > 0:
            return f_pre.name, f_pre.stat().st_size

    s = _nueva_sesion(cfg)
    try:
        _iniciar_sesion(s, cfg)
        r = s.get(u, timeout=45, allow_redirects=True)
        if r.status_code != 200 or _parece_login(r.text[:2000] if "html" in r.headers.get("Content-Type", "").lower() else "", r.url):
            raise PJFError("No se pudo descargar el archivo del PJF (sesión expirada o sin permisos).")
        ctype = (r.headers.get("Content-Type") or "").lower()
        ext = ".pdf"
        if "zip" in ctype or r.content[:2] == b"PK":
            ext = ".zip"
        elif "html" in ctype:
            ext = ".html"
        elif "jpeg" in ctype or "jpg" in ctype:
            ext = ".jpg"
        elif "png" in ctype:
            ext = ".png"
        base_nom = _slug(nombre_sugerido or Path(parsed.path).stem or "documento_pjf")
        if not base_nom.lower().endswith(ext):
            nombre = base_nom + ext
        else:
            nombre = base_nom
        destino = (carpeta_destino / nombre).resolve()
        if destino.parent != carpeta_destino.resolve():
            raise PJFError("Nombre de archivo inválido.")
        _escribir_atomico(destino, r.content)
        return nombre, len(r.content)
    finally:
        _cerrar_sesion(s)


def consultar_folio(cfg, num_folio):
    folio = _clean(num_folio)
    if not folio:
        raise PJFError("Indique el número de folio a consultar.")
    s = _nueva_sesion(cfg)
    try:
        _iniciar_sesion(s, cfg)
        r = s.get(URLS_PJF["consulta_folio"], params={"numFolio": folio}, timeout=25, allow_redirects=True)
        txt = _clean(BeautifulSoup(r.text, "html.parser").get_text(" ", strip=True))
        if txt.startswith("@@"):
            return {"ok": False, "mensaje": txt[2:][:300]}
        return {"ok": True, "folio": folio, "resumen": txt[:1200]}
    finally:
        _cerrar_sesion(s)


def max_docs_pjf(cfg=None):
    cfg = cfg or {}
    val = cfg.get("max_docs")
    if val in (None, ""):
        val = os.environ.get("JARM_PJF_MAX_DOCS")
    try:
        n = int(val) if val not in (None, "") else 6
        return max(1, min(50, n))
    except Exception:
        return 6


def _bajar_con_sesion(s, doc_url, carpeta_destino: Path, nombre_sugerido=""):
    u = _clean(doc_url)
    if not u or not u.startswith(("https://", "http://")):
        return None
    parsed = urlparse(u)
    if parsed.netloc.lower() != urlparse(BASE).netloc.lower():
        return None
    base_nom_pre = _slug(nombre_sugerido or Path(parsed.path).stem or "documento_pjf")
    for ext_chk in ("", ".pdf", ".zip", ".html", ".jpg", ".png"):
        cand_pre = base_nom_pre if (ext_chk == "" or base_nom_pre.lower().endswith(ext_chk)) else (base_nom_pre + ext_chk)
        f_pre = (carpeta_destino / cand_pre).resolve()
        if f_pre.parent == carpeta_destino.resolve() and f_pre.is_file() and f_pre.stat().st_size > 0:
            return f_pre.name, f_pre.stat().st_size, True
    r = s.get(u, timeout=45, allow_redirects=True)
    if r.status_code != 200 or _parece_login(r.text[:2000] if "html" in r.headers.get("Content-Type", "").lower() else "", r.url):
        return None
    ctype = (r.headers.get("Content-Type") or "").lower()
    ext = ".pdf"
    if "zip" in ctype or r.content[:2] == b"PK":
        ext = ".zip"
    elif "html" in ctype:
        ext = ".html"
    elif "jpeg" in ctype or "jpg" in ctype:
        ext = ".jpg"
    elif "png" in ctype:
        ext = ".png"
    base_nom = _slug(nombre_sugerido or Path(parsed.path).stem or "documento_pjf")
    nombre = base_nom if base_nom.lower().endswith(ext) else (base_nom + ext)
    destino = (carpeta_destino / nombre).resolve()
    if destino.parent != carpeta_destino.resolve():
        return None
    _escribir_atomico(destino, r.content)
    return nombre, len(r.content), False


def descargar_lote_recientes(cfg, acuerdos, base_pjf_docs: Path, ya_existe_fn=None, max_docs=None):
    """Descarga en una sola sesión hasta los últimos `max_docs` (6 por defecto) documentos HTTP directos por amparo."""
    tope = max_docs if isinstance(max_docs, int) and max_docs > 0 else max_docs_pjf(cfg)
    por_exp = {}
    for ac in (acuerdos or []):
        ref = _clean(ac.get("doc_ref"))
        num = _clean(ac.get("numero"))
        if not num or not ref.startswith(("https://", "http://")):
            continue
        lst = por_exp.setdefault(_slug(num), [])
        if len(lst) < tope:
            lst.append(ac)
    pendientes = []
    for exp_slug, lista in por_exp.items():
        for idx, ac in enumerate(lista, 1):
            num_exp = _clean(ac.get("numero"))
            ref = _clean(ac.get("doc_ref"))
            fecha = _clean(ac.get("fecha_det"))
            nom_sug = f"{fecha or 'pjf'}_{ac.get('origen') or 'doc'}_{idx}_{hashlib.md5(ref.encode('utf-8', 'replace')).hexdigest()[:8]}"
            if ya_existe_fn and ya_existe_fn(num_exp, _slug(nom_sug), ref):
                continue
            pendientes.append((exp_slug, num_exp, ac, nom_sug, ref))
    if not pendientes:
        return []
    bajados = []
    s = _nueva_sesion(cfg)
    try:
        _iniciar_sesion(s, cfg)
        for exp_slug, num_exp, ac, nom_sug, ref in pendientes:
            carp = Path(base_pjf_docs) / exp_slug
            res = _bajar_con_sesion(s, ref, carp, nom_sug)
            if not res:
                continue
            nombre, tam, ya_estaba = res
            bajados.append({
                "exp_key": num_exp or exp_slug,
                "numero": num_exp,
                "nombre_archivo": nombre,
                "ruta_rel": f"{exp_slug}/{nombre}",
                "tipo": _clean(ac.get("origen") or "acuerdo")[:30],
                "tamano_bytes": tam,
                "fecha_doc": _clean(ac.get("fecha_det"))[:30],
                "source_url": ref,
                "ya_existia": ya_estaba,
            })
    finally:
        _cerrar_sesion(s)
    return bajados
