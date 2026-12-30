import io
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from flask import Blueprint, jsonify, request, send_file

import pjf_sync
import redactor_web

pjf_bp = Blueprint("pjf_bp", __name__)

BASE_DIR = Path(__file__).resolve().parent
DATOS_DIR = BASE_DIR / "datos"
DB_PATH = DATOS_DIR / "jurisdi_central.db"
PJF_DOCS_DIR = DATOS_DIR / "pjf_docs"


def _conn():
    DATOS_DIR.mkdir(parents=True, exist_ok=True)
    PJF_DOCS_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB_PATH))
    c.row_factory = sqlite3.Row
    return c


def init_pjf_db():
    c = _conn()
    try:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS pjf_expedientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                numero TEXT UNIQUE,
                tipo_asunto TEXT,
                materia TEXT,
                organo TEXT,
                parte TEXT,
                parte_norm TEXT,
                fecha_det TEXT,
                sintesis TEXT,
                doc_ref TEXT,
                origen TEXT,
                tsj_exp_id TEXT,
                actualizado_en TEXT
            );

            CREATE TABLE IF NOT EXISTS pjf_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                clave_unica TEXT UNIQUE,
                expediente TEXT,
                cuaderno TEXT,
                organo TEXT,
                tipo_asunto TEXT,
                parte TEXT,
                fecha_det TEXT,
                fecha_pub TEXT,
                estatus_pjf TEXT,
                sintesis TEXT,
                notif_id_pjf TEXT,
                revisada INTEGER DEFAULT 0,
                revisada_por TEXT,
                revisada_en TEXT
            );

            CREATE TABLE IF NOT EXISTS pjf_docs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                exp_key TEXT,
                numero TEXT,
                nombre_archivo TEXT,
                ruta_rel TEXT UNIQUE,
                tipo TEXT,
                tamano_bytes INTEGER,
                fecha_doc TEXT,
                source_url TEXT,
                creado_en TEXT
            );

            CREATE TABLE IF NOT EXISTS pjf_drafts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                expediente TEXT,
                tipo TEXT,
                rama TEXT,
                titulo TEXT,
                contenido TEXT,
                estado TEXT DEFAULT 'borrador',
                autor TEXT,
                motivo_devolucion TEXT DEFAULT '',
                devuelto_por TEXT DEFAULT '',
                origen_borrador_id INTEGER,
                folio TEXT DEFAULT '',
                descargas_doc INTEGER DEFAULT 0,
                creado_en TEXT,
                actualizado_en TEXT
            );
            """
        )
        # Migración segura si la tabla ya existía sin columnas nuevas
        cols = {r["name"] for r in c.execute("PRAGMA table_info(pjf_drafts)").fetchall()}
        for col, ddl in [
            ("motivo_devolucion", "TEXT DEFAULT ''"),
            ("devuelto_por", "TEXT DEFAULT ''"),
            ("origen_borrador_id", "INTEGER"),
            ("descargas_doc", "INTEGER DEFAULT 0"),
            ("folio", "TEXT DEFAULT ''"),
        ]:
            if col not in cols:
                c.execute(f"ALTER TABLE pjf_drafts ADD COLUMN {col} {ddl}")
        c.commit()
    finally:
        c.close()


def _pjf_cfg():
    return {
        "usuario": os.environ.get("PJF_USER", "").strip(),
        "password": os.environ.get("PJF_PASS", "").strip(),
        "verify_ssl": os.environ.get("PJF_VERIFY_SSL", "1") != "0",
    }


def _ahora():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _es_admin():
    email = (request.headers.get("X-User-Email") or "").lower().strip()
    admin_env = os.environ.get("GOOGLE_ADMIN_EMAIL", "avalos.javier1982@gmail.com").lower().strip()
    return (not email) or (email == admin_env)


@pjf_bp.route("/api/pjf/check", methods=["POST"])
def pjf_check():
    try:
        res = pjf_sync.check_connection(_pjf_cfg())
        return jsonify(res)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@pjf_bp.route("/api/pjf/sync", methods=["POST"])
def pjf_sync_run():
    cfg = _pjf_cfg()
    try:
        res = pjf_sync.sincronizar_lectura(cfg)
        c = _conn()
        now = _ahora()
        try:
            for ac in res.get("acuerdos", []):
                if not ac.get("numero"):
                    continue
                c.execute(
                    """
                    INSERT INTO pjf_expedientes
                    (numero, tipo_asunto, materia, organo, parte, parte_norm, fecha_det, sintesis, doc_ref, origen, actualizado_en)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(numero) DO UPDATE SET
                        tipo_asunto=excluded.tipo_asunto,
                        materia=excluded.materia,
                        organo=excluded.organo,
                        parte=excluded.parte,
                        parte_norm=excluded.parte_norm,
                        fecha_det=excluded.fecha_det,
                        sintesis=excluded.sintesis,
                        doc_ref=excluded.doc_ref,
                        origen=excluded.origen,
                        actualizado_en=excluded.actualizado_en
                    """,
                    (
                        ac.get("numero"), ac.get("tipo_asunto"), ac.get("materia"),
                        ac.get("organo"), ac.get("parte"), ac.get("parte_norm"),
                        ac.get("fecha_det"), ac.get("sintesis"), ac.get("doc_ref"),
                        ac.get("origen"), now,
                    ),
                )
            for nt in res.get("notificaciones", []):
                c.execute(
                    """
                    INSERT OR IGNORE INTO pjf_notifications
                    (clave_unica, expediente, cuaderno, organo, tipo_asunto, parte, fecha_det, fecha_pub, estatus_pjf, sintesis, notif_id_pjf)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        nt.get("clave_unica"), nt.get("expediente"), nt.get("cuaderno"),
                        nt.get("organo"), nt.get("tipo_asunto"), nt.get("parte"),
                        nt.get("fecha_det"), nt.get("fecha_pub"), nt.get("estatus_pjf"),
                        nt.get("sintesis"), nt.get("notif_id_pjf"),
                    ),
                )
            c.commit()
        finally:
            c.close()
        return jsonify({
            "ok": True,
            "acuerdos": len(res.get("acuerdos", [])),
            "notificaciones": len(res.get("notificaciones", [])),
            "errores": res.get("errores", []),
        })
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@pjf_bp.route("/api/pjf/overview", methods=["GET"])
def pjf_overview():
    c = _conn()
    try:
        exps = [dict(r) for r in c.execute("SELECT * FROM pjf_expedientes ORDER BY id DESC").fetchall()]
        notifs = [dict(r) for r in c.execute("SELECT * FROM pjf_notifications ORDER BY id DESC LIMIT 100").fetchall()]
        drafts = [dict(r) for r in c.execute("SELECT * FROM pjf_drafts ORDER BY id DESC").fetchall()]
        return jsonify({"ok": True, "expedientes": exps, "notificaciones": notifs, "drafts": drafts})
    finally:
        c.close()


@pjf_bp.route("/api/pjf/drafts", methods=["GET", "POST"])
def pjf_drafts():
    c = _conn()
    try:
        if request.method == "GET":
            rows = [dict(r) for r in c.execute("SELECT * FROM pjf_drafts ORDER BY id DESC").fetchall()]
            return jsonify({"ok": True, "drafts": rows})
        data = request.get_json(force=True) or {}
        now = _ahora()
        cur = c.execute(
            """
            INSERT INTO pjf_drafts
            (expediente, tipo, rama, titulo, contenido, estado, autor, creado_en, actualizado_en)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                data.get("expediente", ""),
                data.get("tipo", "Demanda de Amparo Indirecto"),
                data.get("rama", "Amparo Administrativo"),
                data.get("titulo", "Borrador PJF"),
                data.get("contenido", ""),
                data.get("estado", "aprobado"),
                data.get("autor", "Javier Avalos"),
                now, now,
            ),
        )
        c.commit()
        return jsonify({"ok": True, "id": cur.lastrowid})
    finally:
        c.close()


@pjf_bp.route("/api/pjf/drafts/generar-ia", methods=["POST"])
def pjf_drafts_generar_ia():
    data = request.get_json(force=True) or {}
    tipo = data.get("tipo", "Demanda de Amparo Indirecto")
    rama = data.get("rama", "Amparo Administrativo")
    instrucciones = (data.get("instrucciones") or "").strip()
    contexto = (data.get("contexto") or "").strip()
    if not instrucciones and not contexto:
        return jsonify({"ok": False, "error": "Escribe hechos o instrucciones para redactar el escrito."}), 400
    try:
        texto = redactor_web.generar_texto_ia(tipo, rama, instrucciones, contexto)
        c = _conn()
        now = _ahora()
        try:
            cur = c.execute(
                """
                INSERT INTO pjf_drafts
                (expediente, tipo, rama, titulo, contenido, estado, autor, creado_en, actualizado_en)
                VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    data.get("expediente", ""),
                    tipo,
                    rama,
                    data.get("titulo") or tipo,
                    texto,
                    "aprobado",
                    data.get("autor", "Javier Avalos"),
                    now, now,
                ),
            )
            c.commit()
            draft_id = cur.lastrowid
        finally:
            c.close()
        return jsonify({"ok": True, "id": draft_id, "contenido": texto})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@pjf_bp.route("/api/pjf/drafts/<int:draft_id>/devolver", methods=["POST"])
def pjf_draft_devolver(draft_id):
    data = request.get_json(force=True) or {}
    motivo = (data.get("motivo") or "").strip()
    if not motivo:
        return jsonify({"ok": False, "error": "El motivo de devolución es obligatorio."}), 400
    c = _conn()
    try:
        c.execute(
            """
            UPDATE pjf_drafts
            SET estado='devuelto_correccion', motivo_devolucion=?, devuelto_por=?, descargas_doc=0, actualizado_en=?
            WHERE id=?
            """,
            (motivo, data.get("devuelto_por", "Admin"), _ahora(), draft_id),
        )
        c.commit()
        return jsonify({"ok": True})
    finally:
        c.close()


@pjf_bp.route("/api/pjf/drafts/<int:draft_id>/doc", methods=["GET"])
def pjf_draft_doc(draft_id):
    c = _conn()
    try:
        row = c.execute("SELECT * FROM pjf_drafts WHERE id=?", (draft_id,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "Borrador no encontrado."}), 404
        if row["estado"] in ("borrador", "devuelto_correccion"):
            return jsonify({"ok": False, "error": "No se puede descargar mientras esté en edición o corrección."}), 409
        if (row["descargas_doc"] or 0) >= 1:
            return jsonify({"ok": False, "error": "Este escrito ya fue descargado 1 vez. Devuélvelo a corrección para rehabilitar."}), 409
        docx_bytes = redactor_web.construir_docx_bytes(row["contenido"] or "")
        c.execute("UPDATE pjf_drafts SET descargas_doc = descargas_doc + 1, actualizado_en=? WHERE id=?", (_ahora(), draft_id))
        c.commit()
        nombre = (row["titulo"] or f"escrito_pjf_{draft_id}").replace(" ", "_") + ".docx"
        return send_file(
            io.BytesIO(docx_bytes),
            as_attachment=True,
            download_name=nombre,
            mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    finally:
        c.close()
