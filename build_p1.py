import sqlite3, json
from pathlib import Path

conn = sqlite3.connect("datos/jurisdi_central.db")
cur = conn.cursor()

state = {}
for k, v in cur.execute("SELECT key, value_json FROM app_state").fetchall():
    try:
        state[k] = json.loads(v)
    except Exception:
        pass

users = []
for u, n, t, ge, r, act in cur.execute("SELECT usuario, nombre, telefono, google_email, role, active FROM users").fetchall():
    if act:
        users.append({"usuario": u, "nombre": n, "telefono": t, "google_email": (ge or "").lower(), "role": r})

contestaciones = {}
for ek, nom, cont in cur.execute("SELECT exp_key, nombre, contenido FROM contestaciones").fetchall():
    contestaciones[ek] = {"nombre": nom, "contenido": cont}

out_dir = Path.home() / "Desktop" / "rmja-firebase" / "public"
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "seed_data.json").write_text(json.dumps({"state": state, "users": users, "contestaciones": contestaciones}, ensure_ascii=False))
print(f"OK P1 - Exportado: {len(state)} llaves, {len(users)} usuarios")

html = Path("JURISDI_Central.html").read_text(encoding="utf-8")

drive_ui = """</form>
              <div class="mt-4 pt-4 border-t border-gold/30 flex flex-wrap items-center justify-between gap-3">
                <div class="text-body-sm text-light-on-surface-variant">
                  <strong class="text-light-on-surface">Respaldo en Google Drive (RMJA_Respaldos):</strong> Guarde o restaure una copia completa en su cuenta de Drive.
                  <p id="drive-backup-status" class="mt-1 text-xs font-medium text-light-primary" hidden></p>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                  <button id="btn-drive-backup" type="button" class="inline-flex items-center gap-2 rounded-md bg-light-primary px-4 py-2 font-label text-label-md text-light-on-primary shadow-sm hover:bg-lapis">
                    <span class="material-symbols-outlined text-body-lg" aria-hidden="true">cloud_upload</span>
                    Respaldar en Drive
                  </button>
                  <button id="btn-drive-restore" type="button" class="inline-flex items-center gap-2 rounded-md border border-gold bg-light-surface-container-lowest px-4 py-2 font-label text-label-md text-light-tertiary hover:bg-light-tertiary-container">
                    <span class="material-symbols-outlined text-body-lg" aria-hidden="true">cloud_download</span>
                    Restaurar de Drive
                  </button>
                </div>
              </div>"""

idx_admin = html.find('id="form-admin-google"')
if idx_admin != -1:
    end_form = html.find("</form>", idx_admin)
    if end_form != -1:
        html = html[:end_form] + drive_ui + html[end_form + 7:]

cut_idx = html.rfind("<script>\n/* Puente con el servidor JURISDI")
if cut_idx == -1:
    cut_idx = html.rfind("<script>")

Path("tmp_base.html").write_text(html[:cut_idx], encoding="utf-8")
print("OK P1 - Base HTML lista")
