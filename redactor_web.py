import io
import os
from groq import Groq
from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH


def _get_client():
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Falta la variable de entorno GROQ_API_KEY en el servidor.")
    return Groq(api_key=api_key)


def leer_archivo(ruta: str) -> str:
    ext = os.path.splitext(ruta)[1].lower()
    texto = ""
    if ext == ".pdf":
        from pypdf import PdfReader
        reader = PdfReader(ruta)
        for p in reader.pages:
            texto += (p.extract_text() or "") + "\n"
    elif ext == ".docx":
        doc = Document(ruta)
        texto = "\n".join([p.text for p in doc.paragraphs])
    else:
        with open(ruta, "r", encoding="utf-8", errors="ignore") as f:
            texto = f.read()
    return texto.strip()


def generar_texto_ia(tipo: str, rama: str, instrucciones: str, contexto_docs: str = "") -> str:
    client = _get_client()
    prompt_sistema = (
        "Eres un abogado litigante experto en derecho mexicano, tanto en el fuero común "
        "del Estado de Chihuahua (TSJ) como en el fuero federal (Poder Judicial de la Federación - PJF). "
        "Redacta escritos jurídicos formales con rigor técnico, respetando fielmente autoridad, "
        "número de expediente, quejoso/actor, tercero interesado/demandado y hechos de los documentos proporcionados. "
        "Fundamenta exclusivamente en leyes, códigos, acuerdos generales y tesis o jurisprudencias vigentes "
        "en Chihuahua y a nivel federal en México. No inventes artículos ni criterios. "
        "Entrega únicamente el cuerpo íntegro del escrito listo para firma, sin saludos ni comentarios."
    )
    prompt_usuario = (
        f"TIPO DE ESCRITO: {tipo}\n"
        f"RAMA DEL DERECHO: {rama}\n"
        f"INSTRUCCIONES Y HECHOS ADICIONALES:\n{instrucciones}\n\n"
        f"DOCUMENTOS BASE DEL EXPEDIENTE:\n{contexto_docs}\n"
    )
    respuesta = client.chat.completions.create(
        model="openai/gpt-oss-120b",
        messages=[
            {"role": "system", "content": prompt_sistema},
            {"role": "user", "content": prompt_usuario},
        ],
        temperature=0.2,
    )
    return respuesta.choices[0].message.content.strip()


def construir_docx_bytes(texto: str) -> bytes:
    doc = Document()
    for seccion in doc.sections:
        seccion.top_margin = Cm(2.5)
        seccion.bottom_margin = Cm(2.5)
        seccion.left_margin = Cm(3.0)
        seccion.right_margin = Cm(2.5)

    estilo = doc.styles["Normal"]
    estilo.font.name = "Verdana"
    estilo.font.size = Pt(12)

    for linea in (texto or "").split("\n"):
        limpia = linea.strip()
        if not limpia:
            continue
        p = doc.add_paragraph()
        p.paragraph_format.line_spacing = 1.5
        p.paragraph_format.space_after = Pt(6)

        if limpia.isupper() and len(limpia) < 120:
            if any(k in limpia for k in ["EXPEDIENTE", "AMPARO", "ASUNTO:", "TOCA"]):
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            elif any(k in limpia for k in ["PROTESTO", "ATENTAMENTE"]):
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            else:
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            run = p.add_run(limpia.replace("**", ""))
            run.bold = True
        else:
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            run = p.add_run(limpia.replace("**", ""))

        run.font.name = "Verdana"
        run.font.size = Pt(12)

    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf.read()
