"""
Atenea BEC: análisis de correos + observación pasiva de URLs
# BY: CONDOR2026 

  pip install dash dash-cytoscape plotly pandas "requests[socks]" python-whois dnspython
Todo vive en RAM; solo se guarda lo que descargues.
Uso ético: solo sobre correos recibidos/reportados.
"""
from collections import Counter
import math, signal, shutil, io, zipfile, hashlib, sys, threading, glob, subprocess, atexit, time
import os, re, json, email, base64, imaplib, ssl, socket, secrets, html as htmllib
from urllib.parse import quote, urljoin, unquote, parse_qs
import ipaddress
from email import policy
from email.parser import BytesParser
from email.header import decode_header
from datetime import datetime
from urllib.parse import urlparse
_urlparse = urlparse
def urlparse(u, *a, **k):
    """Un enlace mal formado devuelve un resultado vacío en vez de un error."""
    try: return _urlparse(u, *a, **k)
    except ValueError: return _urlparse("")
from difflib import SequenceMatcher

import dash
from dash import dcc, html, Input, Output, State, ctx, dash_table, no_update
import dash_cytoscape as cyto
import plotly.express as px
import pandas as pd
import requests

try:
    import whois
except ImportError:
    whois = None
try:
    import dns.resolver
except ImportError:
    dns = None

# ================== CONFIG ==================
VT_API_KEY = os.getenv("VT_API_KEY", "")
BASE_DOMAIN_LEGIT = "empresa-victima.com"
SUSPICIOUS_TLDS = {"zip","mov","top","xyz","click","link","tk","ml","ga","cf","gq","work","support"}
SUSPICIOUS_KEYWORDS = ["urgent","urgente","pago","payment","factura","invoice",
                       "wire","transferencia","cuenta","banco","verify","verifica",
                       "suspend","bloqueo","blocked","asap","confidencial"]

# ================== i18n ==================
I18N = {
  "es": {
    "title":"🦇 Atenea BEC",
    "subtitle":"Busca en buzones, analiza correos BEC y visualiza la infraestructura",
    "tab_guide":"🧭 Guía","tab_eml":"🦠 Analizar archivo o correo","tab_imap":"📬 Buscar en buzón",
    "tab_graph":"🕸️ Grafo","tab_c2":"🎯 Canales C2","tab_bec":"📧 Indicadores BEC",
    "tab_time":"📈 Timeline","tab_settings":"⚙️ Ajustes","reset":"🗑️ Reiniciar análisis",
    "lang":"Idioma","upload":"📂 Suelta un correo .eml o cualquier archivo (máx. 20 MB)",
    "imap_title":"Conectar a buzón IMAP y buscar correos",
    "imap_server":"Servidor IMAP","imap_port":"Puerto","imap_user":"Usuario (email)",
    "imap_pass":"Contraseña de aplicación / token","imap_folder":"Carpeta",
    "imap_query":"Query de búsqueda IMAP (ej: FROM \"cfo@empresa.com\" SUBJECT \"urgente\")",
    "imap_connect":"🔍 Buscar correos","imap_disconnect":"🔌 Desconectar",
    "imap_no_conn":"No conectado","imap_connected":"✅ Conectado a",
    "imap_results":"Resultados de búsqueda","imap_analyze_sel":"📊 Analizar seleccionado",
    "imap_select_hint":"Selecciona un correo de la tabla y pulsa Analizar.",
    "imap_help":"Gmail: usa 'Contraseña de aplicación' (Cuenta Google → Seguridad → Verificación en 2 pasos → Contraseñas de aplicación). Outlook: crea una 'Contraseña de aplicación' en tu cuenta Microsoft.",
    "no_node":"Haz clic en un nodo del grafo para ver sus detalles.",
    "enrich":"🔍 Enriquecer nodo seleccionado","legend":"Leyenda",
    "guide_title":"Cómo usar esta herramienta (3 pasos)",
    "step1":"1️⃣ Opción A: sube un .eml en 📥 Cargar correo. Opción B: conecta tu buzón en 📬 Buscar en buzón y busca correos.",
    "step2":"2️⃣ La app detecta IOCs automáticamente. Ve a 🕸️ Grafo para ver la red.",
    "step3":"3️⃣ Haz clic en un nodo y pulsa 🔍 Enriquecer para consultar DNS/WHOIS/VT.",
    "tips":"Consejos",
    "tip1":"• Nodos con borde ROJO = riesgo muy alto (≥70).",
    "tip2":"• Nodos NARANJA = riesgo medio (40–69).",
    "tip3":"• Usa el zoom del grafo con la rueda del ratón.",
    "tip4":"• Exporta el análisis desde Ajustes para compartir con tu equipo.",
    "settings_title":"⚙️ Ajustes y configuración",
    "vt_key":"VirusTotal API Key (opcional)",
    "base_domain":"Dominio legítimo de tu empresa (para detectar suplantaciones)",
    "save":"💾 Guardar ajustes","saved":"✅ Ajustes guardados.",
    "export":"📤 Exportar análisis (JSON)","export_btn":"Descargar JSON",
    "eml_status_idle":"Esperando archivo…","eml_status_err":"❌ Error al analizar",
    "go_graph":"➡️ Ver grafo","go_c2":"➡️ Ver canales C2","go_bec":"➡️ Ver indicadores BEC",
  },
  "en": {
    "title":"🦇 Atenea BEC",
    "subtitle":"Search mailboxes, analyze BEC emails, visualize infrastructure",
    "tab_guide":"🧭 Guide","tab_eml":"🦠 Analyze file or email","tab_imap":"📬 Search mailbox",
    "tab_graph":"🕸️ Graph","tab_c2":"🎯 C2 channels","tab_bec":"📧 BEC indicators",
    "tab_time":"📈 Timeline","tab_settings":"⚙️ Settings","reset":"🗑️ Reset analysis",
    "lang":"Language","upload":"📂 Drop an .eml email or any file (max 20 MB)",
    "imap_title":"Connect to IMAP mailbox and search emails",
    "imap_server":"IMAP server","imap_port":"Port","imap_user":"Username (email)",
    "imap_pass":"App password / token","imap_folder":"Folder",
    "imap_query":"IMAP search query (e.g. FROM \"cfo@company.com\" SUBJECT \"urgent\")",
    "imap_connect":"🔍 Search emails","imap_disconnect":"🔌 Disconnect",
    "imap_no_conn":"Not connected","imap_connected":"✅ Connected to",
    "imap_results":"Search results","imap_analyze_sel":"📊 Analyze selected",
    "imap_select_hint":"Select an email from the table and click Analyze.",
    "imap_help":"Gmail: use an 'App password' (Google Account → Security → 2-Step Verification → App passwords). Outlook: create an 'App password' in your Microsoft account.",
    "no_node":"Click a graph node to see its details.",
    "enrich":"🔍 Enrich selected node","legend":"Legend",
    "guide_title":"How to use (3 steps)",
    "step1":"1️⃣ Option A: upload a .eml in 📥 Load email. Option B: connect your mailbox in 📬 Search mailbox and search.",
    "step2":"2️⃣ IOCs are detected automatically. Open 🕸️ Graph to see the network.",
    "step3":"3️⃣ Click a node and press 🔍 Enrich to query DNS/WHOIS/VT.",
    "tips":"Tips",
    "tip1":"• Nodes with RED border = very high risk (≥70).",
    "tip2":"• ORANGE nodes = medium risk (40–69).",
    "tip3":"• Use mouse wheel to zoom the graph.",
    "tip4":"• Export the analysis from Settings to share with your team.",
    "settings_title":"⚙️ Settings","vt_key":"VirusTotal API Key (optional)",
    "base_domain":"Your legitimate company domain (for spoofing detection)",
    "save":"💾 Save settings","saved":"✅ Settings saved.",
    "export":"📤 Export analysis (JSON)","export_btn":"Download JSON",
    "eml_status_idle":"Waiting for file…","eml_status_err":"❌ Analysis error",
    "go_graph":"➡️ View graph","go_c2":"➡️ View C2 channels","go_bec":"➡️ View BEC indicators",
  },
}
def t(k, lang="es"): return I18N.get(lang, I18N["es"]).get(k, k)

# ================== ESTADO ==================
STATE = {"nodes":{}, "edges":[], "bec_findings":[], "eml_headers":{}}
SETTINGS = {"vt_key":"", "base_domain":BASE_DOMAIN_LEGIT}
IMAP_CONN = {"conn": None, "server": "", "user": ""}  # conexión activa
IMAP_RESULTS = []  # lista de dicts con {id, from, subject, date, raw_bytes}

def _norm(v, tipo=""):
    v = str(v).strip()
    if tipo == "btc": return v                        # la cartera distingue mayúsculas
    if tipo == "url" or (tipo == "onion" and "://" in v):
        m = re.match(r"([a-zA-Z][\w+.\-]*://[^/?#]*)(.*)", v, re.S)
        if m: return m[1].lower() + m[2]              # ruta y parámetros intactos
    return v.lower().rstrip(".")

def add_node(value, ntype, source="manual", risk=0, meta=None):
    value=_norm(value, ntype); nid=f"{ntype}:{value}"
    if nid not in STATE["nodes"]:
        STATE["nodes"][nid]={"id":nid,"type":ntype,"value":value,"risk":risk,
                             "sources":[source],"first_seen":datetime.utcnow().isoformat(),
                             "meta":meta or {}}
    else:
        n=STATE["nodes"][nid]; n["risk"]=max(n["risk"],risk)
        if source not in n["sources"]: n["sources"].append(source)
        if meta: n["meta"].update(meta)
    return nid

def add_edge(s,d,label="",kind=""):
    if not s or not d or s==d: return
    e={"source":s,"target":d,"label":label,"kind":kind}
    if e not in STATE["edges"]: STATE["edges"].append(e)

# ================== ANÁLISIS ==================
def risk_of_domain(domain):
    score=0; reasons=[]; domain=_norm(domain)
    tld=domain.rsplit(".",1)[-1] if "." in domain else ""
    if tld in SUSPICIOUS_TLDS: score+=30; reasons.append(f"TLD .{tld}")
    if any(k in domain for k in ("secure","verify","login","account","update","support")):
        score+=20; reasons.append("keyword phishing")
    bd=SETTINGS.get("base_domain") or BASE_DOMAIN_LEGIT
    if bd:
        r=SequenceMatcher(None,domain,bd).ratio()
        if 0.75<=r<1.0: score+=40; reasons.append(f"lookalike de {bd} ({r:.2f})")
    if len(domain)>30: score+=10; reasons.append("dominio largo")
    return min(score,100),reasons

ACORTADORES = {"goo.su","t.ly","qrco.de","bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rebrand.ly","ow.ly"}

def enlaces_enganosos(html_txt):
    """Lee los enlaces del correo sin visitarlos."""
    avisos = []
    for href, visible in re.findall(r"<a\b[^>]*?href=[\"'](https?://[^\"']+)[\"'][^>]{0,500}>(.{0,500}?)</a>", html_txt, re.I|re.S)[:300]:
        real = (urlparse(htmllib.unescape(href)).hostname or "").lower()
        texto = htmllib.unescape(re.sub(r"<[^>]+>", "", visible)).strip().lower()
        m = re.match(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?]|$)", texto)
        def aviso(sev, t): avisos.append({"kind":"enlace", "detail":t, "severity":sev})
        if m and real and not (real == m[1] or real.endswith("." + m[1].removeprefix("www."))):
            aviso("alta", f"Enlace oculto: muestra {m[1]} pero lleva a {real}")
        if "xn--" in real: aviso("alta", f"Dominio con letras que imitan otras: {real}")
        if re.fullmatch(r"[\d.]+", real): aviso("media", f"Enlace a una IP: {real}")
        if real in ACORTADORES: aviso("media", f"Enlace acortado: {real}")
    return list({a["detail"]:a for a in avisos}.values())

def parse_eml(raw):
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    headers={k:msg.get(k,"") for k in ("From","To","Reply-To","Return-Path","Subject","Date",
             "Authentication-Results","Received-SPF","DKIM-Signature","Message-ID")}
    STATE["eml_headers"]=headers
    findings=[]
    from_addr=email.utils.parseaddr(str(headers.get("From","")))[1]
    reply_to=email.utils.parseaddr(str(headers.get("Reply-To","")))[1]
    from_dom=from_addr.split("@")[-1] if "@" in from_addr else ""
    reply_dom=reply_to.split("@")[-1] if "@" in reply_to else ""
    if from_addr: add_node(from_addr,"email","eml:From",risk=10)
    if reply_to and reply_to!=from_addr:
        add_node(reply_to,"email","eml:Reply-To",risk=50)
        add_edge(add_node(from_addr,"email"),add_node(reply_to,"email"),"Reply-To distinto","bec")
        findings.append({"kind":"reply_to_mismatch","detail":f"From={from_addr} Reply-To={reply_to}","severity":"alta"})
    if from_dom:
        r,rs=risk_of_domain(from_dom); add_node(from_dom,"domain","eml:From",risk=r,meta={"reasons":rs})
    if reply_dom and reply_dom!=from_dom:
        r,rs=risk_of_domain(reply_dom); add_node(reply_dom,"domain","eml:Reply-To",risk=r,meta={"reasons":rs})
    auth=str(headers.get("Authentication-Results","")).lower()
    spf="pass" if "spf=pass" in auth else ("fail" if ("spf=fail" in auth or "spf=softfail" in auth) else "unknown")
    dkim="pass" if "dkim=pass" in auth else ("fail" if "dkim=fail" in auth else "unknown")
    dmarc="pass" if "dmarc=pass" in auth else ("fail" if "dmarc=fail" in auth else "unknown")
    if "fail" in (spf,dkim,dmarc):
        findings.append({"kind":"auth_fail","detail":f"SPF={spf} DKIM={dkim} DMARC={dmarc}","severity":"alta"})
    from_full=str(headers.get("From",""))
    m=re.match(r'"?([^"<]+)"?\s*<([^>]+)>',from_full)
    bd=SETTINGS.get("base_domain") or BASE_DOMAIN_LEGIT
    if m and bd:
        dn,addr=m.group(1).strip(),m.group(2).strip()
        if bd in dn.lower() and bd not in addr.lower():
            findings.append({"kind":"display_name_spoof",
                             "detail":f"Display '{dn}' imita {bd} pero addr es {addr}",
                             "severity":"crítica"})
    body=""
    try:
        if msg.is_multipart():
            for p in msg.walk():
                if p.get_content_type()=="text/plain": body+=p.get_content()
        else: body=msg.get_content()
    except Exception: body=""
    extra=""
    for p in msg.walk():
        nombre=(p.get_filename() or "").lower()
        if nombre: analizar_archivo(p.get_filename(), p.get_payload(decode=True) or b"", "eml")
        if p.get_content_type()=="text/html" or nombre.endswith((".html",".htm",".shtml",".js",".svg")):
            extra+="\n"+(p.get_payload(decode=True) or b"").decode("utf-8","ignore")
    detectar_c2(body+extra, "eml")
    body=htmllib.unescape(body+"\n"+extra)
    urls=list(set(re.findall(r"https?://[^\s<>\"']+",body)))[:200]
    ips=re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",body)
    for u in urls:
        try: host=urlparse(u).hostname or ""
        except: continue
        if not host: continue
        ru=20
        if re.search(r"\.(zip|mov|exe|scr|js|vbs|hta|iso|img)(\?|$)",u,re.I): ru+=40
        if any(k in u.lower() for k in ("login","verify","secure","account","update","auth")): ru+=20
        nid=add_node(u,"url","eml:body",risk=ru)
        if from_dom: add_edge(f"domain:{_norm(from_dom)}",nid,"contiene URL","payload")
        rh,rs=risk_of_domain(host); add_node(host,"domain","url:host",risk=rh,meta={"reasons":rs})
        add_edge(nid,f"domain:{_norm(host)}","resuelve host","infra")
    for ip in ips:
        try: ipaddress.ip_address(ip)
        except: continue
        add_node(ip,"ip","eml:body",risk=25)
    subj=str(headers.get("Subject","")).lower()
    hits=[k for k in SUSPICIOUS_KEYWORDS if k in subj]
    if hits: findings.append({"kind":"urgency_keywords","detail":f"Asunto: {', '.join(hits)}","severity":"media"})
    findings += enlaces_enganosos(extra)
    STATE["bec_findings"]=findings
    return headers,findings

# ================== IMAP ==================
def imap_connect(server, port, user, password):
    """Conecta a IMAP SSL. Devuelve (ok, mensaje)."""
    try:
        conn = imaplib.IMAP4_SSL(server, int(port) if port else 993)
        conn.login(user, password)
        IMAP_CONN["conn"] = conn
        IMAP_CONN["server"] = server
        IMAP_CONN["user"] = user
        return True, f"Conectado a {server} como {user}"
    except Exception as e:
        return False, f"Error de conexión: {e}"

def imap_disconnect():
    if IMAP_CONN["conn"]:
        try: IMAP_CONN["conn"].logout()
        except: pass
    IMAP_CONN["conn"] = None
    IMAP_CONN["server"] = ""
    IMAP_CONN["user"] = ""

def imap_search(folder, query):
    """Busca correos. Devuelve lista de dicts con metadatos y raw bytes."""
    global IMAP_RESULTS
    conn = IMAP_CONN["conn"]
    if not conn:
        return False, "No hay conexión activa", []
    try:
        status, _ = conn.select(folder or "INBOX", readonly=True)
        if status != "OK": return False, "Carpeta no encontrada", []
        # Query por defecto: todos los correos
        search_criteria = query.strip() if query.strip() else "ALL"
        status, data = conn.search(None, search_criteria)
        if status != "OK":
            return False, f"Búsqueda falló: {status}", []
        ids = data[0].split()
        results = []
        # Limitar a 50 para no saturar
        for mid in ids[-50:]:
            try:
                # Obtener headers
                st, hdr_data = conn.fetch(mid, '(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])')
                if st != "OK": continue
                hdr_text = hdr_data[0][1].decode("utf-8", errors="ignore")
                msg = email.message_from_string(hdr_text)
                # Decodificar subject
                subj_parts = decode_header(msg.get("Subject", ""))
                subj = ""
                for part, enc in subj_parts:
                    if isinstance(part, bytes):
                        subj += part.decode(enc or "utf-8", errors="ignore")
                    else:
                        subj += part
                # Obtener raw completo
                st2, raw_data = conn.fetch(mid, '(BODY.PEEK[])')
                raw_bytes = raw_data[0][1] if st2 == "OK" else b""
                results.append({
                    "id": mid.decode(),
                    "from": msg.get("From", ""),
                    "subject": subj,
                    "date": msg.get("Date", ""),
                    "raw": raw_bytes,
                })
            except Exception:
                continue
        IMAP_RESULTS = results
        return True, f"{len(results)} correos encontrados", results
    except Exception as e:
        return False, f"Error en búsqueda: {e}", []

# ================== ENRIQUECIMIENTO ==================
def dns_lookup(d):
    if dns is None: return {"error":"dnspython no instalado"}
    out={}
    for rt in ("A","MX","NS","TXT"):
        try: out[rt]=[str(r) for r in dns.resolver.resolve(d,rt,lifetime=4)]
        except Exception: out[rt]=[]
    return out

def vt_lookup(value,kind):
    key=SETTINGS.get("vt_key") or VT_API_KEY
    if not key: return {"error":"VT_API_KEY no configurada"}
    if kind!="url": value=quote(value, safe=".:")
    if kind=="domain": ep=f"https://www.virustotal.com/api/v3/domains/{value}"
    elif kind=="ip": ep=f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
    elif kind=="file": ep=f"https://www.virustotal.com/api/v3/files/{value}"
    elif kind=="url":
        uid=base64.urlsafe_b64encode(value.encode()).decode().strip("=")
        ep=f"https://www.virustotal.com/api/v3/urls/{uid}"
    else: return {"error":"tipo no soportado"}
    try:
        r=requests.get(ep,headers={"x-apikey":key},timeout=15)
        if r.status_code!=200: return {"error":f"HTTP {r.status_code}"}
        a=r.json().get("data",{}).get("attributes",{})
        return {"last_analysis_stats":a.get("last_analysis_stats",{}),
                "reputation":a.get("reputation"),
                "categories":a.get("categories",{})}
    except Exception as e: return {"error":str(e)}

def shodan_lookup(ip):
    """Lee lo que Shodan ya sabe. No escanea nada."""
    try:
        if not ipaddress.ip_address(ip).is_global: return {"error":"IP no pública"}
        key = SETTINGS.get("shodan_key") or os.getenv("SHODAN_API_KEY")
        if key:
            r = requests.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key":key,"minify":True}, timeout=15)
        else:
            r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
        if r.status_code != 200: return {"error":f"HTTP {r.status_code}"}
        j = r.json()
        return {k:j[k] for k in ("ports","hostnames","tags","vulns","org","os") if j.get(k)}
    except Exception as e:
        return {"error":type(e).__name__}   # sin URL: podría llevar la clave

def enrich_node(nid):
    n=STATE["nodes"].get(nid)
    if not n: return {"error":"nodo no existe"}
    k,v=n["type"],n["value"]; out={"dns":{},"whois":{},"vt":{}}
    if ".onion" in v: return {"aviso":"Las direcciones .onion no se consultan fuera de Tor"}
    if k=="domain":
        out["dns"]=dns_lookup(v)
        if whois:
            try:
                w=whois.whois(v)
                out["whois"]={"registrar":str(w.registrar) if w.registrar else "",
                              "creation_date":str(w.creation_date) if w.creation_date else "",
                              "emails":w.emails if isinstance(w.emails,list) else ([w.emails] if w.emails else [])}
            except Exception as e: out["whois"]={"error":str(e)}
        out["vt"]=vt_lookup(v,"domain")
    elif k=="ip":
        out["vt"]=vt_lookup(v,"ip"); out["shodan"]=shodan_lookup(v)
    elif k=="file": out["vt"]=vt_lookup(n["meta"].get("sha256",""),"file")
    elif k=="url": out["vt"]=vt_lookup(v,"url")
    return out

# ================== DETECCIÓN DE C2 / EXFILTRACIÓN ==================
C2_PATRONES = {
    "Bot de Telegram": r"api\.telegram\.org/bot(\d{6,12}):[\w-]{30,}",
    "Token de bot": r"\b(\d{8,12}):AA[\w-]{33}\b",
    "Chat ID de Telegram": r"chat_id[\"']?\s*[:=]\s*[\"']?(-?\d{6,15})",
    "Webhook de Discord": r"discord(?:app)?\.com/api/webhooks/(\d+)/[\w-]+",
    "Formulario a web externa": r"<form[^>]+action=[\"'](https?://[^\"']+)",
    "Túnel o alojamiento temporal": r"https?://([\w.-]+\.(?:ngrok\.io|ngrok-free\.app|trycloudflare\.com|workers\.dev))",
    "IP con puerto": r"https?://((?:\d{1,3}\.){3}\d{1,3}:\d{2,5})",
}

def detectar_c2(texto, origen, padre=None):
    """Lee el texto (nunca lo ejecuta). De tokens y webhooks solo guarda el ID."""
    for b64 in re.findall(r"atob\(\s*[\"']([A-Za-z0-9+/=]{16,20000})[\"']", texto)[:20]:
        try: texto += "\n" + base64.b64decode(b64).decode("utf-8", "ignore")
        except ValueError: pass
    for tipo, patron in C2_PATRONES.items():
        for v in set(re.findall(patron, texto, re.I)):
            nid = add_node(f"{tipo}: {v}", "c2", origen, risk=85)
            if padre: add_edge(padre, nid, "envía a", "bec")

# ================== ARCHIVOS SOSPECHOSOS ==================
ARCHIVOS = {}
EXT_PELIGRO = (".exe",".scr",".com",".bat",".cmd",".ps1",".vbs",".js",".jse",".wsf",".hta",".msi",
               ".lnk",".iso",".img",".jar",".apk",".dll",".one")

def entropia(b):
    """0 a 8. Cerca de 8 indica contenido cifrado o comprimido."""
    n = len(b)
    return -sum(c/n * math.log2(c/n) for c in Counter(b).values()) if n else 0.0

REGLAS_BASE = r'''rule PowerShell_que_descarga { meta: puntos = 70
  strings: $p = "powershell" nocase $d1 = "DownloadString" nocase $d2 = "FromBase64String" nocase $d3 = "-EncodedCommand" nocase
  condition: $p and any of ($d*) }
rule Macro_autoejecutable { meta: puntos = 60
  strings: $a = "AutoOpen" nocase $b = "Document_Open" nocase $s = "Shell" nocase
  condition: ($a or $b) and $s }
rule HTML_que_fabrica_archivos { meta: puntos = 50
  strings: $a = "atob(" $b = "new Blob" $c = "createObjectURL"
  condition: all of them }
rule Envio_a_bot_de_Telegram { meta: puntos = 70
  strings: $a = "api.telegram.org/bot"
  condition: $a }
'''

def ruta_reglas(): return os.path.join(os.path.expanduser("~"), ".analyzer_bec", "reglas.yar")

def leer_reglas():
    try:
        with open(ruta_reglas(), encoding="utf-8") as f: return f.read()
    except OSError: return REGLAS_BASE

def pasar_yara(datos):
    """Coteja el archivo con las reglas; no lo ejecuta. Sin yara-python no hace nada."""
    try:
        import yara
        hallados = yara.compile(source=leer_reglas(), includes=False).match(data=datos, timeout=10)
        return [(m.rule, max(0, min(100, int(m.meta.get("puntos", 40))))) for m in hallados]
    except Exception:
        return []

def analizar_archivo(nombre, datos, origen="subido", registrar=True):
    """Análisis estático: solo lee bytes. No abre, ejecuta ni envía el archivo."""
    n = nombre.lower().strip(); sha = hashlib.sha256(datos).hexdigest(); avisos = []; pts = 0
    def aviso(p, texto):
        nonlocal pts
        pts += p; avisos.append(texto)
    if n.endswith(EXT_PELIGRO): aviso(60, "Tipo de archivo que puede ejecutar código")
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]{2,4}$", n): aviso(40, "Doble extensión")
    if "\u202e" in n: aviso(70, "Nombre con letras invertidas para engañar")
    if datos[:2] == b"MZ": aviso(70 if not n.endswith((".exe",".dll",".scr")) else 20, "Es un programa de Windows")
    if datos[:4] == b"%PDF" and re.search(rb"/(JavaScript|JS|Launch|OpenAction)\b", datos):
        aviso(40, "PDF con acciones automáticas o JavaScript")
    if datos[:2] == b"PK":
        try:
            z = zipfile.ZipFile(io.BytesIO(datos)); dentro = z.infolist()[:500]
            if any(i.filename.lower().endswith("vbaproject.bin") for i in dentro): aviso(50, "Documento con macros")
            if any(i.filename.lower().endswith(EXT_PELIGRO) for i in dentro): aviso(50, "Comprimido con ejecutables dentro")
            if any(i.flag_bits & 1 for i in dentro): aviso(30, "Comprimido con contraseña")
        except Exception: aviso(20, "Comprimido dañado")
    if datos[:8] == bytes.fromhex("d0cf11e0a1b11ae1") and b"V\x00B\x00A\x00" in datos:
        aviso(50, "Documento antiguo con macros")
    if n.endswith((".html",".htm",".svg")) and re.search(rb"atob\(|new Blob\(|msSaveOrOpenBlob", datos):
        aviso(50, "Página que puede fabricar archivos ocultos")
    for regla, puntos in pasar_yara(datos): aviso(puntos, f"Regla YARA: {regla}")
    pts = min(pts, 100)
    if not registrar:
        return {"nombre":nombre[:120], "sha256":sha, "bytes":len(datos), "riesgo":pts, "avisos":avisos}
    ARCHIVOS[sha] = {"nombre":nombre[:120], "sha256":sha, "bytes":len(datos), "riesgo":pts,
                     "semáforo":"🔴 Alto" if pts>=60 else "🟡 Revisar" if pts>=30 else "🟢 Sin señales",
                     "motivos":"; ".join(avisos) or "—"}
    ARCHIVOS[sha].update(md5=hashlib.md5(datos).hexdigest(), sha1=hashlib.sha1(datos).hexdigest(),
                         entropia=round(entropia(datos), 2))
    paso = max(1024, len(datos) // 100)
    ARCHIVOS[sha]["bloques"] = [round(entropia(datos[i:i+paso]), 2) for i in range(0, len(datos), paso)][:101]
    nodo = add_node(f"{nombre[:60]} [{sha[:10]}]", "file", origen, risk=pts, meta={"sha256":sha})
    texto = datos[:2_000_000].decode("latin-1")     # textos dentro del binario, sin ejecutar nada
    for u in sorted(set(re.findall(r"https?://[\w.\-:/%?=&#~+]{4,200}", texto)))[:25]:
        add_edge(nodo, add_node(u, "url", "archivo", risk=max(30, pts)), "contiene", "payload")
    detectar_c2(texto, "archivo", nodo)
    return ARCHIVOS[sha]

def tabla_archivos():
    return [html.Div([html.H3(f"{a['semáforo']} · {a['nombre']}"), html.P(a["motivos"]),
                      html.P(f"Entropía: {a.get('entropia','—')} / 8"),
                      html.Pre(f"MD5     {a.get('md5','—')}\nSHA-1   {a.get('sha1','—')}\nSHA-256 {a['sha256']}",
                               style={"whiteSpace":"pre-wrap","wordBreak":"break-all","fontSize":"13px"})])
            for a in sorted(ARCHIVOS.values(), key=lambda x:-x["riesgo"])]

# ================== OBSERVACIÓN PASIVA DE URL ==================
CAPTURAS = []
ULTIMA = {}          # último resultado en pantalla de cada sección
INCIBE = "incidencias@incibe-cert.es"
IOCS = {
    "onion": r"\b[a-z2-7]{16,56}\.onion\b",
    "telegram": r"\bt\.me/[A-Za-z0-9_]{5,32}",
    "email": r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,5}\.[a-zA-Z]{2,24}\b",
    "btc": r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    "xmr": r"\b[48][1-9A-HJ-NP-Za-km-z]{94}\b",
}

FIJADAS = {}                      # host -> IP hallada por DNS seguro
_resolver_sistema = socket.getaddrinfo

def _resolver(host, *a, **k):
    return _resolver_sistema(FIJADAS.get(host, host), *a, **k)
socket.getaddrinfo = _resolver

def dns_seguro(host):
    """DNS sobre HTTPS (Cloudflare y Google), por IP para no depender del DNS del sistema."""
    for url in ("https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"):
        try:
            j = requests.get(url, params={"name": host.encode("idna").decode(), "type": "A"},
                             headers={"Accept": "application/dns-json"}, timeout=8).json()
            ips = [x["data"] for x in j.get("Answer", []) if x.get("type") == 1]
            if ips: return ips
        except Exception:
            continue
    return []

def ips_publicas(host):
    """Resuelve el host y rechaza si CUALQUIER IP es privada o reservada."""
    FIJADAS.pop(host, None)
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
    except socket.gaierror:
        ips = sorted(dns_seguro(host))
        if not ips: raise
        if all(ipaddress.ip_address(i).is_global for i in ips): FIJADAS[host] = ips[0]
    if not ips or not all(ipaddress.ip_address(i).is_global for i in ips):
        raise ValueError("El dominio apunta a una IP privada o reservada")
    return ips

def rdap(tipo, valor):
    try:
        r = requests.get(f"https://rdap.org/{tipo}/{valor}", timeout=8)
        return r.json() if r.ok else {}
    except Exception:
        return {}

PUERTO_PROPIO = 9250
TOR = {"proceso": None, "verificados": set()}
TOR_CERROJO = threading.Lock()

def abierto(puerto):
    try:
        socket.create_connection(("127.0.0.1", puerto), timeout=1).close(); return True
    except OSError:
        return False

def tor_de_brave():
    """Busca el programa Tor que Brave descarga al usar su ventana privada con Tor."""
    h = os.path.expanduser("~"); local = os.getenv("LOCALAPPDATA", "")
    bases = [f"{h}/.config/BraveSoftware", f"{h}/snap/brave", f"{h}/.var/app/com.brave.Browser",
             f"{h}/Library/Application Support/BraveSoftware"] + ([f"{local}/BraveSoftware"] if local else [])
    hallados = [p for b in bases for p in glob.glob(f"{glob.escape(b)}/**/tor-*brave*", recursive=True)
                if os.path.isfile(p)]
    return max(hallados, key=os.path.getmtime) if hallados else None

def arrancar_tor():
    exe = tor_de_brave()
    if not exe:
        raise ValueError("No encuentro el Tor de Brave. Abre en Brave una 'Ventana privada con Tor', "
                         "espera a que conecte y vuelve a probar")
    carpeta = os.path.join(os.path.expanduser("~"), ".analyzer_bec", "tor")
    os.makedirs(carpeta, mode=0o700, exist_ok=True)
    registro = os.path.join(carpeta, "tor.log")
    with open(registro, "w") as log:
        p = subprocess.Popen([exe, "--SocksPort", f"127.0.0.1:{PUERTO_PROPIO}", "--DataDirectory", carpeta],
                             stdout=log, stderr=subprocess.STDOUT)
    TOR["proceso"] = p; atexit.register(p.terminate)
    for _ in range(90):
        with open(registro, errors="ignore") as f:
            if "Bootstrapped 100%" in f.read(): return
        if p.poll() is not None: break
        time.sleep(1)
    p.terminate()
    raise ValueError(f"Tor no consiguió conectar. Mira {registro}")

ONION_PRUEBA = "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/"   # web de Tor Project

def comprobar_salida(puerto):
    """Devuelve "" si sale por Tor; si no, el motivo."""
    proxy = f"socks5h://127.0.0.1:{puerto}"; proxies = {"http": proxy, "https": proxy}
    motivos = []
    try:
        r = requests.get("https://check.torproject.org/api/ip", timeout=40, proxies=proxies)
        if r.json().get("IsTor") is True: return ""
        motivos.append("el servicio de comprobación dice que no es Tor")
    except Exception as e:
        motivos.append(f"comprobación: {type(e).__name__}")
    try:   # segunda prueba: una .onion solo responde a través de Tor
        requests.head(ONION_PRUEBA, timeout=60, proxies=proxies, allow_redirects=False)
        return ""
    except Exception as e:
        motivos.append(f".onion de prueba: {type(e).__name__}")
    return ", ".join(motivos)

def puertos_brave():
    """Puertos SOCKS que tiene abiertos el Tor de la ventana de Brave (Linux)."""
    if not os.path.isdir("/proc"): return []
    inodos = set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        if TOR["proceso"] and int(pid) == TOR["proceso"].pid: continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f: exe = os.path.basename(f.read().split(b"\0")[0])
            if not (exe.startswith(b"tor-") and b"brave" in exe): continue
            for fd in os.listdir(f"/proc/{pid}/fd"):
                destino = os.readlink(f"/proc/{pid}/fd/{fd}")
                if destino.startswith("socket:["): inodos.add(destino[8:-1])
        except OSError: continue
    puertos = []
    with open("/proc/net/tcp") as f:
        for linea in f.readlines()[1:]:
            c = linea.split()
            if c[3] != "0A" or c[9] not in inodos: continue
            p = int(c[1].split(":")[1], 16)
            try:   # solo vale el que habla SOCKS (no el de control)
                with socket.create_connection(("127.0.0.1", p), timeout=3) as sk:
                    sk.sendall(b"\x05\x01\x00")
                    if sk.recv(2) == b"\x05\x00": puertos.append(p)
            except OSError: pass
    return puertos

def abrir_brave_tor():
    """Abre una ventana privada con Tor en Brave."""
    exe = next((e for e in map(shutil.which, ("brave-browser", "brave-browser-stable", "brave", "/snap/bin/brave")) if e), None)
    if exe: orden = [exe, "--tor"]
    elif shutil.which("flatpak") and os.path.isdir(os.path.expanduser("~/.var/app/com.brave.Browser")):
        orden = ["flatpak", "run", "com.brave.Browser", "--tor"]
    else: return False
    subprocess.Popen(orden, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return True

def puerto_tor():
    """Devuelve un puerto SOCKS solo si se confirma que sale por la red Tor."""
    with TOR_CERROJO:
        try:
            import socks  # noqa: F401  (paquete PySocks)
        except ImportError:
            raise ValueError(f'Falta una pieza de Python. Ejecuta: "{sys.executable}" -m pip install PySocks '
                             "y reinicia Atenea BEC")
        fallos = []
        brave = puertos_brave()
        if not brave and abrir_brave_tor():
            for _ in range(45):
                time.sleep(1)
                brave = puertos_brave()
                if brave: break
        if not brave and not any(abierto(p) for p in (PUERTO_PROPIO, 9050, 9150)):
            arrancar_tor()       # sin ventana: Tor de Brave en segundo plano
        for p in brave + [PUERTO_PROPIO, 9050, 9150]:
            if not abierto(p): continue
            if p in TOR["verificados"]: return p
            for intento in range(3 if p in brave else 1):   # Brave puede estar conectando
                motivo = comprobar_salida(p)
                if not motivo:
                    TOR["verificados"].add(p); return p
                time.sleep(5)
            fallos.append(f"puerto {p} ({motivo})")
        raise ValueError("Tor no responde bien, así que no visito la web. " + "; ".join(fallos))

def seguir_saltos(url, maximo=6):
    """Sigue las redirecciones leyendo solo la cabecera. No descarga ni ejecuta las páginas."""
    cadena = []; actual = url
    for _ in range(maximo):
        try:
            p = urlparse(actual)
            if p.scheme not in ("http", "https") or not p.hostname: break
            ips_publicas(p.hostname)          # cada salto se revisa: nada de red interna
            with requests.get(actual, allow_redirects=False, stream=True, timeout=12,
                              headers={"User-Agent": "Mozilla/5.0 Firefox/128.0"}) as r:
                destino = r.headers.get("Location")
                if not destino: cadena.append(f"Termina en: {actual[:200]} (HTTP {r.status_code})"); break
        except ValueError: cadena.append("Salto a una dirección privada: detenido"); break
        except Exception as e: cadena.append(f"No pude seguir más ({type(e).__name__})"); break
        actual = urljoin(actual, destino)
        cadena.append("➡️ " + actual[:200])
    return cadena

def tls_detalle(ip, host):
    """Saludo TLS: versión, cifrado y certificado. Explica por qué falla si no es válido."""
    try:
        with socket.create_connection((ip, 443), timeout=8) as sk:
            with ssl.create_default_context().wrap_socket(sk, server_hostname=host) as t:
                c = t.getpeercert(); cifrado = t.cipher(); version = t.version()
    except ssl.SSLCertVerificationError as e:
        return [f"🔴 Certificado NO válido: {e.verify_message}"]
    except (OSError, ssl.SSLError) as e:
        return [f"Sin TLS en el puerto 443 ({type(e).__name__})"]
    quien = lambda k: dict(x[0] for x in c.get(k, []))
    dias = int((ssl.cert_time_to_seconds(c["notAfter"]) - time.time()) // 86400)
    edad = int((time.time() - ssl.cert_time_to_seconds(c["notBefore"])) // 86400)
    nombres = [v for k,v in c.get("subjectAltName", []) if k == "DNS"]
    return ["🟢 Certificado válido (no significa que la web sea de fiar)", f"Protocolo: {version} · Cifrado: {cifrado[0]}",
            f"Emisor: {quien('issuer').get('organizationName', '?')}", f"Titular: {quien('subject').get('commonName', '?')}",
            f"{'🟡 ' if edad < 15 else ''}Emitido hace {edad} días", f"{'🟡 ' if dias < 15 else ''}Caduca en {dias} días",
            f"Nombres cubiertos ({len(nombres)}): " + ", ".join(nombres[:15])]

def mas_datos(url, host, cuerpo, resp, tor, d):
    """Devuelve {bloque: [líneas]}. La página se lee como texto, nunca se ejecuta."""
    m = {}; alertas = []
    def fuera(patron):
        urls = [urljoin(url, htmllib.unescape(u)) for u in re.findall(patron, cuerpo, re.I)]
        return sorted({h for h in (urlparse(u).hostname for u in urls) if h and h != host})[:20]
    claves = len(re.findall(r"<input[^>]+type=[\"']?password", cuerpo, re.I))
    formularios = re.findall(r"<form\b[^>]*>", cuerpo, re.I)
    if claves: alertas.append("Pide contraseña")
    if claves and url.startswith("http://"): alertas.append("Pide contraseña sin cifrar (http)")
    if fuera(r"<form[^>]+action=[\"']([^\"']+)"): alertas.append("Envía el formulario a otra web")
    desc = re.search(r"<meta[^>]+name=[\"']description[\"'][^>]+content=[\"']([^\"']*)", cuerpo, re.I)
    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']*)", cuerpo, re.I)
    if cuerpo:
        m["📄 Página"] = [f"Descripción: {htmllib.unescape(desc[1])[:250] if desc else '—'}",
            f"Creada con: {gen[1][:80] if gen else resp.get('x-powered-by', '—')}",
            f"Tamaño leído: {len(cuerpo)//1024} KB", f"Huella SHA-256: {hashlib.sha256(cuerpo.encode()).hexdigest()}",
            f"Formularios: {len(formularios)} · Campos de contraseña: {claves} · Marcos (iframe): {len(re.findall('<iframe', cuerpo, re.I))}"]
        m["🔗 Conecta con"] = ["Scripts de: " + (", ".join(fuera(r"<script[^>]+src=[\"']([^\"']+)")) or "—"),
            "Enlaces a: " + (", ".join(fuera(r"<a[^>]+href=[\"']([^\"']+)")) or "—")]
    if resp:
        falta = [n for n in ("strict-transport-security", "content-security-policy", "x-frame-options",
                             "x-content-type-options") if n not in resp]
        m["🛡️ Cabeceras"] = [f"{k}: {v}" for k, v in sorted(resp.items()) if k != "set-cookie"][:20]
        m["🛡️ Cabeceras"].append("Protecciones que faltan: " + (", ".join(falta) or "ninguna"))
    if not tor:
        dns_ = dns_lookup(host)
        m["📡 DNS"] = [f"{k}: {', '.join(v)[:300] or '—'}" for k, v in dns_.items() if isinstance(v, list)]
        reg = rdap("domain", ".".join(host.split(".")[-2:]))
        ev = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in reg.get("events", [])}
        m["📅 Registro"] = [f"Creado: {ev.get('registration', '—')}", f"Cambiado: {ev.get('last changed', '—')}",
                           f"Caduca: {ev.get('expiration', '—')}", "Estado: " + (", ".join(reg.get("status", [])) or "—")]
        try:
            if (datetime.utcnow() - datetime.strptime(ev["registration"], "%Y-%m-%d")).days < 90:
                alertas.append("Dominio de menos de 3 meses")
        except (KeyError, ValueError): pass
        if url.lower().startswith("https") and d["ip"] != "—": m["🔒 TLS"] = tls_detalle(d["ip"], host)
        if resp.get("onion-location"): m["🧅 Versión .onion anunciada"] = [resp["onion-location"]]
        sho = shodan_lookup(d["ip"])
        m["🛰️ Shodan"] = [f"{k}: {v}"[:300] for k, v in sho.items()] or ["Sin datos"]
        vt = vt_lookup(url, "url")
        e = vt.get("last_analysis_stats")
        m["🦠 VirusTotal"] = [f"Maliciosos: {e.get('malicious',0)} · Sospechosos: {e.get('suspicious',0)}"
                             if e else vt.get("error", "Sin datos")]
        if e and e.get("malicious"): alertas.append(f"VirusTotal: {e['malicious']} motores la marcan")
        try:
            j = requests.get("https://urlscan.io/api/v1/search/", params={"q": f"domain:{host}", "size": 5}, timeout=12).json()
            m["🔭 Análisis previos (urlscan)"] = [f"{x['task']['time'][:10]} · {x['page'].get('url','')[:120]}"
                                                for x in j.get("results", [])] or ["Ninguno"]
        except Exception: m["🔭 Análisis previos (urlscan)"] = ["No disponible"]
        try:
            j = requests.get("https://archive.org/wayback/available", params={"url": url, "timestamp": "19970101"}, timeout=12).json()
            c = j.get("archived_snapshots", {}).get("closest")
            m["🕰️ Historial (Wayback)"] = [f"Copia más antigua hallada: {c['timestamp'][:8]} · {c['url']}" if c else "Sin copias"]
        except Exception: m["🕰️ Historial (Wayback)"] = ["No disponible"]
    if host.removeprefix("www.") in ACORTADORES:
        alertas.append("Es un enlace acortado: esconde el destino real")
        # Algunos acortadores no redirigen por cabecera, sino desde la página
        ocultos = re.findall(r"(?:location(?:\.href)?\s*=\s*|location\.replace\(\s*|url=)[\"']?(https?://[^\"'<>\s)]+)", cuerpo, re.I)
        if ocultos: m["🎯 Destinos escritos en la página"] = sorted(set(ocultos))[:10]
    if not tor and d.get("redirige_a", "—") != "—":
        m = {"🧭 A dónde lleva": seguir_saltos(url), **m}
    return {"🚩 Alertas": alertas or ["Sin alertas automáticas (no garantiza que sea segura)"], **m}

def observar(url, tor=False):
    """Un GET sin seguir redirecciones (máx. 1 MB) y consultas a terceros."""
    p = urlparse(url); host = (p.hostname or "").lower()
    if p.scheme not in ("http", "https") or not host:
        raise ValueError("Escribe una URL completa (http:// o https://)")
    if host.endswith(".onion") and not tor:
        raise ValueError("Es una dirección .onion: marca la casilla «Usar Tor» y pulsa Observar")
    proxies = None
    if tor:
        # Por Tor no se resuelve DNS local ni se consulta nada fuera del túnel
        if host == "localhost" or (re.fullmatch(r"[\d.]+|.*:.*", host) and not ipaddress.ip_address(host).is_global):
            raise ValueError("Dirección local: no permitida")
        puerto = puerto_tor()
        proxies = dict.fromkeys(("http", "https"), f"socks5h://127.0.0.1:{puerto}")
        ips = []
    else:
        try: ips = ips_publicas(host)
        except socket.gaierror: ips = []      # no resuelve: seguimos con fuentes externas
    d = {"url": url, "fecha": datetime.utcnow().isoformat() + "Z",
         "estado": 0, "servidor": "—", "redirige_a": "—", "error": ""}
    cuerpo = ""; resp = {}
    cabeceras = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                 "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                 "Accept-Language": "es-ES,es;q=0.9,en;q=0.8"}
    if tor:
        cabeceras.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
                          "Accept-Language": "en-US,en;q=0.5"})
    try:
        if not tor and not ips: raise OSError("sin-dns")
        with requests.get(url, proxies=proxies, timeout=60 if tor else 20, allow_redirects=False, stream=True, headers=cabeceras) as r:
            if not tor and not requests.utils.get_environ_proxies(url):
                sk = getattr(getattr(r.raw, "connection", None), "sock", None)
                if sk and not ipaddress.ip_address(sk.getpeername()[0]).is_global:
                    raise ValueError("La conexión acabó en una IP privada: descartada")
            d.update(estado=r.status_code, servidor=r.headers.get("Server", "—")[:60],
                     redirige_a=r.headers.get("Location", "—")[:300])
            cuerpo = r.raw.read(1_000_000, decode_content=True).decode("utf-8", "ignore")
            resp = {k.lower(): v[:200] for k, v in r.headers.items()}
    except ValueError:
        raise
    except Exception as e:
        # La web no responde: seguimos con DNS, registro y certificados
        t_err = f"{type(e).__name__} {e}"
        d["error"] = (f"No encuentro la IP de «{host}», ni con el DNS del sistema ni con DNS seguro. Revisa que esté escrito igual que en el navegador"
                      if "sin-dns" in t_err else
                      "El servidor o algo intermedio (cortafuegos, antivirus, operador) cortó la conexión"
                      if "reset" in t_err.lower() or "aborted" in t_err.lower() else
                      "Tardó demasiado en responder" if "timeout" in t_err.lower() else
                      "Problema con el certificado HTTPS" if "SSL" in t_err else
                      "No se pudo conectar") + f" ({type(e).__name__})"
    m = re.search(r"<title[^>]*>(.*?)</title>", cuerpo, re.I | re.S)
    d["titulo"] = htmllib.unescape(m.group(1)).strip()[:300] if m else "(sin título)"
    d["indicadores"] = {k: sorted(set(re.findall(v, cuerpo)))[:10]
                        for k, v in IOCS.items() if re.search(v, cuerpo)}
    d.update(ip="—", red="—", pais="—", dominio_creado="—", certificado="—", subdominios=[])
    if not tor and ips:
        ipd, dom = rdap("ip", ips[0]), rdap("domain", host)
        d["ip"] = ips[0]; d["red"] = ipd.get("name", "—"); d["pais"] = ipd.get("country", "—")
        d["dominio_creado"] = next((e.get("eventDate") for e in dom.get("events", [])
                                   if e.get("eventAction") == "registration"), "—")
        try:
            with socket.create_connection((ips[0], 443), timeout=8) as sk:
                with ssl.create_default_context().wrap_socket(sk, server_hostname=host) as tls:
                    c = tls.getpeercert()
            d["certificado"] = f"{dict(x[0] for x in c['issuer']).get('organizationName','?')} · caduca {c['notAfter']}"
        except Exception:
            d["certificado"] = "—"
        try:
            q = requests.get("https://crt.sh/", params={"q": host, "output": "json"}, timeout=10).json()
            d["subdominios"] = sorted({x["name_value"] for x in q})[:12]
        except Exception:
            d["subdominios"] = []
    d["mas"] = mas_datos(url, host, cuerpo, resp, tor, d)
    # Al grafo: la URL queda unida a su dominio, IP e indicadores
    riesgo, razones = risk_of_domain(host)
    u = add_node(url, "url", "observada", risk=riesgo)
    h = add_node(host, "domain", "observada", risk=riesgo, meta={"reasons": razones})
    add_edge(u, h, "host", "infra")
    if ips: add_edge(h, add_node(ips[0], "ip", "DNS", risk=25), "resuelve", "infra")
    for tipo, vals in d["indicadores"].items():
        for v in vals:
            add_edge(u, add_node(v, tipo, "página", risk=30), "menciona", "payload")
    detectar_c2(cuerpo, "página", u)
    CAPTURAS.append(d)
    return d

def texto_informe():
    l = [f"INFORME OSINT / BEC · Caso: {CASO['nombre']}", STATE.get("notas",""), "Generado: " + datetime.utcnow().isoformat() + "Z", ""]
    for d in CAPTURAS:
        l += [f"{k}: {v}" for k, v in d.items()] + [""]
    l += [f"Hallazgo BEC [{f['severity']}] {f['kind']}: {f['detail']}" for f in STATE["bec_findings"]]
    l += [f"IOC {n['type']}: {n['value']} (riesgo {n['risk']})" for n in STATE["nodes"].values()]
    return "\n".join(l)

def render_url(lang):
    return html.Div([
        html.H2("🔎 Observar una URL sospechosa"),
        html.P("Sin Tor, la web ve la IP con la que sales (la de tu VPN, si está activa)."),
        dcc.Input(id="obs-url", type="text", n_submit=0, placeholder="https://sitio-sospechoso.example/",
                  style={"width": "100%"}),
        dcc.Checklist(id="obs-tor", options=[{"label":" 🧅 Usar Tor con Brave (obligatorio para .onion)","value":"tor"}], value=[]),
        html.Button("🔎 Observar", id="obs-btn", className="grande"),
        panel_captura(),
        html.H3("🗂️ URLs escaneadas"),
        dcc.Dropdown(id="obs-lista", options=urls_vistas(), placeholder="Elige una URL para borrarla"),
        html.Button("🗑️ Borrar esta y sus resultados", id="obs-borrar", className="grande"),
        dcc.ConfirmDialogProvider(html.Button("🧹 Borrar todas", className="grande"), id="obs-borrar-todas",
                                  message="¿Borrar todas las URLs escaneadas y sus resultados?"),
        html.Div(id="obs-msg"),
        dcc.Loading(html.Div(ULTIMA.get("url"), id="obs-out")),
    ], className="card")

# ================== CYTOSCAPE ==================
app=dash.Dash(__name__,suppress_callback_exceptions=True,title="BEC Analyzer")
cyto.load_extra_layouts()

CYTO_STYLES=[
    {"selector":"node","style":{"label":"data(label)","font-size":"9px","color":"#fff",
     "text-valign":"center","text-outline-width":2,"text-outline-color":"#000"}},
    {"selector":'node[type="email"]',"style":{"background-color":"#3498db","shape":"ellipse"}},
    {"selector":'node[type="domain"]',"style":{"background-color":"#e74c3c","shape":"round-rectangle"}},
    {"selector":'node[type="ip"]',"style":{"background-color":"#f39c12","shape":"diamond"}},
    {"selector":'node[type="url"]',"style":{"background-color":"#9b59b6","shape":"hexagon"}},
    {"selector":'node[type="onion"]',"style":{"background-color":"#2ecc71"}},
    {"selector":'node[type="telegram"]',"style":{"background-color":"#00bcd4"}},
    {"selector":'node[type="btc"], node[type="xmr"]',"style":{"background-color":"#f1c40f"}},
    {"selector":'node[type="c2"]',"style":{"background-color":"#ff1744","shape":"star","width":45,"height":45}},
    {"selector":'node[risk >= 70]',"style":{"border-width":4,"border-color":"#ff0033"}},
    {"selector":'node[risk >= 40][risk < 70]',"style":{"border-width":3,"border-color":"#ff9900"}},
    {"selector":"edge","style":{"width":2,"line-color":"#7f8c8d","target-arrow-color":"#7f8c8d",
     "target-arrow-shape":"triangle","curve-style":"bezier","label":"data(label)",
     "font-size":"7px","color":"#bbb"}},
    {"selector":'edge[kind="bec"]',"style":{"line-color":"#c0392b","target-arrow-color":"#c0392b"}},
    {"selector":'edge[kind="payload"]',"style":{"line-color":"#8e44ad","target-arrow-color":"#8e44ad"}},
]

MAX_MAPA = 150

def build_elements():
    nodos = sorted(STATE["nodes"].values(), key=lambda n: -n["risk"])[:MAX_MAPA]
    ids = {n["id"] for n in nodos}
    els = [{"data":{"id":n["id"], "label":f"{n['type']}:{n['value'][:40]}", "type":n["type"], "risk":n["risk"]}} for n in nodos]
    els += [{"data":{"id":f"{e['source']}->{e['target']}", "source":e["source"], "target":e["target"],
                     "label":e["label"], "kind":e["kind"]}}
            for e in STATE["edges"] if e["source"] in ids and e["target"] in ids]
    return els

# ================== FONDO NEURONAS ==================
NEURON_BG_CSS = """
html, body { background:#03040a; margin:0; padding:0; }
#app-root { position:relative; min-height:100vh; background:#000; color:#e0e0e0;
            font-family: Verdana, system-ui, sans-serif; font-size:16px; line-height:1.7; }
.grande { display:inline-block; margin:10px 10px 0 0; padding:12px 20px; border:0; border-radius:8px;
          background:#ffd54f; color:#111; font-weight:bold; font-size:16px; cursor:pointer; text-decoration:none; }
.card h2 { color:#4dd0e1; margin-top:0; }
.card p { max-width:75ch; }
.neuron-bg { position:fixed; inset:0; z-index:0; pointer-events:none; opacity:0.55; }
.card { background: rgba(20,20,25,0.85); border:1px solid #333;
        border-radius:10px; padding:15px; margin-bottom:15px;
        backdrop-filter: blur(4px); position:relative; z-index:1; }
.tab-dark .tab { background:#111 !important; color:#ccc !important; border-color:#333 !important; }
.tab-dark .tab--selected { background:#1e88e5 !important; color:#fff !important; }

/* Campos, listas y casillas: texto claro sobre fondo oscuro */
:root, #app-root {
  --Dash-Fill-Inverse-Strong:#14141a; --Dash-Text-Primary:#ffffff; --Dash-Text-Strong:#ffffff;
  --Dash-Text-Weak:#c4c4cc; --Dash-Text-Disabled:#8a8a93; --Dash-Stroke-Strong:#4dd0e1;
  --Dash-Stroke-Weak:#555; --Dash-Fill-Interactive-Strong:#1e88e5; }
.dash-input-container { height:auto !important; min-height:52px; background:#14141a !important; }
#app-root input:not([type=checkbox]):not([type=radio]):not([type=range]) {
  background:#14141a !important; color:#ffffff !important; caret-color:#ffd54f;
  font-size:18px !important; line-height:1.5 !important; min-height:50px;
  padding:10px 14px !important; box-sizing:border-box; }
#app-root input::placeholder { color:#b0b0b8 !important; opacity:1; }
#obs-url { width:100% !important; border:2px solid #4dd0e1 !important; border-radius:8px; }
#obs-tor label, #obs-tor span { color:#ffffff !important; }
#obs-tor input { width:20px; height:20px; }
#app-root .Select-control, #app-root .Select-menu-outer, #app-root .Select-value-label,
.dash-dropdown, .dash-dropdown-content { background:#14141a !important; color:#ffffff !important; }
"""

NEURON_BG_SVG = """
<svg class="neuron-bg" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMidYMid slice" viewBox="0 0 1000 1000">
  <defs>
    <radialGradient id="g1"><stop offset="0%" stop-color="#00e5ff" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#00e5ff" stop-opacity="0"/></radialGradient>
    <radialGradient id="g2"><stop offset="0%" stop-color="#ff4081" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#ff4081" stop-opacity="0"/></radialGradient>
  </defs>
  <g stroke="#00e5ff" stroke-opacity="0.15" stroke-width="1">
    <line x1="100" y1="200" x2="400" y2="600"/><line x1="400" y1="600" x2="800" y2="300"/>
    <line x1="800" y1="300" x2="700" y2="800"/><line x1="700" y1="800" x2="200" y2="700"/>
    <line x1="200" y1="700" x2="100" y2="200"/><line x1="400" y1="600" x2="600" y2="900"/>
    <line x1="600" y1="900" x2="900" y2="600"/>
  </g>
  <g>
    <circle cx="100" cy="200" r="60" fill="url(#g1)"><animate attributeName="r" values="40;80;40" dur="5s" repeatCount="indefinite"/></circle>
    <circle cx="400" cy="600" r="80" fill="url(#g1)"><animate attributeName="r" values="60;110;60" dur="7s" repeatCount="indefinite"/></circle>
    <circle cx="800" cy="300" r="50" fill="url(#g1)"><animate attributeName="r" values="30;70;30" dur="6s" repeatCount="indefinite"/></circle>
    <circle cx="700" cy="800" r="70" fill="url(#g1)"><animate attributeName="r" values="50;100;50" dur="8s" repeatCount="indefinite"/></circle>
    <circle cx="200" cy="700" r="55" fill="url(#g1)"><animate attributeName="r" values="40;90;40" dur="4.5s" repeatCount="indefinite"/></circle>
    <circle cx="600" cy="900" r="65" fill="url(#g1)"><animate attributeName="r" values="45;95;45" dur="6.5s" repeatCount="indefinite"/></circle>
    <circle cx="900" cy="600" r="45" fill="url(#g2)"><animate attributeName="r" values="25;65;25" dur="5.5s" repeatCount="indefinite"/></circle>
  </g>
</svg>
"""

# ================== LAYOUT ==================
app.layout = html.Div([
    html.Link(rel="stylesheet",
        href="data:text/css;base64," + base64.b64encode(NEURON_BG_CSS.encode()).decode()),
    html.Div([
        dcc.Store(id="lang", data="es"),
        dcc.Store(id="settings", data={}),
        dcc.Store(id="imap-status-store", data={"connected": False}),

        html.Div([
            html.Div([
                html.H1(id="title", children=t("title"), style={"margin":0}),
                html.P(id="subtitle", children=t("subtitle"),
                       style={"margin":0,"opacity":0.7,"fontSize":"13px"}),
            ]),
            html.Div([
                html.Label(id="lang-label", children=t("lang")),
                dcc.Dropdown(id="lang-dd",
                    options=[{"label":"Español","value":"es"},{"label":"English","value":"en"}],
                    value="es", clearable=False, style={"width":"130px"}),
                html.Button(id="reset-btn", children=t("reset"),
                            style={"marginLeft":"10px","background":"#c0392b","color":"#fff",
                                   "border":"none","padding":"8px 12px","borderRadius":"6px",
                                   "cursor":"pointer"}),
            ], style={"display":"flex","alignItems":"center","gap":"10px"}),
        ], style={"display":"flex","justifyContent":"space-between","alignItems":"center",
                  "padding":"15px 25px","background":"rgba(10,10,15,0.85)",
                  "borderBottom":"1px solid #333"}),

        dcc.Location(id="recarga", refresh=True),
        html.Div([html.Span("🦇 ATENEA BEC"), html.Span("🛡️ Mira · No pulses · Verifica"),
                  html.Span("⚡ Defensa, no ataque"), html.Span("VERSIÓN 4.0")], className="banner"),
        html.Div(id="barra-casos"),
        html.Div(dcc.Tabs(id="tabs", value="guide", className="tab-dark",
            colors={"border":"#333","primary":"#1e88e5","background":"#111"},
            children=[
                dcc.Tab(id="tab-guide",    label=t("tab_guide"),    value="guide"),
                dcc.Tab(id="tab-correo", label="📧 Analizar email", value="correo"),
                dcc.Tab(id="tab-lab", label="🧠 Laboratorio", value="lab"),
                dcc.Tab(id="tab-yara", label="🧬 YARA y vigilancia", value="yara"),
                dcc.Tab(id="tab-inf", label="📑 Informes", value="inf"),
                dcc.Tab(id="tab-pano", label="🌍 Panorama", value="pano"),
                dcc.Tab(id="tab-res", label="🚨 Resumen", value="res"),
                dcc.Tab(id="tab-spider", label="🕷️ Spider", value="spider"),
                dcc.Tab(id="tab-url", label="🔎 Observar URL", value="url"),
                dcc.Tab(id="tab-met", label="📊 Métricas", value="met"),
                dcc.Tab(id="tab-util", label="🧰 Herramientas", value="util"),
                dcc.Tab(id="tab-def", label="🎓 Autodefensa", value="def"),
                dcc.Tab(id="tab-eml",      label=t("tab_eml"),      value="eml"),
                dcc.Tab(id="tab-imap",     label=t("tab_imap"),     value="imap"),
                dcc.Tab(id="tab-graph",    label=t("tab_graph"),    value="graph"),
                dcc.Tab(id="tab-c2",       label=t("tab_c2"),       value="c2"),
                dcc.Tab(id="tab-bec",      label=t("tab_bec"),      value="bec"),
                dcc.Tab(id="tab-time",     label=t("tab_time"),     value="time"),
                dcc.Tab(id="tab-settings", label=t("tab_settings"), value="settings"),
            ]), id="lateral"),
        html.Div(id="content", style={"padding":"20px","margin":"0",
                                       "position":"relative","zIndex":2}),
    ], id="app-root"),
])

# ================== CALLBACKS i18n ==================
@app.callback(
    Output("title","children"), Output("subtitle","children"),
    Output("lang-label","children"), Output("reset-btn","children"),
    Output("tab-guide","label"), Output("tab-eml","label"), Output("tab-imap","label"),
    Output("tab-graph","label"), Output("tab-c2","label"), Output("tab-bec","label"),
    Output("tab-time","label"), Output("tab-settings","label"),
    Input("lang-dd","value")
)
def upd_lang(lang):
    return (t("title",lang), t("subtitle",lang), t("lang",lang), t("reset",lang),
            t("tab_guide",lang), t("tab_eml",lang), t("tab_imap",lang),
            t("tab_graph",lang), t("tab_c2",lang), t("tab_bec",lang),
            t("tab_time",lang), t("tab_settings",lang))

@app.callback(
    Output("content","children", allow_duplicate=True),
    Input("reset-btn","n_clicks"),
    prevent_initial_call=True
)
def reset_all(n):
    STATE["nodes"].clear(); STATE["edges"].clear()
    STATE["bec_findings"]=[]; STATE["eml_headers"]={}
    CAPTURAS.clear(); IMAP_RESULTS.clear(); ARCHIVOS.clear(); ULTIMA.clear()
    imap_disconnect()
    return html.Div("♻️ Análisis reiniciado. Ve a 📥 Cargar correo o 📬 Buscar en buzón.")

@app.callback(Output("content","children"), Input("tabs","value"), Input("lang","data"))
def render(tab,lang):
    if tab=="guide": return render_guide(lang)
    if tab=="url":   return render_url(lang)
    if tab=="spider": return render_spider(lang)
    if tab=="res":    return render_resumen(lang)
    if tab=="pano":   return render_pano(lang)
    if tab=="inf":    return render_informes(lang)
    if tab=="yara":   return render_yara(lang)
    if tab=="lab":    return render_lab(lang)
    if tab=="correo": return render_correo(lang)
    if tab=="def":   return render_defensa(lang)
    if tab=="util":  return render_util(lang)
    if tab=="met":   return render_metricas(lang)
    if tab=="eml":   return render_eml(lang)
    if tab=="imap":  return render_imap(lang)
    if tab=="graph": return render_graph(lang)
    if tab=="c2":    return render_c2(lang)
    if tab=="bec":   return render_bec(lang)
    if tab=="time":  return render_time(lang)
    if tab=="settings": return render_settings(lang)

def render_guide(lang):
    return html.Div([
        html.H2(t("guide_title",lang)),
        html.Div(t("step1",lang), style={"fontSize":"16px","margin":"10px 0"}),
        html.Div(t("step2",lang), style={"fontSize":"16px","margin":"10px 0"}),
        html.Div(t("step3",lang), style={"fontSize":"16px","margin":"10px 0"}),
        html.H3(t("tips",lang), style={"marginTop":"20px"}),
        html.Ul([html.Li(t(k,lang)) for k in ("tip1","tip2","tip3","tip4")]),
        html.H3(t("legend",lang)),
        html.Div([
            html.Span("email", style={"background":"#3498db","padding":"4px 10px",
                       "borderRadius":"6px","color":"#fff","marginRight":"6px"}),
            html.Span("domain", style={"background":"#e74c3c","padding":"4px 10px",
                       "borderRadius":"6px","color":"#fff","marginRight":"6px"}),
            html.Span("ip", style={"background":"#f39c12","padding":"4px 10px",
                       "borderRadius":"6px","color":"#fff","marginRight":"6px"}),
            html.Span("url", style={"background":"#9b59b6","padding":"4px 10px",
                       "borderRadius":"6px","color":"#fff"}),
        ], style={"marginTop":"10px"}),
        html.P("🔴 borde rojo = riesgo ≥ 70 · 🟠 borde naranja = 40–69",
               style={"marginTop":"10px","color":"#ffb74d"}),
    ], className="card")

def render_eml(lang):
    return html.Div([
        html.H2(t("tab_eml",lang)),
        html.P("Se leen sin abrirlos ni ejecutarlos. Que no salgan señales no garantiza que sea seguro.",
               style={"color":"#aaa","fontSize":"13px"}),
        dcc.Upload(
            id="eml-upload",
            children=html.Div([
                html.Div("📥", style={"fontSize":"48px"}),
                html.Div(t("upload",lang)),
            ], style={"textAlign":"center","padding":"40px"}),
            multiple=False, max_size=20_000_000,
            style={"border":"3px dashed #4dd0e1","borderRadius":"12px",
                   "cursor":"pointer","background":"rgba(255,255,255,0.03)"}),
        html.Div(id="eml-status", children=t("eml_status_idle",lang),
                 style={"marginTop":"15px","fontSize":"14px"}),
        html.Div(id="eml-actions", style={"marginTop":"15px"}),
        html.H3("📎 Archivos y adjuntos revisados"),
        html.Button("🧪 Consultar huellas en VirusTotal (máx. 4)", id="mal-vt", className="grande"),
        dcc.Loading(html.Div(id="mal-vt-out")),
        html.Div(tabla_archivos(), id="mal-out"),
    ], className="card")

def render_imap(lang):
    return html.Div([
        html.H2(t("imap_title",lang)),
        html.P(t("imap_help",lang), style={"color":"#ffb74d","fontSize":"12px","marginBottom":"15px"}),
        html.Div([
            html.Div([
                html.Label(t("imap_server",lang)),
                dcc.Input(id="imap-server", type="text", placeholder="imap.gmail.com",
                          value="imap.gmail.com",
                          style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                                 "border":"1px solid #333","borderRadius":"6px"}),
            ], style={"flex":"2","marginRight":"10px"}),
            html.Div([
                html.Label(t("imap_port",lang)),
                dcc.Input(id="imap-port", type="number", value=993,
                          style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                                 "border":"1px solid #333","borderRadius":"6px"}),
            ], style={"flex":"1"}),
        ], style={"display":"flex","marginBottom":"10px"}),
        html.Div([
            html.Div([
                html.Label(t("imap_user",lang)),
                dcc.Input(id="imap-user", type="text", placeholder="tu@email.com",
                          style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                                 "border":"1px solid #333","borderRadius":"6px"}),
            ], style={"flex":"1","marginRight":"10px"}),
            html.Div([
                html.Label(t("imap_pass",lang)),
                dcc.Input(id="imap-pass", type="password", placeholder="xxxx xxxx xxxx xxxx",
                          style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                                 "border":"1px solid #333","borderRadius":"6px"}),
            ], style={"flex":"1"}),
        ], style={"display":"flex","marginBottom":"10px"}),
        html.Div([
            html.Div([
                html.Label(t("imap_folder",lang)),
                dcc.Input(id="imap-folder", type="text", value="INBOX",
                          style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                                 "border":"1px solid #333","borderRadius":"6px"}),
            ], style={"flex":"1","marginRight":"10px"}),
            html.Div([
                html.Label(t("imap_query",lang)),
                dcc.Input(id="imap-query", type="text", placeholder='FROM "cfo@empresa.com"',
                          style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                                 "border":"1px solid #333","borderRadius":"6px"}),
            ], style={"flex":"2"}),
        ], style={"display":"flex","marginBottom":"15px"}),
        html.Div([
            html.Button(t("imap_connect",lang), id="imap-btn-connect", n_clicks=0,
                        style={"background":"#27ae60","color":"#fff","border":"none",
                               "padding":"10px 20px","borderRadius":"6px","marginRight":"10px","cursor":"pointer"}),
            html.Button(t("imap_disconnect",lang), id="imap-btn-disconnect", n_clicks=0,
                        style={"background":"#c0392b","color":"#fff","border":"none",
                               "padding":"10px 20px","borderRadius":"6px","cursor":"pointer"}),
        ]),
        html.Div(id="imap-status", children=t("imap_no_conn",lang),
                 style={"marginTop":"15px","fontSize":"14px","color":"#aaa"}),
        html.Div(id="imap-results-container", style={"marginTop":"15px"}),
    ], className="card")

def render_graph(lang):
    return html.Div([
        html.H2(t("tab_graph",lang)),
        controles_mapa(),
        html.Div([
            html.Div([
                cyto.Cytoscape(
                    id="cyto", elements=build_elements(),
                    stylesheet=CYTO_STYLES,
                    layout={"name":"cose","animate":False,"padding":30}, responsive=False,
                    style={"width":"100%","height":"640px","background":"#0a0a10",
                           "border":"1px solid #333","borderRadius":"10px"}),
            ], style={"flex":"3","minWidth":0,"height":"760px","overflow":"hidden","marginRight":"15px"}),
            html.Div([
                html.H3(id="node-info-title", children=t("no_node",lang)),
                html.Div(id="node-info", style={"fontSize":"13px","color":"#ddd"}),
                html.Button(t("enrich",lang), id="enrich-btn", n_clicks=0,
                            style={"marginTop":"10px","padding":"8px 16px","background":"#27ae60",
                                   "color":"#fff","border":"none","borderRadius":"6px",
                                   "cursor":"pointer"}),
                html.Div(id="enrich-out", style={"marginTop":"10px","fontSize":"12px",
                                                 "color":"#aaa","maxHeight":"400px","overflowY":"auto"}),
            ], style={"flex":"1","padding":"15px","background":"rgba(255,255,255,0.03)",
                      "borderRadius":"10px","maxHeight":"640px","overflowY":"auto"}),
        ], style={"display":"flex","gap":"15px"}),
    ], className="card")

def render_c2(lang):
    def table(lst,cols):
        if not lst: return html.P("— sin IOCs —", style={"color":"#666"})
        df=pd.DataFrame(lst)
        return dash_table.DataTable(
            data=df.to_dict("records"),
            columns=[{"name":c,"id":c} for c in cols],
            style_cell={"fontSize":12,"textAlign":"left","backgroundColor":"#111","color":"#ddd"},
            style_header={"backgroundColor":"#1e88e5","color":"#fff","fontWeight":"bold"},
            page_size=10)
    def rows(lst): return [{"value":n["value"],"risk":n["risk"],"sources":", ".join(n["sources"])} for n in lst]
    emails=[n for n in STATE["nodes"].values() if n["type"]=="email"]
    domains=[n for n in STATE["nodes"].values() if n["type"]=="domain"]
    urls=[n for n in STATE["nodes"].values() if n["type"]=="url"]
    ips=[n for n in STATE["nodes"].values() if n["type"]=="ip"]
    return html.Div([
        html.H2(t("tab_c2",lang)),
        html.H4("🚨 Canales C2 detectados"),
        table(rows([n for n in STATE["nodes"].values() if n["type"]=="c2"]),["value","risk","sources"]),
        html.H4("📧 SMTP / Email"), table(rows(emails),["value","risk","sources"]),
        html.H4("🌐 DNS / Dominios"), table(rows(domains),["value","risk","sources"]),
        html.H4("🔗 HTTP(S) payload"), table(rows(urls),["value","risk","sources"]),
        html.H4("🎯 IP / C2 endpoints"), table(rows(ips),["value","risk","sources"]),
        html.Hr(style={"borderColor":"#333"}),
        html.H3("🛡️ Recomendaciones"),
        html.Ul([
            html.Li("Bloquea dominios con riesgo ≥ 70 en el gateway de correo."),
            html.Li("Añade URLs/IPs a la blacklist de proxy/firewall."),
            html.Li("Revisa reglas anti-spoofing si hay SPF/DKIM/DMARC fail."),
            html.Li("Habilita DMARC reject en tu dominio legítimo."),
        ], style={"color":"#ccc"}),
    ], className="card")

def render_bec(lang):
    if not STATE["bec_findings"]:
        return html.Div([html.H2(t("tab_bec",lang)),
                         html.P("Analiza un correo primero (📥 o 📬).",
                                style={"color":"#888"})], className="card")
    rows=[{"severity":f["severity"],"kind":f["kind"],"detail":f["detail"]} for f in STATE["bec_findings"]]
    return html.Div([
        html.H2(t("tab_bec",lang)),
        dash_table.DataTable(
            data=rows,
            columns=[{"name":c,"id":c} for c in ("severity","kind","detail")],
            style_cell={"fontSize":12,"textAlign":"left","backgroundColor":"#111","color":"#ddd"},
            style_header={"backgroundColor":"#1e88e5","color":"#fff","fontWeight":"bold"},
            style_data_conditional=[
                {"if":{"filter_query":'{severity} = "crítica"'},"backgroundColor":"#5c1a1a","color":"#fff"},
                {"if":{"filter_query":'{severity} = "alta"'},"backgroundColor":"#5c3a1a","color":"#fff"},
            ]),
        html.H3("Headers clave", style={"marginTop":"20px"}),
        html.Pre(json.dumps(STATE["eml_headers"],indent=2,default=str),
                 style={"fontSize":11,"whiteSpace":"pre-wrap","background":"#0a0a10",
                        "color":"#8fd","padding":"10px","borderRadius":"8px"}),
    ], className="card")

def render_time(lang):
    nodes=list(STATE["nodes"].values())
    if not nodes: return html.Div(html.P("Sin datos. Analiza un correo primero."), className="card")
    df=pd.DataFrame([{"first_seen":n["first_seen"][:19].replace("T"," "),
                      "value":n["value"],"type":n["type"],"risk":n["risk"]} for n in nodes])
    df["first_seen"]=pd.to_datetime(df["first_seen"])
    fig1=px.scatter(df,x="first_seen",y="value",color="type",size="risk",
                    title=t("tab_time",lang), template="plotly_dark")
    fig1.update_layout(height=400,paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)")
    fig2=px.bar(df.sort_values("risk",ascending=False),x="value",y="risk",color="type",
                title="Riesgo por IOC",template="plotly_dark")
    fig2.update_layout(height=400,paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)")
    return html.Div([caja_grafico(fig1, 450), caja_grafico(fig2, 450)], className="card")

def render_settings(lang):
    return html.Div([
        html.H2(t("settings_title",lang)),
        html.Label(t("vt_key",lang)),
        dcc.Input(id="set-vt", type="password", value="", placeholder="Vacío = no cambiar"),
        html.Label("Shodan API Key (opcional)"),
        dcc.Input(id="set-shodan", type="password", value="", placeholder="Sin clave usa InternetDB"),
        html.Label(t("base_domain",lang)),
        dcc.Input(id="set-base", type="text", value=SETTINGS.get("base_domain",""),
                  placeholder="miempresa.com",
                  style={"width":"100%","padding":"8px","background":"#111","color":"#fff",
                         "border":"1px solid #333","borderRadius":"6px","marginBottom":"10px"}),
        html.Button(t("save",lang), id="save-settings", n_clicks=0,
                    style={"background":"#1e88e5","color":"#fff","border":"none",
                           "padding":"10px 20px","borderRadius":"6px","cursor":"pointer"}),
        html.Div(id="save-out", style={"marginTop":"10px","color":"#27ae60"}),
        html.Hr(style={"borderColor":"#333"}),
        html.H3(t("export",lang)),
        html.Button(t("export_btn",lang), id="export-btn", n_clicks=0,
                    style={"background":"#8e44ad","color":"#fff","border":"none",
                           "padding":"10px 20px","borderRadius":"6px","cursor":"pointer"}),
        dcc.Download(id="download-json"),
        dcc.Download(id="download-txt"),
        html.Button("📝 Descargar informe .txt", id="txt-btn", className="grande"),
        html.P("Descarga el informe y adjúntalo al correo, junto con el .eml original."),
        html.A("✉️ Escribir a INCIBE-CERT", className="grande",
               href=f"mailto:{INCIBE}?subject={quote('Reporte de correo o URL sospechosa')}"),
    ], className="card")

# ================== CALLBACKS FUNCIONALES ==================

# Upload .eml
@app.callback(
    Output("eml-status","children"), Output("eml-actions","children"), Output("mal-out","children"),
    Input("eml-upload","contents"),
    State("eml-upload","filename"), State("lang","data"),
    prevent_initial_call=True
)
def handle_upload(contents, fname, lang):
    if not contents: return t("eml_status_idle",lang), "", no_update
    _,b64=contents.split(",",1)
    try:
        raw=base64.b64decode(b64)
        msg=email.message_from_bytes(raw)
        es_correo=(fname or "").lower().endswith(".eml") or bool(msg.get("From") and msg.get("Received"))
        if not es_correo:                     # archivo suelto
            a=analizar_archivo(fname or "archivo", raw)
            return html.Div([html.H3(f"{a['semáforo']} · {a['nombre']}"), html.P(a["motivos"])]), "", tabla_archivos()
        _,findings=parse_eml(raw)
        peor=max([analizar_archivo(p.get_filename(), p.get_payload(decode=True) or b"", "eml")["riesgo"]
                  for p in msg.walk() if p.get_filename()], default=0)
    except Exception as e:
        return f"{t('eml_status_err',lang)}: {e}", "", no_update
    summary=html.Div([
        html.H3("🔴 Adjunto peligroso: no lo abras", style={"color":"#ff5c5c"}) if peor>=60 else
        html.H3("🟡 Adjunto a revisar", style={"color":"#ffb74d"}) if peor>=30 else html.Div(),
        veredicto(),
        html.P(f"📎 {fname}: {len(STATE['nodes'])} IOCs, {len(findings)} hallazgos."),
        html.Ul([html.Li(f"[{f['severity'].upper()}] {f['kind']}: {f['detail']}")
                 for f in findings]) if findings else html.P("Sin hallazgos BEC."),
    ])
    actions=html.Div([
        html.Button(t("go_graph",lang), id="btn-go-graph", n_clicks=0,
                    style={"background":"#27ae60","color":"#fff","border":"none",
                           "padding":"8px 14px","borderRadius":"6px","marginRight":"8px","cursor":"pointer"}),
        html.Button(t("go_c2",lang), id="btn-go-c2", n_clicks=0,
                    style={"background":"#8e44ad","color":"#fff","border":"none",
                           "padding":"8px 14px","borderRadius":"6px","marginRight":"8px","cursor":"pointer"}),
        html.Button(t("go_bec",lang), id="btn-go-bec", n_clicks=0,
                    style={"background":"#e67e22","color":"#fff","border":"none",
                           "padding":"8px 14px","borderRadius":"6px","cursor":"pointer"}),
    ])
    return summary, actions, tabla_archivos()

# IMAP connect + search
@app.callback(
    Output("imap-status","children"),
    Output("imap-results-container","children"),
    Input("imap-btn-connect","n_clicks"),
    State("imap-server","value"), State("imap-port","value"),
    State("imap-user","value"), State("imap-pass","value"),
    State("imap-folder","value"), State("imap-query","value"),
    State("lang","data"),
    prevent_initial_call=True
)
def imap_do_search(n, server, port, user, pwd, folder, query, lang):
    if not server or not user or not pwd:
        return "❌ Rellena servidor, usuario y contraseña.", ""
    # Conectar si no hay conexión
    if not IMAP_CONN["conn"] or IMAP_CONN["user"] != user:
        ok, msg = imap_connect(server, port, user, pwd)
        if not ok:
            return f"❌ {msg}", ""
    ok, msg, results = imap_search(folder or "INBOX", query or "")
    if not ok:
        return f"❌ {msg}", ""
    if not results:
        return f"✅ {msg} (sin resultados)", ""
    # Tabla de resultados
    df = pd.DataFrame([{
        "id": r["id"], "from": r["from"], "subject": r["subject"], "date": r["date"],
    } for r in results])
    table = dash_table.DataTable(
        id="imap-table",
        data=df.to_dict("records"),
        columns=[{"name":c,"id":c} for c in ("id","from","subject","date")],
        row_selectable="single",
        selected_rows=[],
        style_cell={"fontSize":11,"textAlign":"left","backgroundColor":"#111","color":"#ddd",
                    "maxWidth":"300px","overflow":"hidden","textOverflow":"ellipsis"},
        style_header={"backgroundColor":"#1e88e5","color":"#fff","fontWeight":"bold"},
        page_size=10,
    )
    container = html.Div([
        html.H4(f"📬 {msg}", style={"color":"#27ae60"}),
        table,
        html.Button(t("imap_analyze_sel",lang), id="imap-btn-analyze", n_clicks=0,
                    style={"marginTop":"10px","background":"#27ae60","color":"#fff",
                           "border":"none","padding":"10px 20px","borderRadius":"6px","cursor":"pointer"}),
        html.Div(id="imap-analyze-out", style={"marginTop":"10px"}),
    ])
    return f"✅ {t('imap_connected',lang)} {user}", container

# IMAP disconnect
@app.callback(
    Output("imap-status","children", allow_duplicate=True),
    Output("imap-results-container","children", allow_duplicate=True),
    Input("imap-btn-disconnect","n_clicks"),
    State("lang","data"),
    prevent_initial_call=True
)
def imap_do_disconnect(n, lang):
    imap_disconnect()
    return t("imap_no_conn",lang), ""

# IMAP analyze selected
@app.callback(
    Output("imap-analyze-out","children"),
    Output("tabs","value", allow_duplicate=True),
    Input("imap-btn-analyze","n_clicks"),
    State("imap-table","selected_rows"),
    State("imap-table","data"),
    State("lang","data"),
    prevent_initial_call=True
)
def imap_analyze(n, selected, data, lang):
    if not selected or not data:
        return html.P("Selecciona un correo primero.", style={"color":"#ffb74d"}), no_update
    idx = selected[0]
    if idx >= len(IMAP_RESULTS):
        return html.P("Índice inválido.", style={"color":"#ffb74d"}), no_update
    raw = IMAP_RESULTS[idx]["raw"]
    if not raw:
        return html.P("No se pudo obtener el raw del correo.", style={"color":"#ffb74d"}), no_update
    try:
        _, findings = parse_eml(raw)
    except Exception as e:
        return html.P(f"Error analizando: {e}", style={"color":"#ffb74d"}), no_update
    summary = html.Div([
        html.P(f"✅ Correo analizado: {len(STATE['nodes'])} IOCs, {len(findings)} hallazgos."),
        html.Ul([html.Li(f"[{f['severity'].upper()}] {f['kind']}: {f['detail']}") for f in findings]) if findings else html.P("Sin hallazgos."),
    ])
    return summary, "graph"

# Navigation buttons post-analisis
@app.callback(
    Output("tabs","value",allow_duplicate=True),
    Input("btn-go-graph","n_clicks"), Input("btn-go-c2","n_clicks"),
    Input("btn-go-bec","n_clicks"), prevent_initial_call=True
)
def nav(n1,n2,n3):
    if not (n1 or n2 or n3): return no_update     # al aparecer los botones no se salta de pestaña
    trig=ctx.triggered_id
    if trig=="btn-go-graph": return "graph"
    if trig=="btn-go-c2": return "c2"
    if trig=="btn-go-bec": return "bec"
    return no_update

@app.callback(
    Output("node-info","children"), Output("node-info-title","children"),
    Input("cyto","tapNodeData"), State("lang","data")
)
def show_node(nd,lang):
    if not nd: return t("no_node",lang), ""
    n=STATE["nodes"].get(nd["id"],{})
    return html.Div([
        html.P([html.B("ID: "),nd["id"]]),
        html.P([html.B("Type: "),n.get("type")]),
        html.P([html.B("Value: "),n.get("value")]),
        html.P([html.B("Risk: "),f"{n.get('risk',0)}/100"]),
        html.P([html.B("Sources: "),", ".join(n.get("sources",[]))]),
        html.P([html.B("First seen: "),n.get("first_seen")]),
        html.P([html.B("Meta: "),json.dumps(n.get("meta",{}),indent=2,ensure_ascii=False)]),
    ]), f"🔎 {nd['id']}"

@app.callback(
    Output("enrich-out","children"),
    Input("enrich-btn","n_clicks"), State("cyto","tapNodeData"),
    prevent_initial_call=True
)
def do_enrich(n,nd):
    if not nd: return "Selecciona un nodo primero."
    res=enrich_node(nd["id"])
    return html.Pre(json.dumps(res,indent=2,ensure_ascii=False,default=str),
                    style={"whiteSpace":"pre-wrap","fontSize":"11px"})

@app.callback(
    Output("save-out","children"), Output("settings","data"),
    Input("save-settings","n_clicks"),
    State("set-vt","value"), State("set-base","value"), State("set-shodan","value"),
    State("lang","data"), prevent_initial_call=True
)
def save_settings(n,vt,base,shodan,lang):
    if vt: SETTINGS["vt_key"]=vt.strip()
    if shodan: SETTINGS["shodan_key"]=shodan.strip()
    if base: SETTINGS["base_domain"]=base
    return t("saved",lang), {}

@app.callback(
    Output("download-json","data"),
    Input("export-btn","n_clicks"), prevent_initial_call=True
)
def export_json(n):
    payload={"exported_at":datetime.utcnow().isoformat(),
             "nodes":list(STATE["nodes"].values()),
             "edges":STATE["edges"],
             "bec_findings":STATE["bec_findings"],
             "eml_headers":STATE["eml_headers"]}
    return dict(content=json.dumps(payload,indent=2,ensure_ascii=False,default=str),
                filename="bec_analysis.json")

@app.callback(Output("obs-out","children"), Input("obs-btn","n_clicks"), Input("obs-url","n_submit"),
              State("obs-url","value"), State("obs-tor","value"), prevent_initial_call=True)
def hacer_observacion(n, enter, url, tor):
    url = (url or "").strip()
    if not url: return no_update
    if "://" not in url:
        url = ("http://" if ".onion" in url else "https://") + url
    try:
        d = observar(url[:2048], "tor" in (tor or []))
    except (ValueError, OSError, requests.RequestException) as e:
        return html.P(f"⚠️ {e}", style={"color":"#ffb74d"})
    color = "#ffb74d" if not d["estado"] else "#2ecc71" if d["estado"] < 300 else "#f39c12" if d["estado"] < 400 else "#ff5c5c"
    filas = [("📄 Título", d["titulo"]), ("↪️ Redirige a", d["redirige_a"]),
             ("🌐 IP", f"{d['ip']} · {d['red']} · {d['pais']}"),
             ("📅 Dominio creado", d["dominio_creado"]), ("🔒 Certificado", d["certificado"]),
             ("🖥️ Servidor", d["servidor"]), ("🧩 Subdominios", ", ".join(d["subdominios"]) or "—")]
    filas += [(f"🚩 {k}", ", ".join(v)) for k, v in d["indicadores"].items()]
    ULTIMA["url"] = html.Div([html.H3(f"HTTP {d['estado']}" if d["estado"] else f"⚠️ {d['error']}. Datos parciales:", style={"color":color})] +
                    [html.P([html.B(a + ": "), b], style={"wordBreak":"break-all"}) for a, b in filas] +
                    [html.Details([html.Summary(t, style={"fontSize":"19px","fontWeight":"bold","color":"#4dd0e1","cursor":"pointer"}),
                                   html.Ul([html.Li(x) for x in lineas], style={"wordBreak":"break-all"})],
                                  open=True) for t, lineas in d["mas"].items()])
    return ULTIMA["url"]

@app.callback(Output("download-txt","data"), Input("txt-btn","n_clicks"), prevent_initial_call=True)
def descargar_txt(n):
    if not n: return no_update
    return dict(content=texto_informe(), filename="informe.txt")

# ================== MÉTRICAS ==================
NIVELES = ["Alto","Medio","Bajo"]
COLORES = {"Alto":"#ff3355","Medio":"#ffb020","Bajo":"#1fd18a"}
TARJETAS = {"met-todo":("Indicadores","#3d9bff"), "met-alto":("Riesgo alto","#ff3355"), "met-c2":("Canales C2","#ff4fa0"),
            "met-bec":("Hallazgos BEC","#ffd54f"), "met-url":("URLs observadas","#1fd18a"), "met-arch":("Archivos","#b388ff")}

def nivel_de(r): return "Alto" if r >= 70 else "Medio" if r >= 40 else "Bajo"

def filas_de(clave):
    nodos = sorted(STATE["nodes"].values(), key=lambda n: -n["risk"])
    fila = lambda n: (n["type"], n["value"], f"{nivel_de(n['risk'])} ({n['risk']})")
    if clave == "met-alto": return [fila(n) for n in nodos if n["risk"] >= 70]
    if clave == "met-c2": return [fila(n) for n in nodos if n["type"] == "c2"]
    if clave == "met-bec": return [(f["kind"], f["detail"], f["severity"]) for f in STATE["bec_findings"]]
    if clave == "met-url": return [("url", d["url"], f"HTTP {d.get('estado') or '—'}") for d in CAPTURAS]
    if clave == "met-arch": return [("archivo", a["nombre"], a.get("semáforo","—")) for a in ARCHIVOS.values()]
    return [fila(n) for n in nodos]

def datos_figura(fig):
    """Pares (nombre, valor) de un gráfico, para leerlo y enseñar la tabla."""
    pares = []
    try:
        for t in fig.data:
            d = t.to_plotly_json()
            x, y = d.get("labels", d.get("x")), d.get("values", d.get("y"))
            if x is None or y is None: continue
            x, y = list(x), list(y)
            if d.get("orientation") == "h": x, y = y, x
            serie = f"{d['name']} · " if d.get("name") else ""
            pares += [(serie + str(a)[:60], float(b)) for a,b in zip(x, y) if isinstance(b, (int, float)) or str(b).replace(".","",1).isdigit()]
    except (AttributeError, TypeError, ValueError, KeyError):
        return []
    return pares[:300]

def lectura(pares):
    if not pares: return "🔎 Pasa el ratón por el gráfico para ver cada dato"
    total = sum(v for _,v in pares); mayor = max(pares, key=lambda p: p[1])
    parte = f" ({100*mayor[1]/total:.0f} % del total)" if total else ""
    return f"🔎 Lectura: destaca «{mayor[0]}» con {mayor[1]:g}{parte} · media {total/len(pares):.1f} · {len(pares)} valores"

ALTO_GRAFICO = 270

def caja_grafico(fig, alto):
    """Gráfico con botones propios encima (los maneja el navegador, ver GRAFICOS en el script de la página)."""
    alto = ALTO_GRAFICO
    fig.update_layout(height=alto, margin={"l":10,"r":10,"t":46,"b":10}, title_font_size=14, font_size=11)
    trazas = getattr(fig, "data", ()); trazas = trazas if isinstance(trazas, (list, tuple)) else ()
    if any(getattr(t, "type", "") == "bar" and len(getattr(t, "x", None) or []) <= 4 for t in trazas):
        fig.update_layout(bargap=0.65)
    botones = [("🔍 Pantalla completa","max"), ("➕ Más grande","mas"), ("➖ Más pequeño","menos"), ("↺ Restablecer","reset"), ("📸 Guardar PNG","png"), ("📄 CSV","csv"), ("🎨 Colores","color"), ("📶 Barras o línea","tipo")]
    return html.Div([html.Div([html.Button(t.split()[0], title=t.split(" ",1)[1], className="gbtn", **{"data-a":a}) for t,a in botones], className="gbarra"),
                     dcc.Graph(figure=fig, style={"height":f"{alto}px"}, config={"displayModeBar":False, "responsive":True}),
                     html.Div(lectura(datos_figura(fig)), className="lectura"),
                     html.Details([html.Summary("🧮 Ver los números"), tabla(["Dato","Valor"], [[a, f"{b:g}"] for a,b in datos_figura(fig)[:60]])],
                                  className="numeros")],
                    className="gcaja", **{"data-alto":str(alto)})

def graficas(nodos):
    import plotly.graph_objects as go
    figs = []
    def pon(fig, titulo, ancho=False):
        fig.update_layout(template="plotly_dark", paper_bgcolor="#14141a", plot_bgcolor="#14141a", height=480,
                          title={"text":titulo, "font":{"size":22}}, font={"size":16},
                          margin={"l":30,"r":30,"t":80,"b":40})
        fig.update_xaxes(automargin=True); fig.update_yaxes(automargin=True)
        figs.append(html.Div(caja_grafico(fig, 480),
                    style={"gridColumn":"1 / -1"} if ancho else {}))
    def seccion(t_):
        figs.append(html.H2(t_, style={"gridColumn":"1 / -1","color":"#3d9bff","margin":"18px 0 0"}))
    def barras(cuenta, titulo, color="#3d9bff", ancho=False):
        if not cuenta: return
        datos = cuenta.most_common(12)[::-1]
        pon(go.Figure(go.Bar(x=[v for _,v in datos], y=[str(k)[:45] for k,_ in datos], orientation="h",
                             text=[v for _,v in datos], textposition="auto", marker_color=color)), titulo, ancho)
    df = pd.DataFrame([{"tipo":n["type"], "nivel":nivel_de(n["risk"]), "riesgo":n["risk"], "valor":n["value"][:50],
                        "visto":n.get("first_seen"), "fuente":str((n.get("sources") or ["?"])[0]), "n":1} for n in nodos])
    seccion("🚦 Riesgo")
    pon(go.Figure(go.Indicator(mode="gauge+number", value=round(float(df["riesgo"].mean())),
        gauge={"axis":{"range":[0,100]}, "bar":{"color":"#ffffff"}, "steps":[{"range":[0,40],"color":"#1fd18a"},
               {"range":[40,70],"color":"#ffb020"},{"range":[70,100],"color":"#ff3355"}]})), "🎯 Riesgo medio del caso")
    cruz = pd.crosstab(df["fuente"], df["nivel"])
    pon(px.imshow(cruz, text_auto=True, aspect="auto", color_continuous_scale="Turbo"), "🔥 Fuente y nivel de riesgo")
    seccion("📦 Contenido")
    dona = px.pie(df, names="tipo", hole=0.5); dona.update_traces(textinfo="label+value")
    pon(dona, "🍩 Qué hay en el caso")
    pon(px.histogram(df, x="tipo", color="nivel", color_discrete_map=COLORES,
                     category_orders={"nivel":NIVELES}, text_auto=True), "🚦 Riesgo por tipo", True)
    barras(Counter({f"{r.tipo}: {r.valor}": int(r.riesgo) for r in df.itertuples() if r.riesgo > 0}),
           "🏆 Lo más peligroso (puntos)", "#ff3355", True)
    pon(px.histogram(df, x="riesgo", nbins=10, range_x=[0,100], text_auto=True), "📶 Reparto de puntuaciones")
    pon(px.sunburst(df, path=["nivel","tipo"], values="n", color="nivel", color_discrete_map=COLORES), "🌞 Nivel y tipo")
    pon(px.treemap(df, path=["fuente","tipo"], values="n"), "🧱 De dónde sale cada dato")
    pon(px.scatter(df, x="visto", y="riesgo", color="tipo", hover_name="valor"), "🕒 Cuándo apareció y con qué riesgo", True)
    seccion("🕒 Tiempo")
    t_ = df.dropna(subset=["visto"]).sort_values("visto")
    if len(t_): pon(px.line(x=t_["visto"], y=list(range(1, len(t_)+1)), markers=True, labels={"x":"Fecha","y":"Datos"}),
                    "📈 Cómo ha crecido el caso", True)
    seccion("🌐 Dominios y conexiones")
    doms = [urlparse(n["value"]).hostname or "" if n["type"]=="url" else
            n["value"].split("@")[-1] if n["type"]=="email" else n["value"]
            for n in nodos if n["type"] in ("url","email","domain")]
    barras(Counter(d for d in doms if d), "🌐 Dominios más repetidos")
    barras(Counter("." + d.rsplit(".",1)[1] for d in doms if "." in d), "🏷️ Terminaciones de dominio", "#b388ff")
    ids = {n["id"]: n["value"] for n in nodos}
    union = Counter()
    for e in STATE["edges"]:
        for extremo in (e["source"], e["target"]):
            if extremo in ids: union[ids[extremo]] += 1
    barras(union, "🕸️ Nodos con más conexiones", "#22c7d6")
    barras(Counter(e["label"] for e in STATE["edges"]), "🔗 Tipos de relación", "#1fd18a")
    barras(Counter(n["value"].split(":")[0] for n in nodos if n["type"]=="c2"), "☠️ Canales C2", "#ff4fa0")
    barras(Counter({a["nombre"]: a["riesgo"] for a in ARCHIVOS.values() if a["riesgo"]}), "📎 Riesgo de archivos", "#ffb020")
    seccion("☠️ Amenazas y archivos")
    auth = str(STATE["eml_headers"]).lower()
    res = [(m.upper(), r[1]) for m in ("spf","dkim","dmarc") if (r := re.search(rf"\b{m}=(\w+)", auth))]
    if res:
        pon(go.Figure(go.Bar(x=[a for a,_ in res], y=[1]*len(res), text=[b for _,b in res], textposition="inside",
              marker_color=["#1fd18a" if b=="pass" else "#ff3355" for _,b in res])), "✉️ Autenticación del último correo")
    casos = Counter()
    for c in lista_casos():
        try:
            casos[c] = len(leer_caso(c).get("nodes", []))
        except (OSError, ValueError, AttributeError): pass
    barras(+casos, "📁 Datos por caso")
    for a in sorted(ARCHIVOS.values(), key=lambda x:-x["riesgo"])[:3]:
        if a.get("bloques"):
            pon(px.area(y=a["bloques"], range_y=[0,8], labels={"index":"Parte","y":"Entropía"}),
                f"🧬 Entropía: {a['nombre'][:35]}", True)
    # Ningún hueco: si una sección queda con un gráfico suelto, ocupa todo el ancho
    ancho_ = lambda c: getattr(c, "style", None) and c.style.get("gridColumn")
    medios = 0
    for n_, caja in enumerate(figs + [None]):
        if caja is None or ancho_(caja):
            if medios % 2: figs[n_-1].style = {"gridColumn":"1 / -1"}
            medios = 0
        else: medios += 1
    return html.Div(figs, className="rejilla")

def img_svg(cuerpo, ancho, alto, titulo):
    svg = f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {ancho} {alto}' font-family='monospace'>{cuerpo}</svg>"
    return html.Img(src="data:image/svg+xml;utf8," + quote(svg), alt=titulo, style={"width":"100%","maxWidth":f"{ancho*1.5:.0f}px"})

def aguja(titulo, valor):
    """Reloj analógico de 0 a 100 con aguja."""
    v = max(0, min(100, valor)); g = -90 + 1.8*v
    marcas = "".join(f"<line x1='100' y1='22' x2='100' y2='{32 if i%5==0 else 27}' stroke='#8b949e' transform='rotate({-90+9*i} 100 100)'/>" for i in range(21))
    arcos = "".join(f"<path d='{d}' stroke='{c}' stroke-width='10' fill='none'/>" for d,c in
                    (("M20 100 A80 80 0 0 1 75 24","#1fd18a"), ("M75 24 A80 80 0 0 1 147 35","#ffb020"), ("M147 35 A80 80 0 0 1 180 100","#ff3355")))
    cuerpo = (f"{arcos}{marcas}<g><line x1='100' y1='100' x2='100' y2='34' stroke='#fff' stroke-width='3'/>"
              f"<animateTransform attributeName='transform' type='rotate' from='-90 100 100' to='{g} 100 100' dur='1.2s' fill='freeze'/></g>"
              f"<circle cx='100' cy='100' r='7' fill='#e3002b'/><text x='100' y='128' fill='#fff' font-size='20' text-anchor='middle'>{v:.0f}</text>"
              f"<text x='100' y='146' fill='#9aa4ae' font-size='12' text-anchor='middle'>{titulo}</text>")
    return img_svg(cuerpo, 200, 155, f"{titulo}: {v:.0f}")

def radar(nodos):
    """Cuanto más al centro, más peligroso. El ángulo agrupa por tipo."""
    tipos = sorted({n["type"] for n in nodos}) or ["—"]
    aros = "".join(f"<circle cx='160' cy='160' r='{r}' fill='none' stroke='#1f6f43'/>" for r in (40,80,120,150))
    puntos = ""
    hace_un_dia = datetime.utcfromtimestamp(time.time()-86400).isoformat()[:19]
    for i,n in enumerate(sorted(nodos, key=lambda n:-n["risk"])[:150]):
        ang = 2*math.pi*(tipos.index(n["type"]) + (i % 9)/10)/len(tipos); r = 20 + 1.3*(100-n["risk"])
        color = "#ff3355" if n["risk"] >= 70 else "#ffb020" if n["risk"] >= 40 else "#1fd18a"
        cx, cy = 160+r*math.cos(ang), 160+r*math.sin(ang)
        if str(n.get("first_seen") or "")[:19] > hace_un_dia:
            puntos += f"<circle cx='{cx:.0f}' cy='{cy:.0f}' r='7' fill='none' stroke='#fff'/>"
        pulso = "<animate attributeName='r' values='5;9;5' dur='1.4s' repeatCount='indefinite'/>" if i < 5 and n["risk"] >= 70 else ""
        puntos += f"<circle cx='{cx:.0f}' cy='{cy:.0f}' r='{6 if i < 5 else 4}' fill='{color}'>{pulso}</circle>"
        if i < 5:
            puntos += f"<text x='{cx:.0f}' y='{cy-9:.0f}' fill='#fff' font-size='13' font-weight='bold' text-anchor='middle'>{i+1}</text>"
    nombres = "".join(f"<text x='{160+140*math.cos(2*math.pi*(i+.4)/len(tipos)):.0f}' y='{160+140*math.sin(2*math.pi*(i+.4)/len(tipos)):.0f}' "
                      f"fill='#9aa4ae' font-size='10' text-anchor='middle'>{htmllib.escape(t[:12])}</text>" for i,t in enumerate(tipos[:12]))
    barrido = ("<g><path d='M160 160 L310 160 A150 150 0 0 0 290 85 Z' fill='#1fd18a' opacity='.22'/>"
               "<animateTransform attributeName='transform' type='rotate' from='0 160 160' to='360 160 160' dur='5s' repeatCount='indefinite'/></g>")
    return img_svg(f"<circle cx='160' cy='160' r='155' fill='#06120c'/>{aros}{barrido}{puntos}{nombres}", 320, 320, "Radar de indicadores")

VISTAS_RADAR = (("Todos", 0), ("Medio y alto", 40), ("Solo alto", 70))

def panel_radar(nodos):
    """Radar con filtro y la lista de prioridades numerada."""
    vistas = []
    for i,(_, minimo) in enumerate(VISTAS_RADAR):
        sub = [n for n in nodos if n["risk"] >= minimo]
        top = sorted(sub, key=lambda n:-n["risk"])[:5]
        lista = [html.Li(f"{n['type']} · {desarmar(n['value'])[:60]} · riesgo {n['risk']}", style={"wordBreak":"break-all"}) for n in top]
        vistas.append(html.Div([html.Div(radar(sub) if sub else html.P("Nada en este nivel"), style={"textAlign":"center"}),
                                html.Div("🎯 Revisa primero", className="pt"), html.Ol(lista) if lista else html.P("Sin prioridades")],
                               id=f"radar-v{i}", style={} if i == 0 else {"display":"none"}))
    return html.Div([dcc.RadioItems(id="radar-nivel", options=[{"label":" "+t,"value":i} for i,(t,_) in enumerate(VISTAS_RADAR)], value=0, inline=True),
                     *vistas, html.Div("Número = prioridad · anillo blanco = visto en las últimas 24 h · pulso = riesgo alto", className="ps")])

@app.callback(*[Output(f"radar-v{i}","style") for i in range(3)], Input("radar-nivel","value"))
def c_radar(nivel):
    return [{} if i == (nivel or 0) else {"display":"none"} for i in range(3)]

def instrumentos(nodos):
    n = len(nodos) or 1
    medidas = [("Riesgo medio", sum(x["risk"] for x in nodos)/n), ("% riesgo alto", 100*sum(x["risk"]>=70 for x in nodos)/n),
               ("% canales C2", 100*sum(x["type"]=="c2" for x in nodos)/n),
               ("% confirmados", 100*sum(len(x.get("sources") or [])>1 for x in nodos)/n)]
    return html.Div([html.Div("🎛️ Instrumentos", className="pt"),
        html.Div([aguja(t, v) for t,v in medidas], className="relojes"),
        html.Div("📡 Radar: cuanto más al centro, más peligro", className="pt"), panel_radar(nodos)],
        className="panel")

def render_metricas(lang):
    nodos = list(STATE["nodes"].values())
    if not nodos:
        return html.Div("Todavía no hay datos en este caso. Carga un correo u observa una URL.", className="card")
    tarjetas = [html.Button([html.Div(str(len(filas_de(k))), style={"fontSize":"46px","color":c}), html.Div(t_)],
                id=k, className="tarjeta", style={"borderColor":c}) for k,(t_,c) in TARJETAS.items()]
    return html.Div([
        html.P("👆 Pulsa una tarjeta para ver sus datos."),
        html.Div(tarjetas, style={"display":"flex","gap":"12px","flexWrap":"wrap"}),
        dcc.Loading(html.Div(id="met-detalle")),
        html.Button("📥 Descargar todos los datos (.csv)", id="todo-btn", className="grande"),
        html.Button("🚫 Descargar lista de bloqueo (.csv)", id="csv-btn", className="grande"),
        dcc.Download(id="download-csv"), dcc.Download(id="download-todo"),
        instrumentos(nodos),
        graficas(nodos),
    ])

@app.callback(Output("met-detalle","children"), *[Input(k,"n_clicks") for k in TARJETAS], prevent_initial_call=True)
def ver_tarjeta(*clics):
    from dash import ctx
    k = ctx.triggered_id
    if not any(clics) or k not in TARJETAS: return no_update
    filas = filas_de(k)
    celda = {"padding":"6px 10px","borderBottom":"1px solid #333","textAlign":"left","wordBreak":"break-all"}
    tabla = html.Table([html.Tr([html.Th(x, style=celda) for x in ("Tipo","Valor","Nivel")])] +
                       [html.Tr([html.Td(str(x), style=celda) for x in f]) for f in filas[:200]], style={"width":"100%"})
    return html.Div([html.H3(f"{TARJETAS[k][0]}: {len(filas)}"), tabla if filas else html.P("Nada en este apartado.")],
                    className="card", style={"maxHeight":"450px","overflow":"auto"})

def csv_seguro(filas, nombre):
    # Evita que la hoja de cálculo ejecute valores como fórmulas
    limpio_ = lambda v: "'"+v if str(v).startswith(("=","+","-","@","\t","\r")) else v
    df = pd.DataFrame([[limpio_(x) for x in f] for f in filas], columns=["tipo","valor","nivel"])
    return dict(content=df.to_csv(index=False), filename=nombre)

@app.callback(Output("download-csv","data"), Input("csv-btn","n_clicks"), prevent_initial_call=True)
def descargar_csv(n):
    if not n: return no_update
    return csv_seguro(filas_de("met-alto"), "bloqueo.csv")

@app.callback(Output("download-todo","data"), Input("todo-btn","n_clicks"), prevent_initial_call=True)
def descargar_todo(n):
    if not n: return no_update
    return csv_seguro(filas_de("met-todo"), "datos_caso.csv")

# ================== MAPA TIPO MALTEGO ==================
ICONOS = {"domain":"🌐","url":"🔗","email":"✉️","ip":"🖥️","file":"📄","c2":"☠️","onion":"🧅",
          "telegram":"✈️","btc":"💰","xmr":"💰","persona":"👤","empresa":"🏢","telefono":"📞"}
for _t, _i in ICONOS.items():
    _svg = f"<svg xmlns='http://www.w3.org/2000/svg' width='40' height='40'><text x='20' y='28' font-size='22' text-anchor='middle'>{_i}</text></svg>"
    CYTO_STYLES.append({"selector":f'node[type="{_t}"]', "style":{"background-image":"data:image/svg+xml;utf8,"+quote(_svg),
                        "background-fit":"contain", "width":46, "height":46}})
CYTO_STYLES += [{"selector":".apagado","style":{"opacity":0.12}},
    {"selector":".marcado","style":{"border-width":8,"border-color":"#ffd54f"}},
    {"selector":"edge.marcado","style":{"width":6,"line-color":"#ffd54f"}},
    {"selector":"node:selected","style":{"border-width":8,"border-color":"#00e5ff"}}]
CAMINO = set()

def resaltar(els, buscar, foco, elegido):
    q = (buscar or "").strip().lower(); x = (elegido or {}).get("id")
    cerca = {x} | {e["source"] for e in STATE["edges"] if e["target"]==x} | {e["target"] for e in STATE["edges"] if e["source"]==x}
    for e in els:
        d = e["data"]; c = []
        if "source" in d:
            if d["source"] in CAMINO and d["target"] in CAMINO: c.append("marcado")
            if foco and x and x not in (d["source"], d["target"]): c.append("apagado")
        else:
            if d["id"] in CAMINO or (q and q in d["label"].lower()): c.append("marcado")
            if (foco and x and d["id"] not in cerca) or (q and q not in d["label"].lower()): c.append("apagado")
        e["classes"] = " ".join(c)
    return els

def camino_corto(a, b):
    vecinos = {}
    for e in STATE["edges"]:
        vecinos.setdefault(e["source"], []).append(e["target"]); vecinos.setdefault(e["target"], []).append(e["source"])
    cola, visto = [[a]], {a}
    while cola:
        ruta = cola.pop(0)
        if ruta[-1] == b: return ruta
        for v in vecinos.get(ruta[-1], []):
            if v not in visto: visto.add(v); cola.append(ruta+[v])
    return []

def transformar(nid, que):
    """Consulta fuentes externas y añade lo hallado como nodos. No escanea."""
    n = STATE["nodes"][nid]; tipo, v = n["type"], n["value"]; antes = len(STATE["nodes"])
    if ".onion" in v: return "Las .onion no se consultan fuera de Tor"
    host = (urlparse(v).hostname or "") if tipo=="url" else v.split("@")[-1] if tipo in ("email","domain") else ""
    def unir(valor, t, etiqueta, riesgo=10):
        add_edge(nid, add_node(valor, t, "transformación", risk=riesgo), etiqueta, "infra")
    if que=="dom":
        if tipo not in ("url","email") or not host: return "Elige una URL o un correo"
        unir(host, "domain", "dominio", risk_of_domain(host)[0])
    elif que in ("dns","sub"):
        if not host or not re.fullmatch(r"[\w.-]+", host): return "Elige un dominio, URL o correo"
        if que=="dns":
            r = dns_lookup(host)
            for ip in r.get("A", [])[:10]: unir(ip, "ip", "resuelve")
            for x in r.get("MX", [])[:5]: unir(x.split()[-1], "domain", "correo")
            for x in r.get("NS", [])[:5]: unir(x, "domain", "servidor de nombres")
        else:
            j = requests.get("https://crt.sh/", params={"q":host,"output":"json"}, timeout=20).json()
            for x in sorted({y for c in j for y in c["name_value"].split()})[:30]: unir(x.lstrip("*."), "domain", "certificado")
    elif que=="sho":
        if tipo!="ip": return "Elige una IP"
        r = shodan_lookup(v)
        if "error" in r: return r["error"]
        for x in r.get("hostnames", [])[:10]: unir(x, "domain", "nombre")
        for x in r.get("ports", [])[:15]: unir(f"{v}:{x}", "puerto", "abierto")
        for x in list(r.get("vulns", []))[:15]: unir(x, "cve", "posible fallo", 75)
    return f"✅ {len(STATE['nodes'])-antes} nodos nuevos"

def panel_maltego():
    def boton(t, i): return html.Button(t, id=i, className="grande")
    nombres = [{"label":f"{ICONOS.get(n['type'],'•')} {n['value'][:50]}", "value":i} for i,n in list(STATE["nodes"].items())[:500]]
    return html.Div([
        dcc.Input(id="map-buscar", type="text", placeholder="🔍 Buscar en el mapa", debounce=True),
        dcc.Checklist(id="map-foco", options=[{"label":" 🎯 Ver solo lo unido al nodo elegido","value":"si"}], value=[]),
        html.H4("⚡ Transformar el nodo elegido"),
        boton("🌐 Sacar dominio","tr-dom"), boton("📡 DNS","tr-dns"), boton("🧩 Subdominios","tr-sub"), boton("🛰️ Shodan","tr-sho"),
        dcc.Dropdown(id="tr-mod", options=list(MODULOS), placeholder="Más transformaciones (22 módulos)", style={"maxWidth":"420px"}),
        boton("▶️ Ejecutar módulo","tr-run"), boton("⏩ A todos los del mismo tipo","gx-todos"),
        boton("↩️ Deshacer transformación","gx-undo"), boton("🍂 Limpiar hojas sin riesgo","gx-hojas"), dcc.Loading(html.Div(id="gx-msg")),
        panel_hub(),
        html.H4("🏭 Máquinas (varios módulos de golpe)"),
        dcc.Dropdown(id="tr-maq", options=list(MAQUINAS), value=list(MAQUINAS)[0], clearable=False, style={"maxWidth":"420px"}),
        boton("🏭 Lanzar máquina","tr-maq-run"), boton("📤 CSV para Maltego","tr-csv"), dcc.Download(id="tr-csv-dl"),
        dcc.Loading(html.Div(id="tr-maq-msg")), html.Div("Pulsa un nodo para ver su ficha", id="tr-ficha", className="panel"),
        html.H4("🏷️ Marcar"), boton("☠️ Malicioso","tr-mal"), boton("✅ De confianza","tr-ok"),
        html.H4("➕ Añadir a mano"),
        dcc.Dropdown(id="tr-tipo", options=["persona","empresa","telefono","email","domain","ip","url"], value="persona",
                     clearable=False, style={"maxWidth":"220px"}),
        dcc.Input(id="tr-valor", type="text", placeholder="Nombre, correo, teléfono…"),
        boton("➕ Añadir (unido al elegido)","tr-add"),
        html.H4("🧵 Relacionar con otro"),
        dcc.Dropdown(id="tr-otro", options=nombres, placeholder="Elige otro nodo"),
        boton("🔗 Unir","tr-unir"), boton("🛤️ Camino más corto","tr-camino"), boton("💾 Exportar GraphML","tr-exp"),
        dcc.Download(id="tr-dl"), dcc.Loading(html.Div(id="tr-msg", style={"fontWeight":"bold","color":"#ffd54f"})),
    ], className="card")

TRANSF = ["tr-dom","tr-dns","tr-sub","tr-sho","tr-mal","tr-ok","tr-add","tr-unir","tr-camino"]

@app.callback(Output("tr-msg","children"), Output("map-fit","n_clicks"), *[Input(i,"n_clicks") for i in TRANSF],
              State("cyto","tapNodeData"), State("tr-tipo","value"), State("tr-valor","value"),
              State("tr-otro","value"), State("map-fit","n_clicks"), prevent_initial_call=True)
def hacer_transformacion(*a):
    from dash import ctx
    clics, (elegido, tipo, valor, otro, fit) = a[:len(TRANSF)], a[len(TRANSF):]
    que = (ctx.triggered_id or "")[3:]
    if not any(clics) or not que: return no_update, no_update
    nid = (elegido or {}).get("id"); nid = nid if nid in STATE["nodes"] else None
    CAMINO.clear()
    if que=="add":
        if not (valor or "").strip(): return "Escribe algo primero", no_update
        nuevo = add_node(valor[:200], tipo, "manual")
        if nid: add_edge(nid, nuevo, "relacionado", "manual")
        msg = "✅ Añadido"
    elif not nid: return "Primero pulsa un nodo del mapa", no_update
    elif que in ("mal","ok"):
        STATE["nodes"][nid]["risk"] = 95 if que=="mal" else 0; msg = "✅ Marcado"
    elif que in ("unir","camino"):
        if otro not in STATE["nodes"]: return "Elige el otro nodo en la lista", no_update
        if que=="unir": add_edge(nid, otro, "relacionado", "manual"); msg = "✅ Unidos"
        else:
            ruta = camino_corto(nid, otro); CAMINO.update(ruta)
            msg = " → ".join(STATE["nodes"][i]["value"][:30] for i in ruta) or "No hay camino entre ellos"
    else:
        try: msg = transformar(nid, que)
        except Exception as e: msg = f"⚠️ No se pudo: {type(e).__name__}"
    return msg, (fit or 0) + 1

@app.callback(Output("tr-dl","data"), Input("tr-exp","n_clicks"), prevent_initial_call=True)
def exportar_graphml(n):
    if not n: return no_update
    def x(v): return htmllib.escape("".join(c for c in str(v) if c.isprintable()), quote=True)
    filas = ['<?xml version="1.0" encoding="UTF-8"?><graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
             '<key id="t" for="node" attr.name="tipo" attr.type="string"/><graph edgedefault="directed">']
    filas += [f'<node id="{x(i)}"><data key="t">{x(n["type"])}</data></node>' for i,n in STATE["nodes"].items()]
    filas += [f'<edge source="{x(e["source"])}" target="{x(e["target"])}"/>' for e in STATE["edges"]
              if e["source"] in STATE["nodes"] and e["target"] in STATE["nodes"]]
    return dict(content="\n".join(filas)+"</graph></graphml>", filename="mapa.graphml")

# ================== CONTROLES DEL MAPA ==================
def controles_mapa():
    tipos = sorted({n["type"] for n in STATE["nodes"].values()})
    return html.Div([
        html.Div(id="map-stats", style={"fontWeight":"bold","color":"#ffd54f"}),
        html.Label("Qué mostrar"),
        dcc.Dropdown(id="map-tipos", options=tipos, value=tipos, multi=True),
        html.Label("Riesgo mínimo"),
        dcc.Slider(id="map-riesgo", min=0, max=100, step=10, value=0),
        html.Label("Forma del mapa"),
        dcc.Dropdown(id="map-forma", options=["cose","circle","concentric","breadthfirst","grid"],
                     value="cose", clearable=False, style={"maxWidth":"260px"}),
        html.Button("🎯 Reordenar", id="map-fit", className="grande"),
        html.Button("🗑️ Quitar nodo elegido", id="map-del", className="grande"),
        html.Button("🧹 Vaciar mapa", id="map-clear", className="grande"),
        html.Button("📸 Guardar PNG", id="map-png", className="grande"),
        panel_maltego(),
    ])

@app.callback(Output("cyto","elements",allow_duplicate=True), Output("cyto","layout"), Output("map-stats","children"),
              Input("map-tipos","value"), Input("map-riesgo","value"), Input("map-forma","value"),
              Input("map-fit","n_clicks"), Input("map-buscar","value"), Input("map-foco","value"), Input("cyto","tapNodeData"),
              Input("map-del","n_clicks"), Input("map-clear","n_clicks"),
              State("map-tipos","options"), prevent_initial_call="initial_duplicate")
def actualizar_mapa(tipos, minimo, forma, fit, buscar, foco, elegido, borrar, vaciar, opciones):
    from dash import ctx
    if ctx.triggered_id == "map-clear":
        STATE["nodes"].clear(); STATE["edges"].clear()
    if ctx.triggered_id == "map-del" and elegido:
        x = elegido.get("id"); STATE["nodes"].pop(x, None)
        STATE["edges"][:] = [e for e in STATE["edges"] if x not in (e["source"], e["target"])]
    tipos = list(tipos or []) + [n["type"] for n in STATE["nodes"].values() if n["type"] not in (opciones or [])]
    ver = {i for i,n in STATE["nodes"].items() if n["type"] in (tipos or []) and n["risk"] >= minimo}
    ver &= {e["data"]["id"] for e in build_elements()}
    els = [e for e in build_elements()
           if (e["data"]["source"] in ver and e["data"]["target"] in ver
               if "source" in e["data"] else e["data"]["id"] in ver)]
    alto = sum(STATE["nodes"][i]["risk"] >= 70 for i in ver)
    els = resaltar(els, buscar, foco, elegido)
    if ctx.triggered_id in ("cyto", "map-buscar", "map-foco"):    # solo resaltar: no recolocar
        return els, no_update, no_update
    return (els, {"name":forma,"animate":False,"padding":30,"fit":True,"n":fit or 0},
            f"Nodos: {len(ver)} de {len(STATE['nodes'])} · Riesgo alto: {alto}")

@app.callback(Output("cyto","generateImage"), Input("map-png","n_clicks"), prevent_initial_call=True)
def guardar_png(n):
    if not n: return no_update
    return {"type":"png","action":"download","filename":"mapa"}

@app.callback(Output("mal-vt-out","children"), Input("mal-vt","n_clicks"), prevent_initial_call=True)
def vt_archivos(n):
    if not n: return no_update
    peores = sorted(ARCHIVOS.values(), key=lambda x:-x["riesgo"])[:4]
    if not peores: return "Primero carga un archivo."
    salida = []
    for a in peores:
        r = vt_lookup(a["sha256"], "file"); e = r.get("last_analysis_stats")
        texto = (f"{e.get('malicious',0)} motores lo marcan como malicioso, {e.get('suspicious',0)} como sospechoso"
                 if e else "VirusTotal no lo conoce" if r.get("error")=="HTTP 404" else r.get("error","sin datos"))
        salida.append(html.P(f"{a['nombre']}: {texto}"))
    return salida

# ================== MEMORIA EN DISCO ==================
# Fuera de la carpeta del código: se conserva al cambiar de versión. No guarda claves ni contraseñas.
MEMORIA = os.path.join(os.path.expanduser("~"), ".analyzer_bec", "memoria.json")
CERROJO = threading.RLock()
ULTIMO = {}            # ruta -> huella de lo último guardado

def foto():
    return {"nodes":list(STATE["nodes"].values()), "edges":STATE["edges"],
            "bec_findings":STATE["bec_findings"], "eml_headers":STATE["eml_headers"],
            "capturas":CAPTURAS, "archivos":ARCHIVOS, "notas":STATE.get("notas",""), "spider":ULTIMA.get("spider")}

def guardar():
    with CERROJO:
        datos = foto()
        texto = json.dumps(datos, ensure_ascii=False, default=str)
        huella = hash(texto)
        if ULTIMO.get(MEMORIA) == huella and os.path.exists(MEMORIA): return
        os.makedirs(os.path.dirname(MEMORIA), mode=0o700, exist_ok=True)
        if os.path.exists(MEMORIA):
            with open(MEMORIA, encoding="utf-8") as f: anterior = f.read()
            if anterior == texto:
                ULTIMO[MEMORIA] = huella; return
            if not any(datos.values()):      # al vaciar, deja una copia
                copiar_seguridad(MEMORIA)
                os.replace(MEMORIA, MEMORIA + ".bak")
        with open(MEMORIA + ".tmp", "w", encoding="utf-8",
                  opener=lambda p, fl: os.open(p, fl, 0o600)) as f:
            f.write(texto)
        os.replace(MEMORIA + ".tmp", MEMORIA)
        ULTIMO[MEMORIA] = huella

def cargar(ruta):
    if not os.path.exists(ruta): return
    try:
        with open(ruta, encoding="utf-8") as f: d = json.load(f)
        if not isinstance(d, dict): raise ValueError("formato")
    except (OSError, ValueError) as e:
        print(f"⚠️ No pude leer {ruta} ({type(e).__name__}). Lo aparto como .roto", flush=True)
        try: os.replace(ruta, ruta + ".roto")
        except OSError: pass
        return
    for n in d.get("nodes", []): STATE["nodes"][n["id"]] = n
    STATE["edges"] += [e for e in d.get("edges", []) if e not in STATE["edges"]]
    STATE["bec_findings"] = d.get("bec_findings") or STATE["bec_findings"]
    STATE["eml_headers"].update(d.get("eml_headers", {}))
    if d.get("notas"): STATE["notas"] = d["notas"]
    if isinstance(d.get("spider"), dict) and "datos" in d["spider"]: ULTIMA["spider"] = d["spider"]
    CAPTURAS.extend(d.get("capturas", [])); ARCHIVOS.update(d.get("archivos", {}))

@app.server.after_request
def autoguardar(r):
    from flask import request
    if request.method == "POST" and r.status_code < 400:
        try: guardar()
        except (OSError, RuntimeError) as e: print("No se pudo guardar:", e)
    return r

# ================== CASOS SEPARADOS ==================
RAIZ = os.path.dirname(MEMORIA)
CASOS = os.path.join(RAIZ, "casos")
CASO = {"nombre": "General"}

def limpio(nombre):
    """Solo letras, números, espacios y guiones: un nombre nunca puede salir de la carpeta."""
    return re.sub(r"[^\w \-]", "", nombre or "").strip()[:40]

def ruta_caso(nombre):
    return os.path.join(CASOS, limpio(nombre) + ".json")

def lista_casos():
    os.makedirs(CASOS, mode=0o700, exist_ok=True)
    return sorted({f[:-5] for f in os.listdir(CASOS) if f.endswith(".json")} | {CASO["nombre"]})

def vaciar_estado():
    STATE["nodes"].clear(); STATE["edges"].clear(); STATE["bec_findings"] = []
    STATE["eml_headers"] = {}; STATE["notas"] = ""
    CAPTURAS.clear(); ARCHIVOS.clear(); IMAP_RESULTS.clear(); ULTIMA.clear()

def abrir_caso(nombre):
    with CERROJO:          # nadie guarda mientras se cambia de caso
        _abrir_caso(nombre)

def _abrir_caso(nombre):
    global MEMORIA
    vaciar_estado()
    CASO["nombre"] = limpio(nombre) or "General"
    MEMORIA = ruta_caso(CASO["nombre"])
    cargar(MEMORIA)
    with open(os.path.join(RAIZ, "ultimo.txt"), "w", encoding="utf-8") as f: f.write(CASO["nombre"])

_CACHE = {}

def leer_caso(nombre):
    ruta = ruta_caso(nombre); st = os.stat(ruta); marca = (st.st_mtime_ns, st.st_size)
    if _CACHE.get(ruta, (None,))[0] != marca:
        with open(ruta, encoding="utf-8") as f: _CACHE[ruta] = (marca, json.load(f))
    return _CACHE[ruta][1]

def apartar_inventados():
    papelera = os.path.join(RAIZ, "papelera")
    for carpeta in (CASOS, os.path.join(RAIZ, "copias")):
        if not os.path.isdir(carpeta): continue
        for f in os.listdir(carpeta):
            if f.startswith("DEMO ficticio"):
                os.makedirs(papelera, mode=0o700, exist_ok=True)
                os.replace(os.path.join(carpeta, f), os.path.join(papelera, f"{int(time.time())} {f}"))
                print(f"   Caso de ejemplo movido a la papelera: {f}", flush=True)

def iniciar_casos():
    os.makedirs(CASOS, mode=0o700, exist_ok=True)
    antigua = os.path.join(RAIZ, "memoria.json")     # versión anterior
    if os.path.exists(antigua) and not os.path.exists(ruta_caso("General")):
        os.replace(antigua, ruta_caso("General"))
    ultimo = os.path.join(RAIZ, "ultimo.txt")
    nombre = "General"
    if os.path.exists(ultimo):
        with open(ultimo, encoding="utf-8") as f: nombre = f.read()
    apartar_inventados()
    if nombre.startswith("DEMO ficticio"): nombre = "General"
    CASO["nombre"] = "General"
    for c in lista_casos():
        if os.path.exists(ruta_caso(c)): copiar_seguridad(ruta_caso(c))
    abrir_caso(nombre)
    print(f"   Memoria: {CASOS}  ·  Caso abierto: {CASO['nombre']} ({len(STATE['nodes'])} indicadores)", flush=True)

@app.callback(Output("barra-casos","children"), Input("recarga","pathname"))
def barra(_):
    return html.Div([
        html.H3(f"📁 Caso abierto: {CASO['nombre']}", style={"color":"#ffd54f","margin":"0 0 8px"}),
        html.Div([
            dcc.Dropdown(id="caso-lista", options=lista_casos(), value=CASO["nombre"], clearable=False,
                         style={"width":"230px"}),
            dcc.Input(id="caso-nombre", type="text", placeholder="Nombre del caso nuevo", style={"width":"240px"}),
            html.Button("➕ Nuevo", id="caso-nuevo", className="grande"),
            html.Button("📄 Copiar", id="caso-copia", className="grande"),
            dcc.ConfirmDialogProvider(html.Button("🗑️ Papelera", className="grande"),
                                      id="caso-borrar", message="¿Mover este caso a la papelera?"),
            html.Button("🧽 Quitar duplicados", id="dup-btn", className="grande"),
            html.Button("📤 Exportar", id="caso-exportar", className="grande"), dcc.Download(id="caso-dl"),
            dcc.Upload(html.Button("📥 Importar", className="grande"), id="caso-importar", accept=".json", max_size=8_000_000),
            html.Button("A−", id="zoom-menos", className="grande"), html.Button("A+", id="zoom-mas", className="grande"),
            html.Button("✨ Fondo", id="fx-btn", className="grande"),
            html.Button("👓 Lectura fácil", id="facil-btn", className="grande"),
            html.Button("🔊 Leer / parar", id="voz-btn", className="grande"),
            dcc.ConfirmDialogProvider(html.Button("⏻ Apagar", className="grande peligro"),
                                      id="apagar", message="¿Apagar Atenea BEC?"),
        ], className="barra"),
        html.Div(id="apagar-out"),
        html.Div(id="mem-barra"), dcc.Interval(id="mem-reloj", interval=8000),
        html.Details([html.Summary("♻️ Copias de seguridad automáticas"),
                      dcc.Dropdown(id="copia-lista", options=lista_copias(), placeholder="Elige una copia"),
                      html.Button("♻️ Abrir como caso nuevo", id="copia-abrir", className="grande")]),
        html.Div(id="caso-aviso", style={"color":"#ffb74d"}),
        html.Details([html.Summary("📝 Notas del caso"),
            dcc.Textarea(id="caso-notas", value=STATE.get("notas",""),
                         style={"width":"100%","height":"110px","background":"#14141a","color":"#fff","fontSize":"16px"}),
            html.Button("💾 Guardar notas", id="notas-btn", className="grande"),
            html.Span(id="notas-ok")]),
    ], className="card")

@app.callback(Output("recarga","href"), Output("caso-aviso","children"),
              Input("caso-lista","value"), Input("caso-nuevo","n_clicks"), Input("caso-copia","n_clicks"),
              Input("caso-borrar","submit_n_clicks"), State("caso-nombre","value"), prevent_initial_call=True)
def gestionar_casos(elegido, nuevo, copia, borrar, nombre):
    from dash import ctx
    quien = ctx.triggered_id
    if quien == "caso-lista":
        if not elegido or elegido == CASO["nombre"]: return no_update, ""
        guardar(); abrir_caso(elegido)
    elif (quien == "caso-nuevo" and nuevo) or (quien == "caso-copia" and copia):
        nombre = limpio(nombre)
        if not nombre: return no_update, "Escribe primero un nombre"
        if nombre.lower() in (c.lower() for c in lista_casos()): return no_update, "Ese nombre ya existe"
        guardar()
        if quien == "caso-copia": shutil.copy(MEMORIA, ruta_caso(nombre))
        abrir_caso(nombre); guardar()
    elif quien == "caso-borrar" and borrar:
        guardar()
        papelera = os.path.join(RAIZ, "papelera"); os.makedirs(papelera, mode=0o700, exist_ok=True)
        os.replace(MEMORIA, os.path.join(papelera, f"{CASO['nombre']}-{int(time.time())}.json"))
        resto = [c for c in lista_casos() if c != CASO["nombre"]]
        abrir_caso(resto[0] if resto else "General"); guardar()
    else:
        return no_update, ""
    return "/", ""

@app.callback(Output("notas-ok","children"), Input("notas-btn","n_clicks"), State("caso-notas","value"),
              prevent_initial_call=True)
def guardar_notas(n, texto):
    if not n: return no_update
    STATE["notas"] = (texto or "")[:20000]
    return "✅ Guardado"

# ================== FONDO NEURONAL ==================
app.index_string = """<!DOCTYPE html><html><head>{%metas%}<title>Atenea BEC</title>{%favicon%}{%css%}
<style>body{background:#03040a;margin:0}
#app-root{background:transparent !important}
#react-entry-point{position:relative;z-index:1}
.card{background:rgba(16,16,26,.78) !important; border:1px solid #0a6cff !important; box-shadow:0 0 14px rgba(10,108,255,.35)}
.tarjeta{flex:1;min-width:170px;background:#14141a;color:#fff;border:2px solid;border-radius:12px;padding:14px;
 font:bold 16px Verdana;cursor:pointer;transition:transform .15s,background .15s}
.tarjeta:hover,.tarjeta:focus{transform:translateY(-3px);background:#1d2440}
.card{border-radius:14px !important;padding:22px !important;border-top:5px solid #e3002b !important}
.card h2{font-size:26px;border-bottom:2px solid #0a6cff;padding-bottom:8px}
.card summary:hover{filter:brightness(1.3)}
#app-root{padding-left:215px}
#lateral{position:fixed;left:0;top:0;bottom:0;width:215px;overflow-y:auto;z-index:20;background:#0b0c0e;border-right:1px solid #2b3036}
#lateral *{max-width:100%}
#lateral .tab-container,#lateral .tab-parent{flex-direction:column !important;flex-wrap:nowrap !important;width:100% !important}
#lateral .tab{width:100% !important;flex:0 0 auto !important;text-align:left !important;padding:10px 14px !important;
 background:transparent !important;border:0 !important;border-left:4px solid transparent !important;color:#c7ccd1 !important}
#lateral .tab--selected{background:#1d232a !important;border-left-color:#5cc05c !important;color:#fff !important}
.card{background:rgba(23,26,31,.88) !important;border:1px solid #2b3036 !important;border-top:3px solid #5cc05c !important;border-radius:4px !important;box-shadow:none !important}
.card h2,.card h3{color:#fff !important;border-color:#2b3036 !important}
.panel{background:rgba(23,26,31,.92);border:1px solid #2b3036;border-radius:3px;padding:12px;min-width:0}
.pt{font-weight:bold;font-size:15px}.ps{color:#9aa4ae;font-size:13px}.kn{font-size:44px;font-weight:bold}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px;margin:12px 0 8px}
.tabla{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
.tabla th{background:#22272e;text-align:left;padding:7px;position:sticky;top:0}
.tabla td{padding:7px;border-bottom:1px solid #2b3036;word-break:break-word}
@media (max-width:900px){#app-root{padding-left:0}#lateral{position:static;width:auto}}
#content{width:100%;box-sizing:border-box;padding:clamp(10px,2vw,24px) !important}
#content *{box-sizing:border-box}
#content .card{margin-bottom:16px;overflow-wrap:anywhere}
#content h2{font-size:clamp(20px,2.2vw,28px);margin-top:0}
.grande{margin:6px 8px 6px 0 !important;min-height:44px}
.codigo{width:100%;height:320px;background:#0b0c0e;color:#d3f9d8;font:14px monospace;border:1px solid #2b3036;border-radius:4px;padding:10px}
#content table{max-width:100%}
.gbarra{display:flex;flex-wrap:wrap;gap:6px;padding:8px}
.gbtn{background:#22272e;color:#fff;border:1px solid #3d9bff;border-radius:5px;padding:7px 11px;font:bold 13px Verdana;cursor:pointer;min-height:36px}
.gbtn:hover,.gbtn:focus{background:#0a6cff}
.gcaja.gmax{position:fixed;inset:0;z-index:999;background:#0b0c0e;overflow:auto;padding:6px}
body.viendo #lateral{display:none}
.lectura{padding:8px 12px;background:#0f1726;border-left:3px solid #3d9bff;font-size:13px}
.numeros{padding:6px 12px}.numeros summary{cursor:pointer;color:#3d9bff}
.cinta{display:flex;gap:18px;overflow:auto;white-space:nowrap;border-top:1px solid #2b3036;padding-top:8px;font:13px monospace}
.tick{color:#7ee2a8}
.matriz{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:6px;margin-top:8px}
.celda{border:1px solid #2b3036;border-radius:4px;padding:10px}
.relojes{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;justify-items:center}
.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,520px),1fr));gap:16px;width:100%}
.rejilla>div{min-width:0;border:1px solid #1d2a55;border-radius:12px;overflow:hidden;background:#14141a}
@media (max-width:1100px){.rejilla{grid-template-columns:minmax(0,1fr)}}
body.facil #red{opacity:.35}
body.facil #app-root{font-size:20px !important;letter-spacing:.04em;word-spacing:.14em;line-height:2 !important}
body.facil .card p,body.facil .card li{max-width:65ch;margin-bottom:10px}
body.facil .banner{animation:none}
.marca{border-radius:5px;padding:1px 5px;color:#000;font-weight:bold}
.card h2,.card h3{color:#3d9bff !important}
.barra{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.barra button{margin:0 !important;height:50px;white-space:nowrap}
.barra .dash-input-container,.barra input{margin:0 !important}
.grande{background:linear-gradient(100deg,#e3002b,#0a6cff) !important;color:#fff !important;border:0 !important;
 box-shadow:0 0 10px rgba(10,108,255,.55);transition:transform .15s,box-shadow .15s}
.grande:hover{transform:translateY(-2px);box-shadow:0 0 18px rgba(227,0,43,.85)}
.grande.peligro{background:#d10027 !important}
.tab-container{flex-wrap:wrap !important}
.tab{flex:1 1 140px !important}
.tab--selected{background:linear-gradient(100deg,#e3002b,#0a6cff) !important;color:#fff !important;border:0 !important}
.banner{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;margin:6px 12px;padding:7px 18px;
 border-radius:8px;font:bold 14px Verdana;letter-spacing:1px;color:#fff;
 background:linear-gradient(90deg,#e3002b,#0a2a8f,#0a6cff,#e3002b);background-size:300% 100%;animation:ola 12s linear infinite}
@keyframes ola{to{background-position:300% 0}}
@media (prefers-reduced-motion:reduce){.banner{animation:none}}/* ---- Distribución: a todo el ancho y proporciones parejas ---- */
#app-root{max-width:none !important;margin:0 !important;padding-right:0 !important;width:100%;box-sizing:border-box}
#react-entry-point,#app-root>div{max-width:none !important}
#content{max-width:none !important;margin:0 !important;padding:12px 14px !important}
#content .card{max-width:none !important;width:100%;margin-left:0;margin-right:0;padding:16px !important}
.rejilla{display:grid !important;grid-template-columns:repeat(auto-fill,minmax(min(100%,400px),1fr)) !important;
 grid-auto-flow:row dense;gap:12px;align-items:stretch;width:100%}
.rejilla>div{min-width:0;grid-column:auto !important}
.rejilla>h2{grid-column:1/-1 !important;font-size:18px !important;margin:6px 0 0 !important}
.rejilla>div:has(.tabla):not(:has(.js-plotly-plot)),.rejilla>div:has(.matriz){grid-column:span 2 !important}
@media (max-width:1100px){.rejilla>div{grid-column:auto !important}}
.numeros .tabla{font-size:12px}
.numeros>div{max-height:180px !important}
.gbarra{gap:4px !important;padding:6px !important}
.gbarra{flex-wrap:nowrap !important;overflow-x:auto}
.gbtn{font-size:13px !important;padding:2px 7px !important;min-height:26px !important}
.gcaja .lectura{font-size:12px;padding:6px 10px}
.gcaja.gmax{width:auto}
.tarjeta{min-width:130px !important;padding:8px !important;font-size:13px !important}
.tarjeta>div:first-child{font-size:28px !important}
.kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr)) !important}
.kn{font-size:28px !important}
.relojes{grid-template-columns:repeat(auto-fit,minmax(150px,1fr)) !important}
.relojes img{max-width:165px !important}
img[alt="Radar de indicadores"]{max-width:290px !important}
</style></head>
<body>{%app_entry%}<footer>{%config%}{%scripts%}{%renderer%}</footer><script>""" + r"""
(function(){var veces=0;
function avisar(m){if(veces++>5)return;var d=document.getElementById('fallo');
 if(!d){d=document.createElement('div');d.id='fallo';d.style.cssText='position:fixed;left:0;right:0;bottom:0;z-index:9999;background:#b00020;color:#fff;font:18px Verdana;padding:14px;white-space:pre-wrap;max-height:40vh;overflow:auto';document.body.appendChild(d)}
 d.textContent+='ERROR: '+m+'\n';
 original('/_error',{method:'POST',body:String(m).slice(0,500)}).catch(function(){})}
var original=window.fetch.bind(window);
window.fetch=function(){return original.apply(null,arguments).then(function(r){
 if(r.status===401)avisar('Contraseña antigua. Recarga la página y pon la que sale en la terminal.');
 else if(r.status>=400)avisar('El servidor respondió '+r.status+' en '+r.url);return r},
 function(e){avisar('El panel no responde. ¿Está abierto en la terminal?');throw e})};
addEventListener('error',function(e){avisar(e.message)});
var ce=console.error;console.error=function(){avisar([].map.call(arguments,function(a){return a&&a.message?a.message:(typeof a==='object'?JSON.stringify(a):a)}).join(' '));ce.apply(console,arguments)};
})();
(function(){
var c=document.createElement('canvas');c.id='red';c.setAttribute('aria-hidden','true');
c.style.cssText='position:fixed;inset:0;z-index:0;pointer-events:none';document.body.prepend(c);
var x=c.getContext('2d'),n=[],W,H,on=true,quieto=matchMedia('(prefers-reduced-motion: reduce)').matches;
try{on=localStorage.getItem('fx2')!=='0'}catch(e){}
function talla(){W=c.width=innerWidth;H=c.height=innerHeight;n=[];
 for(var i=0;i<Math.min(110,W*H/14000);i++)n.push({x:Math.random()*W,y:Math.random()*H,
  a:(Math.random()-.5)*.45,b:(Math.random()-.5)*.45,f:Math.random()*6.3,h:[320,110,58,182,272,22][Math.random()*6|0]})}
function pinta(){x.clearRect(0,0,W,H);if(!on)return;
 n.forEach(function(p,i){p.x+=p.a;p.y+=p.b;p.f+=.025;if(p.x<0||p.x>W)p.a*=-1;if(p.y<0||p.y>H)p.b*=-1;
  for(var j=i+1;j<n.length;j++){var q=n[j],d=Math.hypot(p.x-q.x,p.y-q.y);if(d<140){
   x.strokeStyle='hsla('+p.h+',100%,62%,'+(1-d/140)*.6+')';x.beginPath();x.moveTo(p.x,p.y);x.lineTo(q.x,q.y);x.stroke();
   if((i*7+j)%23==0){var t=(p.f/6.3)%1;x.fillStyle='#ffd54f';x.fillRect(p.x+(q.x-p.x)*t-1.5,p.y+(q.y-p.y)*t-1.5,3,3)}}}
  x.fillStyle='hsl('+p.h+',100%,60%)';
  x.shadowColor=x.fillStyle;x.shadowBlur=12;
  x.beginPath();x.arc(p.x,p.y,2.4+Math.sin(p.f)*1.1,0,6.3);x.fill();x.shadowBlur=0})}
function bucle(){if(!document.hidden)pinta();if(!quieto)requestAnimationFrame(bucle)}
addEventListener('resize',function(){talla();if(quieto)pinta()});
document.addEventListener('click',function(e){if(e.target.id==='fx-btn'){on=!on;
 try{localStorage.setItem('fx2',on?'1':'0')}catch(err){}e.target.textContent='✨ Fondo: '+(on?'SÍ':'NO');pinta()}});
talla();bucle();})();
(function(){var t;new MutationObserver(function(){clearTimeout(t);t=setTimeout(function(){
 if(!window.Plotly)return;document.querySelectorAll('.js-plotly-plot').forEach(function(g){var a=g.clientWidth;
  if(a&&g.getAttribute('data-ancho')!=a){g.setAttribute('data-ancho',a);window.Plotly.Plots.resize(g)}})},250)}).observe(document.body,{childList:true,subtree:true})})();
(function(){/* GRAFICOS */
function grafico(c){return c.querySelector('.js-plotly-plot')}
function alto(c,h){var g=grafico(c);if(!g||!window.Plotly)return;g.parentNode.style.height=h+'px';g.style.height=h+'px';
 window.Plotly.relayout(g,{height:h,width:null,autosize:true}).then(function(){window.Plotly.Plots.resize(g)})}
function cerrar(c){c.classList.remove('gmax');document.body.classList.remove('viendo');
 c.querySelector('[data-a="max"]').textContent='🔍';alto(c,+c.dataset.h||+c.getAttribute('data-alto'))}
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('.gbtn');if(!b)return;
 var c=b.closest('.gcaja'),g=grafico(c),a=b.getAttribute('data-a'),base=+c.getAttribute('data-alto'),h=+c.dataset.h||base;
 if(!g||!window.Plotly){alert('El gráfico aún se está cargando');return}
 if(a==='max'){if(c.classList.contains('gmax')){cerrar(c);return}
  c.classList.add('gmax');document.body.classList.add('viendo');b.textContent='✖';alto(c,Math.max(300,innerHeight-110))}
 else if(a==='mas'||a==='menos'){h=Math.max(260,Math.min(1400,h+(a==='mas'?160:-160)));c.dataset.h=h;alto(c,h)}
 else if(a==='reset'){c.dataset.h=base;var f=g._fullLayout||{},u={};Object.keys(f).forEach(function(k){if(/^[xy]axis\d*$/.test(k))u[k+'.autorange']=true});
  if(f.yaxis&&g.layout.yaxis&&g.layout.yaxis.ticksuffix==='%'){delete u['yaxis.autorange'];u['yaxis.range']=[0,100]}
  window.Plotly.relayout(g,u);if(!c.classList.contains('gmax'))alto(c,base)}
 else if(a==='csv'){var f=['serie,dato,valor'];(g.data||[]).forEach(function(t){var x=t.labels||t.x||[],y=t.values||t.y||[];
   if(t.orientation==='h'){var z=x;x=y;y=z}
   for(var i=0;i<x.length;i++)f.push([t.name||'',x[i],y[i]].map(function(v){v=String(v==null?'':v);if(/^[=+\-@]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'}).join(','))});
  var l=document.createElement('a');l.href=URL.createObjectURL(new Blob([f.join('\n')],{type:'text/csv'}));l.download='grafico.csv';l.click()}
 else if(a==='color'){var P=[['#3d9bff','#ff3355','#ffd54f','#1fd18a','#b388ff','#22c7d6'],['#00f5d4','#f15bb5','#fee440','#9b5de5','#00bbf9','#ff7b00'],['#39ff14','#2ec27e','#a7f3d0','#10b981','#84cc16','#d9f99d']];
  var k=(+c.dataset.p||0)+1;c.dataset.p=k;var col=P[k%P.length];(g.data||[]).forEach(function(t,i){var u=(t.type==='pie'||t.type==='sunburst'||t.type==='treemap')?{'marker.colors':[col.concat(col,col,col)]}:{'marker.color':col[i%col.length],'line.color':col[i%col.length]};window.Plotly.restyle(g,u,[i])})}
 else if(a==='tipo'){var ok=false;(g.data||[]).forEach(function(t,i){if(t.type==='bar'){ok=true;window.Plotly.restyle(g,{type:'scatter',mode:'lines+markers'},[i])}else if(t.type==='scatter'){ok=true;window.Plotly.restyle(g,{type:'bar'},[i])}});
  if(!ok)alert('Este tipo de gráfico no se puede cambiar')}
 else if(a==='png'){window.Plotly.downloadImage(g,{format:'png',scale:2,filename:'atenea_grafico',width:1400,height:800})}});
document.addEventListener('keydown',function(e){if(e.key==='Escape'){var c=document.querySelector('.gcaja.gmax');if(c)cerrar(c)}})})();
(function(){var z=100;try{z=+localStorage.getItem('zoom2')||100}catch(e){}
function pon(){var a=document.getElementById('content');if(a)a.style.zoom=z===100?'':z/100}
new MutationObserver(pon).observe(document.body,{childList:true,subtree:true});
document.addEventListener('click',function(e){var i=e.target.id;if(i!=='zoom-mas'&&i!=='zoom-menos')return;
 z=Math.max(70,Math.min(160,z+(i==='zoom-mas'?10:-10)));try{localStorage.setItem('zoom2',z)}catch(x){}pon();dispatchEvent(new Event('resize'))})})();
(function(){
function facil(v){document.body.classList.toggle('facil',v);try{localStorage.setItem('facil',v?'1':'0')}catch(e){}}
try{facil(localStorage.getItem('facil')==='1')}catch(e){}
document.addEventListener('click',function(e){
 if(e.target.id==='facil-btn')facil(!document.body.classList.contains('facil'));
 if(e.target.id==='voz-btn'&&window.speechSynthesis){var v=speechSynthesis;if(v.speaking){v.cancel();return}
  var t=String(getSelection()).trim()||Array.prototype.map.call(document.querySelectorAll('.card'),function(c){return c.innerText}).slice(1).join('. ');
  var u=new SpeechSynthesisUtterance(t.slice(0,3000));u.lang='es-ES';u.rate=.95;v.speak(u)}});
})();""" + "</script></body></html>"

# ================== HERRAMIENTAS ==================
def revisar_dominio(dom):
    """SPF y DMARC: dicen si es fácil suplantar un dominio en el correo."""
    dom = _norm(dom).split("@")[-1]
    if not re.fullmatch(r"[\w.-]+\.[a-z]{2,}", dom): raise ValueError("Escribe un dominio, como empresa.com")
    import dns.resolver
    def txt(nombre, inicio):
        try:
            for r in dns.resolver.resolve(nombre, "TXT", lifetime=8):
                v = b"".join(r.strings).decode(errors="ignore")
                if v.lower().startswith(inicio): return v
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer): pass
        return ""
    spf, dmarc = txt(dom, "v=spf1"), txt("_dmarc." + dom, "v=dmarc1")
    politica = (re.search(r";\s*p=(\w+)", dmarc, re.I) or [0, "ninguna"])[1].lower()
    luz = "🟢 Bien protegido" if politica == "reject" and spf else "🟡 Mejorable" if politica == "quarantine" else "🔴 Fácil de suplantar"
    return [luz, f"SPF: {spf or 'no encontrado'}", f"DMARC: {dmarc or 'no encontrado'}"]

def buscar_en_casos(q):
    q = q.strip().lower(); hallados = []
    for caso in lista_casos():
        try:
            with open(ruta_caso(caso), encoding="utf-8") as f: d = json.load(f)
        except (OSError, ValueError): continue
        hallados += [f"📁 {caso} · {n['type']}: {n['value']}" for n in d.get("nodes", []) if q in n["value"].lower()]
    return hallados[:100] or ["Sin coincidencias"]

def desarmar(texto):
    """Deja enlaces y correos sin poder pulsarse, para compartirlos con seguridad."""
    return re.sub(r"(?i)http", "hxxp", texto).replace(".", "[.]").replace("@", "[@]")

def render_util(lang):
    def bloque(titulo, ident, ayuda, boton):
        return html.Div([html.H3(titulo),
            dcc.Input(id=ident, type="text", placeholder=ayuda, style={"width":"100%"}),
            html.Button(boton, id=ident + "-btn", className="grande"),
            dcc.Loading(html.Div(id=ident + "-out", style={"wordBreak":"break-all"}))], className="card")
    return html.Div([
        html.Div([html.H3("🧅 ¿Funciona Tor?"), html.Button("Probar Tor", id="tor-probar", className="grande"),
                  html.Button("🦁 Abrir Brave con Tor", id="brave-abrir", className="grande"), html.Div(id="brave-ok"),
                  dcc.Loading(html.Div(id="tor-estado"))], className="card"),
        html.Div([html.H3("🧲 Extractor y decodificador"), html.P("Pega texto, cabeceras o un enlace raro. No se visita nada."),
                  dcc.Textarea(id="ext-txt", style={"width":"100%","height":"130px","background":"#14141a","color":"#fff"}),
                  html.Button("🧲 Extraer y decodificar", id="ext-btn", className="grande"),
                  html.Button("➕ Añadir al caso", id="ext-add", className="grande"), html.Div(id="ext-out")], className="card"),
        bloque("🛡️ ¿Se puede suplantar este dominio?", "u-dom", "empresa.com", "Revisar"),
        bloque("🔎 Buscar en todos los casos", "u-bus", "IP, dominio o correo (mín. 3 letras)", "Buscar"),
        bloque("🧯 Desarmar un enlace", "u-des", "https://sitio-malo.example", "Desarmar"),
    ])

@app.callback(Output("tor-estado","children"), Input("tor-probar","n_clicks"), prevent_initial_call=True)
def probar_tor(n):
    if not n: return no_update
    brave = tor_de_brave() or "no encontrado"
    try: resultado = f"🟢 Tor funciona (puerto {puerto_tor()})"
    except Exception as e: resultado = f"🔴 {e}"
    try:
        with open(os.path.join(os.path.expanduser("~"), ".analyzer_bec", "tor", "tor.log"), errors="ignore") as f:
            log = "".join(f.readlines()[-8:])
    except OSError: log = "sin registro"
    return [html.H4(resultado), html.P("Tor de Brave: " + brave, style={"wordBreak":"break-all"}),
            html.Pre(log, style={"whiteSpace":"pre-wrap","fontSize":"12px"})]

@app.callback(Output("brave-ok","children"), Input("brave-abrir","n_clicks"), prevent_initial_call=True)
def b_abrir(n):
    if not n: return no_update
    return "✅ Abriendo Brave con Tor…" if abrir_brave_tor() else "⚠️ No encuentro el programa de Brave"

@app.callback(Output("u-dom-out","children"), Input("u-dom-btn","n_clicks"), State("u-dom","value"), prevent_initial_call=True)
def c_dom(n, v):
    if not n or not v: return no_update
    try: return [html.P(l) for l in revisar_dominio(v)]
    except Exception as e: return f"⚠️ No se pudo revisar: {e}"

@app.callback(Output("u-bus-out","children"), Input("u-bus-btn","n_clicks"), State("u-bus","value"), prevent_initial_call=True)
def c_bus(n, v):
    if not n or len((v or "").strip()) < 3: return no_update
    guardar()
    return [html.P(l) for l in buscar_en_casos(v)]

@app.callback(Output("u-des-out","children"), Input("u-des-btn","n_clicks"), State("u-des","value"), prevent_initial_call=True)
def c_des(n, v):
    if not n or not v: return no_update
    return html.Pre(desarmar(v), style={"whiteSpace":"pre-wrap"})

@app.callback(Output("apagar-out","children"), Input("apagar","submit_n_clicks"), prevent_initial_call=True)
def apagar(n):
    if not n: return no_update
    guardar()
    def fin():
        if TOR["proceso"]: TOR["proceso"].terminate()
        os._exit(0)
    threading.Timer(1.0, fin).start()
    return "✅ Guardado. Atenea BEC se ha apagado; ya puedes cerrar esta pestaña."

# ================== CERRAR SESIONES ANTERIORES ==================
def sesiones_viejas():
    """Solo procesos de este programa (o su Tor) del mismo usuario. Linux."""
    viejas = []
    if not os.path.isdir("/proc"): return viejas
    for pid in filter(str.isdigit, os.listdir("/proc")):
        if int(pid) in (os.getpid(), os.getppid()): continue
        try:
            if os.stat(f"/proc/{pid}").st_uid != os.getuid(): continue
            with open(f"/proc/{pid}/cmdline", "rb") as f: a = f.read().decode(errors="ignore").split("\0")
        except OSError: continue
        programa = os.path.basename(a[0]).startswith("python") and any(
            x.endswith(".py") and os.path.basename(x).startswith(("Atenea_BEC", "Analyzer_BEC", "panel_unificado")) for x in a[1:3])
        su_tor = os.path.basename(a[0]).startswith("tor-") and any(
            x.endswith((".analyzer_bec/tor", ".panel_unificado/tor")) for x in a)
        if programa or su_tor: viejas.append(int(pid))
    return viejas

def cerrar_anteriores():
    for pid in sesiones_viejas():
        try:
            os.kill(pid, signal.SIGTERM); os.kill(pid, signal.SIGCONT)   # CONT: por si quedó con Ctrl+Z
            for _ in range(30):
                time.sleep(0.1)
                if pid not in sesiones_viejas(): break
            else:
                os.kill(pid, signal.SIGKILL)
            print(f"Sesión anterior cerrada (proceso {pid})")
        except OSError: pass

def puerto_libre(desde=8050):
    for p in range(desde, desde + 20):
        with socket.socket() as sk:
            sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try: sk.bind(("127.0.0.1", p)); return p
            except OSError: pass
    raise SystemExit("No hay puertos libres")

# ================== DIAGNÓSTICO EN TERMINAL ==================
@app.server.before_request
def empezar():
    from flask import request, g
    que = request.path
    if request.method == "POST":
        que = str((request.get_json(silent=True) or {}).get("output", que))[:90]
    g.que, g.inicio = que, time.time()
    g.aviso = threading.Timer(10, lambda: print(f"⏳ Sigo trabajando en: {que}", flush=True))
    g.aviso.daemon = True; g.aviso.start()

@app.server.teardown_request
def terminar(error):
    from flask import g
    if "aviso" not in g: return
    g.aviso.cancel(); dura = time.time() - g.inicio
    if error or dura > 2: print(f"{'❌' if error else '🐢'} {g.que}: {dura:.1f} s {error or ''}", flush=True)

@app.server.route("/_error", methods=["POST"])
def error_navegador():
    from flask import request
    texto = request.get_data(as_text=True)[:500]
    print("❌ Navegador: " + "".join(c for c in texto if c.isprintable()), flush=True)
    return "", 204

# ================== AUTODEFENSA ==================
BANDERAS = ["Me mete prisa o me amenaza", "Pide dinero, tarjetas regalo o cambiar una cuenta bancaria",
    "Pide contraseña o código", "El remitente no coincide con quien dice ser", "Responder va a otra dirección",
    "El enlace no lleva donde dice", "Trae un adjunto que no esperaba", "Pide que no lo cuente a nadie"]
GUIA = """
#### 📥 Guardar el .eml sin riesgo
1. No pulses enlaces, no abras adjuntos y no respondas.
2. **Gmail:** ⋮ → *Descargar mensaje*. **Outlook web:** ⋯ → *Guardar como* o *Descargar*. **Thunderbird:** Archivo → *Guardar como* → .eml.
3. No lo abras con doble clic: cárgalo en **🦠 Analizar archivo o correo**.
4. Guarda el original sin tocar. No lo reenvíes como texto.

#### 🧰 Herramientas gratuitas
- **VirusTotal:** busca la huella o el enlace. No subas archivos privados: otros pueden verlos.
- **urlscan.io:** mira una web sin abrirla tú. Elige análisis privado o no listado si puedes.
- **MXToolbox:** revisa cabeceras y SPF/DKIM/DMARC.

#### ⚖️ Legal y ético
- Analiza solo correos recibidos por ti o con permiso.
- Defenderse no es atacar: no entres en servidores ajenos, no pruebes contraseñas, no devuelvas el golpe.
- Los correos contienen datos personales: comparte solo lo necesario.

#### 🆘 Si ya picaste
Llama a tu banco, cambia la contraseña desde otro equipo, activa la verificación en dos pasos y denuncia.
- **España:** 017 (INCIBE, orienta; la denuncia va a Policía o Guardia Civil).
- **Países Bajos:** fraudehelpdesk.nl; la denuncia, a la policía.

#### ⚠️ Límites
Que no salgan señales **no significa que sea seguro**. Un SPF/DKIM/DMARC correcto tampoco: puede venir de una cuenta robada.
"""
PLANTILLAS = """PLANTILLAS DE REPORTE

1) A TU BANCO (urgente)
Asunto: Posible fraude - pido bloquear o recuperar un pago
El [fecha y hora] hice/recibí una petición de pago de [importe] a la cuenta [IBAN].
Creo que es un fraude por correo. Pido bloquearlo o retrocederlo y confirmación por escrito.

2) A INCIBE-CERT / tu soporte
Asunto: Correo sospechoso
Recibido: [fecha]. Remitente visible: [ ]. Asunto: [ ].
Qué pide: [ ]. Qué hice: [nada / pulsé / di datos / pagué]. Adjunto el .eml original y el informe.

3) DENUNCIA
Quién soy: [ ]. Qué ocurrió y cuándo: [ ]. Perjuicio económico: [ ].
Pruebas: .eml original, huella SHA-256, capturas, justificantes.
"""

def veredicto():
    motivos = [f["detail"] for f in STATE["bec_findings"]]
    altas = sum(f["severity"] == "alta" for f in STATE["bec_findings"])
    luz = ("🔴 Peligroso: no respondas ni pagues" if altas else
           "🟡 Sospechoso: verifica por otro canal" if motivos else "⚪ Sin señales automáticas (no garantiza nada)")
    return html.Div([html.H3(luz), html.Ul([html.Li(m) for m in motivos])], className="card")

def render_defensa(lang):
    return html.Div([
        html.H2("🎓 Autodefensa de correo"),
        veredicto() if STATE["eml_headers"] else html.P("Carga un .eml para ver el veredicto automático."),
        html.Div([html.H3("🚩 Lo que solo puedes juzgar tú"),
                  dcc.Checklist(id="chk", options=BANDERAS, value=[], labelStyle={"display":"block"}),
                  html.H3(id="chk-out")], className="card"),
        html.Div(dcc.Markdown(GUIA), className="card"),
        html.Button("📄 Descargar plantillas de reporte", id="plan-btn", className="grande"),
        dcc.Download(id="plan-dl"),
    ])

@app.callback(Output("chk-out","children"), Input("chk","value"))
def puntuar(v):
    n = len(v or [])
    return "Marca lo que veas" if not n else f"{'🔴' if n >= 2 else '🟡'} {n} señales: llama a la persona a un número que ya conozcas"

@app.callback(Output("plan-dl","data"), Input("plan-btn","n_clicks"), prevent_initial_call=True)
def bajar_plantillas(n):
    if not n: return no_update
    return dict(content=PLANTILLAS, filename="plantillas_reporte.txt")

# ================== ¿ES DE FIAR ESTA DIRECCIÓN? (sección aparte) ==================
GRATIS = {"gmail.com","outlook.com","hotmail.com","yahoo.com","icloud.com","proton.me","protonmail.com","live.com","gmx.com"}
DESECHABLES = {"mailinator.com","guerrillamail.com","10minutemail.com","tempmail.com","temp-mail.org",
               "yopmail.com","trashmail.com","sharklasers.com","getnada.com","dispostable.com"}
MARCAS = ["paypal","amazon","microsoft","apple","google","netflix","santander","bbva","caixabank","ing",
          "rabobank","abnamro","dhl","correos","postnl"]

def revisar_direccion(correo):
    """Mira la reputación de la dirección. No envía correos ni guarda nada."""
    correo = (correo or "").strip().lower()
    if not re.fullmatch(r"[\w.+\-]{1,64}@(?:[\w\-]+\.)+[a-z0-9\-]{2,}", correo):
        raise ValueError("Escribe una dirección completa, como nombre@dominio.com")
    usuario, dom = correo.split("@")
    info = []; malo = []          # (puntos, motivo)
    if dom in DESECHABLES: malo.append((70, "Es un correo de usar y tirar"))
    if "xn--" in dom or not dom.isascii(): malo.append((70, "El dominio usa letras que imitan otras"))
    etiquetas = dom.split(".")[:-1]
    llano = "".join(etiquetas).translate(str.maketrans("0135", "oles"))
    for m in MARCAS:
        oficial = m in etiquetas and len(etiquetas) == 1
        parecido = m in llano if len(m) > 3 else m in re.split(r"[.\-]", dom)
        if parecido and not oficial:
            malo.append((55, f"El dominio se parece a la marca «{m}»: comprueba que sea el oficial")); break
    if dom in GRATIS:
        info.append("Es un correo gratuito: cualquiera puede crear uno")
        if any(m in usuario for m in MARCAS if len(m) > 3):
            malo.append((60, "Usa el nombre de una marca desde un correo gratuito"))
    else:
        import dns.resolver
        try:
            dns.resolver.resolve(dom, "MX", lifetime=8); info.append("El dominio puede recibir correo")
        except dns.resolver.NXDOMAIN: malo.append((80, "El dominio no existe"))
        except dns.resolver.NoAnswer: malo.append((50, "El dominio no está preparado para recibir correo"))
        except Exception: info.append("No pude consultar el correo del dominio")
        try: info += revisar_dominio(dom)[1:]
        except Exception: info.append("No pude revisar SPF y DMARC")
        base = ".".join(dom.split(".")[-2:])
        fecha = next((e.get("eventDate") for e in rdap("domain", base).get("events", [])
                      if e.get("eventAction") == "registration"), None)
        if fecha:
            dias = (datetime.utcnow() - datetime.strptime(fecha[:10], "%Y-%m-%d")).days
            info.append(f"Dominio creado el {fecha[:10]}")
            if dias < 90: malo.append((65, f"El dominio es muy nuevo: {dias} días"))
        else: info.append("Fecha de creación desconocida")
        vt = vt_lookup(dom, "domain"); e = vt.get("last_analysis_stats")
        if e:
            n = e.get("malicious", 0)
            info.append(f"VirusTotal: {n} motores marcan el dominio")
            if n: malo.append((90 if n >= 3 else 50, f"VirusTotal: {n} motores lo marcan como malicioso"))
        else: info.append("VirusTotal: sin datos (pon tu clave en Ajustes)")
    return {"correo":correo, "malo":sorted(malo, reverse=True), "info":info,
            "peor":max([p for p,_ in malo], default=0), "gratis":dom in GRATIS}

def render_correo(lang):
    return html.Div([
        html.H2("📧 ¿Es de fiar esta dirección?"),
        html.P("Escribe la dirección de correo. No se envía nada ni se guarda."),
        dcc.Input(id="solo-mail", type="text", n_submit=0, placeholder="nombre@dominio.com", style={"width":"100%"}),
        html.Button("🔎 Analizar", id="solo-btn", className="grande"),
        dcc.Loading(html.Div(id="solo-out")),
    ], className="card")

@app.callback(Output("solo-out","children"), Input("solo-btn","n_clicks"), Input("solo-mail","n_submit"),
              State("solo-mail","value"), prevent_initial_call=True)
def c_solo(n, enter, valor):
    if not (n or enter) or not valor: return no_update
    try: r = revisar_direccion(valor)
    except ValueError as e: return html.H3(f"⚠️ {e}")
    color, titulo = (("#ff5c5c","🔴 PELIGROSA: no contestes ni pulses nada") if r["peor"] >= 60 else
                     ("#ffb74d","🟡 SOSPECHOSA: compruébalo por otro canal") if r["peor"] >= 30 else
                     ("#ffb74d","⚪ No puedo juzgarla: es un correo gratuito") if r["gratis"] else
                     ("#2ecc71","🟢 No veo señales (no garantiza que sea de fiar)"))
    return html.Div([html.H2(titulo, style={"color":color}),
                     html.Ul([html.Li("🚩 "+m) for _,m in r["malo"]] + [html.Li("ℹ️ "+t) for t in r["info"]],
                             style={"wordBreak":"break-word"})])

@app.callback(Output("barra-casos","style"), Input("tabs","value"))
def ocultar_casos(tab):
    return {"display":"none"} if tab == "correo" else {}

# ================== SPIDER: investigación por módulos ==================
TECNOLOGIAS = {"WordPress":r"wp-content|wp-includes", "Joomla":r"/media/jui/|joomla", "Drupal":r"drupal-settings|/sites/default/",
    "Shopify":r"cdn\.shopify\.com", "Wix":r"wixstatic\.com", "React":r"data-reactroot|react(-dom)?(\.min)?\.js", "Vue.js":r"data-v-app|vue(\.min)?\.js",
    "Angular":r"ng-version=", "Next.js":r"__NEXT_DATA__|/_next/", "jQuery":r"jquery[.-]", "Bootstrap":r"bootstrap(\.min)?\.(css|js)",
    "Google Analytics":r"googletagmanager\.com|google-analytics\.com", "Meta Pixel":r"connect\.facebook\.net",
    "reCAPTCHA":r"recaptcha/api", "Cloudflare":r"cdnjs\.cloudflare\.com|cf-ray", "PHP":r"\.php[\"'?]|phpsessid",
    "Nginx":r"nginx", "Apache":r"apache", "Microsoft 365":r"protection\.outlook\.com", "Google Workspace":r"_spf\.google\.com|aspmx\.l\.google"}
TECNOLOGIAS.update({"Elementor":r"elementor", "WooCommerce":r"woocommerce", "PrestaShop":r"prestashop", "Magento":r"mage/|magento",
    "Laravel":r"laravel_session", "ASP.NET":r"__viewstate|asp\.net", "Tailwind":r"tailwind", "Font Awesome":r"font-?awesome",
    "Google Fonts":r"fonts\.googleapis", "Hotjar":r"hotjar", "Stripe":r"js\.stripe\.com", "PayPal":r"paypal\.com/sdk",
    "Zoho Mail":r"zoho\.(com|eu)", "Proton Mail":r"protonmail", "Amazon AWS":r"amazonaws|cloudfront|awsdns", "Vercel":r"vercel", "Netlify":r"netlify"})

def m_cert(dom, ips):
    with socket.create_connection((ips[0], 443), timeout=8) as sk:
        with ssl.create_default_context().wrap_socket(sk, server_hostname=dom) as tls:
            c = tls.getpeercert(); version = tls.version()
    emisor = dict(x[0] for x in c.get("issuer", [])).get("organizationName", "?")
    r = [("certificado", f"Emisor: {emisor}"), ("certificado", f"Caduca: {c['notAfter']}"), ("certificado", f"Protocolo: {version}")]
    return r + [("certificado", "Cubre: "+v) for k,v in c.get("subjectAltName", [])[:20] if k=="DNS"]

def m_ficheros(dom, ips):
    r = []
    for ruta in ("/robots.txt", "/.well-known/security.txt", "/sitemap.xml"):
        with _pedir("https://"+dom+ruta, allow_redirects=False, stream=True) as resp:
            if resp.status_code != 200: continue
            t = resp.raw.read(100_000, decode_content=True).decode("utf-8","ignore")
        r.append(("fichero", f"Existe {ruta}"))
        r += [("fichero", l.strip()[:120]) for l in t.splitlines() if l.lower().startswith(("disallow:","contact:","sitemap:"))][:15]
    return r

def m_gemelos(dom, ips):
    """Variantes parecidas al dominio que ya están registradas y resuelven."""
    nombre, _, resto = dom.partition(".")
    v = {nombre[:i]+nombre[i+1:] for i in range(len(nombre))} | {nombre[:i]+nombre[i+1]+nombre[i]+nombre[i+2:] for i in range(len(nombre)-1)}
    v |= {nombre.replace(a,b,1) for a,b in (("o","0"),("l","1"),("i","l"),("m","rn"),("e","3"))}
    v |= {nombre+x for x in ("-login","-pagos","-soporte","s")}
    lista = [f"{x}.{resto}" for x in v if len(x) > 2 and x != nombre] + [f"{nombre}.{t}" for t in ("com","net","org","es","nl","co","top","xyz")]
    r = []
    for d in sorted(set(lista) - {dom})[:45]:
        try: r.append(("imitador", f"{d} → {socket.gethostbyname(d)}"))
        except (OSError, UnicodeError): pass
    return r

def m_vt(dom, ips):
    j = vt_lookup(dom, "domain"); e = j.get("last_analysis_stats")
    if not e: return [("reputación", j.get("error", "sin datos"))]
    r = [("reputación", f"VirusTotal {k}: {v}") for k,v in e.items() if v]
    return r + ([("alerta", f"VirusTotal: {e['malicious']} motores lo marcan")] if e.get("malicious") else [])

CAT = {"identidad":"#ffc9c9","enlace onion":"#2ecc71","cartera":"#f1c40f","enlace":"#90caf9","owasp":"#ff922b","análisis de correo":"#fff59d","correo seguro":"#ffe082","seguridad web":"#81d4fa","terceros":"#ce93d8","comentario HTML":"#a1887f","formulario":"#ff8a65",
       "redirección":"#e6ee9c","contacto de abuso":"#f48fb1","DNS pasivo":"#80deea","misma IP":"#9fa8da","ruta antigua":"#c5e1a5",
       "lista negra":"#b0bec5","GitHub":"#eeeeee","certificado":"#80cbc4","fichero":"#bcaaa4","imitador":"#ff7043","reputación":"#aed581","ip":"#3d9bff","dns":"#22c7d6","subdominio":"#1fd18a","tecnología":"#b388ff","puerto":"#ffb020","fallo":"#ff3355",
       "correo":"#ffd54f","red social":"#ff4fa0","registro":"#9aa4b2","red":"#4dd0e1","archivo web":"#c0ca33","alerta":"#ff3355"}

def _pedir(url, **k):
    return requests.get(url, timeout=12, headers={"User-Agent":"Mozilla/5.0 Firefox/128.0"}, **k)

def m_dns(dom, ips):
    import dns.resolver
    r = []
    for tipo in ("A","AAAA","MX","NS","TXT","SOA","CAA"):
        try:
            for x in list(dns.resolver.resolve(dom, tipo, lifetime=6))[:12]:
                v = x.to_text()[:200]; r.append(("dns", f"{tipo}: {v}"))
                r += [("tecnología", n) for n,p in TECNOLOGIAS.items() if re.search(p, v, re.I)]
        except Exception: pass
    for nombre, etiqueta in (("_dmarc."+dom,"DMARC"),):
        try: r.append(("dns", f"{etiqueta}: " + dns.resolver.resolve(nombre,"TXT",lifetime=6)[0].to_text()[:200]))
        except Exception: r.append(("alerta", f"Sin {etiqueta}: fácil de suplantar"))
    return r

def m_sub(dom, ips):
    j = _pedir("https://crt.sh/", params={"q":dom,"output":"json"}).json()
    nombres = sorted({n.lstrip("*.") for c in j for n in c["name_value"].split()})
    return [("subdominio", n) for n in nombres if n != dom and n.endswith("."+dom)][:40]

def m_reg(dom, ips):
    j = rdap("domain", ".".join(dom.split(".")[-2:]))
    r = [("registro", f"{e.get('eventAction')}: {e.get('eventDate','')[:10]}") for e in j.get("events", [])]
    return r + [("registro", "estado: "+x) for x in j.get("status", [])]

def m_red(dom, ips):
    r = []
    for ip in ips[:4]:
        j = rdap("ip", ip); r.append(("red", f"{ip}: {j.get('name','—')} ({j.get('country','—')})"))
        try: r.append(("red", f"inverso {ip}: {socket.gethostbyaddr(ip)[0]}"))
        except OSError: pass
    return r

def m_shodan(dom, ips):
    r = []
    for ip in ips[:3]:
        j = shodan_lookup(ip)
        r += [("puerto", f"{ip}:{p}") for p in j.get("ports", [])[:20]]
        r += [("fallo", v) for v in list(j.get("vulns", []))[:15]]
        r += [("tecnología", t) for t in j.get("tags", [])]
    return r

def m_web(dom, ips):
    with _pedir("https://"+dom, allow_redirects=False, stream=True) as resp:
        cuerpo = resp.raw.read(600_000, decode_content=True).decode("utf-8","ignore")
        cab = {k.lower():v for k,v in resp.headers.items()}
    todo = cuerpo + " " + " ".join(cab.values()) + (" cf-ray" if "cf-ray" in cab else "")
    r = [("tecnología", n) for n,p in TECNOLOGIAS.items() if re.search(p, todo, re.I)]
    r += [("tecnología", f"{h}: {cab[h][:80]}") for h in ("server","x-powered-by","via") if h in cab]
    r += [("alerta", "Falta "+h) for h in ("strict-transport-security","content-security-policy") if h not in cab]
    r += [("correo", c) for c in sorted(set(re.findall(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}\.[a-z]{2,10}\b", cuerpo, re.I)))[:15]
          if not c.lower().endswith((".png",".jpg",".webp",".svg"))]
    redes = r"https?://(?:www\.)?(?:twitter|x|facebook|instagram|linkedin|github|youtube|tiktok)\.com/[\w.@/-]{2,80}|https?://t\.me/\w{3,40}"
    r += [("red social", u) for u in sorted(set(re.findall(redes, cuerpo, re.I)))[:15]]
    return r

def m_hist(dom, ips):
    r = []
    j = _pedir("https://urlscan.io/api/v1/search/", params={"q":f"domain:{dom}","size":8}).json()
    r += [("archivo web", f"urlscan {x['task']['time'][:10]}: {x['page'].get('url','')[:90]}") for x in j.get("results", [])]
    c = _pedir("https://archive.org/wayback/available", params={"url":dom,"timestamp":"19970101"}).json().get("archived_snapshots",{}).get("closest")
    if c: r.append(("archivo web", "Wayback desde " + c["timestamp"][:8]))
    return r

MODULOS = {"DNS":m_dns, "Subdominios":m_sub, "Registro":m_reg, "Red e IP":m_red, "Puertos (Shodan)":m_shodan,
           "Web y tecnología":m_web, "Historial":m_hist,
           "Certificado":m_cert, "Ficheros públicos":m_ficheros, "Dominios imitadores":m_gemelos, "Reputación (VT)":m_vt}
def _portada(dom):
    with _pedir("https://"+dom, allow_redirects=False, stream=True) as r:
        return r.raw.read(600_000, decode_content=True).decode("utf-8","ignore"), r

def m_correo(dom, ips):
    import dns.resolver
    def txt(n):
        try: return [x.to_text() for x in dns.resolver.resolve(n,"TXT",lifetime=5)]
        except Exception: return []
    r = [("correo seguro", "SPF: "+v[:150]) for v in txt(dom) if "v=spf1" in v] or [("alerta","Sin SPF")]
    for sel in ("default","google","selector1","selector2","k1","mail","dkim"):
        if txt(f"{sel}._domainkey.{dom}"): r.append(("correo seguro", f"DKIM encontrado: {sel}"))
    for nombre, pref in (("MTA-STS","_mta-sts"), ("BIMI","default._bimi"), ("TLS-RPT","_smtp._tls")):
        r.append(("correo seguro", f"{nombre}: {'sí' if txt(pref+'.'+dom) else 'no'}"))
    return r

def m_cabeceras(dom, ips):
    _, resp = _portada(dom); h = {k.lower():v for k,v in resp.headers.items()}
    claves = ["strict-transport-security","content-security-policy","x-frame-options","x-content-type-options","referrer-policy","permissions-policy"]
    n = sum(k in h for k in claves)
    r = [("seguridad web", f"Nota de cabeceras: {'ABCDEF'[min(5, 6-n)]} ({n} de 6)")]
    r += [("seguridad web", ("✔ " if k in h else "✘ ")+k) for k in claves]
    for c in resp.cookies:
        faltan = [t for t,ok in (("Secure",c.secure), ("HttpOnly",c.has_nonstandard_attr("HttpOnly"))) if not ok]
        r.append(("seguridad web", f"Cookie {c.name}: {'falta '+', '.join(faltan) if faltan else 'bien marcada'}"))
    return r

def m_contenido(dom, ips):
    t, _ = _portada(dom); r = []
    for u in re.findall(r"<(?:script|iframe|form)[^>]{0,300}?(?:src|action)=[\"'](https?://[^\"'\s>]{4,200})", t, re.I):
        h = urlparse(u).hostname or ""
        if h and h != dom and not h.endswith("."+dom): r.append(("terceros", h))
    r += [("comentario HTML", c.strip()[:120]) for c in re.findall(r"<!--(.{8,200}?)-->", t, re.S)[:10] if "[if" not in c]
    r += [("formulario", "Pide contraseña")] if re.search(r"type=[\"']?password", t, re.I) else []
    r += [("tecnología", "Analítica/ID: "+i) for i in set(re.findall(r"\b(?:UA-\d{4,}-\d+|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,8})\b", t))]
    return r

def m_saltos(dom, ips):
    return [("redirección", x) for x in seguir_saltos("http://"+dom)]

def m_asn(dom, ips):
    r = []
    for ip in ips[:3]:
        d = _pedir("https://stat.ripe.net/data/network-info/data.json", params={"resource":ip}).json()["data"]
        r.append(("red", f"{ip}: AS{', AS'.join(map(str, d.get('asns', [])))} · {d.get('prefix','')}"))
        a = _pedir("https://stat.ripe.net/data/abuse-contact-finder/data.json", params={"resource":ip}).json()["data"]
        r += [("contacto de abuso", c) for c in a.get("abuse_contacts", [])]
    return r

def m_pasivo(dom, ips):
    j = _pedir(f"https://otx.alienvault.com/api/v1/indicators/domain/{dom}/passive_dns").json()
    return [("DNS pasivo", f"{x.get('hostname')} → {x.get('address')} ({x.get('last','')[:10]})") for x in j.get("passive_dns", [])[:30]]

def m_vecinos(dom, ips):
    t = _pedir("https://api.hackertarget.com/reverseiplookup/", params={"q":ips[0]}).text
    if "error" in t.lower() or "limit" in t.lower(): raise RuntimeError("límite del servicio")
    return [("misma IP", x) for x in t.split()[:30] if "." in x and x != dom]

def m_rutas(dom, ips):
    j = _pedir("https://web.archive.org/cdx/search/cdx", params={"url":dom+"/*","output":"json","fl":"original","collapse":"urlkey","limit":40}).json()
    return [("ruta antigua", x[0][:150]) for x in j[1:]]

def m_listas(dom, ips):
    r = []
    feed = _pedir("https://openphish.com/feed.txt").text.split()
    r += [("alerta", "En lista de phishing OpenPhish: "+u[:120]) for u in feed if (urlparse(u).hostname or "") == dom][:10]
    bot = {x["ip_address"] for x in _pedir("https://feodotracker.abuse.ch/downloads/ipblocklist.json").json()}
    r += [("alerta", f"IP en lista de botnets Feodo: {ip}") for ip in ips if ip in bot]
    return r or [("lista negra", "No aparece en OpenPhish ni Feodo (no garantiza nada)")]

def m_github(dom, ips):
    j = _pedir("https://api.github.com/search/repositories", params={"q":f'"{dom}"',"per_page":10}).json()
    return [("GitHub", x["html_url"]) for x in j.get("items", [])]

def m_emails(dom, ips):
    """Correos publicados del dominio. No prueba buzones ni envía nada."""
    patron = r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,3}\.[a-z]{2,10}\b"
    hallados = {}
    for ruta in ("/", "/contact", "/contacto", "/about", "/aviso-legal", "/privacy", "/.well-known/security.txt"):
        try:
            with _pedir("https://"+dom+ruta, allow_redirects=False, stream=True) as r:
                if r.status_code != 200: continue
                t = r.raw.read(300_000, decode_content=True).decode("utf-8","ignore")
        except Exception: continue
        t = htmllib.unescape(t).replace("%40","@").replace("[at]","@").replace("(at)","@")
        for c in re.findall(patron, t, re.I):
            if not c.lower().endswith((".png",".jpg",".jpeg",".gif",".webp",".svg",".js",".css")):
                hallados.setdefault(c.lower(), ruta)
    r = [("correo", c) for c in sorted(hallados)[:30]]
    r += [("análisis de correo", f"{c} visto en {ruta}") for c, ruta in sorted(hallados.items())[:30]]
    try:
        import dns.resolver
        for x in dns.resolver.resolve("_dmarc."+dom, "TXT", lifetime=5):
            r += [("correo", c) for c in re.findall(r"mailto:([^,;!\"\s]+@[^,;!\"\s]+)", x.to_text())]
    except Exception: pass
    for ent in rdap("domain", ".".join(dom.split(".")[-2:])).get("entities", []):
        for sub in [ent] + ent.get("entities", []):
            for campo in (sub.get("vcardArray") or [None, []])[1]:
                if campo[0] == "email": r.append(("correo", str(campo[3]).lower()))
    return r or [("análisis de correo", "No hay correos publicados")]

MODULOS.update({"Correos":m_emails,"Seguridad del correo":m_correo, "Cabeceras y cookies":m_cabeceras, "Contenido de la web":m_contenido, "Redirecciones":m_saltos,
           "ASN y contacto de abuso":m_asn, "DNS pasivo":m_pasivo, "Vecinos de IP":m_vecinos, "Rutas antiguas":m_rutas,
           "Listas negras":m_listas, "Menciones en GitHub":m_github})
PRESETS = {"sp-todos":list(MODULOS), "sp-nada":[], "sp-rapido":["Correos","DNS","Registro","Web y tecnología","Seguridad del correo","Listas negras"],
           "sp-fraude":["Correos","Registro","Dominios imitadores","Seguridad del correo","Listas negras","Reputación (VT)","Contenido de la web","Redirecciones"]}

@app.callback(Output("sp-mod","value"), *[Input(k,"n_clicks") for k in PRESETS], prevent_initial_call=True)
def c_preset(*clics):
    from dash import ctx
    return PRESETS[ctx.triggered_id] if any(clics) and ctx.triggered_id in PRESETS else no_update

def spider_onion(o, tor):
    """Solo la portada de una .onion, como texto y por Tor. Sin DNS ni servicios externos."""
    url = o if "://" in o else "http://" + o
    host = urlparse(url).hostname or ""
    if not re.fullmatch(r"(?:[a-z0-9\-]+\.)*(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion", host):
        raise ValueError("La dirección .onion no está completa o está mal escrita")
    if urlparse(url).scheme not in ("http","https"): raise ValueError("Usa http:// o https://")
    if not tor: raise ValueError("Marca la casilla «Usar Tor con Brave» para analizar una .onion")
    px_ = f"socks5h://127.0.0.1:{puerto_tor()}"
    with requests.get(url, proxies={"http":px_,"https":px_}, timeout=90, allow_redirects=False, stream=True,
                      headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
                               "Accept-Language":"en-US,en;q=0.5"}) as resp:
        texto = resp.raw.read(1_000_000, decode_content=True).decode("utf-8","ignore")
        cab = {k.lower():v[:120] for k,v in resp.headers.items()}
        estado = resp.status_code
    d = {("registro", f"HTTP {estado}"), ("registro", f"Huella de la portada: {hashlib.sha256(texto.encode()).hexdigest()}")}
    t = re.search(r"<title[^>]*>(.{0,300}?)</title>", texto, re.I|re.S)
    if t: d.add(("registro", "Título: " + htmllib.unescape(t[1]).strip()[:150]))
    if cab.get("location"): d.add(("redirección", cab["location"]))
    d |= {("tecnología", f"{h}: {cab[h]}") for h in ("server","x-powered-by") if h in cab}
    d |= {("tecnología", n) for n,p in TECNOLOGIAS.items() if re.search(p, texto, re.I)}
    tipos = {"email":"correo", "btc":"cartera", "url":"enlace", "ip":"alerta"}
    for tipo, v in extraer(texto):
        if tipo == "url" and ".onion" in v: d.add(("enlace onion", v[:200]))
        elif tipo in ("email","btc"): d.add((tipos[tipo], v))
        elif tipo == "ip" and ipaddress.ip_address(v).is_global: d.add(("alerta", f"IP pública visible en la página: {v}"))
    d |= {("red social", u) for u in re.findall(r"https?://t\.me/\w{3,40}", texto)}
    if re.search(r"type=[\"']?password", texto, re.I): d.add(("formulario", "Pide contraseña"))
    for cat, etiqueta, patron in (("cartera","Monero",r"\b[48][1-9A-HJ-NP-Za-km-z]{94}\b"), ("cartera","Ethereum",r"\b0x[a-fA-F0-9]{40}\b")):
        d |= {(cat, f"{etiqueta}: {v}") for v in re.findall(patron, texto)[:15]}
    if "BEGIN PGP PUBLIC KEY BLOCK" in texto: d.add(("identidad", "Publica una clave PGP"))
    d |= {("identidad", "Huella PGP: " + v) for v in re.findall(r"\b(?:[A-F0-9]{4} ?){10}\b", texto)[:5]}
    d |= {("identidad", "ID de analítica (puede enlazar con webs normales): " + v)
          for v in re.findall(r"\b(?:UA-\d{4,}-\d+|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,8})\b", texto)}
    for h in {urlparse(u).hostname for u in re.findall(r"(?:src|href)=[\"'](https?://[^\"'\s>]{4,200})", texto, re.I)}:
        if h and not h.endswith(".onion"): d.add(("terceros", f"Carga o enlaza fuera de Tor: {h}"))
    bajo = texto.lower()
    for tema, palabras in (("posible filtración o ransomware", ("ransom","leaked data","data leak")),
                           ("posible mercado", ("add to cart","escrow","vendor")), ("posible estafa", ("double your bitcoin","hacking service"))):
        if any(p in bajo for p in palabras): d.add(("alerta", f"Pista automática: {tema} (revisar, puede fallar)"))
    d.add(("seguridad web", "Cabeceras presentes: " + (", ".join(k for k in ("content-security-policy","x-frame-options","x-content-type-options") if k in cab) or "ninguna")))
    return {"objetivo":host, "datos":sorted(d)[:200], "estado":["✅ Portada por Tor (no se siguen los enlaces)"]}

def spider(objetivo, elegidos, tor=False):
    from concurrent.futures import ThreadPoolExecutor
    o = (objetivo or "").strip()
    if (urlparse(o if "://" in o else "//"+o).hostname or "").endswith(".onion"): return spider_onion(o if "://" in o else o.lower(), tor)
    o = o.lower()
    dom = (urlparse(o if "://" in o else "//"+o).hostname or "") if "@" not in o else o.split("@")[-1]
    if not re.fullmatch(r"[a-z0-9.\-]{3,253}", dom) or "." not in dom or dom.endswith(".onion"):
        raise ValueError("Escribe un dominio, correo, IP o URL (no .onion)")
    ips = ips_publicas(dom)          # rechaza direcciones internas
    hallazgos = {("ip", i) for i in ips}; estado = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        tareas = {n: pool.submit(MODULOS[n], dom, ips) for n in elegidos if n in MODULOS}
        for nombre, t in tareas.items():
            try: r = t.result(); hallazgos.update(r); estado.append(f"✅ {nombre}: {len(r)}")
            except Exception as e: estado.append(f"⚠️ {nombre}: {type(e).__name__}")
    if "@" in o and "Correos" in elegidos:      # el objetivo es una dirección: analizarla
        try:
            d = revisar_direccion(o)
            hallazgos.add(("correo", d["correo"]))
            hallazgos.update(("alerta", m) for _, m in d["malo"])
            hallazgos.update(("análisis de correo", i) for i in d["info"])
        except ValueError as e: estado.append(f"⚠️ Dirección: {e}")
    return {"objetivo":dom, "datos":sorted(hallazgos), "estado":estado}

def sp_elementos(r, cats):
    cuenta = Counter(c for c,_ in r["datos"] if c in cats)
    els = [{"data":{"id":"raiz","label":r["objetivo"],"color":"#ffffff","t":70,"valor":r["objetivo"]}}]
    for cat, n in cuenta.items():
        col = CAT.get(cat,"#888")
        els += [{"data":{"id":cat,"label":f"{cat} ({n})","color":col,"t":50,"valor":cat}}, {"data":{"source":"raiz","target":cat,"color":col}}]
        for i,v in enumerate([v for c,v in r["datos"] if c==cat][:30]):
            els += [{"data":{"id":f"{cat}{i}","label":v[:28],"color":col,"t":20,"valor":v}}, {"data":{"source":cat,"target":f"{cat}{i}","color":col}}]
    return els

def sp_estilo(etiquetas=True):
    return [{"selector":"node","style":{"label":"data(label)" if etiquetas else "","background-color":"data(color)","width":"data(t)","height":"data(t)",
               "color":"#fff","font-size":13,"text-outline-width":2,"text-outline-color":"#05060d"}},
              {"selector":"edge","style":{"line-color":"data(color)","width":1.5,"opacity":0.6,"curve-style":"bezier"}}]

def spider_vista(r):
    cuenta = Counter(c for c,_ in r["datos"])
    boton = lambda t, i: html.Button(t, id=i, className="grande")
    return html.Div([
        html.Div([html.Div([html.Div(str(n), style={"fontSize":"34px","color":CAT.get(c,"#888")}), html.Div(c)], className="tarjeta",
                           style={"borderColor":CAT.get(c,"#888")}) for c,n in cuenta.most_common()],
                 style={"display":"flex","gap":"10px","flexWrap":"wrap"}),
        html.P(" · ".join(r["estado"])), bloque_correlaciones(r),
        html.Div([boton("➕ Más grande","sp-mas"), boton("➖ Más pequeño","sp-menos"), boton("🎯 Centrar","sp-fit"),
                  boton("🔤 Nombres sí/no","sp-etq"), boton("📸 PNG","sp-png")], className="barra"),
        dcc.Dropdown(id="sp-forma", options=["cose","concentric","breadthfirst","circle","grid"], value="cose", clearable=False,
                     style={"maxWidth":"240px"}),
        dcc.Dropdown(id="sp-filtro", options=list(cuenta), value=list(cuenta), multi=True),
        cyto.Cytoscape(id="sp-cy", elements=sp_elementos(r, list(cuenta)), stylesheet=sp_estilo(), responsive=False,
                       style={"width":"100%","height":"760px","background":"#05060d"},
                       layout={"name":"cose","animate":False,"nodeRepulsion":9000,"idealEdgeLength":90}),
        html.Div("👆 Pulsa un punto para leerlo entero", id="sp-info", style={"fontWeight":"bold","wordBreak":"break-all"}),
        *[html.Details([html.Summary(f"{c} ({n})", style={"color":CAT.get(c,"#888"),"fontSize":"18px","cursor":"pointer"}),
                        html.Ul([html.Li(v) for k,v in r["datos"] if k==c], style={"wordBreak":"break-all"})]) for c,n in cuenta.most_common()],
    ])

def render_spider(lang):
    return html.Div([
        html.H2("🕷️ Spider: todo sobre un objetivo"),
        html.P("Investiga dominios propios o con permiso. Consulta fuentes externas y visita la portada. Las .onion van solo por Tor y sin fuentes externas."),
        dcc.Input(id="sp-obj", type="text", n_submit=0, placeholder="ejemplo.com, correo@ejemplo.com o URL", style={"width":"100%"}),
        dcc.Checklist(id="sp-tor", options=[{"label":" 🧅 Usar Tor con Brave (obligatorio para .onion)","value":"tor"}], value=[]),
        html.Div([html.Button(t, id=i, className="grande") for i,t in (("sp-rapido","⚡ Rápido"),("sp-fraude","🎣 Antifraude"),
                  ("sp-todos",f"✅ Todos ({len(MODULOS)})"),("sp-nada","⬜ Ninguno"))], className="barra"),
        dcc.Checklist(id="sp-mod", options=list(MODULOS), value=list(MODULOS), inline=True, labelStyle={"marginRight":"18px"}),
        html.Button("🕷️ Lanzar Spider", id="sp-go", className="grande"),
        html.Button("➕ Añadir al caso", id="sp-add", className="grande"),
        html.Button("🗑️ Borrar resultados", id="sp-borrar", className="grande"),
        html.Button("📥 Descargar CSV", id="sp-csv", className="grande"),
        dcc.Store(id="sp-datos", data=ULTIMA.get("spider")), dcc.Download(id="sp-dl"), html.Div(id="sp-msg"),
        dcc.Loading(html.Div(spider_vista(ULTIMA["spider"]) if ULTIMA.get("spider") else None, id="sp-out")),
    ], className="card")

@app.callback(Output("sp-out","children"), Output("sp-datos","data"), Input("sp-go","n_clicks"), Input("sp-obj","n_submit"),
              State("sp-obj","value"), State("sp-mod","value"), State("sp-tor","value"), prevent_initial_call=True)
def c_spider(n, enter, objetivo, mods, tor):
    if not (n or enter): return no_update, no_update
    try: r = spider(objetivo, mods or [], bool(tor))
    except (ValueError, OSError, requests.RequestException) as e: return html.H3(f"⚠️ {e}"), None
    try: guardar_escaneo(r)
    except (OSError, ValueError, KeyError): pass
    ULTIMA["spider"] = r
    return spider_vista(r), r

@app.callback(Output("sp-cy","style"), Output("sp-cy","layout"), Output("sp-cy","elements"), Output("sp-cy","stylesheet"),
              Input("sp-mas","n_clicks"), Input("sp-menos","n_clicks"), Input("sp-fit","n_clicks"), Input("sp-etq","n_clicks"),
              Input("sp-forma","value"), Input("sp-filtro","value"), State("sp-datos","data"), prevent_initial_call=True)
def c_spider_mapa(mas, menos, fit, etq, forma, cats, r):
    if not r: return [no_update]*4
    alto = max(360, min(1800, 760 + 220*((mas or 0) - (menos or 0))))
    return ({"width":"100%","height":f"{alto}px","background":"#05060d"},
            {"name":forma,"animate":False,"fit":True,"n":(fit or 0)+alto,"nodeRepulsion":9000,"idealEdgeLength":90},
            sp_elementos(r, cats or []), sp_estilo(not (etq or 0) % 2))

@app.callback(Output("sp-cy","generateImage"), Input("sp-png","n_clicks"), prevent_initial_call=True)
def c_spider_png(n):
    return {"type":"png","action":"download","filename":"spider"} if n else no_update

@app.callback(Output("sp-info","children"), Input("sp-cy","tapNodeData"), prevent_initial_call=True)
def c_spider_nodo(d):
    return d["valor"] if d else no_update

@app.callback(Output("sp-msg","children"), Input("sp-add","n_clicks"), State("sp-datos","data"), prevent_initial_call=True)
def c_spider_caso(n, r):
    if not n: return no_update
    if not r: return "Primero lanza el Spider"
    raiz = add_node(r["objetivo"], "domain", "spider", risk=risk_of_domain(r["objetivo"])[0])
    tipos = {"owasp":"owasp","enlace onion":"onion","cartera":"btc","ip":"ip","subdominio":"domain","correo":"email","tecnología":"tecnología","puerto":"puerto","fallo":"cve","red social":"url"}
    for cat, v in r["datos"]:
        if cat in tipos: add_edge(raiz, add_node(v, tipos[cat], "spider", risk=75 if cat=="fallo" else 10), cat, "infra")
    return "✅ Añadido al caso"

@app.callback(Output("sp-dl","data"), Input("sp-csv","n_clicks"), State("sp-datos","data"), prevent_initial_call=True)
def c_spider_csv(n, r):
    if not n or not r: return no_update
    return csv_seguro([(c, v, r["objetivo"]) for c,v in r["datos"]], "spider.csv")

# ================== RESUMEN DEL CASO ==================
def resumen_datos():
    nodos = sorted(STATE["nodes"].values(), key=lambda n: -n["risk"])
    altos = [n for n in nodos if n["risk"] >= 70]; tipos = {n["type"] for n in altos}
    graves = sum(f["severity"] == "alta" for f in STATE["bec_findings"])
    nivel = ("🔴 ATENCIÓN" if altos or graves else "🟡 REVISAR" if STATE["bec_findings"] or any(n["risk"]>=40 for n in nodos)
             else "🟢 SIN SEÑALES FUERTES" if nodos else "⚪ CASO VACÍO")
    pasos = []
    if altos or graves: pasos.append("No respondas, no pagues y no abras nada hasta verificar por un teléfono que ya conozcas")
    if "c2" in tipos: pasos.append("Hay canales de robo de datos: si escribiste una contraseña, cámbiala desde otro equipo")
    if "file" in tipos: pasos.append("Hay archivos peligrosos: no los abras y analiza el equipo si ya lo hiciste")
    if tipos & {"url","domain"}: pasos.append("Reporta las webs maliciosas y revisa la lista de bloqueo")
    pasos.append("Guarda el .eml original y descarga el informe como prueba")
    return nivel, nodos, pasos

def render_resumen(lang):
    nivel, nodos, pasos = resumen_datos()
    return html.Div([
        html.H2(f"🚨 Resumen: {CASO['nombre']}"), html.H1(nivel, style={"fontSize":"42px"}),
        html.H3("✅ Qué hacer ahora"), dcc.Checklist(options=pasos, value=[], labelStyle={"display":"block","padding":"6px"}),
        html.H3("🔥 Lo más urgente"),
        html.Ul([html.Li(f"{n['type']} · {n['value'][:90]} ({n['risk']})", style={"wordBreak":"break-all"}) for n in nodos[:8] if n["risk"]>0]
                or [html.Li("Nada con riesgo todavía")]),
        html.H3("🧬 Casos conectados (misma campaña posible)"),
        html.Ul([html.Li(f"📁 {c}: {len(v)} en común · " + ", ".join(v[:4]), style={"wordBreak":"break-all"}) for c,v in casos_conectados()]
                or [html.Li("Ninguna coincidencia con otros casos")]),
        html.H3("📝 Notas"), html.P(STATE.get("notas") or "Sin notas", style={"whiteSpace":"pre-wrap"}),
        html.Button("📄 Descargar informe bonito (.html)", id="res-btn", className="grande"), dcc.Download(id="res-dl"),
    ], className="card")

@app.callback(Output("res-dl","data"), Input("res-btn","n_clicks"), prevent_initial_call=True)
def c_resumen(n):
    if not n: return no_update
    return dict(content=informe_html("caso", ""), filename="informe_atenea.html")

# ================== LABORATORIO: anatomía del engaño y entrenador ==================
TRUCOS = [("urgencia","⏰ Urgencia","#ffb020",r"urgente|hoy mismo|ahora mismo|inmediat\w*|en 24 ?h\w*|último aviso|caduca|vence|urgent|immediately|today|expires?",
           "Quieren que actúes sin pensar. Para y espera."),
 ("miedo","😨 Miedo","#ff5c5c",r"bloquead\w*|suspendid\w*|multa|denuncia|embargo|hackead\w*|cerrar[áa]n?|suspended|locked|penalty",
           "Te asustan para que obedezcas."),
 ("dinero","💸 Dinero","#1fd18a",r"transferencia|iban|pago|factura|tarjetas? regalo|bitcoin|bizum|cuenta bancaria|payment|invoice|gift cards?|wire",
           "Antes de pagar, confirma por teléfono con un número que ya tenías."),
 ("secreto","🤫 Secreto","#b388ff",r"confidencial|no (?:se )?lo (?:digas|cuentes|comentes)|entre nosotros|no puedo hablar|estoy en una reunión|confidential|don'?t tell",
           "Te aíslan para que nadie te avise. Cuéntaselo a alguien."),
 ("acceso","🔑 Acceso","#3d9bff",r"contraseña|código(?: de verificación)?|clave|inicia sesión|verifi\w+|pincha aquí|haz clic|password|log ?in|verify|click here",
           "Nadie legítimo te pide claves ni códigos por mensaje."),
 ("premio","🎁 Premio","#ff4fa0",r"premio|has ganado|gratis|reembolso|herencia|regalo|devolución|you(?:'ve| have) won|refund|prize",
           "Si no participaste, no ganaste."),
 ("autoridad","👔 Autoridad","#22c7d6",r"director|gerente|jefe|hacienda|policía|banco|soporte técnico|recursos humanos|ceo|manager",
           "Un cargo no demuestra quién escribe.")]

def anatomia(texto):
    """Colorea las tácticas de manipulación. Todo local; no se guarda."""
    patron = re.compile("|".join(rf"(?P<{c}>\b(?:{p})\b)" for c,_,_,p,_ in TRUCOS), re.I)
    info = {t[0]: t for t in TRUCOS}; partes = []; usados = Counter(); fin = 0
    for m in patron.finditer(texto[:8000]):
        c = m.lastgroup; usados[c] += 1
        partes += [texto[fin:m.start()], html.Span(m[0], className="marca", style={"background":info[c][2]})]; fin = m.end()
    partes.append(texto[fin:8000])
    return partes, usados

RETOS = [("«Soy el director. Estoy reunido, haz hoy una transferencia y no lo comentes.»", True, "Autoridad, urgencia, dinero y secreto a la vez."),
 ("Tu compañera avisa en persona de que te enviará el acta y llega el PDF que esperabas.", False, "Lo esperabas y lo confirmó por otro canal."),
 ("Un SMS: «Su paquete está retenido, pague 1,99 € en este enlace».", True, "Pago pequeño para robar la tarjeta."),
 ("Un proveedor escribe que ha cambiado de IBAN y pide usar el nuevo desde ya.", True, "Fraude BEC clásico: llámale a su número de siempre."),
 ("Entras tú en la web de tu banco desde favoritos y ves un aviso en tu buzón interno.", False, "Has llegado por tu propio camino."),
 ("«Soporte» te pide el código de 6 cifras que acaba de llegar a tu móvil.", True, "Con ese código entran en tu cuenta.")]

def render_lab(lang):
    return html.Div([
        html.Div([html.H2("🧠 Anatomía del engaño"), html.P("Pega un correo, SMS o WhatsApp. Verás los trucos en colores. No se guarda."),
                  dcc.Textarea(id="lab-txt", style={"width":"100%","height":"140px","background":"#14141a","color":"#fff","fontSize":"17px"}),
                  html.Button("🔬 Desmontar el truco", id="lab-btn", className="grande"), html.Div(id="lab-out")], className="card"),
        html.Div([html.H2("🎮 Entrenador: ¿trampa o normal?"), dcc.Store(id="juego", data=[0,0]), html.H3(RETOS[0][0], id="reto"),
                  html.Button("🚨 Trampa", id="r-si", className="grande"), html.Button("👍 Normal", id="r-no", className="grande"),
                  html.Div(id="r-out", style={"fontSize":"19px","fontWeight":"bold"})], className="card"),
    ])

@app.callback(Output("lab-out","children"), Input("lab-btn","n_clicks"), State("lab-txt","value"), prevent_initial_call=True)
def c_lab(n, texto):
    if not n or not (texto or "").strip(): return no_update
    partes, usados = anatomia(texto); info = {t[0]: t for t in TRUCOS}
    luz = "🔴 Manipulación fuerte" if len(usados) >= 3 else "🟡 Hay presión" if usados else "⚪ No veo trucos (no garantiza nada)"
    return [html.H2(luz), html.P(partes, style={"whiteSpace":"pre-wrap","fontSize":"19px"}),
            html.Ul([html.Li([html.B(info[c][1]+": ", style={"color":info[c][2]}), info[c][4]]) for c in usados]),
            html.P("📞 Respuesta segura: «Lo compruebo por el canal de siempre y te digo».")]

@app.callback(Output("reto","children"), Output("r-out","children"), Output("juego","data"),
              Input("r-si","n_clicks"), Input("r-no","n_clicks"), State("juego","data"), prevent_initial_call=True)
def c_juego(si, no, estado):
    from dash import ctx
    if not (si or no): return no_update, no_update, no_update
    i, puntos = estado; _, trampa, porque = RETOS[i % len(RETOS)]
    ok = (ctx.triggered_id == "r-si") == trampa; puntos += ok; i += 1
    return RETOS[i % len(RETOS)][0], f"{'✅ Bien' if ok else '❌ Casi'}: {porque}  ·  Aciertos {puntos}/{i}", [i, puntos]

def casos_conectados():
    """Indicadores del caso abierto que también aparecen en otros."""
    mios = {n["value"] for n in STATE["nodes"].values()}; r = []
    for c in lista_casos():
        if c == CASO["nombre"]: continue
        try:
            otros = {n["value"] for n in leer_caso(c).get("nodes", [])}
        except (OSError, ValueError, AttributeError): continue
        if mios & otros: r.append((c, sorted(mios & otros)))
    return sorted(r, key=lambda x: -len(x[1]))

# ================== PANORAMA DE AMENAZAS ==================
CATS = {"Phishing y fraude":"#3d9bff","Entrega de malware":"#f2711c","C2 y exfiltración":"#ff4d6d","Botnets":"#e0b020","Stealers":"#12b886","Ransomware":"#b197fc",
        "Actores estatales":"#e64980","Sin clasificar":"#6b7280"}
PLATAFORMAS = ("workers.dev","pages.dev","trycloudflare.com","ngrok","github.io","web.app","firebaseapp.com","amazonaws.com","azurewebsites.net",
    "blob.core.windows.net","sharepoint.com","drive.google.com","docs.google.com","dropbox.com","netlify.app","vercel.app","discord","telegram")

def host_de(n):
    v = n["value"]
    if n["type"] == "url": return urlparse(v).hostname or ""
    if n["type"] == "email": return v.split("@")[-1]
    return v if n["type"] == "domain" else ""

def marca_imitada(h):
    partes = h.split(".")
    if len(partes) < 2: return ""
    llano = "".join(partes[:-1]).translate(str.maketrans("0135","oles"))
    return next((m for m in MARCAS if len(m) > 3 and m in llano and partes[-2] != m), "")

def categoria(n):
    if str(n.get("meta",{}).get("cat")) in CATS: return n["meta"]["cat"]
    if n["type"] == "c2": return "C2 y exfiltración"
    if n["type"] == "file" and n["risk"] >= 30: return "Entrega de malware"
    if marca_imitada(host_de(n)) or (n["type"] in ("url","domain","email") and n["risk"] >= 70): return "Phishing y fraude"
    return "Sin clasificar"

def infraestructura(n):
    h, v = host_de(n), n["value"].lower()
    if n["type"] == "file": return "Archivo (hash)"
    if n["type"] == "ip" or re.fullmatch(r"[\d.]+", h or "x"): return "IP directa"
    if ".onion" in v: return "Servicio Tor"
    if "ngrok" in v or "trycloudflare" in v: return "Túnel"
    if "telegram" in v or "discord" in v or n["type"] == "c2": return "Mensajería y webhooks"
    if any(p in h for p in PLATAFORMAS): return "Plataforma legítima"
    if h.removeprefix("www.") in ACORTADORES: return "Acortador"
    return "Dominio propio" if h else "Otro"

def tecnica(n):
    t = []
    if categoria(n) == "Phishing y fraude": t.append(("T1566 Phishing","Acceso inicial"))
    if n["type"] == "c2": t.append(("T1567 Exfiltración por servicio web","Exfiltración") if re.search("Telegram|Discord|bot", n["value"], re.I)
                                   else ("T1071 Protocolo de aplicación","Mando y control"))
    if n["type"] == "file" and n["risk"] >= 30: t.append(("T1204.002 Archivo malicioso","Ejecución"))
    if marca_imitada(host_de(n)): t.append(("T1583.001 Dominios adquiridos","Preparación"))
    return t

def recoger(ambito):
    """Indicadores del caso abierto o de todos; anota en cuántos casos aparece cada uno."""
    todos = {i: dict(n, casos=1) for i,n in STATE["nodes"].items()}
    if ambito == "todos":
        for c in lista_casos():
            if c == CASO["nombre"]: continue
            try:
                otros = leer_caso(c).get("nodes", [])
            except (OSError, ValueError, AttributeError): continue
            for n in otros:
                if n["id"] in todos: todos[n["id"]]["casos"] += 1
                else: todos[n["id"]] = dict(n, casos=1)
    return list(todos.values())

def panel(titulo, sub, hijo, ancho=False):
    return html.Div([html.Div(titulo, className="pt"), html.Div(sub, className="ps"), hijo],
                    className="panel", style={"gridColumn":"1 / -1"} if ancho else {})

def tabla(cabeza, filas):
    if not filas: return html.P("Sin datos todavía", className="ps")
    return html.Div(html.Table([html.Tr([html.Th(c) for c in cabeza])] + [html.Tr([html.Td(x) for x in f]) for f in filas],
                               className="tabla"), style={"maxHeight":"320px","overflow":"auto"})

def extras_panorama(nodos, estilo, go):
    """Paneles adicionales del Panorama."""
    n = len(nodos)
    altos = [x for x in nodos if x["risk"] >= 70]
    amenaza = round((sum(x["risk"] for x in nodos)/n + 100*len(altos)/n)/2)
    nivel, color = (("CRÍTICO","#ff3355") if amenaza >= 70 else ("ELEVADO","#ffb020") if amenaza >= 40 else ("VIGILANCIA","#1fd18a"))
    cinta = html.Div([html.Span(f"● {x['type'].upper()} {desarmar(x['value'])[:45]}", className="tick")
                      for x in sorted(nodos, key=lambda x: str(x.get("first_seen")), reverse=True)[:8]], className="cinta")
    fases = [("Preparación (dominios y marcas)", sum(bool(marca_imitada(host_de(x))) or x["type"]=="domain" for x in nodos)),
             ("Entrega (correos y enlaces)", sum(x["type"] in ("email","url") for x in nodos)),
             ("Ejecución (archivos)", sum(x["type"]=="file" for x in nodos)),
             ("Control y robo (C2)", sum(x["type"]=="c2" for x in nodos))]
    embudo = go.Figure(go.Funnel(y=[a for a,_ in fases], x=[b for _,b in fases], marker={"color":["#3d9bff","#22c7d6","#ffb020","#ff3355"]}))
    calor = pd.DataFrame([{"dia":str(x.get("first_seen") or "")[:10], "cat":categoria(x)} for x in nodos])
    calor = calor[calor["dia"] != ""]
    fig_calor = None
    if len(calor):
        t = pd.crosstab(calor["cat"], calor["dia"]).iloc[:, -30:]
        fig_calor = go.Figure(go.Heatmap(z=t.values.tolist(), x=list(t.columns), y=list(t.index), colorscale="Turbo"))
    dias = Counter(str(x.get("first_seen") or "")[:10] for x in nodos); dias.pop("", None)
    riesgo_dia = Counter(str(x.get("first_seen") or "")[:10] for x in altos); riesgo_dia.pop("", None)
    eje = sorted(dias)
    ritmo = go.Figure([go.Scatter(x=eje, y=[dias[d] for d in eje], name="Todos", fill="tozeroy", line={"color":"#3d9bff"}),
                       go.Scatter(x=eje, y=[riesgo_dia[d] for d in eje], name="Riesgo alto", fill="tozeroy", line={"color":"#ff3355"})])
    tld = Counter("."+h.rsplit(".",1)[1] for h in map(host_de, nodos) if "." in h and not re.fullmatch(r"[\d.]+", h)).most_common(8)
    dona = go.Figure(go.Pie(labels=[a for a,_ in tld], values=[b for _,b in tld], hole=.65))
    tecnicas = Counter(t for x in nodos for t,_ in tecnica(x))
    matriz = html.Div([html.Div([html.Div(str(v), className="kn"), html.Div(k, className="ps")], className="celda",
                                style={"background":f"rgba(255,51,85,{.15+.7*v/max(tecnicas.values()):.2f})"})
                       for k,v in tecnicas.most_common()] or [html.Div("Sin técnicas asignadas", className="ps")], className="matriz")
    paneles = [
        html.Div([html.Div(f"NIVEL DE AMENAZA: {nivel}", style={"color":color,"fontSize":"26px","fontWeight":"bold"}),
                  html.Div([aguja("Amenaza", amenaza), aguja("% riesgo alto", 100*len(altos)/n),
                            aguja("% imitan marcas", 100*sum(bool(marca_imitada(host_de(x))) for x in nodos)/n)], className="relojes"), cinta],
                 className="panel", style={"gridColumn":"1 / -1","borderColor":color}),
        panel("Radar de amenazas","Al centro, lo más peligroso", panel_radar(nodos)),
        panel("Cadena de ataque","De la preparación al robo", estilo(embudo)),
        panel("Ritmo de detección","Indicadores por día", estilo(ritmo), True),
        panel("Terminaciones de dominio","Dónde registran", estilo(dona)),
        panel("Matriz ATT&CK","Cuanto más rojo, más indicadores", matriz)]
    if fig_calor is not None:
        paneles.insert(3, panel("Mapa de calor","Categoría y día, últimos 30 días con datos", estilo(fig_calor), True))
    return paneles

def panorama(ambito, rango=0):
    import plotly.graph_objects as go
    nodos = recoger(ambito)
    if not nodos: return html.P("Aún no hay indicadores. Analiza un correo, una URL o lanza el Spider.")
    ahora = datetime.utcnow()
    if rango: nodos = [n for n in nodos if str(n.get("first_seen") or "9")[:10] >= datetime.fromtimestamp(time.time()-rango*86400).strftime("%Y-%m-%d")]
    if not nodos: return html.P("No hay indicadores en ese periodo.")
    def dias(n):
        try: return (ahora - datetime.fromisoformat(str(n.get("first_seen"))[:19])).days
        except ValueError: return 0
    def kpi(titulo, sub, lista):
        nuevo = sum(dias(n) < 30 for n in lista); antes = sum(30 <= dias(n) < 60 for n in lista)
        cambio = f"↑ {round(100*(nuevo-antes)/antes)}%" if antes else f"{nuevo} en 30 días"
        return html.Div([html.Div(titulo, className="pt"), html.Div(sub, className="ps"),
                         html.Div([html.Span(str(len(lista)), className="kn"), html.Span(" "+cambio, className="ps")])], className="panel")
    marcas = {}
    for n in nodos:
        m = marca_imitada(host_de(n))
        if m: marcas.setdefault(m, []).append(n)
    legit = [n for n in nodos if infraestructura(n) in ("Plataforma legítima","Túnel","Acortador")]
    kpis = html.Div([kpi("Indicadores","Todo lo recogido",nodos),
                     kpi("Marcas imitadas",f"{len(marcas)} marcas distintas",[x for v in marcas.values() for x in v]),
                     kpi("En plataformas legítimas","Nube, túneles o acortadores",legit),
                     kpi("Confirmados","En dos o más casos o fuentes",[n for n in nodos if n["casos"]>1 or len(n.get("sources") or [])>1])],
                    className="kpis")
    def estilo(f, alto=330):
        f.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=alto,
                        margin={"l":10,"r":10,"t":10,"b":10}, legend={"orientation":"h"})
        return caja_grafico(f, alto)
    semanas = {}
    for n in nodos:
        f = str(n.get("first_seen") or "")[:10]
        try: y,w,_ = datetime.strptime(f,"%Y-%m-%d").isocalendar()
        except ValueError: continue
        semanas.setdefault(f"{y}-S{w:02}", Counter())[categoria(n)] += 1
    eje = sorted(semanas)[-8:]
    mezcla = go.Figure([go.Bar(name=c, x=eje, y=[100*semanas[e][c]/sum(semanas[e].values()) for e in eje], marker_color=col) for c,col in CATS.items()])
    mezcla.update_layout(barmode="stack", yaxis={"range":[0,100], "ticksuffix":"%"}, bargap=0.15)
    flujo = Counter((categoria(n), infraestructura(n)) for n in nodos)
    izq = sorted({a for a,_ in flujo}); der = sorted({b for _,b in flujo})
    sankey = go.Figure(go.Sankey(node={"label":izq+der, "color":[CATS[a] for a in izq]+["#22b8cf"]*len(der), "pad":14},
        link={"source":[izq.index(a) for a,_ in flujo], "target":[len(izq)+der.index(b) for _,b in flujo],
              "value":list(flujo.values()), "color":["rgba({},{},{},.45)".format(*bytes.fromhex(CATS[a][1:])) for a,_ in flujo]}))
    att = {}
    for n in nodos:
        for t in tecnica(n): att.setdefault(t, []).append(n["value"][:28])
    plataformas = Counter(next((p for p in PLATAFORMAS if p in n["value"]), "otra") for n in legit).most_common(8)[::-1]
    fuentes = {}
    for n in nodos:
        for f in n.get("sources") or ["?"]: fuentes.setdefault(f, []).append(n)
    extra = extras_panorama(nodos, estilo, go)
    return html.Div([kpis, extra[0], html.Div(extra[1:] + [
        panel("Cómo cambia la mezcla de amenazas","% por categoría y semana", estilo(mezcla, 460)),
        panel("Dónde se aloja cada amenaza","De la categoría al tipo de infraestructura", estilo(sankey, 460)),
        panel("Técnicas ATT&CK a cubrir","Asignación orientativa", tabla(["Técnica","Táctica","Indicadores","Ejemplos"],
              [[t, ta, len(v), ", ".join(v[:3])] for (t,ta),v in sorted(att.items(), key=lambda x:-len(x[1]))])),
        panel("Marcas imitadas","Nombre de marca fuera de su dominio", tabla(["Marca","Parecidos","Dominios","Fuentes","Ejemplo","Último"],
              [[m, len(v), len({host_de(n) for n in v}), len({f for n in v for f in n.get("sources") or []}), desarmar(v[0]["value"][:40]),
                max(str(n.get("first_seen") or "")[:10] for n in v)] for m,v in sorted(marcas.items(), key=lambda x:-len(x[1]))])),
        panel("Plataformas legítimas abusadas","Bloquearlas enteras puede afectar al trabajo",
              estilo(go.Figure(go.Bar(orientation="h", x=[v for _,v in plataformas], y=[p for p,_ in plataformas], marker_color="#3d9bff")), 280)),
        panel("Fuentes más útiles","Por confirmados y riesgo, no solo por volumen",
              tabla(["Fuente","Indicadores","Confirmados","Primero","Riesgo alto","Enfoque"],
              [[f, len(v), sum(n["casos"]>1 or len(n.get("sources") or [])>1 for n in v), sum((n.get("sources") or ["?"])[0]==f for n in v),
                sum(n["risk"]>=70 for n in v), Counter(categoria(n) for n in v).most_common(1)[0][0]] for f,v in sorted(fuentes.items(), key=lambda x:-sum(n["risk"]>=70 for n in x[1]))[:10]])),
        panel("OWASP Top 10:2025","Hallazgos pasivos del módulo OWASP del Spider", tabla(["Categoría","Hallazgos","Ejemplo"],
              [[k, len(v), v[0][:60]] for k,v in sorted(owasp_del(nodos).items(), key=lambda x:-len(x[1]))]), True),
        panel("Triaje diario","Lo más reciente y peligroso primero", tabla(["Visto","Riesgo","Categoría","Indicador"],
              [[str(n.get("first_seen") or "")[:10], n["risk"], categoria(n), desarmar(n["value"][:60])]
               for n in sorted(nodos, key=lambda n:(str(n.get("first_seen") or "")[:10], n["risk"]), reverse=True)[:20]]), True),
        panel("Salud de la recolección","Qué está listo para recoger datos", tabla(["Fuente","Estado"],
              [["VirusTotal", "✅ clave puesta" if SETTINGS.get("vt_key") or os.getenv("VT_API_KEY") else "⚠️ sin clave"],
               ["Shodan", "✅ clave puesta" if SETTINGS.get("shodan_key") or os.getenv("SHODAN_API_KEY") else "ℹ️ InternetDB"],
               ["Tor", "✅ abierto" if any(abierto(p) for p in (9050,9150,PUERTO_PROPIO)) else "➖ no detectado"]]
              + [[k, v] for k,v in SALUD.items()]), True),
    ], className="rejilla")])

FUENTES_MALWARE = {"OpenPhish":("https://openphish.com/feed.txt","Phishing y fraude"),
                   "Feodo":("https://feodotracker.abuse.ch/downloads/ipblocklist.txt","Botnets")}

SALUD = {}          # último resultado de cada lista

def rastrear_malware():
    """Descarga listas públicas y las cruza en local: tus datos no salen."""
    salida = []; k = clave("abusech")
    if not k: salida.append("ℹ️ URLhaus: pide clave gratuita (ponla en el Transform Hub)")
    else:
        n_ok = 0
        for n in list(STATE["nodes"].values()):
            if host_de(n) and ".onion" not in n["value"] and n["type"] in ("url","domain") and not any(p in host_de(n) for p in PLATAFORMAS):
                try: hallado = h_urlhaus(host_de(n), k)
                except Exception: continue
                if hallado: n["risk"] = 95; n.setdefault("meta",{})["cat"] = "Entrega de malware"; n_ok += 1
        salida.append(f"{'🔴' if n_ok else '✅'} URLhaus: {n_ok} coincidencias")
    for nombre, (url, cat) in FUENTES_MALWARE.items():
        try:
            r = requests.get(url, timeout=25); r.raise_for_status()
            lineas = {l.strip() for l in r.text.splitlines() if l.strip() and not l.startswith("#")}
        except Exception as e:
            salida.append(f"⚠️ {nombre}: no disponible ({type(e).__name__})"); continue
        hosts = {urlparse(l).hostname for l in lineas if "://" in l}; n_ok = 0
        for n in STATE["nodes"].values():
            h = host_de(n)
            exacto = n["value"] in lineas or (n["type"] == "ip" and (n["value"] in hosts or n["value"] in lineas))
            mismo = n["type"] == "domain" and h in hosts and not any(p in h for p in PLATAFORMAS)
            if exacto or mismo:
                n["risk"] = 95; n.setdefault("meta",{})["cat"] = cat; n_ok += 1
                if nombre not in n.setdefault("sources",[]): n["sources"].append(nombre)
        salida.append(f"{'🔴' if n_ok else '✅'} {nombre}: {n_ok} coincidencias")
    for linea in salida: SALUD[linea.split()[1].rstrip(":")] = f"{linea} · {datetime.utcnow():%H:%M} UTC"
    return " · ".join(salida)

def render_pano(lang):
    return html.Div([
        html.H2("Panorama de amenazas"), html.P("Quién ataca, cómo y sobre qué infraestructura."),
        html.Div([dcc.RadioItems(id="pano-ambito", options=[{"label":" Este caso","value":"caso"},{"label":" Todos los casos","value":"todos"}],
                  value="caso", inline=True),
                  dcc.RadioItems(id="pano-dias", options=[{"label":" "+t,"value":v} for t,v in (("Todo",0),("7 días",7),("30 días",30),("90 días",90))], value=0, inline=True),
                  html.Button("📥 Descargar", id="pano-csv", className="grande"), dcc.Download(id="pano-dl"), html.Button("🦠 Rastrear malware en el caso", id="pano-rastrear", className="grande")], className="barra"),
        dcc.Loading(html.Div(id="pano-msg")), dcc.Loading(html.Div(id="pano-out")),
    ])

@app.callback(Output("pano-out","children"), Output("pano-msg","children"), Input("pano-ambito","value"), Input("pano-rastrear","n_clicks"), Input("pano-dias","value"))
def c_pano(ambito, n, rango):
    from dash import ctx
    msg = rastrear_malware() if ctx.triggered_id == "pano-rastrear" and n else ""
    return panorama(ambito, rango or 0), msg

@app.callback(Output("pano-dl","data"), Input("pano-csv","n_clicks"), State("pano-ambito","value"), prevent_initial_call=True)
def c_pano_csv(n, ambito):
    if not n: return no_update
    return csv_seguro([(x["type"], x["value"], x["risk"]) for x in recoger(ambito)], "panorama.csv")

# ---------- Transformaciones tipo Maltego con los módulos del Spider ----------
@app.callback(Output("tr-msg","children",allow_duplicate=True), Output("map-fit","n_clicks",allow_duplicate=True),
              Input("tr-run","n_clicks"), State("tr-mod","value"), State("cyto","tapNodeData"), State("map-fit","n_clicks"), prevent_initial_call=True)
def c_transformar_modulo(n, modulo, elegido, fit):
    if not n: return no_update, no_update
    nid = (elegido or {}).get("id")
    if nid not in STATE["nodes"] or modulo not in MODULOS: return "Elige un nodo y un módulo", no_update
    nodo = STATE["nodes"][nid]; h = host_de(nodo) or (nodo["value"] if nodo["type"]=="ip" else "")
    if not h or ".onion" in h: return "Este nodo no se puede consultar", no_update
    anotar_antes()
    try: hallado = MODULOS[modulo](h, ips_publicas(h))[:25]   # consulta externa
    except Exception as e: return f"⚠️ {modulo}: {type(e).__name__}", no_update
    tipos = {"ip":"ip","subdominio":"domain","correo":"email","tecnología":"tecnología","misma IP":"domain","GitHub":"url"}
    for cat, v in hallado:
        add_edge(nid, add_node(v, tipos.get(cat, cat), modulo, risk=75 if cat in ("alerta","fallo") else 10), cat, "infra")
    return f"✅ {modulo}: {len(hallado)} resultados", (fit or 0) + 1

# ================== BORRAR RESULTADOS ==================
def urls_vistas():
    """URLs capturadas más las del mapa creadas al observar (también tras reiniciar)."""
    u = {d["url"] for d in CAPTURAS}
    u |= {n["value"] for n in STATE["nodes"].values() if n["type"] == "url" and "observada" in (n.get("sources") or [])}
    return sorted(u)

def quitar_nodos(ids):
    for i in ids: STATE["nodes"].pop(i, None)
    STATE["edges"][:] = [e for e in STATE["edges"] if e["source"] not in ids and e["target"] not in ids]

def borrar_url(url):
    """Quita la captura y lo que colgaba solo de ella; lo compartido con otros datos se conserva."""
    CAPTURAS[:] = [d for d in CAPTURAS if d["url"].lower() != url.lower()]
    raiz = {i for i,n in STATE["nodes"].items() if n["type"] == "url" and n["value"].lower() == url.strip().lower()}
    rama = set(raiz); crece = True
    while crece:
        crece = False
        for e in STATE["edges"]:
            if e["source"] in rama and e["target"] not in rama: rama.add(e["target"]); crece = True
    while True:           # conservar lo que también cuelga de fuera
        fuera = {e["target"] for e in STATE["edges"] if e["source"] not in rama and e["target"] in rama} - raiz
        if not fuera: break
        rama -= fuera
    quitar_nodos(rama)
    return len(rama)

@app.callback(Output("obs-lista","options"), Input("obs-out","children"))
def c_lista_urls(_):
    return urls_vistas()

@app.callback(Output("obs-out","children",allow_duplicate=True), Output("obs-msg","children"), Output("obs-lista","value"),
              Input("obs-borrar","n_clicks"), Input("obs-borrar-todas","submit_n_clicks"), State("obs-lista","value"),
              prevent_initial_call=True)
def c_borrar_url(una, todas, elegida):
    from dash import ctx
    if ctx.triggered_id == "obs-borrar-todas" and todas:
        lista = urls_vistas()
    elif ctx.triggered_id == "obs-borrar" and una:
        if not elegida: return no_update, "Primero elige una URL de la lista", no_update
        lista = [elegida]
    else:
        return no_update, no_update, no_update
    n = sum(borrar_url(u) for u in lista); ULTIMA.pop("url", None)
    return [], f"✅ Borradas {len(lista)} URL y {n} datos del mapa", None

@app.callback(Output("sp-out","children",allow_duplicate=True), Output("sp-datos","data",allow_duplicate=True),
              Output("sp-msg","children",allow_duplicate=True), Input("sp-borrar","n_clicks"), prevent_initial_call=True)
def c_borrar_spider(n):
    if not n: return no_update, no_update, no_update
    ids = {i for i,x in STATE["nodes"].items() if x.get("sources") == ["spider"]}
    quitar_nodos(ids); ULTIMA.pop("spider", None)
    return None, None, f"✅ Resultados borrados ({len(ids)} datos del mapa)"

# ================== EXTRACTOR Y DECODIFICADOR ==================
EXTRAER = {"url":r"https?://[^\s<>\"']{4,300}", "ip":r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "email":r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,4}\.[a-z]{2,10}\b", "sha256":r"\b[a-f0-9]{64}\b",
    "md5":r"\b[a-f0-9]{32}\b", "cve":r"\bCVE-\d{4}-\d{4,7}\b", "btc":r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"}

def extraer(texto):
    t = re.sub(r"hxxp", "http", texto[:200_000], flags=re.I).replace("[.]", ".").replace("[@]", "@")
    return [(tipo, v) for tipo, p in EXTRAER.items() for v in sorted(set(re.findall(p, t, re.I)))[:60]]

def decodificar(texto):
    """Destapa enlaces envueltos (SafeLinks, Google), %XX y Base64. No visita nada."""
    t = texto.strip()[:5000]; pasos = []
    q = parse_qs(urlparse(t).query)
    for k in ("url","q","u","target","redirect"):
        if k in q and q[k][0].startswith("http"): pasos.append(("Destino envuelto", q[k][0])); break
    if unquote(t) != t: pasos.append(("Sin %XX", unquote(t)))
    for trozo in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", t)[:10]:
        try:
            v = base64.urlsafe_b64decode(trozo.replace("+","-").replace("/","_") + "="*(-len(trozo) % 4)).decode("utf-8")
            if v.isprintable(): pasos.append(("Base64", v))
        except (ValueError, UnicodeError): pass
    return pasos

@app.callback(Output("ext-out","children"), Input("ext-btn","n_clicks"), Input("ext-add","n_clicks"), State("ext-txt","value"), prevent_initial_call=True)
def c_extraer(n, add, texto):
    from dash import ctx
    if not (n or add) or not texto: return no_update
    hallado = extraer(texto)
    if ctx.triggered_id == "ext-add":
        for tipo, v in hallado: add_node(v, "file" if tipo in ("md5","sha256") else tipo, "extractor", risk=20,
                                   meta={"sha256":v.lower()} if tipo in ("md5","sha256") else None)
        return f"✅ Añadidos {len(hallado)} indicadores al caso"
    dec = decodificar(texto)
    return [tabla(["Tipo","Indicador (desarmado)"], [[t, desarmar(v)] for t,v in hallado]),
            html.H4("🔓 Decodificado") if dec else None, html.Ul([html.Li(f"{a}: {desarmar(b)}", style={"wordBreak":"break-all"}) for a,b in dec])]

# ================== MÁQUINAS Y FICHA ==================
MAQUINAS = {"🌐 Huella de dominio":["DNS","Registro","Certificado","Red e IP","Subdominios"],
            "🎣 Triaje de phishing":["Registro","Listas negras","Contenido de la web","Redirecciones","Reputación (VT)"],
            "✉️ Investigar correo":["Correos","Seguridad del correo","Registro"],
            "🖥️ Infraestructura":["ASN y contacto de abuso","Vecinos de IP","DNS pasivo","Puertos (Shodan)"]}

@app.callback(Output("tr-maq-msg","children"), Output("map-fit","n_clicks",allow_duplicate=True), Input("tr-maq-run","n_clicks"),
              State("tr-maq","value"), State("cyto","tapNodeData"), State("map-fit","n_clicks"), prevent_initial_call=True)
def c_maquina(n, maquina, elegido, fit):
    if not n: return no_update, no_update
    if not (elegido or {}).get("id"): return "Primero pulsa un nodo", no_update
    pasos = []
    for i, modulo in enumerate(MAQUINAS.get(maquina, [])):
        msg, _ = c_transformar_modulo(1, modulo, elegido, 0)
        pasos.append(html.Div(msg if msg.startswith(("✅","⚠️")) else f"⚠️ {msg}"))
    return pasos, (fit or 0) + 1

@app.callback(Output("tr-ficha","children"), Input("cyto","tapNodeData"), prevent_initial_call=True)
def c_ficha(d):
    n = STATE["nodes"].get((d or {}).get("id"))
    if not n: return no_update
    vecinos = [STATE["nodes"][x]["value"] for e in STATE["edges"] for x,y in ((e["source"],e["target"]),(e["target"],e["source"]))
               if y == n["id"] and x in STATE["nodes"]]
    filas = [["Valor", desarmar(n["value"])], ["Tipo", n["type"]], ["Riesgo", n["risk"]], ["Categoría", categoria(n)],
             ["Alojamiento", infraestructura(n)], ["Visto", str(n.get("first_seen"))[:19]], ["Fuentes", ", ".join(map(str, n.get("sources") or []))],
             ["ATT&CK", ", ".join(t for t,_ in tecnica(n)) or "—"], [f"Vecinos ({len(vecinos)})", ", ".join(v[:40] for v in vecinos[:10])]]
    return [html.Div("🪪 Ficha de la entidad", className="pt"), tabla(["Propiedad","Valor"], filas)]

@app.callback(Output("tr-csv-dl","data"), Input("tr-csv","n_clicks"), prevent_initial_call=True)
def c_csv_maltego(n):
    if not n: return no_update
    N = STATE["nodes"]; seguro = lambda v: "'"+v if str(v).startswith(("=","+","-","@")) else v
    filas = [[seguro(x) for x in (N[e["source"]]["type"], N[e["source"]]["value"], e["label"], N[e["target"]]["type"], N[e["target"]]["value"])]
             for e in STATE["edges"] if e["source"] in N and e["target"] in N]
    df = pd.DataFrame(filas, columns=["tipo_origen","origen","relacion","tipo_destino","destino"])
    return dict(content=df.to_csv(index=False), filename="enlaces_maltego.csv")

# ================== SPIDER: correlaciones e historial ==================
def correlaciones(r):
    d = {}
    for c, v in r["datos"]: d.setdefault(c, []).append(v)
    texto = " ".join(v for _, v in r["datos"]); c = []
    if d.get("alerta"): c.append(("🔴", f"{len(d['alerta'])} alertas directas"))
    if d.get("fallo"): c.append(("🔴", f"{len(d['fallo'])} posibles vulnerabilidades en puertos expuestos"))
    if "Sin DMARC" in texto or "Sin SPF" in texto: c.append(("🟡", "El dominio se puede suplantar en el correo"))
    if d.get("imitador"): c.append(("🟡", f"{len(d['imitador'])} dominios parecidos ya registrados"))
    sensibles = [v for v in d.get("subdominio", []) if re.match(r"(dev|test|admin|vpn|staging|old|backup)[.\-]", v)]
    if sensibles: c.append(("🟡", "Subdominios delicados visibles: " + ", ".join(sensibles[:5])))
    if d.get("formulario") and d.get("terceros"): c.append(("🟡", "Pide contraseña y carga recursos de terceros"))
    if d.get("correo"): c.append(("ℹ️", f"{len(d['correo'])} correos publicados"))
    return c or [("🟢", "Sin correlaciones preocupantes (no garantiza nada)")]

def guardar_escaneo(r):
    """Guarda el escaneo y lo compara con el anterior del mismo objetivo."""
    carpeta = os.path.join(RAIZ, "spider"); os.makedirs(carpeta, mode=0o700, exist_ok=True)
    previos = sorted(f for f in os.listdir(carpeta) if f.rsplit("_", 1)[0] == r["objetivo"])
    if previos:
        with open(os.path.join(carpeta, previos[-1]), encoding="utf-8") as f: antes = {tuple(x) for x in json.load(f)["datos"]}
        ahora = {tuple(x) for x in r["datos"]}
        r["cambios"] = [f"🆕 {c}: {v}" for c,v in sorted(ahora-antes)[:25]] + [f"➖ {c}: {v}" for c,v in sorted(antes-ahora)[:25]]
    with open(os.path.join(carpeta, f"{r['objetivo']}_{int(time.time())}.json"), "w", encoding="utf-8") as f: json.dump(r, f)

def bloque_correlaciones(r):
    return html.Div([html.Div("🧩 Correlaciones", className="pt"),
        html.Ul([html.Li(f"{luz} {t}") for luz,t in correlaciones(r)]),
        html.Div("🔁 Cambios desde el último escaneo (con los mismos módulos es más fiable)", className="pt"),
        html.Ul([html.Li(x, style={"wordBreak":"break-all"}) for x in r.get("cambios", [])] or [html.Li("Sin cambios o primer escaneo")])],
        className="panel")

# ================== TRANSFORM HUB ==================
CLAVES = {}          # solo en memoria; también se leen de variables de entorno
ENTORNO = {"abusech":"ABUSECH_AUTH_KEY", "abuseipdb":"ABUSEIPDB_API_KEY"}
def clave(k): return CLAVES.get(k) or os.getenv(ENTORNO[k], "")

def _json(url, **kw):
    r = requests.get(url, timeout=15, **kw)
    if r.status_code == 404: return {}
    r.raise_for_status(); return r.json()

def h_geo(v, k):
    j = _json(f"https://ipwho.is/{quote(v)}"); c = j.get("connection", {})
    return [("país", j.get("country"), 5), ("ciudad", j.get("city"), 5), ("proveedor", c.get("isp"), 5)]

def h_isc(v, k):
    j = _json(f"https://isc.sans.edu/api/ip/{quote(v)}", params={"json":""}).get("ip", {})
    n = int(j.get("attacks") or 0)
    return [("reputación", f"SANS ISC: {n} ataques registrados", 75 if n > 10 else 10)]

def h_greynoise(v, k):
    j = _json(f"https://api.greynoise.io/v3/community/{quote(v)}")
    if not j: return [("reputación", "GreyNoise: sin datos", 5)]
    return [("reputación", f"GreyNoise: {j.get('classification','?')} · escáner: {'sí' if j.get('noise') else 'no'}",
             75 if j.get("classification") == "malicious" else 10)]

def h_circl(v, k):
    tipo = {32:"md5", 40:"sha1", 64:"sha256"}.get(len(v))
    if not tipo: return []
    j = _json(f"https://hashlookup.circl.lu/lookup/{tipo}/{v}")
    return [("reputación", f"CIRCL: archivo conocido {j['FileName']}" if j.get("FileName") else "CIRCL: huella no conocida", 10)]

def h_btc(v, k):
    c = _json(f"https://blockstream.info/api/address/{quote(v)}").get("chain_stats", {})
    return [("cartera", f"Recibido: {c.get('funded_txo_sum',0)/1e8} BTC en {c.get('tx_count',0)} operaciones", 40)]

def h_abuseipdb(v, k):
    d = _json("https://api.abuseipdb.com/api/v2/check", params={"ipAddress":v}, headers={"Key":k, "Accept":"application/json"}).get("data", {})
    p = d.get("abuseConfidenceScore", 0)
    return [("reputación", f"AbuseIPDB: {p}% de abuso ({d.get('totalReports',0)} avisos)", 90 if p >= 50 else 10)]

def h_urlhaus(v, k):
    r = requests.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host":v}, headers={"Auth-Key":k}, timeout=15)
    r.raise_for_status()
    return [("malware", u["url"], 95) for u in r.json().get("urls", [])[:10]]

def h_threatfox(v, k):
    r = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query":"search_ioc","search_term":v}, headers={"Auth-Key":k}, timeout=15)
    r.raise_for_status(); d = r.json().get("data")
    return [("malware", f"{x.get('malware_printable')} · {x.get('threat_type')}", 95) for x in d[:8]] if isinstance(d, list) else []

# nombre: (tipos de nodo, clave necesaria, función)
HUB = {"🌍 Geolocalización (ipwho.is)":(("ip",), None, h_geo), "🛡️ SANS ISC":(("ip",), None, h_isc),
       "📡 GreyNoise (cupo pequeño)":(("ip",), None, h_greynoise), "📄 CIRCL Hashlookup":(("md5","sha1","sha256","file"), None, h_circl),
       "💰 Blockstream (BTC)":(("btc",), None, h_btc), "🚨 AbuseIPDB":(("ip",), "abuseipdb", h_abuseipdb),
       "🦠 URLhaus":(("ip","domain","url"), "abusech", h_urlhaus), "🕵️ ThreatFox":(("ip","domain","url","sha256","md5","file"), "abusech", h_threatfox)}

def panel_hub():
    opciones = [{"label":f" {n}  ·  {'🔑 clave gratuita' if k else '🟢 sin clave'}  ·  para: {', '.join(t)}", "value":n} for n,(t,k,_) in HUB.items()]
    return html.Div([html.Div("🧩 Transform Hub", className="pt"),
        html.Div("Pulsa un nodo, marca las fuentes y ejecútalas. Cada una recibe el dato consultado.", className="ps"),
        dcc.Checklist(id="hub-sel", options=opciones, value=[n for n,(t,k,_) in HUB.items() if not k or clave(k)], labelStyle={"display":"block"}),
        dcc.Input(id="hub-abusech", type="password", placeholder="Auth-Key de abuse.ch"),
        dcc.Input(id="hub-abuseipdb", type="password", placeholder="Clave de AbuseIPDB"),
        html.Button("⚡ Ejecutar en el nodo elegido", id="hub-run", className="grande"),
        dcc.Loading(html.Div(id="hub-msg"))], className="panel")

@app.callback(Output("hub-msg","children"), Output("map-fit","n_clicks",allow_duplicate=True), Input("hub-run","n_clicks"),
              State("hub-sel","value"), State("hub-abusech","value"), State("hub-abuseipdb","value"),
              State("cyto","tapNodeData"), State("map-fit","n_clicks"), prevent_initial_call=True)
def c_hub(n, elegidas, ach, aip, elegido, fit):
    if not n: return no_update, no_update
    if ach: CLAVES["abusech"] = ach.strip()
    if aip: CLAVES["abuseipdb"] = aip.strip()
    nodo = STATE["nodes"].get((elegido or {}).get("id"))
    if not nodo: return "Primero pulsa un nodo", no_update
    pasos = []
    for nombre in elegidas or []:
        tipos, k, fn = HUB[nombre]
        if nodo["type"] not in tipos: continue
        if ".onion" in nodo["value"]: return "Las .onion no se envían a servicios externos", no_update
        if k and not clave(k): pasos.append(f"🔑 {nombre}: falta la clave"); continue
        v = nodo["value"]
        if nodo["type"] == "file": v = nodo.get("meta",{}).get("sha256") or v
        if nodo["type"] == "url" and fn is h_urlhaus: v = urlparse(v).hostname or ""
        try:
            if nodo["type"] == "ip" and not ipaddress.ip_address(v).is_global: raise ValueError("IP privada")
            hallado = [x for x in fn(v, clave(k) if k else None) if x[1]]
            for cat, valor, riesgo in hallado:
                add_edge(nodo["id"], add_node(str(valor)[:200], cat, nombre, risk=riesgo), cat, "infra")
            pasos.append(f"✅ {nombre}: {len(hallado)}")
        except Exception as e: pasos.append(f"⚠️ {nombre}: {type(e).__name__}")
    return [html.Div(p) for p in pasos] or "Ninguna fuente marcada sirve para este tipo de nodo", (fit or 0) + 1

# ================== OWASP (revisión pasiva) ==================
def owasp_del(nodos):
    r = {}
    for n in nodos:
        if n["type"] == "owasp": r.setdefault(n["value"].split("|")[0].strip().upper(), []).append(n["value"].split("|",1)[-1])
    return r

def m_owasp(dom, ips):
    """Mira la portada como un navegador. No prueba ataques ni envía datos."""
    cuerpo, resp = _portada(dom); h = {k.lower():v for k,v in resp.headers.items()}; r = []
    def pon(cat, texto): r.append(("owasp", f"{cat} | {texto}"))
    for cab in ("content-security-policy","strict-transport-security","x-content-type-options","x-frame-options","referrer-policy"):
        if cab not in h: pon("A02 Configuración insegura", f"Falta la cabecera {cab}")
    if re.search(r"\d+\.\d+", h.get("server","") + h.get("x-powered-by","")): pon("A02 Configuración insegura", "El servidor enseña su versión")
    if h.get("access-control-allow-origin") == "*": pon("A01 Control de acceso", "CORS abierto a cualquier web (revisar)")
    try:
        sin = _pedir("http://"+dom, allow_redirects=False)
        if not sin.headers.get("Location","").startswith("https://"): pon("A04 Fallos criptográficos", "HTTP no redirige a HTTPS")
    except Exception: pass
    for c in resp.cookies:
        if not c.secure: pon("A07 Autenticación", f"Cookie {c.name} sin Secure")
    for tag in re.findall(r"<script\b[^>]{0,500}src=[\"']https?://[^>]{0,500}>", cuerpo, re.I):
        if "integrity=" not in tag: pon("A08 Integridad", "Script externo sin verificación SRI: " + re.search(r"https?://[^\"'\s>]{4,90}", tag)[0])
    for lib, ver in re.findall(r"(jquery|bootstrap|angular|lodash)[-.@/]v?(\d+\.\d+\.\d+)", cuerpo, re.I):
        pon("A03 Cadena de suministro", f"{lib} {ver}: comprobar si está al día")
    if re.search(r"type=[\"']?password", cuerpo, re.I) and re.search(r"action=[\"']http://", cuerpo, re.I):
        pon("A04 Fallos criptográficos", "Contraseña enviada sin cifrar")
    return sorted(set(r))[:40] or [("owasp", "Sin hallazgos | La portada no muestra fallos pasivos (no es una auditoría)")]

MODULOS["OWASP (pasivo)"] = m_owasp
PRESETS["sp-todos"].append("OWASP (pasivo)")
MAQUINAS["🛡️ Revisión OWASP"] = ["OWASP (pasivo)","Cabeceras y cookies","Certificado"]

# ================== EXPORTAR E IMPORTAR CASOS ==================
def sanear_caso(d):
    """Un archivo importado puede venir de cualquiera: solo entra lo que tiene la forma esperada."""
    if not isinstance(d, dict) or not isinstance(d.get("nodes"), list): raise ValueError("No es un caso de Atenea BEC")
    t = lambda v, n=2000: str(v)[:n]
    nodos = []
    for n in d["nodes"][:5000]:
        if not (isinstance(n, dict) and all(k in n for k in ("id","type","value"))): continue
        try: riesgo = max(0, min(100, int(n.get("risk", 0))))
        except (TypeError, ValueError, OverflowError): riesgo = 0
        nodos.append({"id":t(n["id"]), "type":t(n["type"],40), "value":t(n["value"]), "risk":riesgo,
                      "sources":[t(x,80) for x in n.get("sources") or []] if isinstance(n.get("sources"), list) else [],
                      "first_seen":t(n.get("first_seen",""),32), "meta":n["meta"] if isinstance(n.get("meta"), dict) else {}})
    ids = {n["id"] for n in nodos}
    aristas = [{k:t(e.get(k,""),200 if k in ("label","kind") else 2000) for k in ("source","target","label","kind")}
               for e in (d.get("edges") or [])[:20000] if isinstance(e, dict) and e.get("source") in ids and e.get("target") in ids]
    return {"nodes":nodos, "edges":aristas, "notas":t(d.get("notas",""),20000)}

@app.callback(Output("caso-dl","data"), Input("caso-exportar","n_clicks"), prevent_initial_call=True)
def c_exportar_caso(n):
    if not n: return no_update
    guardar()
    return dict(content=json.dumps(foto(), ensure_ascii=False, default=str), filename=f"caso_{CASO['nombre']}.json")

@app.callback(Output("recarga","href",allow_duplicate=True), Output("caso-aviso","children",allow_duplicate=True),
              Input("caso-importar","contents"), prevent_initial_call=True)
def c_importar_caso(contenido):
    if not contenido: return no_update, no_update
    try: datos = sanear_caso(json.loads(base64.b64decode(contenido.split(",",1)[1]).decode("utf-8")))
    except (ValueError, IndexError, RecursionError, TypeError) as e: return no_update, f"⚠️ No se pudo importar ({type(e).__name__})"
    guardar()
    nombre = f"Importado {int(time.time())}"                # siempre caso nuevo: nada se sobrescribe
    with open(ruta_caso(nombre), "w", encoding="utf-8", opener=lambda p, fl: os.open(p, fl, 0o600)) as f:
        json.dump(datos, f, ensure_ascii=False)
    abrir_caso(nombre)
    return "/", ""

# ================== YARA Y VIGILANCIA ==================
def ruta_vigia(): return os.path.join(RAIZ, "vigilancia.json")

def leer_vigia():
    try:
        with open(ruta_vigia(), encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return {}

def guardar_vigia(d):
    os.makedirs(RAIZ, mode=0o700, exist_ok=True)
    with open(ruta_vigia(), "w", encoding="utf-8", opener=lambda p, fl: os.open(p, fl, 0o600)) as f: json.dump(d, f)

def foto_dominio(dom):
    r = dns_lookup(dom)
    return {k: sorted(map(str, r.get(k, []))) for k in ("A","MX","NS")}

def revisar_vigilados():
    d = leer_vigia(); salida = []
    for dom, antes in d.items():
        ahora = foto_dominio(dom)
        if not any(ahora.values()): salida.append(f"⚠️ {dom}: sin respuesta DNS"); continue
        cambios = [f"{k}: {', '.join(antes.get(k, [])) or '—'} → {', '.join(ahora[k]) or '—'}" for k in ahora if ahora[k] != antes.get(k)]
        salida.append(f"🔴 {dom} ha cambiado · " + " · ".join(cambios) if cambios else f"🟢 {dom}: sin cambios")
        d[dom] = ahora
    guardar_vigia(d)
    return salida or ["No vigilas ningún dominio todavía"]

def render_yara(lang):
    try: import yara; estado = "🟢 YARA listo: se aplica a cada archivo y adjunto"
    except ImportError: estado = f'⚠️ Falta YARA. Ejecuta: "{sys.executable}" -m pip install yara-python'
    return html.Div([
        html.Div([html.H2("🧬 Reglas YARA"), html.P(estado),
                  dcc.Textarea(id="ya-txt", value=leer_reglas(), className="codigo"),
                  html.Button("💾 Comprobar y guardar", id="ya-guardar", className="grande"),
                  html.Button("↩️ Ver reglas de fábrica", id="ya-base", className="grande"), html.Div(id="ya-msg")], className="card"),
        html.Div([html.H2("👁️ Vigilancia de dominios"), html.P("Avisa si cambian sus IP, correo o servidores de nombres."),
                  dcc.Input(id="vg-dom", type="text", placeholder="tudominio.com", style={"width":"100%"}),
                  html.Button("➕ Vigilar", id="vg-add", className="grande"), html.Button("➖ Quitar", id="vg-del", className="grande"),
                  html.Button("🔄 Comprobar ahora", id="vg-ver", className="grande"),
                  dcc.Checklist(id="vg-auto", options=[{"label":" Repetir cada 30 minutos mientras esta pantalla esté abierta","value":1}], value=[]),
                  dcc.Interval(id="vg-reloj", interval=30*60*1000, disabled=True), dcc.Loading(html.Div(id="vg-out"))], className="card"),
    ])

@app.callback(Output("ya-msg","children"), Input("ya-guardar","n_clicks"), State("ya-txt","value"), prevent_initial_call=True)
def c_yara_guardar(n, texto):
    if not n: return no_update
    try:
        import yara; yara.compile(source=texto or "", includes=False)
    except ImportError: return "⚠️ Instala yara-python para comprobar las reglas"
    except Exception as e: return f"❌ Hay un error en las reglas: {e}"
    os.makedirs(os.path.dirname(ruta_reglas()), mode=0o700, exist_ok=True)
    with open(ruta_reglas(), "w", encoding="utf-8") as f: f.write(texto)
    return "✅ Reglas guardadas"

@app.callback(Output("ya-txt","value"), Input("ya-base","n_clicks"), prevent_initial_call=True)
def c_yara_base(n):
    return REGLAS_BASE if n else no_update

@app.callback(Output("vg-reloj","disabled"), Input("vg-auto","value"))
def c_vigia_auto(v):
    return not v

@app.callback(Output("vg-out","children"), Input("vg-add","n_clicks"), Input("vg-del","n_clicks"), Input("vg-ver","n_clicks"),
              Input("vg-reloj","n_intervals"), State("vg-dom","value"), prevent_initial_call=True)
def c_vigia(add, quitar, ver, reloj, dom):
    from dash import ctx
    if not (add or quitar or ver or reloj): return no_update
    dom = (dom or "").strip().lower(); d = leer_vigia()
    if ctx.triggered_id in ("vg-add","vg-del"):
        if not re.fullmatch(r"(?:[a-z0-9\-]+\.)+[a-z0-9\-]{2,}", dom) or dom.endswith(".onion"): return "⚠️ Escribe un dominio normal, como empresa.com"
        if ctx.triggered_id == "vg-add": d[dom] = foto_dominio(dom)
        else: d.pop(dom, None)
        guardar_vigia(d)
        return [html.P("Vigilando: " + (", ".join(d) or "ninguno"))]
    return [html.P(x, style={"wordBreak":"break-all"}) for x in revisar_vigilados()]

# ================== LO QUE HAY GUARDADO ==================
def carpeta_copias(): return os.path.join(os.path.dirname(os.path.dirname(MEMORIA)), "copias")

def copiar_seguridad(ruta):
    """Copia fechada de un caso con datos. No repite copias iguales; guarda las 60 últimas."""
    try:
        with open(ruta, "rb") as f: datos = f.read()
        if len(datos) < 200: return
        d = carpeta_copias(); os.makedirs(d, mode=0o700, exist_ok=True)
        nombre = os.path.basename(ruta)[:-5]; huella = hashlib.sha256(datos).hexdigest()[:8]
        if any(f.endswith(huella + ".json") and f.startswith(nombre + " ") for f in os.listdir(d)): return
        destino = os.path.join(d, f"{nombre} {datetime.now():%Y-%m-%d %H-%M} {huella}.json")
        with open(destino, "wb", opener=lambda p, fl: os.open(p, fl, 0o600)) as f: f.write(datos)
        for viejo in sorted((os.path.join(d, f) for f in os.listdir(d)), key=os.path.getmtime)[:-60]: os.remove(viejo)
    except OSError as e:
        print("No se pudo hacer la copia:", e)

def lista_copias():
    try: return sorted((f for f in os.listdir(carpeta_copias()) if f.endswith(".json")), reverse=True)
    except OSError: return []

def resumen_casos():
    filas = []
    for c in lista_casos():
        try:
            d = leer_caso(c)
            filas.append((c, len(d.get("nodes", [])), len(d.get("capturas", [])), len(d.get("archivos", {})),
                          datetime.fromtimestamp(os.path.getmtime(ruta_caso(c))).strftime("%d/%m %H:%M")))
        except (OSError, ValueError, AttributeError, TypeError): filas.append((c, 0, 0, 0, "—"))
    return filas

@app.callback(Output("mem-barra","children"), Input("mem-reloj","n_intervals"), Input("content","children"))
def c_memoria(_, __):
    filas = resumen_casos(); actual = next((f for f in filas if f[0] == CASO["nombre"]), (CASO["nombre"],0,0,0,"—"))
    otros = sorted((f for f in filas if f[0] != CASO["nombre"] and f[1]), key=lambda f: -f[1])
    aviso = None
    if not STATE["nodes"] and otros:
        aviso = html.Div(f"⚠️ Este caso está vacío. Tus datos están en: " + ", ".join(f"{f[0]} ({f[1]})" for f in otros[:4]) + ". Elígelo en la lista de arriba.",
                         style={"color":"#ffd54f","fontWeight":"bold"})
    return [html.Div(f"💾 {CASO['nombre']}: {len(STATE['nodes'])} indicadores · {len(CAPTURAS)} URL · {len(ARCHIVOS)} archivos · "
                     f"{len(STATE['bec_findings'])} hallazgos · guardado {actual[4]}", style={"color":"#7ee2a8"}), aviso,
            html.Details([html.Summary(f"📚 Ver todo lo guardado ({len(filas)} casos)"),
                          tabla(["Caso","Indicadores","URL","Archivos","Guardado"], [list(f) for f in filas]),
                          html.Div(f"Carpeta: {CASOS}", className="ps")])]

@app.callback(Output("recarga","href",allow_duplicate=True), Output("caso-aviso","children",allow_duplicate=True),
              Input("copia-abrir","n_clicks"), State("copia-lista","value"), prevent_initial_call=True)
def c_restaurar(n, copia):
    if not n: return no_update, no_update
    if copia not in lista_copias(): return no_update, "Elige una copia de la lista"
    with CERROJO:
        guardar()
        nombre = f"Copia {int(time.time())}"              # caso nuevo: no pisa nada
        shutil.copy2(os.path.join(carpeta_copias(), copia), ruta_caso(nombre))
        abrir_caso(nombre)
    return "/", ""

# ================== INFORMES Y EVENTOS ==================
def reunir(ambito):
    """(nodos, aristas) del caso abierto o de todos los casos."""
    nodos = recoger(ambito); aristas = list(STATE["edges"])
    if ambito == "todos":
        for c in lista_casos():
            if c == CASO["nombre"]: continue
            try: aristas += leer_caso(c).get("edges", [])
            except (OSError, ValueError, AttributeError): pass
    return nodos, list({(e["source"], e["target"], e.get("label","")): e for e in aristas}.values())

def filtrar(nodos, aristas, texto):
    """Informe individual: lo que coincide con la búsqueda y sus vecinos directos."""
    q = (texto or "").strip().lower()
    if not q: return nodos, aristas
    hit = {n["id"] for n in nodos if q in n["value"].lower()}
    ids = set(hit)
    for e in aristas:
        if e["source"] in hit: ids.add(e["target"])
        if e["target"] in hit: ids.add(e["source"])
    return [n for n in nodos if n["id"] in ids], [e for e in aristas if e["source"] in ids and e["target"] in ids]

def eventos(nodos):
    return sorted(([str(n.get("first_seen",""))[:19], n["type"], n["value"], n["risk"], categoria(n),
                    ", ".join(map(str, n.get("sources") or []))] for n in nodos), reverse=True)

def extras_informe(ambito, texto):
    """Hallazgos BEC y archivos, que no son nodos del mapa."""
    q = (texto or "").strip().lower()
    hallazgos = list(STATE["bec_findings"]); archivos = dict(ARCHIVOS)
    if ambito == "todos":
        for c in lista_casos():
            if c == CASO["nombre"]: continue
            try: d = leer_caso(c); hallazgos += d.get("bec_findings", []); archivos.update(d.get("archivos", {}))
            except (OSError, ValueError, AttributeError): pass
    return ([f for f in hallazgos if q in str(f.get("detail","")).lower()],
            [a for a in archivos.values() if q in str(a.get("nombre","")).lower() or q in str(a.get("sha256","")).lower()])

def metricas_amenaza(nodos, hallazgos, archivos):
    """(nivel, color, puntos, tarjetas)"""
    n = len(nodos) or 1; altos = sum(x["risk"] >= 70 for x in nodos)
    puntos = round((sum(x["risk"] for x in nodos)/n + 100*altos/n)/2)
    nivel, color = (("CRÍTICO","#ff3355") if puntos >= 70 else ("ELEVADO","#ffb020") if puntos >= 40 else ("VIGILANCIA","#1fd18a"))
    tarjetas = [("Indicadores", len(nodos), "#3d9bff"), ("Riesgo alto", altos, "#ff3355"),
        ("Canales C2", sum(x["type"]=="c2" for x in nodos), "#ff4fa0"),
        ("Marcas imitadas", sum(bool(marca_imitada(host_de(x))) for x in nodos), "#ffb020"),
        ("Plataformas abusadas", sum(infraestructura(x) in ("Plataforma legítima","Túnel","Acortador") for x in nodos), "#22c7d6"),
        ("Confirmados", sum(x.get("casos",1)>1 or len(x.get("sources") or [])>1 for x in nodos), "#1fd18a"),
        ("Hallazgos BEC", len(hallazgos), "#ffd54f"),
        ("Archivos peligrosos", sum(a.get("riesgo",0) >= 60 for a in archivos), "#b388ff")]
    return nivel, color, puntos, tarjetas

def informe_html(ambito, texto):
    nodos, aristas = filtrar(*reunir(ambito), texto); e = lambda v: htmllib.escape(str(v))
    nom = {n["id"]: n["value"] for n in nodos}
    def tab(cabeza, filas):
        return ("<table><tr>" + "".join(f"<th>{e(c)}</th>" for c in cabeza) + "</tr>" +
                "".join("<tr>" + "".join(f"<td>{e(x)}</td>" for x in f) + "</tr>" for f in filas) + "</table>") if filas else "<p>Sin datos</p>"
    altos = sum(n["risk"] >= 70 for n in nodos)
    alcance = f"Búsqueda: {texto}" if (texto or "").strip() else ("Todos los casos" if ambito == "todos" else f"Caso {CASO['nombre']}")
    hallazgos, archivos = extras_informe(ambito, texto)
    nivel, color, puntos, tarjetas = metricas_amenaza(nodos, hallazgos, archivos)
    def barras(titulo, cuenta, tono):
        datos = cuenta.most_common(10)
        if not datos: return ""
        tope = datos[0][1]
        return f"<h3>{e(titulo)}</h3>" + "".join(f"<div class=f><span>{e(k)}</span><i style='width:{max(2, 55*v/tope):.0f}%;background:{tono}'></i><b>{v}</b></div>" for k,v in datos)
    owasp = owasp_del(nodos)
    css = ("*{-webkit-print-color-adjust:exact;print-color-adjust:exact}html{background:#000}"
           "body{font:15px Verdana;line-height:1.6;max-width:1400px;margin:0 auto;padding:24px 14px;background:#000;color:#e6edf3}"
           "h1{color:#ff3355}h2{color:#3d9bff;border-bottom:2px solid #3d9bff;margin-top:32px}h3{color:#fff}"
           "table{border-collapse:collapse;width:100%}td,th{border:1px solid #2b3036;padding:6px;word-break:break-all;text-align:left}"
           "th{background:#161b22}tr:nth-child(even) td{background:#0b0e13}"
           ".k{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}"
           ".c{background:#0d1117;border:1px solid #2b3036;border-top:4px solid;border-radius:6px;padding:12px}.c b{font-size:34px;display:block}"
           ".f{display:flex;align-items:center;gap:8px;margin:4px 0}.f span{width:30%;word-break:break-all}.f i{display:block;height:14px;border-radius:3px}")
    return (f"<!doctype html><html lang=es><meta charset=utf-8><meta name=color-scheme content=dark><title>Informe Atenea BEC</title><style>{css}</style>"
            f"<h1>🦉 Atenea BEC · Informe</h1><p>{e(alcance)} · {datetime.utcnow():%Y-%m-%d %H:%M} UTC</p>"
            f"<div class=c style='border-top-color:{color}'><b style='color:{color}'>NIVEL DE AMENAZA: {nivel}</b>{puntos} de 100 (orientativo)</div>"
            + (("<h2>Qué hacer ahora</h2><ul>" + "".join(f"<li>{e(p)}</li>" for p in resumen_datos()[2]) + "</ul>"
               + f"<h2>Notas del caso</h2><p style='white-space:pre-wrap'>{e(STATE.get('notas') or 'Sin notas')}</p>")
               if ambito != "todos" and not (texto or "").strip() else "")
            + "<h2>Métricas de amenazas</h2><div class=k>"
            + "".join(f"<div class=c style='border-top-color:{c}'><b style='color:{c}'>{v}</b>{e(t)}</div>" for t,v,c in tarjetas) + "</div>"
            + barras("Por categoría", Counter(categoria(n) for n in nodos), "#ff3355")
            + barras("Por tipo de indicador", Counter(n["type"] for n in nodos), "#3d9bff")
            + barras("Dónde se alojan", Counter(infraestructura(n) for n in nodos), "#22c7d6")
            + barras("Técnicas ATT&CK", Counter(t for n in nodos for t,_ in tecnica(n)), "#ffb020")
            + barras("Marcas imitadas", Counter(m for n in nodos if (m := marca_imitada(host_de(n)))), "#b388ff")
            + "<h2>Hallazgos BEC</h2>" + tab(["Gravedad","Tipo","Detalle"], [[f.get("severity",""), f.get("kind",""), desarmar(str(f.get("detail","")))] for f in hallazgos[:200]])
            + "<h2>Archivos analizados</h2>" + tab(["Nombre","Riesgo","Motivos","SHA-256"],
                [[a.get("nombre",""), a.get("riesgo",0), a.get("motivos",""), a.get("sha256","")] for a in archivos[:200]])
            + ("<h2>OWASP Top 10:2025</h2>" + tab(["Categoría","Hallazgo"], [[k, x] for k,v in owasp.items() for x in v]) if owasp else "")
            + "<h2>Lo más peligroso</h2>" + tab(["Tipo","Indicador (desarmado)","Riesgo","Alojamiento","ATT&CK"],
                [[n["type"], desarmar(n["value"]), n["risk"], infraestructura(n), ", ".join(t for t,_ in tecnica(n))]
                 for n in sorted(nodos, key=lambda n:-n["risk"])[:200]])
            + "<h2>Relaciones</h2>" + tab(["Origen","Relación","Destino"],
                [[desarmar(nom[a["source"]]), a.get("label",""), desarmar(nom[a["target"]])] for a in aristas[:300]])
            + "<h2>Cronología</h2>" + tab(["Visto","Tipo","Indicador","Riesgo"], [[f, t, desarmar(v), r] for f,t,v,r,_,_ in eventos(nodos)[:300]]))

def nombre_informe(ext): return f"informe_atenea_{datetime.now():%Y%m%d_%H%M%S}.{ext}"

def informe_automatico(ambito):
    d = os.path.join(RAIZ, "informes"); os.makedirs(d, mode=0o700, exist_ok=True)
    ruta = os.path.join(d, nombre_informe("html"))
    with open(ruta, "w", encoding="utf-8", opener=lambda p, fl: os.open(p, fl, 0o600)) as f: f.write(informe_html(ambito, ""))
    for viejo in sorted(os.listdir(d))[:-40]: os.remove(os.path.join(d, viejo))
    return ruta

def render_informes(lang):
    return html.Div([
        html.H2("📑 Informes y eventos"),
        dcc.RadioItems(id="inf-ambito", options=[{"label":" Este caso","value":"caso"},{"label":" Todos los casos","value":"todos"}], value="caso", inline=True),
        dcc.Input(id="inf-q", type="text", debounce=True, placeholder="🔎 Buscar un dominio, IP o correo (vacío = informe completo)", style={"width":"100%"}),
        html.Div(id="inf-vista"),
        html.Div([html.Button("📄 Informe HTML", id="inf-html", className="grande"), html.Button("📊 Eventos CSV", id="inf-csv", className="grande"),
                  html.Button("🧾 Eventos JSON", id="inf-json", className="grande")], className="barra"), dcc.Download(id="inf-dl"),
        html.H3("🤖 Informes automáticos"),
        dcc.Dropdown(id="inf-cada", options=[{"label":t,"value":v} for t,v in (("Desactivado",0),("Cada 30 minutos",30),("Cada hora",60),("Cada 6 horas",360))],
                     value=0, clearable=False, style={"maxWidth":"280px"}),
        dcc.Interval(id="inf-reloj", interval=60*60*1000, disabled=True),
        html.Button("⚙️ Generar ahora en disco", id="inf-ya", className="grande"),
        html.Div(f"Se guardan en {os.path.join(RAIZ, 'informes')} mientras esta pantalla esté abierta (se conservan 40).", className="ps"),
        html.Div(id="inf-msg"),
    ], className="card")

@app.callback(Output("inf-vista","children"), Input("inf-q","value"), Input("inf-ambito","value"))
def c_inf_vista(q, ambito):
    nodos, _ = filtrar(*reunir(ambito), q)
    nivel, color, puntos, tarjetas = metricas_amenaza(nodos, *extras_informe(ambito, q))
    cajas = html.Div([html.Div([html.Div(str(v), className="kn", style={"color":c}), html.Div(t, className="ps")], className="panel")
                      for t,v,c in tarjetas], className="kpis")
    return [html.H3(f"Nivel de amenaza: {nivel} ({puntos}/100)", style={"color":color}), cajas, html.P(f"{len(nodos)} indicadores en el informe"), tabla(["Visto","Tipo","Indicador","Riesgo"],
            [[f, t, desarmar(v[:70]), r] for f,t,v,r,_,_ in eventos(nodos)[:25]])]

@app.callback(Output("inf-dl","data"), Input("inf-html","n_clicks"), Input("inf-csv","n_clicks"), Input("inf-json","n_clicks"),
              State("inf-q","value"), State("inf-ambito","value"), prevent_initial_call=True)
def c_inf_descargar(h, c, j, q, ambito):
    from dash import ctx
    if not (h or c or j): return no_update
    if ctx.triggered_id == "inf-html": return dict(content=informe_html(ambito, q), filename=nombre_informe("html"))
    cab = ["visto","tipo","valor","riesgo","categoria","fuentes"]; filas = eventos(filtrar(*reunir(ambito), q)[0])
    if ctx.triggered_id == "inf-json":
        return dict(content=json.dumps([dict(zip(cab, f)) for f in filas], ensure_ascii=False, indent=2), filename=nombre_informe("json"))
    seguro = lambda v: "'"+v if isinstance(v, str) and v.startswith(("=","+","-","@","\t","\r")) else v
    return dict(content=pd.DataFrame([[seguro(x) for x in f] for f in filas], columns=cab).to_csv(index=False), filename=nombre_informe("csv"))

@app.callback(Output("inf-reloj","interval"), Output("inf-reloj","disabled"), Input("inf-cada","value"))
def c_inf_reloj(m):
    return (m or 60)*60*1000, not m

@app.callback(Output("inf-msg","children"), Input("inf-ya","n_clicks"), Input("inf-reloj","n_intervals"), State("inf-ambito","value"), prevent_initial_call=True)
def c_inf_auto(n, t, ambito):
    if not (n or t): return no_update
    try: return f"✅ Informe guardado: {informe_automatico(ambito)}"
    except OSError as e: return f"⚠️ No se pudo guardar ({type(e).__name__})"

# ================== BOTONES EXTRA DEL GRAFO ==================
DESHACER = []

def anotar_antes():
    DESHACER.append((set(STATE["nodes"]), len(STATE["edges"]), CASO["nombre"])); del DESHACER[:-10]

@app.callback(Output("gx-msg","children"), Output("map-fit","n_clicks",allow_duplicate=True), Input("gx-undo","n_clicks"),
              Input("gx-todos","n_clicks"), Input("gx-hojas","n_clicks"), State("cyto","tapNodeData"), State("tr-mod","value"),
              State("map-fit","n_clicks"), prevent_initial_call=True)
def c_grafo_extra(u, t, h, elegido, modulo, fit):
    from dash import ctx
    if not (u or t or h): return no_update, no_update
    quien = ctx.triggered_id
    if quien == "gx-undo":
        if not DESHACER or DESHACER[-1][2] != CASO["nombre"]: return "No hay nada que deshacer en este caso", no_update
        antes, n_aristas, _ = DESHACER.pop(); nuevos = set(STATE["nodes"]) - antes
        del STATE["edges"][n_aristas:]; quitar_nodos(nuevos)
        msg = f"↩️ Deshecho: {len(nuevos)} nodos quitados"
    elif quien == "gx-todos":
        nodo = STATE["nodes"].get((elegido or {}).get("id"))
        if not nodo or modulo not in MODULOS: return "Elige un nodo de ejemplo y un módulo en la lista", no_update
        iguales = [i for i,n in STATE["nodes"].items() if n["type"] == nodo["type"]][:8]
        anotar_antes()
        msg = [html.Div(c_transformar_modulo(1, modulo, {"id":i}, 0)[0]) for i in iguales]
    else:
        unidos = Counter(x for e in STATE["edges"] for x in (e["source"], e["target"]))
        hojas = {i for i,n in STATE["nodes"].items() if unidos[i] <= 1 and n["risk"] < 40 and "manual" not in (n.get("sources") or [])}
        anotar_antes(); quitar_nodos(hojas); DESHACER.pop()
        msg = f"🍂 Quitadas {len(hojas)} hojas sin riesgo (usa las copias de seguridad si las quieres de vuelta)"
    return msg, (fit or 0) + 1

# ================== MÁS MÓDULOS ==================
SERVICIOS = {"Google":"google-site-verification","Microsoft 365":"ms=ms|spf.protection.outlook","Meta":"facebook-domain-verification",
    "Atlassian":"atlassian","Zoom":"zoom","DocuSign":"docusign","Apple":"apple-domain","Stripe":"stripe-verification","Slack":"slack",
    "Mailchimp":"mcsv\\.net","SendGrid":"sendgrid","Zendesk":"zendesk","Salesforce":"salesforce|pardot","HubSpot":"hubspot","Adobe":"adobe"}

def m_servicios(dom, ips):
    """Qué servicios usa, según sus registros DNS públicos."""
    texto = " ".join(dns_lookup(dom).get("TXT", [])) if isinstance(dns_lookup(dom), dict) else ""
    try:
        import dns.resolver
        texto += " ".join(x.to_text() for x in dns.resolver.resolve(dom, "TXT", lifetime=6))
    except Exception: pass
    return [("tecnología", "Usa " + n) for n,p in SERVICIOS.items() if re.search(p, texto, re.I)]

def m_conectividad(dom, ips):
    r = [("conectividad", "IPv6: " + ("sí" if any(":" in i for i in ips) else "no visto"))]
    try:
        import dns.resolver
        for tipo in ("DS","CAA","HTTPS"):
            try: dns.resolver.resolve(dom, tipo, lifetime=5); hay = "sí"
            except Exception: hay = "no"
            r.append(("conectividad", f"{'DNSSEC' if tipo == 'DS' else tipo}: {hay}"))
    except ImportError: pass
    _, resp = _portada(dom)
    r.append(("conectividad", "HTTP/3: " + ("anunciado" if "h3" in resp.headers.get("alt-svc","") else "no anunciado")))
    return r

def m_emisores(dom, ips):
    j = _pedir("https://crt.sh/", params={"q":dom,"output":"json"}).json()
    emisores = Counter(re.search(r"O=([^,]+)", c.get("issuer_name","") + ",O=?")[1].strip('"') for c in j)
    fechas = sorted(c.get("not_before","")[:10] for c in j if c.get("not_before"))
    r = [("certificado", f"Emisor histórico {e}: {n}") for e,n in emisores.most_common(8)]
    return r + ([("certificado", f"Primer certificado visto: {fechas[0]}"), ("certificado", f"Último: {fechas[-1]}")] if fechas else [])

for _n, _f in (("Servicios usados (DNS)", m_servicios), ("Conectividad y DNSSEC", m_conectividad), ("Historia de certificados", m_emisores)):
    MODULOS[_n] = _f; PRESETS["sp-todos"].append(_n)
CAT["conectividad"] = "#74c0fc"

# ================== CAPTURA DESDE BRAVE (extensión) ==================
def token_captura():
    ruta = os.path.join(RAIZ, "token_captura.txt")
    try:
        with open(ruta, encoding="utf-8") as f: t = f.read().strip()
        if len(t) >= 24: return t
    except OSError: pass
    t = secrets.token_urlsafe(24); os.makedirs(RAIZ, mode=0o700, exist_ok=True)
    with open(ruta, "w", encoding="utf-8", opener=lambda p, fl: os.open(p, fl, 0o600)) as f: f.write(t)
    return t

def clave_url(u):
    """Misma página = misma clave, con o sin barra final o #ancla."""
    p = urlparse(str(u).strip())
    return f"{p.scheme.lower()}://{p.netloc.lower()}{p.path.rstrip('/')}" + (f"?{p.query}" if p.query else "")

def registrar_captura(d):
    url = str(d.get("url", ""))[:2048]; host = (urlparse(url).hostname or "").lower()
    if not host.endswith(".onion"): raise ValueError("solo .onion")
    url = clave_url(url); texto = str(d.get("texto", ""))[:200_000]
    titulo = "".join(c for c in str(d.get("titulo", "")) if c.isprintable())[:300]
    u = add_node(url, "url", "brave", risk=30)
    h = add_node(host, "domain", "brave", risk=30); add_edge(u, h, "host", "infra")
    hallados = {}
    for tipo, v in extraer(texto)[:60]:
        tipo = "file" if tipo in ("md5","sha256") else tipo
        hallados.setdefault(tipo, []).append(v)
        add_edge(u, add_node(v, tipo, "brave", risk=30, meta={"sha256":v} if tipo == "file" else None), "menciona", "payload")
    for e in [str(x)[:500] for x in (d.get("enlaces") or [])[:40]]:
        if (urlparse(e).hostname or "").endswith(".onion") and urlparse(e).hostname != host:
            add_edge(u, add_node(urlparse(e).hostname, "domain", "brave", risk=20), "enlaza", "infra")
    detectar_c2(texto, "brave", u)
    CAPTURAS[:] = [c for c in CAPTURAS if clave_url(c["url"]) != url]       # sin duplicados
    CAPTURAS.append({"url":url, "fecha":datetime.utcnow().isoformat()+"Z", "estado":200, "titulo":titulo or "(sin título)",
                     "indicadores":hallados, "formulario_clave":bool(d.get("clave"))})

@app.server.route("/_captura", methods=["POST"])
def recibir_captura():
    from flask import request
    if (request.content_length or 0) > 1_000_000: return "", 413
    d = request.get_json(silent=True)
    if not isinstance(d, dict): return "", 400
    try:
        with CERROJO: registrar_captura(d)
    except (ValueError, TypeError, AttributeError): return "", 400
    print("🧅 Captura recibida desde Brave", flush=True)
    return "", 204

def panel_captura():
    return html.Div([html.H3("🧅 Captura automática desde Brave"),
        html.P("Con la extensión activada, cada .onion que abras entra sola en el caso abierto."),
        html.Div("Código de captura (pégalo una vez en la extensión):", className="ps"),
        html.Pre(token_captura(), style={"userSelect":"all","fontSize":"16px","color":"#ffd54f"}),
        html.Div(id="cap-lista"), dcc.Interval(id="cap-reloj", interval=5000)], className="panel")

@app.callback(Output("cap-lista","children"), Input("cap-reloj","n_intervals"))
def c_capturas(_):
    ultimas = [c for c in CAPTURAS if ".onion" in c["url"]][-8:][::-1]
    return tabla(["Título","Dirección (desarmada)"], [[c.get("titulo","")[:60], desarmar(c["url"])[:90]] for c in ultimas])

# ================== DUPLICADOS ==================
def quitar_duplicados():
    """Une nodos iguales (misma URL con o sin barra, mayúsculas en dominios) y borra repetidos."""
    grupos = {}; cambio = {}
    for i,n in list(STATE["nodes"].items()):
        v = n["value"]
        canon = clave_url(v) if "://" in v and n["type"] in ("url","onion") else v if n["type"] == "btc" else v.lower().rstrip("./")
        clave = (n["type"], canon)
        if clave not in grupos: grupos[clave] = i; continue
        base = STATE["nodes"][grupos[clave]]
        base["risk"] = max(base["risk"], n["risk"])
        base["sources"] = list(dict.fromkeys((base.get("sources") or []) + (n.get("sources") or [])))
        base["first_seen"] = min(str(base.get("first_seen") or n.get("first_seen")), str(n.get("first_seen") or base.get("first_seen")))
        base.setdefault("meta", {}).update(n.get("meta") or {})
        cambio[i] = grupos[clave]; del STATE["nodes"][i]
    vistas = {}
    for e in STATE["edges"]:
        a, b = cambio.get(e["source"], e["source"]), cambio.get(e["target"], e["target"])
        if a != b: vistas.setdefault((a, b, e.get("label","")), dict(e, source=a, target=b))
    aristas = len(STATE["edges"]) - len(vistas); STATE["edges"][:] = list(vistas.values())
    unicas = {}
    for c in CAPTURAS: unicas[clave_url(c["url"])] = c
    capturas = len(CAPTURAS) - len(unicas); CAPTURAS[:] = list(unicas.values())
    hall = {(f.get("kind"), f.get("detail")): f for f in STATE["bec_findings"]}
    STATE["bec_findings"] = list(hall.values())
    return len(cambio), aristas, capturas

@app.callback(Output("recarga","href",allow_duplicate=True), Output("caso-aviso","children",allow_duplicate=True),
              Input("dup-btn","n_clicks"), prevent_initial_call=True)
def c_duplicados(n):
    if not n: return no_update, no_update
    with CERROJO:
        guardar(); copiar_seguridad(MEMORIA)          # copia antes de tocar nada
        nodos, aristas, capturas = quitar_duplicados(); guardar()
    if not (nodos or aristas or capturas): return no_update, "✅ No hay duplicados"
    return "/", ""

# ================== SEGURIDAD LOCAL ==================
def clave_sesion():
    try: os.remove(os.path.join(RAIZ, "clave.txt"))    # restos de una versión anterior
    except OSError: pass
    return secrets.token_urlsafe(12)

CLAVE = None   # se lee al arrancar, después de traer los datos antiguos
app.server.config["MAX_CONTENT_LENGTH"] = 35 * 1024 * 1024

@app.server.after_request
def cabeceras(r):
    r.headers.update({"X-Frame-Options":"DENY", "X-Content-Type-Options":"nosniff",
                      "Referrer-Policy":"no-referrer", "Cache-Control":"no-store"})
    return r

@app.server.before_request
def proteger():
    from flask import request, Response
    if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
        return Response("Prohibido", 403)
    origen = request.headers.get("Origin")
    if request.path == "/_captura" and request.method == "POST":
        if origen and not origen.startswith("chrome-extension://"): return Response("Prohibido", 403)
        if secrets.compare_digest(request.headers.get("X-Captura", "").encode(), token_captura().encode()): return None
        return Response("Prohibido", 403)
    if request.method == "POST" and origen and urlparse(origen).netloc != request.host:
        return Response("Prohibido", 403)
    a = request.authorization
    if not a or not secrets.compare_digest((a.password or "").encode(), CLAVE.encode()):
        return Response("Contraseña requerida", 401, {"WWW-Authenticate": 'Basic realm="Atenea BEC"'})

if __name__=="__main__":
    print("1/3 Cerrando sesiones anteriores…", flush=True)
    print(f"=== ATENEA BEC · VERSIÓN 4.0 ===\n    Archivo: {os.path.abspath(__file__)}", flush=True)
    cerrar_anteriores()
    print("2/3 Cargando tus casos…", flush=True)
    for sig in ("SIGTERM", "SIGHUP"):        # cerrar la terminal también apaga
        if hasattr(signal, sig): signal.signal(getattr(signal, sig), lambda *a: sys.exit(0))
    PUERTO = puerto_libre()
    print(f"3/3 Listo. Abre http://127.0.0.1:{PUERTO}", flush=True)
    vieja = os.path.join(os.path.expanduser("~"), ".panel" + "_unificado")
    if os.path.isdir(vieja) and not os.path.exists(RAIZ):
        os.rename(vieja, RAIZ)
    iniciar_casos()
    CLAVE = clave_sesion()
    os.chmod(RAIZ, 0o700)
    for ruta in sys.argv[1:]: cargar(ruta)   # importar un JSON exportado antes
    guardar()
    print(f"Memoria: {MEMORIA} ({len(STATE['nodes'])} nodos)")
    print("🚀 BEC Analyzer -> http://127.0.0.1:8050")
    print("📬 Pestaña 'Buscar en buzón' para IMAP. Usa contraseña de aplicación.")
    print(f"Usuario: cualquiera · Contraseña: {CLAVE}")
    app.run(host="127.0.0.1", port=PUERTO, debug=False)
