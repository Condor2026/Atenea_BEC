<h1 align="center">🦇 Atenea_BEC</h1>

<p align="center">
  <b>Análisis de correos BEC + observación pasiva de URLs</b><br>
  <sub>Panel local de autodefensa contra phishing, fraude BEC y malware en el correo</sub>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=28&duration=5000&pause=1000&color=FF0000&center=true&vCenter=true&width=800&lines=Condor2026;Atenea_BEC;Panel+local+anti-phishing;Fraude+BEC+%C2%B7+Malware;An%C3%A1lisis+de+email+y+archivos;Grafo+de+relaciones+%C2%B7+Casos" alt="Typing animation" />
</p>

![Condor](Atenea.jpeg) 

[![Anti-BEC](https://img.shields.io/badge/Defense-Anti--BEC-0a6cff?style=flat-square)](#)
[![Phishing](https://img.shields.io/badge/Detect-Phishing-e3002b?style=flat-square)](#)
[![EML Parser](https://img.shields.io/badge/EML-Parser-0a6cff?style=flat-square)](#)
[![IMAP Search](https://img.shields.io/badge/IMAP-SSL_Search-e3002b?style=flat-square)](#)
[![URL Observe](https://img.shields.io/badge/URL-Passive_Observe-0a6cff?style=flat-square)](#)
[![Tor SOCKS5](https://img.shields.io/badge/Tor-SOCKS5-e3002b?style=flat-square)](#)
[![YARA Rules](https://img.shields.io/badge/YARA-Rules-0a6cff?style=flat-square)](#)
[![C2 Detection](https://img.shields.io/badge/Detect-C2_Channels-e3002b?style=flat-square)](#)
[![Attachment Analysis](https://img.shields.io/badge/Analysis-Attachments_Static-0a6cff?style=flat-square)](#)
[![SPF DKIM DMARC](https://img.shields.io/badge/Auth-SPF_%2F_DKIM_%2F_DMARC-e3002b?style=flat-square)](#)
[![Spoof Detection](https://img.shields.io/badge/Detect-Display_Spoofing-0a6cff?style=flat-square)](#)
[![Lookalike](https://img.shields.io/badge/Detect-Lookalike_Domains-e3002b?style=flat-square)](#)
[![IOC Extraction](https://img.shields.io/badge/Extract-IOCs-0a6cff?style=flat-square)](#)
[![Graph](https://img.shields.io/badge/View-Cytoscape_Graph-e3002b?style=flat-square)](#)
[![Metrics](https://img.shields.io/badge/View-Plotly_Metrics-0a6cff?style=flat-square)](#)
[![Dash Panel](https://img.shields.io/badge/UI-Dash_Panel-e3002b?style=flat-square)](#)
[![VirusTotal](https://img.shields.io/badge/Enrich-VirusTotal-0a6cff?style=flat-square)](#)
[![Shodan](https://img.shields.io/badge/Enrich-Shodan-e3002b?style=flat-square)](#)
[![DoH DNS](https://img.shields.io/badge/DNS-DoH-0a6cff?style=flat-square)](#)
[![TLS Inspection](https://img.shields.io/badge/Inspect-TLS_Cert-e3002b?style=flat-square)](#)
[![All in RAM](https://img.shields.io/badge/Data-All_in_RAM-0a6cff?style=flat-square)](#)
[![No Telemetry](https://img.shields.io/badge/Telemetry-Cero-e3002b?style=flat-square)](#)
[![Defensive](https://img.shields.io/badge/Use-Defensive_Only-0a6cff?style=flat-square)](#)
[![MIT License](https://img.shields.io/badge/License-MIT-e3002b?style=flat-square)](#)
[![Author](https://img.shields.io/badge/Autor-CONDOR2026-0a6cff?style=flat-square)](#)
---

## 🎯 Qué es

**Atenea_BEC** es una herramienta local de autodefensa para analizar correos sospechosos (phishing, fraude BEC, malware en adjuntos) y observar URLs de forma **pasiva** — sin escanear, sin ejecutar nada, sin tocar los servidores objetivo.

Nace de una idea simple: cuando recibes un correo raro (¿factura urgente? ¿cambio de cuenta bancaria del "CFO"? ¿un enlace que no cuadra?), no necesitas abrir nada ni enviar muestras a nadie. Necesitas **leerlo con calma** y sacar conclusiones.

Atenea_BEC lo hace por ti:

- **Lee** el `.eml` sin abrirlo.
- **Extrae** automáticamente los indicadores (IOCs) del correo: dominios, IPs, URLs, adjuntos, cabeceras de autenticación.
- **Puntúa** el riesgo de cada indicador de 0 a 100.
- **Construye** un grafo visual de la infraestructura.
- **Enriquece** cada nodo con fuentes públicas (DNS, WHOIS/RDAP, TLS, VirusTotal, Shodan, urlscan, Wayback, crt.sh).
- **Observa** las URLs sospechosas con un solo GET sin seguir redirecciones y sin ejecutar JavaScript.
- **Detecta** canales C2 (Telegram, Discord, túneles, formularios externos) y patrones de exfiltración.
- **Analiza** archivos adjuntos de forma estática (entropía, extensiones, dobles extensiones, macros, YARA).
- **Exporta** todo (JSON, CSV, TXT) para compartirlo con tu equipo.

El nombre viene de **Atenea**, diosa griega de la estrategia y la defensa. La herramienta no ataca: mira, mide, avisa.

---

## 💡 Por qué existe

Los gestores de correo corporativos ya bloquean mucho. Pero lo que se cuela (un BEC bien hecho, un dominio *lookalike*, un adjunto con macro) acaba en la bandeja de un empleado que no sabe qué hacer con él. Las opciones que tiene son malas:

1. **Abrirlo** → riesgo de infección o de caer en el fraude.
2. **Reenviarlo** a TI → se pierde tiempo y el original se contamina.
3. **Borrarlo** → se pierde evidencia y no se aprende nada.

**Atenea_BEC es la cuarta opción**: analizarlo con seguridad, en local, y sacar conclusiones antes de decidir.

---

## ✨ Capacidades

### 📧 Análisis de correos `.eml`

- Parseo completo con `BytesParser` (no ejecuta nada, solo lee bytes).
- Extracción de cabeceras: `From`, `To`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Authentication-Results`, `Received-SPF`, `DKIM-Signature`, `Message-ID`.
- **Veredicto de autenticación**: SPF, DKIM y DMARC (pass / fail / softfail / unknown).
- **Reply-To distinto de From** → señal clásica de BEC.
- **Display name spoofing**: muestra "empresa-victima.com" pero el remitente real es otro dominio.
- **Lookalike domains**: dominios con ratio de similitud ≥ 0,75 contra tu dominio legítimo.
- **TLDs sospechosos**: `.zip`, `.mov`, `.top`, `.xyz`, `.click`, `.link`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.work`, `.support`.
- **Palabras clave de urgencia** en asunto: `urgent`, `pago`, `payment`, `factura`, `invoice`, `wire`, `transferencia`, `cuenta`, `banco`, `verify`, `verifica`, `suspend`, `bloqueo`, `blocked`, `asap`, `confidencial`.
- **Enlaces engañosos**: el texto visible muestra un dominio pero el `href` real apunta a otro.
- **Punycode** (`xn--…`) → dominios con letras que imitan otras.
- **Enlaces a IP directa**.
- **Acortadores** (`bit.ly`, `t.co`, `goo.su`, `cutt.ly`, `rebrand.ly`, `ow.ly`, `is.gd`, `tinyurl.com`, `t.ly`, `qrco.de`).
- **Formularios HTML** que envían datos a un dominio externo.
- **Solicitud de contraseña** → marcada como sospechosa (y crítica si es por HTTP sin TLS).
- **Extracción de URLs e IPs** del cuerpo (texto y HTML).
- **Detección de C2** en el cuerpo del correo.

### 📬 Búsqueda en buzón IMAP

- Conexión por IMAP sobre SSL (por defecto puerto 993).
- **Gmail** y **Outlook**: funciona con *contraseñas de aplicación* (no la contraseña principal). La app muestra instrucciones.
- **Query IMAP libre**: puedes usar sintaxis IMAP estándar (`FROM "cfo@empresa.com" SUBJECT "urgente"`, `SINCE 1-Jan-2024`, etc.). Si lo dejas vacío, busca `ALL`.
- **Solo lectura** (`select(..., readonly=True)` y `BODY.PEEK`): nunca marca correos como leídos ni modifica el buzón.
- Hasta **50 correos** por búsqueda para no saturar la UI.
- Selección de un resultado → analizar con el mismo motor que un `.eml`.

### 🔎 Observación pasiva de URLs

Un solo `GET` sin seguir redirecciones, con límite de 1 MB, para leer metadatos y nada más. La página **no se ejecuta**.

| Bloque | Qué se obtiene |
|---|---|
| **DNS** | Resolución segura por **DoH** (Cloudflare `1.1.1.1` y Google `8.8.8.8`), no por el resolver del sistema. Se rechaza cualquier IP privada, reservada o de loopback. |
| **RDAP** | Dominio (fecha de registro, estado, caducidad), IP (red, país, ASN). |
| **TLS** | Handshake real: versión, cifrado, emisor, titular, nombres cubiertos (SAN), días desde emisión, días hasta caducidad. Explica por qué falla si el certificado no es válido. |
| **Cabeceras HTTP** | Todas las cabeceras y comprobación de las que **faltan** (`strict-transport-security`, `content-security-policy`, `x-frame-options`, `x-content-type-options`). |
| **Página** | Título, descripción (`meta description`), generador, tamaño, hash SHA-256, formularios, campos de contraseña, iframes. |
| **Recursos externos** | Dominios de scripts y enlaces externos. |
| **Shodan** | Puertos, hostnames, tags, CVEs (vía `internetdb.shodan.io`, sin API key). |
| **VirusTotal** | `last_analysis_stats`, reputación, categorías (necesita API key). |
| **urlscan.io** | Análisis previos del dominio. |
| **Wayback Machine** | Copia más antigua indexada. |
| **crt.sh** | Subdominios vistos en certificados. |
| **Onion-Location** | Cabecera si el sitio anuncia versión `.onion`. |
| **Redirecciones** | Cadena de saltos (máx. 6), solo cabeceras, cada salto verificado contra IPs privadas. |
| **IOCs** | Extracción de `.onion`, `t.me/`, emails, BTC, XMR del cuerpo. |

**Alertas automáticas**: pide contraseña, pide contraseña sobre HTTP, envía formulario a otro dominio, dominio con menos de 90 días, VirusTotal con detecciones, acortador.

### 🧅 Tor para `.onion`

- **Detección automática** del binario Tor de Brave (Linux, macOS, Windows, snap, Flatpak).
- **Fallback 1**: abre una ventana privada con Tor en Brave.
- **Fallback 2**: arranca el Tor de Brave en segundo plano (SOCKS local en `127.0.0.1:9250`).
- **Fallback 3**: busca SOCKS ya abierto en `9050` / `9150`.
- **Verificación obligatoria**: solo se usa un puerto si `check.torproject.org` confirma `IsTor: true` **y** una `.onion` de prueba responde.
- Con Tor activo: **no se resuelve DNS localmente**, el nombre viaja dentro del túnel (`socks5h://`).
- **Rechazo** de `localhost` y de IPs privadas incluso con Tor.

### 🦠 Análisis de archivos adjuntos

Análisis **estático** de bytes. No abre, no ejecuta, no envía nada.

- Extensiones peligrosas: `.exe`, `.scr`, `.com`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.jse`, `.wsf`, `.hta`, `.msi`, `.lnk`, `.iso`, `.img`, `.jar`, `.apk`, `.dll`, `.one`.
- **Doble extensión** (`factura.pdf.exe`).
- **Truco Unicode** de dirección de texto (`U+202E`) en el nombre.
- **Cabecera `MZ`** (ejecutable Windows).
- **PDF** con `/JavaScript`, `/Launch`, `/OpenAction`.
- **ZIP** con `vbaProject.bin` (macros), ejecutables dentro, o **contraseña**.
- **OLE** (Office antiguo) con VBA.
- **HTML/SVG** con `atob(`, `new Blob(`, `msSaveOrOpenBlob`.
- **Entropía** por bloques (0–8; cerca de 8 sugiere cifrado o compresión).
- **Hashes**: MD5, SHA-1, SHA-256.
- **Semáforo**: 🟢 sin señales · 🟡 revisar · 🔴 alto.
- **URLs** extraídas de los bytes del archivo.
- **C2** detectado dentro de los bytes.

### 🧬 Reglas YARA

Se aplican si `yara-python` está instalado. Reglas base incluidas:

| Regla | Puntos | Qué detecta |
|---|---|---|
| `PowerShell_que_descarga` | 70 | `powershell` + `DownloadString` / `FromBase64String` / `-EncodedCommand` |
| `Macro_autoejecutable` | 60 | `AutoOpen` / `Document_Open` + `Shell` |
| `HTML_que_fabrica_archivos` | 50 | `atob(` + `new Blob` + `createObjectURL` |
| `Envio_a_bot_de_Telegram` | 70 | `api.telegram.org/bot` |

Puedes añadir tus propias reglas en `~/.analyzer_bec/reglas.yar`.

### 🎯 Detección de canales C2

Se leen **sin ejecutarse**, y se decodifican `atob()` en base64 para inspeccionar el contenido.

| Patrón | Riesgo |
|---|---|
| Bot de Telegram (`api.telegram.org/bot<id>:<token>`) | 85 |
| Token de bot (`12345678:AA…`) | 85 |
| `chat_id` | 85 |
| Webhook de Discord | 85 |
| `<form action="http://externo">` | 85 |
| Túnel (`ngrok.io`, `ngrok-free.app`, `trycloudflare.com`, `workers.dev`) | 85 |
| IP con puerto (`http://1.2.3.4:8080`) | 85 |

### 🕸️ Grafo (Cytoscape.js)

- **Nodos**: `email`, `domain`, `ip`, `url`, `file`, `c2`, `onion`, `telegram`, `btc`, `xmr`, `persona`, `empresa`, `telefono`.
- **Aristas** con etiqueta y tipo (`bec`, `payload`, `infra`).
- **Color por tipo**, **borde por riesgo** (rojo ≥ 70, naranja 40–69).
- **Pulsar nodo** → detalles (ID, tipo, valor, riesgo, fuentes, primera vez, meta).
- **Botón Enriquecer** → DNS + WHOIS + VT + Shodan sobre el nodo seleccionado.
- **Camino más corto** entre dos nodos (BFS).
- Máximo 150 nodos visibles; los de mayor riesgo primero.

### 📊 Métricas

- **Relojes analógicos SVG** (0–100): riesgo medio, % riesgo alto, % canales C2, % confirmados.
- **Radar SVG**: cuanto más al centro, más peligroso. Ángulo por tipo. Anillo blanco = visto en las últimas 24 h. Pulso = riesgo alto. Top 5 numerado.
- **Gráficas Plotly**: gauge, heatmap (fuente × nivel), dona (tipo), histograma (riesgo por tipo), barras (top peligrosos), histograma de puntuaciones, sunburst, treemap, scatter (aparición × riesgo), línea de crecimiento temporal, barras por dominio / TLD / nodos más conectados / canales C2 / archivos / autenticación.
- Cada gráfica tiene: **pantalla completa**, **más grande/más pequeño**, **restablecer**, **PNG**, **CSV**, **cambiar colores**, **barras o línea**, **tabla de números** y **lectura automática**.

### 📈 Timeline

Scatter temporal de cada indicador: cuándo apareció y con qué riesgo. Barra horizontal con el riesgo por IOC.

### 💾 Exportación

- **JSON**: análisis completo (nodos, aristas, hallazgos BEC, cabeceras).
- **CSV** de todos los datos.
- **CSV** de lista de bloqueo (solo riesgo ≥ 70).
- **TXT**: informe legible para adjuntar a un correo.
- Todo con **prevención de fórmulas** (`=`, `+`, `-`, `@` → prefijadas con `'`).

### 🧰 Otras pestañas

- **🧭 Guía** — 3 pasos + leyenda.
- **📧 Analizar email** — pegar/subir `.eml`, ver hallazgos, ir a Grafo / C2 / BEC.
- **🦠 Analizar archivo o correo** — soltar cualquier archivo (máx. 20 MB).
- **🧠 Laboratorio** — banco de pruebas.
- **🧬 YARA y vigilancia** — reglas y observación continuada.
- **📑 Informes** — generación de informes.
- **🌍 Panorama** — vista global.
- **🚨 Resumen** — veredicto y hallazgos clave.
- **🕷️ Spider** — vista de red extendida.
- **🧰 Herramientas** — utilidades sueltas.
- **🎓 Autodefensa** — guía para el usuario final.
- **⚙️ Ajustes** — VT key, Shodan key, dominio legítimo, exportar, INCIBE-CERT.

---

## 🚦 Scoring de riesgo

Cada nodo recibe una puntuación de **0 a 100**:

| Puntuación | Nivel | Borde en el grafo |
|---|---|---|
| ≥ 70 | 🔴 Alto | Rojo |
| 40–69 | 🟠 Medio | Naranja |
| < 40 | 🟢 Bajo | Por defecto |

**Dominios:**

| Señal | Puntos |
|---|---|
| TLD sospechoso | +30 |
| Palabra clave phishing (`secure`, `verify`, `login`, `account`, `update`, `support`) | +20 |
| Lookalike de tu dominio legítimo (ratio 0,75–1,0) | +40 |
| Dominio de más de 30 caracteres | +10 |

**URLs:**

| Señal | Puntos |
|---|---|
| Extensión peligrosa en la URL | +40 |
| Palabra clave phishing en la URL | +20 |

**Archivos**: 60 por extensión peligrosa, 70 por `MZ` sin extensión de ejecutable, 50 por macro VBA, 40 por doble extensión, etc.

El riesgo final de un nodo es el **máximo** entre todas las fuentes que lo observaron.

---

## 🧱 Stack técnico

| Capa | Tecnología |
|---|---|
| **UI** | [Dash](https://dash.plotly.com/) (Python) |
| **Gráficas** | [Plotly](https://plotly.com/python/) |
| **Grafo** | [Cytoscape.js](https://js.cytoscape.org/) vía [dash-cytoscape](https://dash.plotly.com/cytoscape) |
| **Datos** | pandas |
| **HTTP** | requests (+ PySocks para Tor) |
| **DNS** | dnspython + DoH (`1.1.1.1` / `8.8.8.8`) |
| **WHOIS/RDAP** | python-whois + `rdap.org` |
| **TLS** | stdlib `ssl` |
| **IMAP** | stdlib `imaplib` |
| **Email** | stdlib `email` (BytesParser) |
| **YARA** | yara-python (opcional) |
| **Tor** | binario de Brave, o `tor` del sistema |

**Sin base de datos.** Sin servidor. Sin telemetría. Todo corre en `127.0.0.1`.

---

## 📦 Instalación

### Requisitos previos

- **Python 3.9 o superior** (`python --version`)
- **pip** actualizado (`python -m pip install --upgrade pip`)
- **Git** (opcional, para clonar el repo)
- **Brave** (opcional, solo si vas a observar `.onion` con Tor)
- **`tor`** del sistema (opcional, alternativa a Brave para `.onion`)

### 1. Clonar el repositorio

```bash
git clone https://github.com/Condor2026/Atenea_BEC
cd Atenea_BEC
```

Si no usas Git, descarga el ZIP desde GitHub y descomprímelo.

### 2. Crear un entorno virtual (recomendado)

```bash
python -m venv venv

# Linux / macOS
source venv/bin/activate

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Windows (CMD)
venv\Scripts\activate.bat
```

### 3. Instalar dependencias obligatorias

```bash
pip install dash dash-cytoscape plotly pandas "requests[socks]" python-whois dnspython
```

**Qué es cada una y para qué la usa Atenea_BEC:**

| Paquete | Versión | Para qué sirve |
|---|---|---|
| **`dash`** | ≥ 2.0 | Framework web local. Levanta el panel en `127.0.0.1:8050`. |
| **`dash-cytoscape`** | ≥ 0.3 | Componente del grafo interactivo (Cytoscape.js dentro de Dash). |
| **`plotly`** | ≥ 5.0 | Todas las gráficas de la pestaña Métricas y Timeline. |
| **`pandas`** | ≥ 1.3 | Tablas, agrupaciones, exportación CSV. |
| **`requests[socks]`** | ≥ 2.25 | Cliente HTTP para enriquecer nodos y observar URLs. El extra `[socks]` instala **PySocks**, necesario para Tor. |
| **`python-whois`** | ≥ 0.9 | Consultas WHOIS (dominio, registrador, fechas). Alternativa a RDAP. |
| **`dnspython`** | ≥ 2.0 | Resolución DNS (A, MX, NS, TXT) cuando no se usa DoH. |

> **Nota sobre `requests[socks]`:** las comillas son importantes en bash/zsh porque `[` y `]` son caracteres especiales. En PowerShell también van entre comillas.

> **Nota sobre `dnspython`:** Atenea_BEC usa **DoH** (DNS over HTTPS) contra Cloudflare (`1.1.1.1`) y Google (`8.8.8.8`) como primera opción. `dnspython` es el *fallback* cuando DoH falla o cuando se hace un lookup explícito desde el grafo.

### 4. Dependencias opcionales

```bash
# Reglas YARA (detección de patrones en archivos adjuntos)
pip install yara-python

# PySocks explícito (ya viene con requests[socks], pero por si acaso)
pip install PySocks
```

| Paquete | Para qué sirve |
|---|---|
| **`yara-python`** | Aplica reglas YARA a los bytes de los adjuntos. Sin él, la sección YARA no detecta nada. |
| **`PySocks`** | Cliente SOCKS5. Sin él, la observación con Tor falla con un mensaje claro. |

**Comprobar que se instaló bien:**

```bash
python -c "import yara; print('YARA OK', yara.__version__)"
python -c "import socks; print('PySocks OK')"
```

### 5. Configurar Tor (solo si vas a observar `.onion`)

**Opción A — Brave (recomendado, más simple)**

1. Instala [Brave](https://brave.com/download/).
2. Abre una **ventana privada con Tor** (menú → *Nueva ventana privada con Tor*).
3. Espera a que conecte (verás el icono de Tor en la barra).
4. Atenea_BEC detectará el binario de Tor de Brave automáticamente.

**Opción B — Tor del sistema**

```bash
# Debian / Ubuntu
sudo apt install tor

# macOS (Homebrew)
brew install tor

# Fedora
sudo dnf install tor

# Arch
sudo pacman -S tor
```

Arranca Tor en segundo plano:

```bash
tor &
```

Atenea_BEC lo encontrará en `127.0.0.1:9050`.

> **Verificación:** con Tor activo, la app llama a `check.torproject.org` y a una `.onion` de prueba. Solo usa el SOCKS si **ambas** confirman que sale por Tor.

### 6. Configurar API keys (opcional)

Ninguna es obligatoria. Sin ellas, la app funciona, pero pierdes esas fuentes:

| Variable | Para qué | Dónde conseguirla |
|---|---|---|
| `VT_API_KEY` | VirusTotal (dominio, IP, URL, archivo) | [virustotal.com](https://www.virustotal.com/gui/my-apikey) — gratis con límite de 4 req/min |
| `SHODAN_API_KEY` | Shodan (puertos, CVEs, org) | [shodan.io](https://account.shodan.io/) — plan gratuito limitado |

Sin `SHODAN_API_KEY`, la app usa **`internetdb.shodan.io`** (gratis, sin clave, datos básicos: puertos, hostnames, tags, CVEs).

**Pasar la clave por variable de entorno:**

```bash
# Linux / macOS
export VT_API_KEY="tu_clave_aqui"
export SHODAN_API_KEY="tu_clave_aqui"

# Windows PowerShell
$env:VT_API_KEY="tu_clave_aqui"
$env:SHODAN_API_KEY="tu_clave_aqui"
```

O bien desde la UI: **⚙️ Ajustes** → pegar la clave → **💾 Guardar**.

### 7. Lanzar la aplicación

```bash
python Atenea_BEC.py
```

Se abre el panel en:

```
http://127.0.0.1:8050
```

**Si el puerto 8050 está ocupado:**

```bash
python Atenea_BEC.py --port 8051
```

### 8. Verificar que todo va

1. La UI carga en `http://127.0.0.1:8050`.
2. Pestaña **🧭 Guía** muestra los 3 pasos.
3. Pestaña **🧬 YARA** muestra las reglas base (si instalaste `yara-python`).
4. Pestaña **🔎 Observar URL** → pega `https://example.com` → **Observar** → debe devolver IP, TLS, cabeceras y DNS.
5. Pestaña **📬 Buscar en buzón** → si tienes IMAP, prueba con `imap.gmail.com`, puerto `993`, tu email y una contraseña de aplicación.

### 9. Solución de problemas

| Síntoma | Causa probable | Solución |
|---|---|---|
| `ModuleNotFoundError: No module named 'dash'` | No se instaló en el venv activo | `pip install dash` con el venv activado |
| `ImportError: No module named 'socks'` | Falta PySocks | `pip install PySocks` |
| `ValueError: Falta una pieza de Python… PySocks` al activar Tor | Falta PySocks | `pip install PySocks` y reiniciar la app |
| Tor no conecta | Brave no está abierto con Tor, o `tor` no está corriendo | Abre Brave → ventana privada con Tor, o `tor &` |
| `Address already in use` | Puerto 8050 ocupado | `python Atenea_BEC.py --port 8051` |
| YARA no detecta nada | No se instaló `yara-python` | `pip install yara-python` |
| VirusTotal devuelve `HTTP 429` | Límite de la API gratuita | Espera 1 minuto o pon una clave con más cupo |
| IMAP devuelve `LOGIN failed` | Contraseña principal en vez de contraseña de aplicación | Crea una contraseña de aplicación (Gmail/Outlook) |

---

## 🚀 Uso rápido

```bash
python Atenea_BEC.py
```

Se abre un panel Dash en `http://127.0.0.1:8050`. Tres pasos:

### 1. Carga el correo

- **Opción A**: sube un `.eml` en **🦠 Analizar archivo o correo**.
- **Opción B**: conecta tu buzón en **📬 Buscar en buzón** (IMAP + contraseña de aplicación) y busca.

### 2. Mira los IOCs

Ve a **🕸️ Grafo**. Los dominios rojos (riesgo ≥ 70) y los canales C2 (estrella roja) son lo primero que hay que mirar.

### 3. Enriquecer

Pulsa un nodo y luego **🔍 Enriquecer**. Se consultan DNS, WHOIS/RDAP, TLS, VirusTotal, Shodan.

---

## 🧅 Tor (para `.onion`)

La observación de `.onion` es **obligatoria por Tor** (no hay otra forma de resolverlos). Atenea_BEC lo detecta y te avisa.

**Requisitos**:

1. Tener Brave instalado, **o** un Tor accesible en `127.0.0.1:9050` / `127.0.0.1:9150`.
2. Marcar la casilla **«Usar Tor»** al observar la URL.

**Qué hace la app**:

- Busca el binario de Tor de Brave.
- Si no lo encuentra, abre una ventana privada de Brave con Tor.
- Si no, arranca el binario de Brave en segundo plano.
- Verifica con `check.torproject.org` + `.onion` de prueba.
- Solo entonces navega.

Sin Tor activo, intentar observar una `.onion` da error explícito.

---

## 🌐 i18n

La interfaz está en **español** e **inglés**. Cambia el idioma en la esquina superior derecha. Los textos de la UI se traducen en vivo; los datos (nombres de nodos, cabeceras) se muestran tal cual vienen.

---

## ⚙️ Configuración

En **⚙️ Ajustes**:

| Campo | Qué hace |
|---|---|
| **VirusTotal API Key** | Habilita `vt_lookup` (dominio, IP, URL, archivo). Sin clave, VT se omite. |
| **Shodan API Key** | Opcional. Sin clave se usa `internetdb.shodan.io` (gratis, datos limitados). |
| **Dominio legítimo** | Dominio de tu empresa; se usa para detectar *lookalikes* y *display name spoofing*. Por defecto: `empresa-victima.com`. |

También se puede pasar la VT key por variable de entorno:

```bash
export VT_API_KEY="tu_clave"
```

Los ajustes y reglas YARA se guardan en:

```
~/.analyzer_bec/
├── reglas.yar
└── tor/
```

---

## 🔒 Datos y privacidad

- **Todo vive en RAM**. Solo se guarda lo que tú exportes o lo que descargues.
- **Cero telemetría**. Nada se envía a servidores del autor.
- Las consultas externas (VirusTotal, Shodan, urlscan, Wayback, crt.sh, RDAP) son las mínimas para enriquecer un nodo, y solo cuando **tú** lo pides.
- Con Tor activo, **no se resuelve DNS localmente**: el nombre viaja dentro del túnel.
- Las URLs observadas **no se ejecutan**: solo se lee el cuerpo como texto.
- Los archivos **no se abren**: solo se leen bytes y se calcula entropía, hashes y coincidencias YARA.

---

## ⚖️ Uso ético y legal

**Solo sobre correos recibidos o reportados.** No sobre buzones ajenos, no sobre correos interceptados, no sobre datos de terceros sin consentimiento.

Atenea_BEC **no escanea**, **no vulnera**, **no extrae** nada de un servidor objetivo. Lo único que hace contra una URL es un `GET` (con `HEAD` para seguir saltos) y consultas a fuentes públicas.

Cumple con:

- Solo analiza lo que el usuario ya tiene.
- No automatiza ataques.
- No evade controles de acceso.
- No envía muestras a terceros sin pedirlo.
- No ejecuta el contenido de los adjuntos.
- No abre conexiones a IPs privadas o reservadas.

**Reportar a INCIBE-CERT**: el botón de la pestaña de Ajustes abre un correo pre-rellenado a `incidencias@incibe-cert.es`. Adjunta el `.eml` original y el informe `.txt` generado.

---

## 📁 Estructura

```
Atenea_BEC/
├── Atenea_BEC.py        # Aplicación completa (Dash + lógica)
├── README.md
└── requirements.txt

~/.analyzer_bec/         # Config local (creada al primer uso)
├── reglas.yar           # Reglas YARA del usuario
└── tor/                 # DataDirectory de Tor
```

### `requirements.txt` sugerido

Crea este archivo en la raíz del repo para instalación en un solo paso:

```
dash>=2.0
dash-cytoscape>=0.3
plotly>=5.0
pandas>=1.3
requests[socks]>=2.25
python-whois>=0.9
dnspython>=2.0
```

Y luego:

```bash
pip install -r requirements.txt
```

**Opcionales** (añádelos a mano si los quieres):

```
yara-python>=4.3
PySocks>=1.7
```

---

## ⚠️ Limitaciones

- **No es un antivirus**. Es una herramienta de triaje y observación.
- Un dominio con riesgo bajo **no** es garantía de seguridad.
- Un certificado TLS válido **no** significa que el sitio sea de fiar.
- La heurística de *lookalike* compara cadenas, no semántica.
- **No** desofusca JavaScript en páginas observadas: solo lee el HTML.
- **No** ejecuta muestras: el análisis de archivos es estático.
- Las APIs externas (VT, Shodan, urlscan, Wayback, crt.sh) pueden fallar o cambiar.
- El Tor de Brave depende de que Brave esté instalado y actualizado.

**Ninguna señal ≠ seguro.** Ninguna alerta ≠ comprometido. Es evidencia para una decisión humana.

---

## 🤝 Contribuir

- **Issues** con falsos positivos, falsos negativos o ideas: bienvenidos.
- **Reglas YARA** nuevas: mejor si van acompañadas de una muestra (ofuscada o descrita) en el issue.
- **PRs**: por favor, mantén el estilo y añade tests donde puedas.

---

## 📄 Licencia

MIT © [CONDOR2026](https://github.com/Condor2026)

---

## 👤 Autor

**CONDOR2026** — OSINT, Python, Threat Intelligence.

<p align="center">
  <sub>🦇 <b>Atenea_BEC</b> · Mira · No pulses · Verifica</sub><br>
  <sub>⚡ Defensa, no ataque</sub>
</p>
