# 📝 Registro de cambios

## [0.1.0] - 2026-12 · Primera versión (beta)

Nace de unir dos herramientas: un **analizador visual de campañas BEC** y un **panel OSINT pasivo** que solo guardaba en memoria. Durante el desarrollo se llamó *panel unificado* y *Analyzer BEC*; el nombre final es **Atenea BEC**.

---

### ✨ Añadido

#### 📧 Correos, archivos y direcciones
- Sección única **Analizar archivo o correo** para `.eml` y cualquier archivo.
- Veredicto automático y lectura de correos HTML y adjuntos `.html`, `.js` y `.svg`.
- Detección de **enlaces ocultos**, dominios con letras que imitan otras, enlaces a IP y acortadores.
- Análisis estático de archivos: ejecutables disfrazados, doble extensión, nombres invertidos, macros, PDF con acciones y comprimidos peligrosos.
- Huellas **MD5, SHA-1 y SHA-256**, entropía y extracción de enlaces del contenido.
- Sección **Analizar email** para direcciones: desechables, imitación de marcas, dominio nuevo o inexistente, SPF/DMARC y VirusTotal.
- Script independiente **`analizador_eml.py`**: puntuación, cuatro niveles de riesgo, salida en texto y JSON, uso como módulo y comprobación opcional de la edad del dominio.

#### 🔎 Observar URL
- Captura de título, redirecciones, IP, certificado y subdominios.
- Alertas de formularios que piden contraseña o envían datos a otra web.
- Cabeceras, protecciones que faltan, DNS, registro y caducidad del dominio.
- Shodan, VirusTotal, urlscan y Wayback Machine.
- Seguimiento de **enlaces acortados** y destinos escritos en la página.
- Datos parciales cuando la web no responde y DNS seguro de respaldo.
- Direcciones **`.onion`** y navegación por **Tor con Brave**, solo si marcas la casilla, comprobando antes la salida.

#### 🕸️ Grafo
- Iconos por tipo, búsqueda, enfoque, filtros por tipo y riesgo, y cinco formas de ordenar.
- Transformaciones: dominio, DNS, subdominios y Shodan.
- Nodos manuales (personas, empresas, teléfonos), unión de nodos y camino más corto.
- Marcado como malicioso o de confianza y exportación a PNG y GraphML.

#### 📊 Investigación
- Detección de **canales C2 y exfiltración**: bots de Telegram, webhooks de Discord, formularios externos, túneles temporales e IP con puerto.
- Métricas con medidor de riesgo, gráficos solares, de bloques, barras, calor, flujo, radar y entropía.
- Lista de bloqueo en CSV e informe en texto.

#### 📁 Casos
- Casos separados: crear, copiar, papelera, notas y búsqueda entre todos.
- Guardado automático que se conserva al actualizar el programa.

#### 🎓 Autodefensa y 🧰 Herramientas
- Guía para guardar un `.eml` sin riesgo, banderas rojas, legalidad, límites y plantillas de reporte.
- Prueba de Tor, revisión SPF/DMARC y desarmado de enlaces.

#### 🎨 Interfaz
- Fondo de **red neuronal animada** que se puede apagar.
- Tema rojo y azul eléctrico, barra de botones ordenada y banner.
- Letra grande, más interlineado y semáforos de color.
- Botón **Apagar**.

---

### 🔄 Cambiado
- *Archivos sospechosos* y *Cargar correo* se fusionan en una sola sección.
- La información ya no vive solo en memoria: se guarda en casos.
- El fondo anterior se sustituye por la red neuronal interactiva.

### 🐛 Corregido
- El buzón IMAP marcaba los correos como leídos.
- Los correos solo en HTML se analizaban sin sus enlaces.
- El destinatario de INCIBE-CERT era incorrecto.
- Campos de texto ilegibles y recortados.
- El mapa crecía sin parar.
- El puerto quedaba ocupado por una sesión anterior.
- Los errores de Tor no explicaban la causa.
- Una conexión cortada dejaba la observación sin ningún dato.
- Una pestaña antigua se quedaba sin responder sin avisar.
- Un caso dañado podía impedir el arranque.

### 🔒 Seguridad
- Acceso local con contraseña nueva en cada arranque.
- Desactivado el modo depuración.
- Bloqueo de direcciones internas al observar URL.
- Las claves de API ya no se devuelven al navegador ni se guardan.
- Rechazo de peticiones de otras webs y cabeceras de protección.
- Límite de tamaño de subida.
- Corregida una expresión que podía congelar el análisis con texto preparado.
- Carpeta de casos accesible solo para tu usuario.

---

### ⚠️ Problemas conocidos
- Los casos no están cifrados.
- Varias funciones no se han probado a fondo en el navegador.
- El cierre de sesiones anteriores y la detección del Tor de Brave solo funcionan en Linux.
- El mapa dibuja como máximo 150 nodos.
- El traductor de idioma no cubre las secciones nuevas.
