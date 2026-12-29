<div align="center">
# 🦉 ATENEA BEC

### Panel local de autodefensa contra phishing, fraude BEC y malware en el correo
![Condor](Atenea.jpeg)

![Python](https://img.shields.io/badge/Python-3.9+-0a6cff?style=for-the-badge&logo=python&logoColor=white)
![Dash](https://img.shields.io/badge/Dash-Panel_web-e3002b?style=for-the-badge&logo=plotly&logoColor=white)
![Uso](https://img.shields.io/badge/Uso-Solo_defensivo-0a6cff?style=for-the-badge)
![Licencia](https://img.shields.io/badge/Licencia-MIT-e3002b?style=for-the-badge)
![Estado](https://img.shields.io/badge/Estado-Beta-orange?style=for-the-badge)

**🛡️ Mira · No pulses · Verifica**

</div>

---

## 📑 Índice
1. [Qué es](#-qué-es)
2. [Para quién](#-para-quién)
3. [Funciones](#-funciones)
4. [Cómo funciona](#-cómo-funciona)
5. [Instalación](#-instalación)
6. [Primer análisis](#-primer-análisis-en-4-pasos)
7. [Privacidad y seguridad](#-privacidad-y-seguridad)
8. [Estructura](#-estructura-del-repositorio)
9. [Límites](#-límites)

## 🎯 Qué es

El **BEC** (*Business Email Compromise*) es un fraude en el que alguien se hace pasar por un jefe, un proveedor o un compañero para que pagues o entregues datos. **Atenea BEC** reúne en un solo panel las comprobaciones que ayudan a detectarlo, junto con el análisis de enlaces y archivos sospechosos.

Se ejecuta **en tu equipo**. Analiza sin ejecutar adjuntos y organiza lo que encuentra en casos, mapas y gráficos.

## 👥 Para quién
- 🧑 Personas que han recibido un correo que les huele mal.
- 🏢 Pequeñas empresas que quieren comprobar antes de pagar.
- 🕵️ Estudiantes y analistas que practican investigación defensiva.

## ✨ Funciones

### 📧 Analizar email (una dirección)
Comprueba una dirección `nombre@dominio.com`: correos desechables, imitación de marcas, dominios nuevos o inexistentes, SPF/DMARC y VirusTotal.

### 🦠 Analizar archivo o correo
- Cabeceras **SPF, DKIM y DMARC** e incoherencias del remitente.
- **Enlaces ocultos**: el texto muestra una web y llevan a otra.
- Ejecutables disfrazados, doble extensión, macros, PDF con JavaScript y comprimidos peligrosos.
- Huellas MD5, SHA-1, SHA-256 y entropía.
- Semáforo 🔴🟡🟢 con motivos.

### 📬 Buscar en buzón
Búsqueda por IMAP en **solo lectura**: no marca los correos como leídos.

### 🔎 Observar URL
Título, redirecciones, cabeceras, formularios que piden contraseña, DNS, registro del dominio, certificado, Shodan, VirusTotal, urlscan y Wayback. Sigue los **acortadores** y detecta posibles canales de robo de datos. Permite usar **Tor con Brave**.

### 🕸️ Grafo de relaciones
Mapa interactivo con iconos por tipo. Transformaciones (dominio, DNS, subdominios, Shodan), nodos manuales, camino más corto, filtros y exportación a PNG o GraphML.

### 📊 Investigación
- 🎯 **Canales C2**: bots, webhooks y destinos de exfiltración vistos en el contenido.
- 📧 **Indicadores BEC** y 📈 **Timeline**.
- 📊 **Métricas**: medidor de riesgo, mapas y gráficos.

### 📁 Casos
Cada investigación por separado, con notas, guardado automático, copia, papelera, informe en texto y lista de bloqueo en CSV.

### 🎓 Autodefensa y 🧰 Herramientas
Guía para guardar un `.eml` sin riesgo, banderas rojas, plantillas para banco, soporte y denuncia, prueba de Tor, revisión SPF/DMARC, búsqueda entre casos y desarmado de enlaces.

## ⚙️ Cómo funciona

```mermaid
flowchart LR
    A[📥 Correo, archivo, URL o dirección] --> B[🔬 Análisis sin ejecutar]
    B --> C[🚦 Indicadores y riesgo]
    C --> D[📁 Caso]
    D --> E[🕸️ Grafo y métricas]
    D --> F[📝 Informe]
```

## 🚀 Instalación

```bash
git clone https://github.com/Condor2026/atenea-bec.git
cd atenea-bec
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python Atenea_BEC.py
```
Más detalles y problemas frecuentes en la [guía de instalación](docs/INSTALACION.md).

## 🧭 Primer análisis en 4 pasos
1. Arranca el panel y abre la dirección de la terminal. Usuario: cualquiera. Contraseña: la que se imprime.
2. Crea un caso con **➕ Nuevo**.
3. Sube tu `.eml` en **🦠 Analizar archivo o correo**.
4. Lee el veredicto y, ante la duda, **llama a la persona a un número que ya conozcas**.

¿Prefieres la terminal? Usa el [analizador independiente](docs/ANALIZADOR_EML.md):
```bash
python analizador_eml.py correo.eml --json informe.json
```

## 🔐 Privacidad y seguridad
- Escucha solo en `127.0.0.1` y pide contraseña nueva en cada arranque.
- Los casos se guardan **sin cifrar** en `~/.analyzer_bec/`.
- Algunas funciones consultan servicios externos: míralos en [Privacidad](docs/PRIVACIDAD.md).

## 🗂️ Estructura del repositorio
```
atenea-bec/
├── Atenea_BEC.py          # Panel web
├── analizador_eml.py      # Analizador de terminal y módulo
├── requirements.txt
├── docs/                  # Instalación, uso, analizador, privacidad
├── DISCLAIMER.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── CHANGELOG.md
└── LICENSE
```

## ⚠️ Límites
No es un antivirus ni un sandbox. Las reglas son orientativas: **que no haya señales no significa que sea seguro**. Es una beta y varias funciones no se han probado a fondo.

## 📜 Legal
Publicado bajo licencia [MIT](LICENSE). Lee el [descargo de responsabilidad](DISCLAIMER.md).

## 👤 Autor
**[@Condor2026](https://github.com/Condor2026)** · Desarrollado con ayuda de IA (Claude).
