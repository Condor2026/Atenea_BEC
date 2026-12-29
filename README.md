# 🦉 Atenea BEC

![Python](https://img.shields.io/badge/Python-3.9+-0a6cff) 
![Uso](https://img.shields.io/badge/Uso-Defensivo-e3002b) 
![Licencia](https://img.shields.io/badge/Licencia-MIT-0a6cff) 
![Estado](https://img.shields.io/badge/Estado-Beta-orange)

**Panel local para analizar correos, enlaces y archivos sospechosos.** Pensado para autodefensa frente a phishing, fraude del correo corporativo (BEC) y malware.

> 🛡️ **Mira · No pulses · Verifica**

## ✨ Qué hace

| Sección | Para qué sirve |
|---|---|
| 📧 Analizar email | Reputación de una dirección: dominio, imitación de marcas, SPF/DMARC |
| 🦠 Analizar archivo o correo | Análisis estático de `.eml` y archivos, huellas y VirusTotal |
| 📬 Buscar en buzón | Búsqueda por IMAP en modo solo lectura |
| 🔎 Observar URL | Cabeceras, DNS, registro, certificados, acortadores y Tor con Brave |
| 🕸️ Grafo | Mapa de relaciones con transformaciones, filtros y exportación |
| 🎯 C2 · 📧 BEC · 📈 Timeline · 📊 Métricas | Indicadores, hallazgos y gráficos |
| 🎓 Autodefensa | Guía, banderas rojas y plantillas de reporte |
| 🧰 Herramientas | Prueba de Tor, SPF/DMARC, búsqueda entre casos y desarmado de enlaces |
| 📁 Casos | Investigaciones separadas con notas y guardado automático |

## 🚀 Inicio rápido

```bash
git clone https://github.com/Condor2026/atenea-bec.git
cd atenea-bec
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python Atenea_BEC.py
```

Abre la dirección que muestra la terminal. Usuario: cualquiera. Contraseña: la que se imprime en cada arranque.

## 📚 Documentación

- [Instalación](docs/INSTALACION.md)
- [Guía de uso](docs/USO.md)
- [Analizador de correos independiente](docs/ANALIZADOR_EML.md)
- [Privacidad](docs/PRIVACIDAD.md) · [Seguridad](SECURITY.md)
- [Cómo contribuir](CONTRIBUTING.md) · [Cambios](CHANGELOG.md)

## ⚠️ Límites

- Son **reglas orientativas**: que no haya señales **no significa que sea seguro**.
- No es un antivirus ni un sandbox. No ejecuta los archivos.
- Proyecto en beta: varias funciones no se han probado a fondo.

## ⚖️ Uso responsable

Analiza solo correos propios o con permiso. Defenderse no es atacar.

## 👤 Autor

[@Condor2026](https://github.com/Condor2026) · Desarrollado con ayuda de IA (Claude).
