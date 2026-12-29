# 🛡️ Política de seguridad

## Versiones con soporte
| Versión | Correcciones |
|---|---|
| 0.1.x | ✅ |

## 🔒 Informar de una vulnerabilidad
**No abras una incidencia pública.** Entra en la pestaña **Security** del repositorio y pulsa **Report a vulnerability**.

Incluye:
- Versión, sistema operativo y versión de Python.
- Pasos para reproducirla y efecto observado.
- Una propuesta de solución, si la tienes.

No envíes correos reales, claves ni datos de terceros. Es un proyecto personal: se revisará en cuanto sea posible, sin plazos garantizados. Se agradece esperar a la corrección antes de hacerlo público.

## 🎯 Dentro del alcance
- Ejecución de código al analizar un correo, archivo o URL.
- Acceso al panel sin contraseña.
- Peticiones a la red interna a través de **Observar URL**.
- Filtración de claves, contraseñas o casos.

## 🚫 Fuera del alcance
- Fallos de servicios externos (VirusTotal, Shodan, Tor, Brave).
- Falsos positivos o negativos: usa la plantilla de resultado equivocado.
- Instalaciones expuestas a internet, un uso no previsto.

## 🧱 Cómo se protege
- Escucha solo en `127.0.0.1`, con contraseña nueva en cada arranque.
- Análisis estático: no ejecuta adjuntos.
- Buzón IMAP en solo lectura.
- Rechazo de peticiones desde otros orígenes.

## ⚠️ Limitaciones conocidas
- No ha pasado una auditoría de seguridad.
- Los casos se guardan sin cifrar.
- La protección frente a redirecciones a la red interna no es total.
- Usar Tor desde el panel no equivale al anonimato de un navegador Tor.

## ✅ Recomendaciones
- No ejecutes el panel como `root` o administrador.
- Mantén Python y las dependencias actualizados.
- Analiza muestras peligrosas en una máquina aislada.
