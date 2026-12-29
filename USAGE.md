# 📖 Guía de uso

## 📁 Casos
Crea un caso por investigación: **Nuevo**, **Copiar**, **Papelera**. Guarda las notas con **Guardar notas**.

## 🦠 Analizar un correo
1. Guarda el mensaje como `.eml` sin abrir adjuntos.
2. Súbelo en **Analizar archivo o correo**. Se añade al caso abierto.
3. Revisa el veredicto, los enlaces ocultos y las huellas.

## 📧 Analizar una dirección
Escribe `nombre@dominio.com`. No se envía ningún correo. Con cuentas gratuitas se puede saber muy poco.

## 🔎 Observar una URL
- Sin Tor, la web ve la IP con la que sales.
- Para `.onion`, marca **Usar Tor con Brave**.
- No observes enlaces con tokens o datos personales.

## 🕸️ Grafo
Pulsa un nodo y usa las transformaciones: dominio, DNS, subdominios, Shodan. Puedes añadir nodos, unirlos, buscar el camino más corto y exportar a PNG o GraphML. Dibuja como máximo 150 nodos, los de mayor riesgo.

> Las transformaciones consultan servicios externos y **no usan Tor**.

## 🆘 Si ya caíste
Avisa a tu banco, cambia contraseñas desde otro equipo, activa la verificación en dos pasos y denuncia a la policía. En España, el 017 de INCIBE orienta.

## 📬 Buscar en el buzón
Usa una **contraseña de aplicación**, no la principal. La conexión abre la carpeta en solo lectura. Desconecta al terminar.

## 📝 Informes
En **Ajustes** puedes descargar el informe `.txt` y exportar JSON. En **Métricas**, la lista de bloqueo `.csv`: revísala antes de aplicarla.

## 🚦 Cómo leer el semáforo
| Color | Significado | Qué hacer |
|---|---|---|
| 🔴 | Señales fuertes | No abras ni respondas |
| 🟡 | Algo no cuadra | Verifica por otro canal |
| 🟢 | Sin señales | Mantén la precaución |

## ⏻ Cerrar
Usa **Apagar** o `Ctrl+C`. **Reiniciar análisis** y **Vaciar mapa** borran los datos del caso abierto.
