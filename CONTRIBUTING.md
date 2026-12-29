# 🤝 Cómo contribuir

1. Haz un fork y crea una rama (`mejora/nombre`).
2. Mantén el enfoque **defensivo**: no se aceptan funciones ofensivas.
3. No incluyas correos reales, muestras de malware, claves ni casos.
4. Comprueba que compila: `python -m py_compile Atenea_BEC.py analizador_eml.py`
5. Abre un pull request explicando qué cambia y cómo lo probaste.

## 🐛 Informar de errores
Abre una incidencia con: qué hiciste, qué esperabas, qué pasó, sistema operativo y el mensaje de la terminal. Borra antes cualquier dato personal. Los fallos de seguridad van por [SECURITY.md](SECURITY.md).

## 💡 Proponer mejoras
Explica el problema que resuelve y si envía datos a algún servicio externo.

## 🎨 Estilo
- Python claro y comentado, textos en español.
- Interfaz legible: letra grande, contraste alto y frases cortas.
- Nunca ejecutar contenido analizado.

## ✅ Antes del pull request
- [ ] Compila sin errores
- [ ] Probado con datos inventados (dominios `.test` o `example.com`)
- [ ] Documentación actualizada
