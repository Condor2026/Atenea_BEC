# 🧪 analizador_eml.py

Análisis estático de correos en español e inglés. Solo usa la librería estándar.

## Terminal
```bash
python analizador_eml.py correo.eml
python analizador_eml.py correo.eml --json informe.json --txt informe.txt
cat correo.eml | python analizador_eml.py -
```
`--edad-dominios` consulta `rdap.org` para detectar dominios recientes. Es la única opción que usa la red.

## Como módulo
```python
from analizador_eml import AnalizadorEmail

an = AnalizadorEmail()
r = an.analizar_archivo("correo.eml")
print(r["nivel"], r["puntuacion"])
print(an.a_texto(r))
```

## Puntuación
| Puntos | Nivel |
|---|---|
| 0–24 | Bajo |
| 25–49 | Medio |
| 50–74 | Alto |
| 75–100 | Crítico |

Revisa SPF, DKIM, DMARC, remitentes incoherentes, enlaces engañosos, posibles C2, lenguaje de urgencia y adjuntos.
