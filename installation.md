# 🛠️ Instalación

## Requisitos
- Python 3.9 o superior.
- Linux recomendado. El cierre de sesiones anteriores y la detección del Tor de la ventana de Brave solo funcionan en Linux.
- Opcional: navegador Brave (para Tor).

## Pasos
```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python Atenea_BEC.py
```

## Claves opcionales
```bash
export VT_API_KEY="tu_clave"
export SHODAN_API_KEY="tu_clave"
```
También se pueden poner en **Ajustes** (se olvidan al cerrar). Sin clave de Shodan se usa InternetDB, para uso no comercial.

## Problemas frecuentes
| Síntoma | Solución |
|---|---|
| No pide contraseña o la rechaza | Recarga la página y usa la de la terminal |
| Puerto 8050 ocupado | El programa elige otro: mira la terminal |
| Falla Tor | Abre en Brave una ventana con Tor y pulsa **Probar Tor** |
| Falta PySocks | `pip install "requests[socks]"` |
| Cierro y sigue ocupado | Usa `Ctrl+C` o **Apagar**, no `Ctrl+Z` |
