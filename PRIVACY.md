# 🔐 Privacidad

## Qué se guarda
Los casos se guardan **sin cifrar** en `~/.analyzer_bec/` y pueden contener datos personales. No se guardan claves de API ni contraseñas del buzón. Para borrarlo todo, elimina esa carpeta (incluye la papelera y las copias `.bak`).

## Qué sale de tu equipo
Solo al usar la función correspondiente:

| Servicio | Recibe |
|---|---|
| La web observada | Tu petición y tu IP (o la salida de Tor) |
| VirusTotal | URL, dominio, IP o huella de archivo |
| Shodan / InternetDB | IP |
| rdap.org, crt.sh | Dominio o IP |
| urlscan.io, archive.org | Dominio o URL |
| Cloudflare / Google DNS | Dominio, si falla el DNS del sistema |
| check.torproject.org | Comprobación de Tor |

Además hay consultas DNS y WHOIS habituales, y conexión a tu servidor IMAP si lo usas. Los archivos no se suben a VirusTotal, solo su huella.
