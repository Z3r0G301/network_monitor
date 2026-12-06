# Network Monitor

Monitor local de disponibilidad de hosts con ICMP, ARP y TCP. Incluye una
interfaz web HTTPS, historial en SQLite, filtros para el inventario y una vista
de topología lógica en tiempo real.

## Capacidades

- Descubrimiento adaptativo de hosts y comprobaciones periódicas de destinos ya
  observados.
- Priorización de reintentos, estados `UP`, `RETRYING` y `DOWN`, y retención de
  eventos.
- Interfaz web con inventario, búsqueda avanzada, configuración de solo lectura
  y una vista de topología mediante SSE.
- Administración local con autenticación, sesiones seguras y protección CSRF.
- Servicio systemd de ejemplo y pruebas de Python y Node.js.

## Puesta en marcha local

Este repositorio no contiene configuraciones, resultados, certificados ni bases
de datos de ningún despliegue. Cree una base nueva y use valores apropiados para
su propia red autorizada:

```bash
mkdir -p data tls
python3 -m backend.app \
  --bind 127.0.0.1 \
  --port 8088 \
  --network 192.0.2.0/24 \
  --interface eth0 \
  --tls-cert tls/server.crt \
  --tls-key tls/server.key
```

`192.0.2.0/24` y `eth0` son valores de documentación. Sustitúyalos por el
segmento y la interfaz que esté autorizado a monitorizar. El servidor exige un
certificado y una clave TLS válidos; no ofrece un modo HTTP alternativo.

Para ejecutar como servicio, adapte
[`soc-icmp-monitor.service`](soc-icmp-monitor.service) a sus rutas, usuario,
interfaz, segmento y materiales TLS antes de instalarlo. La plantilla usa
`/opt/network-monitor`, `/var/lib/network-monitor` y `/etc/network-monitor`.

## Pruebas

```bash
python3 -m unittest discover -s tests -v
node --test tests/test_queries.js tests/test_settings.js tests/test_auth_ui.js tests/test_topology.js
```

## Datos locales

Las bases SQLite, resultados de descubrimiento, inventarios, bitácoras,
certificados, archivos `.env` y registros se excluyen mediante `.gitignore`.
No los añada al control de versiones ni los publique.

## Contribución segura

Lea [`agents.md`](agents.md) antes de cambiar el proyecto. En particular, un
segmento de red se considera autorizado solo cuando una persona operadora lo
configura y habilita explícitamente; una ruta, vecino o dirección observados no
autorizan un nuevo sondeo. Las funciones que actualizan la interfaz en vivo
deben preservar foco, borradores y estado de interacción del navegador.
