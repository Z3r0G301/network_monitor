# Network Monitor

Monitor local de disponibilidad de hosts con ICMP, ARP y TCP. Incluye una
interfaz web HTTPS, historial en SQLite, filtros para el inventario y una vista
de topología lógica en tiempo real.

## Capacidades

- Descubrimiento adaptativo de hosts y comprobaciones periódicas de destinos ya
  observados.
- Priorización de reintentos, estados `UP`, `RETRYING` y `DOWN`, y retención de
  eventos.
- Interfaz web con Monitor global, inventario/IPAM dentro del agente, búsqueda avanzada, formularios de scopes y topología en vivo mediante SSE.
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
segmento y la interfaz que esté autorizado a monitorizar. Para crear un primer
scope apagado, use `--bootstrap-disabled`; un bootstrap CLI normal conserva la
compatibilidad con instalaciones existentes. El servidor exige un
certificado y una clave TLS válidos; no ofrece un modo HTTP alternativo.

Para ejecutar como servicio, adapte
[`soc-icmp-monitor.service`](soc-icmp-monitor.service) a sus rutas, usuario,
interfaz y materiales TLS antes de instalarlo. La plantilla usa
`/opt/network-monitor`, `/var/lib/network-monitor` y `/etc/network-monitor`;
su scope IPv4 es solo de documentación y queda deshabilitado mediante
`--bootstrap-disabled`. Una instalación
nueva no sondea una red hasta que una persona configure y habilite el scope en
Agentes → Este servidor → Scopes. La actualización de un despliegue existente conserva su scope
autorizado y su estado.

## Scopes L2 y L3

El servidor puede administrar varios segmentos IPv4. Cada uno tiene un ID
estable, un colector, un modo y un perfil limitado de sondeo. L2 requiere una
interfaz local y puede usar ICMP, ARP y TCP; solo la evidencia ARP L2 puede
asociar una MAC. L3 usa ICMP y/o TCP a través de rutas existentes y no atribuye
MAC. Los segmentos habilitados en un mismo colector no pueden solaparse.

El módulo **Agentes** refleja la propiedad real del inventario. El servidor se
registra como agente local `local`; sus scopes, hosts/IPAM, topología y eventos
se consultan dentro de `/agents/local`. La vista **Monitor** en `/` es global:
muestra la salud de agentes y las últimas actualizaciones con agente y scope de
origen, sin mezclar el inventario IPAM.

En `/agents/local/scopes`, las redes se crean y editan con formularios. El UUID
interno y el slug se generan automáticamente; no hay que elegirlos ni editar
JSON. Una red nueva queda deshabilitada y solo empieza a sondearse después de
pulsar **Habilitar** y confirmar su alcance. Guardar una red deshabilitada sí
registra una revisión runtime, pero no lanza sondas. Cambiar el CIDR, modo o
interfaz de una red activa la guarda deshabilitada para exigir esa confirmación
por separado. Los cambios requieren sesión administrativa HTTPS y protección
CSRF. Una revisión inválida o que no se aplique deja vigente la configuración
runtime anterior. Los scopes deshabilitados conservan sus hosts como `PAUSED`.

La selección de scope pertenece al agente y se conserva de forma independiente
por agente. **Hosts / IPAM** y **Topología** muestran un scope cada vez. **Eventos**
agrupa actividad del agente e indica su scope. **Configuración** del agente
muestra identidad, salud, revisión y métodos; TLS, autenticación, retención y
preferencias globales siguen en `/settings`. La entidad remota, su enrolamiento
y su transporte seguro todavía no están implementados; la interfaz no crea
agentes remotos ficticios.

Las APIs principales son `GET /api/agents`, `GET /api/agents/{agent_id}`,
`GET /api/agents/{agent_id}/state?scope_id=…`,
`GET /api/agents/{agent_id}/events?scope_id=…` y `GET /api/overview`. El stream
`/api/probes/stream?agent_id=…&scope_id=…` valida que el scope pertenezca al
agente antes de transmitir. Se mantienen `/api/state` y `/topology` para
compatibilidad; `/topology` redirige a la topología del agente local.

Cada perfil acota el tamaño del segmento, puertos TCP, tasa de descubrimiento,
concurrencia, timeout e intervalos. Un presupuesto más bajo tarda más en cubrir
el espacio de direcciones y puertos; subir la tasa o concurrencia aumenta
carga de red y del colector. La exploración L3 TCP se realiza dentro de los
puertos y candidatos configurados, nunca como un barrido ilimitado.

La migración de datos crea una copia SQLite previa a la conversión. Para
recuperar una revisión anterior, aplica de nuevo el documento de configuración
previamente guardado; para recuperar datos, detén la instancia y restaura la
copia consistente de la base operativa y la administrativa. No mezcles una
copia de una base con la otra si corresponden a revisiones distintas.

Hosts/IPAM y Topología muestran un scope a la vez. Sus snapshots y el flujo SSE
se filtran por agente y scope en el servidor. Las identidades de host,
descripciones, comprobaciones y eventos permanecen separadas entre scopes aun
si se repite una IP o MAC.

## Pruebas

```bash
python3 -m unittest discover -s tests -v
node --test tests/test_queries.js tests/test_agents.js tests/test_settings.js tests/test_auth_ui.js tests/test_topology.js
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
