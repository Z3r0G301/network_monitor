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

## Docker Compose en Linux

Compose usa una imagen común para server y agent. El servicio server se inicia
por defecto e incluye el colector local; el servicio agent se inicia solo
cuando se pide explícitamente. Los colectores usan red host para poder enviar
ICMP/ARP por las interfaces reales. Esto requiere Docker Engine en Linux; el
acceso L2 desde Docker Desktop en macOS/Windows depende de la VM y no está
garantizado.

1. Copia `.env.example` a `.env`. Ajusta `SOC_UID`/`SOC_GID` al usuario Linux
   sin privilegios que poseerá los archivos TLS (ambos deben ser mayores que
   cero), y cambia `SOC_PUBLIC_ORIGIN` y `SOC_SERVER_URL` por la dirección que
   usarán el navegador y los agentes. Los binds `SOC_BIND` y `SOC_AGENT_BIND`
   quedan en localhost en la plantilla. Para acceso desde otras máquinas,
   configúralos a la IP LAN del servidor o `0.0.0.0`; restringe el firewall
   para permitir el panel solo desde la red administradora y 8443 solo desde
   los agentes autorizados. Con `network_mode: host`, los puertos se escuchan
   directamente en el host y no se configuran bajo `ports` en Compose. Ajusta
   `SOC_INTERFACE` a la interfaz física que muestra `ip -brief address`.
2. Crea o instala el certificado TLS antes de arrancar. Para una prueba local
   con IP, reemplaza la dirección en este ejemplo y en `SOC_PUBLIC_ORIGIN`:

   ```bash
   mkdir -p tls
   openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
     -subj "/CN=192.168.0.10" \
     -addext "subjectAltName=IP:192.168.0.10" \
     -keyout tls/server.key -out tls/server-leaf.crt
   chmod 600 tls/server.key
   ```

   La llave se monta como solo lectura y el proceso corre con el UID/GID del
   operador para poder leerla. Los certificados y `.env` no se copian a la
   imagen ni se versionan.
3. Valida y construye: `docker compose --env-file .env config --quiet` y
   `docker compose --env-file .env build`.
4. Inicia con `docker compose --env-file .env up -d`. Las bases viven en el
   volumen nombrado `server-data`; una instalación nueva conserva el scope de
   documentación deshabilitado. Configura y habilita scopes desde Agentes.

Las imágenes se pueden reemplazar con `docker compose --env-file .env up -d
--build`; las bases y el estado de agente sobreviven porque están en volúmenes,
y los certificados están montados desde el host. `docker compose down` conserva
los volúmenes; `docker compose down -v` los elimina. Los volúmenes no son un
respaldo: inclúyelos en el plan de copias de Docker del host antes de actualizar
esquemas. Para probar una reversión de imagen, etiqueta la imagen actual antes
de reconstruir y selecciona esa etiqueta sin recompilar:

```bash
docker image tag soc-discovery:local soc-discovery:before-update
SOC_IMAGE=soc-discovery:before-update docker compose --env-file .env up -d --no-build --force-recreate
```

Para probar cambios del repositorio sin reconstruir por cada edición:

```bash
docker compose --env-file .env -f compose.yaml -f compose.dev.yaml up -d --build
```

El override monta backend, static y `monitor.py` en modo solo lectura. Los
cambios Python requieren reiniciar el contenedor; cambios de archivos estáticos
se ven al refrescar el navegador. Ejecuta las pruebas Python y Node en el host.

### Enrolar un agente remoto en Docker

En la máquina Linux que actuará como agente, copia el repositorio y configura
`.env` con el servidor HTTPS y los UID/GID locales. Ejecuta una vez el enrolamiento
interactivo:

```bash
docker compose --env-file .env run --build --rm -it agent \
  --mode agent \
  --server https://192.168.0.10:8443 \
  --state /var/lib/network-monitor-agent/state.json \
  --enroll
```

Reemplaza la URL por la del servidor. Pega el token cuando lo solicite el prompt
oculto. El estado y la cola quedan en el volumen `agent-state`; luego inicia el
servicio persistente con `docker compose --env-file .env --profile agent up -d
agent`. En el servidor, asigna los scopes desde la ficha del agente; quedan
deshabilitados hasta que los habilites explícitamente.

Tanto server como agent reciben únicamente `CAP_NET_RAW`, requieren `ping`,
`iproute2` y `arping`, y no usan `privileged` ni `NET_ADMIN`. Un agente L2 debe
tener la interfaz física correspondiente en el host Linux. Limita el puerto
8443 en el firewall a las direcciones de los agentes enrolados.
El proceso principal sigue siendo no root; `ping` y `arping` son los únicos
binarios con file capability `CAP_NET_RAW`, necesaria para que ICMP/ARP funcionen.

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

## Modo servidor y agentes remotos

El modo predeterminado es `server`: ofrece la interfaz HTTPS y ejecuta también
el agente local `local`. Mantiene el puerto web configurado (8088 en los
ejemplos) y abre un listener TLS exclusivo para agentes en 8443. Permite ese
puerto en el firewall solo desde las máquinas agente que deban conectarse.
Ese listener no publica la interfaz web ni el inventario.

Para enrolar otra máquina:

1. En **Agentes**, pulsa **Agregar agente** con una sesión administrativa.
   El servidor muestra un token de un solo uso que vence en 15 minutos.
2. En la máquina que actuará como agente, instala este proyecto y ejecuta:

   ```bash
   python3 -m backend.app --mode agent --state /var/lib/network-monitor-agent/state.json --enroll
   ```

   Escribe la URL HTTPS del listener del servidor (por ejemplo,
   `https://192.168.0.10:8443`), pega el token cuando el prompt oculto lo pida
   y asigna un nombre. El agente verifica la huella exacta del certificado TLS
   incorporada en la invitación antes de enviar el token o su credencial.
   También se puede pasar `--server https://IP:8443`; el token sigue entrando
   por el prompt oculto y nunca por argumentos ni historial del shell.
3. El agente crea `/var/lib/network-monitor-agent/state.json` con permisos
   `0600`, conserva su cola local hasta confirmar entrega y empieza sin scopes.
   Aparecerá en **Agentes** en cuanto complete el enrolamiento.
4. Desde `/agents/{id}/scopes`, asigna sus redes. Cada scope nuevo queda
   deshabilitado; habilítalo explícitamente después de revisar CIDR, modo,
   interfaz y métodos.

La administración de un agente (nombre, scopes y revocación) ocurre desde el
servidor. Este entrega solo la configuración del agente autenticado. El agente
renueva un lease cada cinco segundos; si pierde conexión o se revoca, no inicia
sondeos nuevos una vez vencidos los 15 segundos. Los eventos del servidor se
basan en heartbeats recibidos, y no crean transiciones `DOWN` por desconexión.
La cola local pausa nuevas sondas al llegar a 9.000 observaciones pendientes y
tiene un límite de 10.000 registros o 16 MiB; la cola se reanuda al confirmar
entregas. Si el servidor no está disponible durante mucho tiempo, el agente
prioriza no perder ni duplicar observaciones frente a seguir escaneando.
La revocación invalida la credencial inmediatamente. Para reemplazar una
credencial perdida, revoca el agente en el servidor y crea una invitación
nueva. Ejecuta `python3 -m backend.app --mode agent --reset-enrollment` (con
`--state` apuntando al estado del servicio); el comando exige confirmar la
revocación, conserva el estado anterior si el nuevo enrolamiento falla y
descarta la cola de la identidad revocada al completar el reemplazo. Si rota el
certificado TLS del servidor, enrola de nuevo el agente para aprobar la nueva
huella explícitamente.

Para usar la unidad systemd, crea el directorio de estado y enrola como el
mismo usuario `network-monitor` que ejecutará el servicio:

```bash
sudo install -d -o network-monitor -g network-monitor -m 0700 /var/lib/network-monitor-agent
sudo -u network-monitor /usr/bin/python3 -m backend.app --mode agent --state /var/lib/network-monitor-agent/state.json --enroll
sudo systemctl enable --now soc-icmp-agent.service
```

La unidad usa esa misma ruta mediante `StateDirectory`; conserva el directorio
y sus permisos al actualizar el paquete. El agente no abre puertos web ni
recibe un scope por defecto. `--mode agent` omite la composición de servidor,
sus bases, TLS local y listeners. El modo servidor sigue siendo compatible con la instalación
actual y no necesita editar un JSON para enrolar máquinas.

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
preferencias globales siguen en `/settings`. Los agentes remotos se enrolan
mediante invitaciones de un solo uso y quedan administrables desde su contexto.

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
