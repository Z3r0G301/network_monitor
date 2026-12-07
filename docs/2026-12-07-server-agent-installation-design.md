# Diseño: instalación server y agente remoto

Fecha: 2026-12-07  
Estado: aprobado para implementación por solicitud explícita de ejecución

## Intención

Ofrecer dos modos de instalación del mismo software: servidor de control con
agente local opcional (modo existente) y agente aislado que se enrola en un
servidor. Desde Agentes, la persona administradora crea una invitación de un
solo uso; en el equipo agente se ejecuta un comando, se declara la URL/IP y
puerto del servidor y se introduce el token. El servidor registra el agente,
recibe sus heartbeats/resultados y es la fuente de su configuración.

## Objetivos

- Mantener `server` como modo predeterminado compatible con instalaciones
  existentes, incluyendo el agente local `local`.
- Añadir un modo `agent` que no exponga la UI administrativa y que se conecte a
  un servidor remoto con HTTPS.
- Hacer que Agentes genere una invitación breve, aleatoria, de un solo uso y
  revocable. No requiere editar JSON ni copiar una clave permanente.
- Fijar la identidad HTTPS del servidor usando el SHA-256 del certificado TLS
  actual incluido en la invitación; así el enrolamiento también sirve con el
  certificado autofirmado del despliegue actual aunque el servidor se alcance
  por IP.
- Después del enrolamiento, almacenar una credencial aleatoria por agente con
  permisos de modo agente, guardarla localmente con permisos restrictivos y
  almacenarla en el servidor solo como hash.
- Hacer que el servidor sea fuente de verdad de nombre, scopes, perfiles,
  enabled y revisiones del agente. Una instalación agente nueva empieza sin
  scopes y no escanea hasta recibir un scope habilitado expresamente.
- Conservar historia y descripciones en la base central: agente reintenta la
  entrega durable de observaciones y el servidor deduplica por agente, boot y
  secuencia antes de aplicar cada observación a su store central.
- Mostrar salud remota derivada de heartbeat real y llevar probes reales del
  agente al stream de telemetría del servidor.
- Añadir plantillas systemd distintas para server y agent sin instalarlas,
  habilitarlas ni reiniciar servicios durante desarrollo.

## No objetivos

- No habilitar scopes existentes ni nuevos durante enrolamiento, actualización
  del código, ni la primera conexión de un agente.
- No descubrir rutas para crear scopes; cada rango L2/L3 se asigna de forma
  explícita desde el servidor y empieza disabled.
- No introducir otros targets distintos de los scopes IPv4 actuales.
- No usar el token de invitación como credencial persistente ni permitir que
  conceda acceso a la UI administrativa.
- No instalar ni reiniciar servicios de la máquina durante esta tarea.

## Enfoques considerados

1. **Registro visual solamente.** El servidor guardaría una tarjeta remota,
   pero el proceso no obtendría configuración ni enviaría resultados. Se
   descarta porque no hace que el agente sea realmente administrable.
2. **Agente con configuración remota, heartbeat y envío de resultados.** El
   agente consulta revisiones asignadas, ejecuta localmente solo esos scopes,
   y entrega por HTTPS una cola persistente de observaciones; el servidor valida
   ownership/revisión, deduplica e ingiere. Recomendado: cumple el flujo
   completo y mantiene el almacenamiento/IPAM central.
3. **Replicar por completo las bases SQLite del agente.** Aumentaría acoplamiento
   a esquemas internos, conflictos y riesgo de duplicar identidades/historia.
   Se descarta frente a un protocolo explícito y versionado.

## Modos de instalación

- `--mode server` (predeterminado): comportamiento actual, incluyendo listener
  HTTPS, base central, UI, administrador y agente local `local`.
- `--mode agent --enroll --server URL`: enrola una vez, verifica el pin,
  crea identidad local aleatoria y guarda URL, pin, agent_id y credential en un
  archivo de estado privado (0600). Si falta `--server`, el CLI pide
  IP/hostname y puerto HTTPS; el token se introduce sin eco y no aparece en
  argumentos de proceso, historial del shell ni configuración persistente.
- `--mode agent --state PATH`: inicia el servicio agente después del enrolamiento.
  Lee configuración remota por polling y ejecuta solo lo que el servidor asignó.
- El modo agente no inicia un servidor HTTP de usuario ni crea un scope de
  bootstrap local. Reinstalar/reiniciar no pierde la identidad enrolada.

La UI presenta **Agregar agente**, crea la invitación y muestra el comando CLI
listo para copiar, endpoint del servidor cuando sea conocido y token temporal
para pegar en el prompt oculto del proceso agente. El servidor nunca muestra la
credencial persistente.

## Protocolo

- API de invitación admin autenticada con sesión HTTPS + CSRF.
- Token formato versionado con secreto aleatorio de al menos 256 bits, hash
  SHA-256 almacenado, TTL corto (15 minutos) y consumo atómico de un uso. Está
  ligado al pin del certificado leaf presentado al emitir la invitación.
- El plano de agente usa listener HTTPS separado y limitado exclusivamente a
  `/api/agent/v1/*` (puerto dedicado 8443 predeterminado), para no publicar APIs
  de inventario/UI sin sesión como efecto secundario del enrolamiento. El
  listener UI existente conserva su bind y contrato.
- Enrolamiento `POST /api/agent/v1/enroll` usa TLS con verificación explícita
  del pin. El agente presenta el token una sola vez, su hostname/capacidades y
  credencial aleatoria generada y persistida localmente antes de enviar. La
  respuesta entrega `agent_id` y configuración inicial. Una clave de idempotencia
  reintenta el mismo alta si la respuesta se pierde; distinto secreto/token
  consumido falla. Respuestas y errores nunca reflejan token ni credencial.
- API máquina a máquina bajo `/api/agent/v1/...` requiere bearer de agente,
  almacena solo su hash y valida que credencial, agente habilitado, scope y
  revisión coincidan. La identidad del agente se obtiene de la credencial, no
  de un `agent_id` confiado en el body.
- Polling de configuración y heartbeat se realizan sobre la misma conexión
  HTTPS; el heartbeat trae estado, versión, revisión aplicada y últimos probes
  permitidos. El servidor declara stale usando hora de recepción tras 15 s.
- Cada respuesta autenticada de control renueva una concesión de sondeo válida
  por 15 s desde su recepción. Sin concesión fresca el agente no inicia nuevos
  comandos de sondeo; trabajos ya iniciados pueden terminar dentro del timeout
  configurado (máximo 5 s). Revocar conectado corta la concesión en el siguiente
  control; si está aislado, el límite es 15 s más el timeout del sondeo iniciado.
- Las observaciones se envían por lotes con `boot_id` y secuencia monotónica
  persistida localmente. Servidor confirma cada secuencia; reintentos duplicados
  no generan eventos dobles. Recibo, checks, eventos y host se confirman en una
  misma transacción. Respuestas distinguen accepted, duplicate, permanent
  rejection y key conflict; la cola avanza tras rechazo permanente, pero no ante
  huecos. Hora central se asigna al aceptar y no se confía en el reloj remoto.
- Cada agente tiene su propia revisión deseada/aplicada. Cambiar B no invalida
  eventos pendientes ni revisiones de A. La revisión de agente es independiente
  de la revisión global de configuración del servidor.
- La telemetría efímera conserva `probe_started` y `probe_finished`, ID único
  por agente y arranque; se reenvía en lotes de baja latencia y el servidor
  asigna el cursor SSE.
- `GET control` devuelve solo scopes asignados al agente. Configuración con
  `collector_id` local o de otro agente no se filtra accidentalmente.
- El stream SSE del servidor agrega la telemetría remota autenticada a sus
  registros efímeros; el historial durable de UP/DOWN se mantiene en SQLite.
- El pin leaf actual implica que al rotar certificado el operador vuelve a
  enrolar/confíar explícitamente los agentes. Una discrepancia de pin falla
  cerrada sin desactivar datos ni cambiar scopes.
- Una revisión ilegible o esquema desconocido detiene el proceso antes del
  scheduler y deja los datos intactos. Solo instalación nueva o configuración
  legacy reconocida pueden seguir el bootstrap/migración actual.

## Configuración y permisos

- El servidor administra el nombre del agente, enabled/revoked, asignación de
  scopes y configuración por scope. Cada runtime recibe exclusivamente sus
  scopes. El scheduler local filtra `collector_id=local` y cada agente filtra
  por su ID aun si la configuración central contiene varios agentes.
- Un agente nuevo se crea conectado y administrable, pero sin scopes. Añadir un
  scope requiere CIDR, modo, interfaz/parámetros válidos y queda disabled.
  Activar un scope requiere acción administrativa confirmada en UI. El dueño de
  un scope es inmutable; transferir el monitoreo requiere crear otro scope y
  conserva el histórico bajo su procedencia original.
- El proceso agente no controla usuarios, TLS del servidor, retención global ni
  otros agentes/scopes. No puede solicitar cambios de configuración.
- Revocar agente invalida inmediatamente su credencial y pausa solo sus scopes;
  no borra su historia ni descripciones. Retirar el último scope de A tampoco
  cambia scopes de B.

## Datos / persistencia

- Esquema administrativo evoluciona con migración transaccional y reejecutable
  para invitaciones, hash de credencial, última conexión, versión/protocolo,
  concesión y revisiones independientes por agente. Se preservan usuarios,
  revisiones existentes y agente local.
- El store central conserva las tablas de inventario; añade inbox idempotente
  por transacción. Reconciliar scopes recibe agente propietario y nunca toca
  scopes ajenos; `scope_id` no transfiere historia.
- La base local del agente contiene su
  inventario operativo, cola durable e identidad privada, excluida de Git.
- El JSON de ejecución del agente es generado automáticamente, con umask/0600,
  escritura atómica y validación estricta; no se edita manualmente.

## Criterios de aceptación

- Instalación actual arranca en modo server sin cambio de CLI y conserva su
  scope/estado; no se activa ningún scope por esta migración.
- UI crea invitación, la expira, la revoca y no vuelve a mostrar un token ya
  consumido. Dos enrolamientos concurrentes con el mismo token producen un
  solo agente y una sola credencial válida.
- Cuatro pruebas de ejecución simulada: retirar el último scope de A mantiene B;
  revocar A en desconexión expira la concesión y evita nuevos comandos; perder
  ACK después del commit no duplica la observación; revisión central corrupta
  detiene el scanner sin bootstrap.
- El CLI configura IP/puerto, verifica pin HTTPS y guarda la identidad una sola
  vez; reinicio en modo agente reutiliza identidad y no necesita token.
- El servidor puede asignar config a un agente autenticado; el agente descarga
  solo sus scopes y no ejecuta scopes ajenos ni deshabilitados.
- Un resultado real aceptado aparece en el inventario/eventos centrales y la
  telemetría; reentregas no duplican eventos. Agente stale no causa DOWN de
  hosts ni inventa probes.
- Credenciales inválidas/revocadas, pin erróneo, token vencido/reutilizado,
  scope ajeno, revisión vieja, lote sobredimensionado y replay fallan cerrados.
- Tests no ejecutan comandos ping/arping/nmap ni escanean redes.
- Documentación cubre los dos modos, flujo de invitación, TLS autofirmado/pin,
  systemd y operaciones de revocación. Los unit files son plantillas, no se
  instalan ni activan.

## Decisiones de implementación

- TTL de invitación: 15 minutos; token aleatorio con entropía de 256 bits.
- Polling de control/heartbeat: cada 5 segundos; stale remoto: 15 segundos.
- Ingesta máxima: 100 observaciones por request y payload máximo 256 KiB.
- El endpoint máquina a máquina usa HTTPS dedicado 8443 por defecto; APIs
  existentes de UI no quedan expuestas en ese listener.
- Mantener protocolo HTTP estándar de biblioteca (`urllib`/`http.client`), sin
  nuevas dependencias de runtime.
- La rama se implementa y audita en worktree aislado. No merge/push ni cambios
  de servicio en esta ejecución.

## Auditoría previa independiente

La revisión estática encontró bloqueos P0/P1 y el diseño incorpora estas
correcciones antes de implementar:

- La configuración central no es un runtime ejecutable: el servidor local y
  cada agente filtran por su propio `collector_id`. Lista vacía significa reposo.
- Ownership de `scope_id` es inmutable; reconciliar el último scope de un agente
  no modifica ningún otro agente. El historial permanece con el dueño original.
- La concesión de 15 segundos bloquea cada nuevo comando justo antes de
  ejecutarlo; el estado `STALE` solo representa salud y nunca inventa un DOWN.
- Revisión desired/applied por agente; no se usa el contador global del servidor
  para aceptar/rechazar observaciones remotas.
- Inbox, check, host y eventos remotos se confirman atómicamente. Duplicados,
  conflictos, rechazos permanentes y huecos tienen respuestas distintas.
- Enrolamiento es reintentable con el mismo secreto/idempotency key, y el token
  se escribe desde prompt oculto para evitar historial/`ps`.
- Las pruebas deben retirar el último scope de A, revocar durante desconexión,
  perder ACK después del commit y cargar config corrupta. El plano de agente usa
  puerto HTTPS separado para no exponer ahí endpoints de lectura de la UI.
- Configuración ilegible/esquema desconocido falla cerrado antes de iniciar el
  scheduler, sin bootstrap ni scopes nuevos.

La persona implementadora toma estos límites como parte del requerimiento. La
auditoría fue de solo lectura y no ejecutó probes ni modificó servicios.
