# Diseño: dominio y navegación centrados en agentes

Fecha: 2026-12-06  
Estado: aprobado; primera fase local implementada

## Intención

El agente debe ser el contexto principal de ejecución y administración. Cada
agente tiene identidad, salud, configuración, scopes de monitoreo, activos
observados, eventos y vistas de topología propios. El servidor de control
incluye un agente local predeterminado; agentes remotos se incorporan después
mediante enrolamiento real.

## Objetivos

- Hacer que la navegación y el modelo de datos reflejen que scopes y activos
  pertenecen a un agente.
- Dar a cada agente sus vistas de activos/IPAM, topología y eventos.
- Mantener cada IP interpretada dentro de su scope y agente, sin fusiones
  automáticas entre redes.
- Separar configuración global del servidor, configuración del agente y
  configuración particular de cada scope.
- Mantener la operación L2/L3 explícita: observar una ruta o una interfaz no
  autoriza escanear; cada scope nuevo empieza deshabilitado.
- Conservar la instancia actual mediante una migración que cree el agente
  `local` y asigne a él los scopes existentes sin cambiar su configuración ni
  estado.

## No objetivos de la primera entrega de esta reorganización

- Implementar transporte, certificados de agente, enrolamiento, tokens,
  heartbeat remoto o gestión de agentes desconectados.
- Introducir FQDN o assets individuales como targets de escaneo; el primer
  dominio sigue admitiendo scopes de red IPv4.
- Definir todavía overrides por host ni cambiar la retención actual.
- Cambiar o activar los scopes runtime existentes durante la migración.

## Enfoques considerados

1. **Solo anidar la interfaz actual.** Ordena la pantalla, pero el backend
   seguiría teniendo un único colector `local`; las tarjetas remotas serían
   falsas y las APIs no podrían filtrar de forma consistente por agente.
2. **Crear una entidad Agent real y mover la navegación a ese contexto.** El
   servidor local se migra a `local`; scopes, consultas y vistas se relacionan
   con dicho agente. Conserva la capacidad actual y prepara contratos reales
   para agentes futuros. Es el enfoque recomendado.
3. **Construir de inmediato toda la plataforma remota.** Añade enrolamiento,
   canal seguro, heartbeat y reconciliación de configuración. Se posterga
   porque multiplica riesgos y decisiones antes de validar el dominio local.

La persona operadora aprobó la jerarquía de navegación Agentes → agente →
Resumen, Hosts/IPAM, Scopes, Topología, Eventos y Configuración. Esta primera
fase implementa el agente local, catálogo persistente, contratos con ownership
validado y navegación. La distribución remota sigue para una fase posterior.

## Modelo conceptual

### Servidor de control

Gestiona usuarios, autenticación, transporte HTTPS, almacenamiento central,
revisiones y el catálogo de agentes. El servidor puede ejecutar además un
agente local. Un despliegue server-only puede administrar agentes remotos sin
que las vistas confundan el proceso servidor con el agente que realizó una
sonda.

### Agente

Entidad estable con `agent_id`, nombre visible, tipo (`local` o `remote`),
estado de conexión, capacidades observadas, heartbeat y revisiones deseada y
aplicada. `local` identifica el agente integrado en el servidor. El nombre es
editable; la identidad interna no lo es.

La salud del agente es independiente de la salud de sus hosts. Un heartbeat
vencido marca al agente como `STALE` y no inventa transiciones `DOWN` para los
hosts; la interfaz puede indicar que sus últimos datos están desactualizados.

En la primera entrega existe la entidad del agente local. Las propiedades de
conexión y capacidades remotas quedan ausentes o `not_supported`; no se
mostrarán estados remotos simulados.

### Scope

Pertenece a exactamente un agente. Delimita una autorización de observación y
contiene CIDR IPv4, modo L2/L3, interfaz, métodos, perfil y estado habilitado.
Los métodos `ARP`/MAC solo aplican a L2. La interfaz describe el camino del
agente asignado. Un scope no es la identidad de un activo físico.

Cada agente puede tener varios scopes. Un scope nuevo se guarda deshabilitado;
habilitarlo es una acción administrativa separada y confirmada.

### Activo / host observado

En la primera versión de este dominio, los hosts permanecen asociados al
`scope_id`; la procedencia añade `agent_id`. La identidad L2 conserva las
reglas actuales por scope y MAC inequívoca. En L3 se basa en scope e IP. Ni
`agent_id`, IP ni MAC por sí solos fusionan observaciones de scopes distintos.

FQDN, host individual y otros tipos de target pueden añadirse después bajo un
modelo de asset tipado, con evaluadores compatibles con cada método.

### Eventos y sondas

Cada evento/check/probe conserva como mínimo `agent_id`, `scope_id`, host o
destino observado, revisión de configuración y origen del resultado. Una
consulta dentro de un agente puede abarcar sus scopes; la vista Hosts/IPAM
selecciona un scope a la vez para que dos rangos con la misma IP no parezcan
una sola red. Los eventos muestran de qué agente y scope provienen.

## Propiedad de configuración

| Nivel | Contenido inicial | Regla |
| --- | --- | --- |
| Servidor global | TLS, listener, usuarios y operación de la base central | No describe el alcance de sondeo de un agente |
| Agente | Nombre, estado/capacidades, heartbeat, revisión aplicada y capacidad general de ejecución | Valores de ejecución viven aquí si afectan a todos los scopes del mismo agente |
| Scope | CIDR, L2/L3, interfaz/ruta, métodos, puertos y cadencia/presupuesto propio | La activación autoriza sondeo solo en ese scope |
| Host/asset | Descripción e identidad observada; overrides específicos quedan pendientes | No hereda ni modifica silenciosamente otros assets |

La retención se conserva global durante esta entrega. La concurrencia requiere
un límite por agente y un límite total del servidor al introducir agentes
remotos; no se cambia el algoritmo existente hasta diseñar esa distribución.

## Arquitectura de navegación propuesta

```text
Monitor                 resumen global de salud y actividad, enlazado al origen
Agentes                 listado de agentes disponibles
└── Este servidor       agente local
    ├── Resumen          salud, revisión, scopes habilitados y actividad
    ├── Hosts / IPAM     inventario del agente; selector obligatorio de scope
    ├── Scopes           rangos autorizados y perfiles asignados
    ├── Topología        vista del agente y del scope seleccionado
    ├── Eventos          actividad atribuida a este agente y sus scopes
    └── Configuración    ajustes propios del agente, con herencia visible
Configuración            preferencias globales del servidor
```

`Monitor` queda como resumen global: salud y actualizaciones recientes con
etiqueta de agente, sin duplicar el IPAM detallado. Cada actualización enlaza
al agente y scope de origen. Al entrar en un agente, una
subnavegación y breadcrumb conservan el contexto al moverse entre Hosts,
Scopes, Topología, Eventos y Configuración. El selector de scope vive dentro
del contexto del agente y nunca muestra scopes de otros agentes.

URLs conceptuales: `/agents`, `/agents/local`, `/agents/local/hosts?scope_id=…`,
`/agents/local/scopes`, `/agents/local/topology?scope_id=…` y
`/agents/local/events`. Las rutas son una decisión de interfaz; los contratos
API filtran y validan `agent_id` y `scope_id` independientemente.

## API y compatibilidad

- Introducir catálogo `/api/agents` y snapshots por `agent_id`; no aceptar un
  agente basándose en un valor de cliente sin validarlo en el catálogo.
- Un scope asignado debe corresponder al agente de la ruta/petición. Las APIs
  de hosts, IPAM, eventos, topología y SSE aplican ambos filtros en servidor.
- Mantener las rutas actuales durante la migración de UI y retirarlas solo
  cuando las vistas anidadas y pruebas cubran su uso.
- La config runtime se solicita/aplica para un agente. El servidor conserva
  un límite de recursos global independiente; un fallo al aplicar una nueva
  revisión deja vigente la última revisión válida del agente.
- El agente local se migra desde `collector_id: local`. Los scopes, hosts,
  descripciones, direcciones, checks, eventos, revisiones y estados habilitados
  se preservan. La migración es respaldada, transaccional, reejecutable y no
  emite sondas.
- Agentes remotos siguen rechazados en la primera entrega; no crear filas
  remotas sin enrolamiento.

## Fases sugeridas

1. Especificar el modelo Agent local, ownership de scope y filtros HTTP/SSE;
   agregar migración compatible sin alterar scans.
2. Añadir listado y detalle del agente local, subnavegación y conservar las
   vistas actuales con `agent_id` y `scope_id` explícitos.
3. Mover configuración de scopes y de agente al contexto del agente; mantener
   Configuración global para TLS, usuarios, timezone y ajustes de servidor.
4. Convertir Monitor en resumen global con procedencia visible, y validar
   IPAM/topología/eventos dentro del agente seleccionado.
5. En una fase posterior separada, implementar enrolamiento y transporte
   remoto; entonces habilitar entradas remotas reales en el catálogo.

## Criterios de aceptación

- El servidor local aparece como agente `local` al instalar o migrar; no se
  necesita editar un JSON ni reconstruir su scope existente.
- Configuración, Hosts/IPAM, Scopes, Topología y Eventos tienen un contexto de
  agente visible y coherente.
- Hosts/IPAM selecciona un scope y nunca mezcla IPs repetidas entre scopes.
- Un agente `STALE` o desconectado no causa transiciones `DOWN` falsas en sus
  hosts; la salud del agente y la vigencia de sus datos se muestran aparte.
- Consultas/API/SSE de un agente no incluyen datos de otro aunque compartan IP,
  MAC o nombres visibles.
- La migración conserva inventario, historial, revisiones y scopes habilitados
  existentes, sin habilitar scopes nuevos ni emitir probes.
- El Monitor global identifica al agente en cada actualización y enlaza a la
  vista del agente/scope de origen.
- No se presenta ni administra un agente remoto hasta que haya enrolamiento,
  autenticación, heartbeat y configuración aplicada reales.

## Decisión de producto aprobada

Mantener **Monitor** como resumen global de actividad y salud. Ubicar el IPAM y
las vistas operativas detalladas dentro de cada agente. Esta elección conserva
la visión SOC de todos los agentes y mantiene las identidades de red en su
contexto al entrar al inventario detallado.
