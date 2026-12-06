# Guía operativa de scopes L2/L3

Esta guía describe cómo configurar y operar segmentos en el monitor. La
plantilla systemd inicia con `--bootstrap-disabled` y un scope de documentación
apagado. El arranque CLI conserva el comportamiento legado salvo que se use
esa opción; una revisión aplicada existente conserva su configuración.

## Crear o modificar una red

1. Abre `/agents` y entra en **Este servidor**. Su identificador interno es
   `local`; desde ese contexto abre la sección **Scopes**.
2. Inicia sesión con la cuenta administrativa local; la API de escritura exige
   sesión HTTPS, origen válido y token CSRF.
3. Pulsa **Agregar red** y escribe un nombre visible, el rango CIDR y la
   interfaz que llega al segmento. El sistema genera automáticamente el UUID
   interno y el slug; no hay que escogerlos ni editarlos.
4. Elige **Conectada directamente (L2)** si el servidor está en ese segmento,
   o **Detrás de un router (L3)** si llega por una ruta IP. ARP queda
   deshabilitado en L3. El formulario acepta hasta 256 direcciones candidatas.
5. Selecciona ICMP, ARP y/o TCP. Los puertos TCP y los límites de cadencia,
   concurrencia y timeout se editan en **Opciones avanzadas de sondeo**.
6. Pulsa **Guardar red deshabilitada**. Esto guarda una nueva revisión de
   configuración, pero no inicia sondeos mientras la red permanezca apagada.
7. Cuando hayas confirmado autorización y rango, pulsa **Habilitar** en la
   tarjeta. La confirmación muestra el CIDR y los métodos; aceptar inicia los
   sondeos. Se puede deshabilitar desde la misma tarjeta.
8. Si cambias CIDR, modo o interfaz de una red que estaba activa, el sistema la
   guarda deshabilitada. Revisa los cambios y pulsa **Habilitar** por separado.
9. **Hosts / IPAM** y **Topología** permiten seleccionar el scope del agente y
   muestran solo los hosts de esa red. Monitor queda como resumen global. **Eventos**
   conserva la procedencia del scope; **Configuración** muestra diagnóstico del
   agente y enlaza los ajustes globales a `/settings`.

No deduzcas autorización a partir de una ruta, respuesta, vecino ARP o dato
importado. Habilitar un scope autoriza al agente local a sondear los destinos
que caben en el CIDR y el perfil. Este release admite IPv4. La edición runtime
es una revisión atómica protegida por sesión HTTPS, origen y CSRF.

## L2 frente a L3

| Modo | Evidencia de presencia | MAC | Requisitos |
| --- | --- | --- | --- |
| L2 | ICMP, ARP y/o TCP según métodos | Solo ARP directo y no ambiguo en la interfaz configurada | Interfaz local y ruta directa |
| L3 | ICMP y/o TCP según métodos | No se consulta ni se asigna | Interfaz de salida declarada y ruta IP por esa interfaz |

Los métodos no habilitados no se sondean. Los checks periódicos se limitan a
métodos y puertos que han sido observados; el descubrimiento usa el presupuesto
configurado. Los reintentos de estados conocidos tienen prioridad. Un timeout
es el máximo de espera por operación, no una garantía de latencia del ciclo.

## Capacidad y cobertura

El perfil acota los candidatos a 256 direcciones por scope, el máximo de
concurrencia a 64 y los puertos TCP a valores únicos entre 1 y 65535. El tiempo
de cobertura depende de los candidatos, puertos, tasa permitida, concurrencia,
timeouts y carga de los colectores. Aumentar tasa o concurrencia reduce el
tiempo estimado y aumenta paquetes y sockets simultáneos. Empieza con límites
bajos, observa actividad y carga, y eleva presupuesto solo con una razón
operativa.

## Estado, identidad y retención

Cada scope tiene espacio de identidad independiente. Una IP repetida en dos
scopes nunca fusiona hosts. En L2, un host provisional por IP conserva su ID al
promoverse con una MAC inequívoca; una MAC compartida o ambigua no fusiona
dispositivos. En L3, la identidad usa el scope y la IP observada.

Deshabilitar un scope lo deja `PAUSED`: los hosts y su historial permanecen,
pero no se planifican nuevos sondeos. La retención global se configura en
segundos; el estado de pausa no archiva hosts como efecto secundario de una
lectura. Monitor es global y muestra agente/scope de origen. Hosts/IPAM y Topología
seleccionan un scope por vez y filtran snapshots y eventos SSE en el servidor.
La preferencia de scope se conserva independientemente para cada agente. La ruta
legada `/topology` redirige a `/agents/local/topology`.

## Revisiones, copias y recuperación

La aplicación guarda cada edición como una revisión runtime. Si la validación
falla, la configuración efectiva anterior sigue vigente y la pantalla muestra
el motivo devuelto por el validador. Si la aplicación falla, el coordinador
conserva la última configuración efectiva.

La primera migración operativa crea una copia de la base antes de transformar
el inventario. Antes de actualizar la aplicación, haz una copia consistente
de ambas bases SQLite y registra la revisión aplicada. Para volver atrás,
aplica el documento guardado de la revisión anterior. Para recuperación de
datos, detén el proceso, restaura el conjunto de copias que corresponda y
verifica que revisión administrativa y estado operativo coincidan antes de
habilitar sondeos.

El catálogo administrativo migra su esquema de versiones 1/2 a 3 e inserta
`local` idempotentemente; no reescribe la configuración runtime ni cambia scopes.
La migración se cubre con pruebas para preservar revisiones y usuarios.

No se debe reiniciar, instalar, habilitar ni modificar el servicio del sistema
como parte de la edición de una revisión runtime. El despliegue se realiza por
el procedimiento operativo local.
