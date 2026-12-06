# Guía operativa de scopes L2/L3

Esta guía describe cómo configurar y operar segmentos en el monitor. La
plantilla systemd inicia con `--bootstrap-disabled` y un scope de documentación
apagado. El arranque CLI conserva el comportamiento legado salvo que se use
esa opción; una revisión aplicada existente conserva su configuración.

## Crear o modificar un scope

1. Abre `/settings` y autentícate con la cuenta administrativa local.
2. Descarga o conserva el documento runtime efectivo antes de editarlo.
3. En **Configuración runtime**, edita el objeto JSON completo. Mantén cada
   `id` UUID al cambiar etiquetas o límites; usa un ID nuevo para un asset de
   red distinto. No reutilices slugs.
4. Comprueba `cidr`, `collector_id`, `mode`, métodos permitidos e interfaz. L2
   exige interfaz; L3 rechaza ARP. Los CIDR habilitados en el mismo colector
   no pueden solaparse.
5. Revisa `max_candidates`, `discovery_rate_per_second`, `max_in_flight`,
   `interval_seconds`, `timeout_seconds` y `tcp_ports`. Son límites operativos
   efectivos, no solo etiquetas.
6. Deja `enabled: false` mientras validas. Cuando la autorización y el alcance
   estén confirmados, establece `enabled: true` y pulsa **Validar y aplicar**.
   Esa acción guarda el documento completo como una revisión administrativa.
7. Comprueba que el estado indique la revisión aplicada y que Monitor/Topología
   muestren el scope esperado.

No deduzcas autorización a partir de una ruta, respuesta, vecino ARP o dato
importado. Habilitar un scope autoriza al agente local a sondear los destinos
que caben en el CIDR y el perfil. Este release admite IPv4.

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
lectura. Monitor y Topología seleccionan un scope por vez y filtran snapshots
y eventos SSE en el servidor.

## Revisiones, copias y recuperación

Guarda el documento runtime completo fuera del repositorio antes de cambiarlo.
La API requiere sesión HTTPS, origen válido y CSRF. La validación ocurre antes
de solicitar la revisión. Si la aplicación falla, el coordinador conserva la
última configuración efectiva e informa un código de error acotado.

La primera migración operativa crea una copia de la base antes de transformar
el inventario. Antes de actualizar la aplicación, haz una copia consistente
de ambas bases SQLite y registra la revisión aplicada. Para volver atrás,
aplica el documento guardado de la revisión anterior. Para recuperación de
datos, detén el proceso, restaura el conjunto de copias que corresponda y
verifica que revisión administrativa y estado operativo coincidan antes de
habilitar sondeos.

No se debe reiniciar, instalar, habilitar ni modificar el servicio del sistema
como parte de la edición de una revisión runtime. El despliegue se realiza por
el procedimiento operativo local.
