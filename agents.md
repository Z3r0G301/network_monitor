# Reglas de contribución

## Seguridad y alcance

- No ejecutar descubrimientos, sondas ni cambios de red fuera de scopes autorizados explícitamente por la persona operadora.
- No publicar ni versionar bases SQLite, resultados de discovery, inventarios, bitácoras operativas, credenciales, certificados, claves ni archivos `.env`.
- No reiniciar, habilitar, deshabilitar ni alterar servicios activos sin autorización explícita.
- No usar comandos Git destructivos ni sobrescribir cambios ajenos.

## Desarrollo

- Leer `README.md` y estas reglas antes de cambiar código.
- Añadir o ajustar una prueba de comportamiento antes del código que cambia el comportamiento.
- Ejecutar las pruebas relevantes y la suite completa antes de un commit funcional.
- Mantener backend y frontend separados por contratos HTTP/SSE explícitos.
- Las vistas que se actualizan en vivo deben conservar foco, selección, borradores, hover y elementos expandidos.
- `docker compose config` valida la configuración sin iniciar servicios. No usar `up`, `run` ni builds de validación si pueden iniciar un colector con scopes activos; cualquier prueba de contenedor usa configuración nueva con scopes deshabilitados y volúmenes temporales.
- La imagen ejecuta como usuario no root. No agregar `privileged` ni `NET_ADMIN`; `CAP_NET_RAW` y red host solo son necesarios para los colectores ICMP/ARP.
- Mantener datos SQLite y estado/outbox de agentes en volúmenes persistentes; no copiar `.env`, TLS, bases o inventarios en la imagen. `docker compose down -v` borra los datos.

## Scopes de red

- Un scope se crea, valida y habilita de forma explícita; una ruta observada no autoriza sondeo.
- ARP y MAC son evidencia L2: no atribuir MAC a destinos L3.
- Mantener `scope_id`, identidad de host y procedencia del colector en eventos y resultados.


## Dominio de agentes

- `local` ejecuta los sondeos del modo `server`. El modo `agent` solo usa la identidad recibida durante un enrolamiento válido; no inventar agentes, scopes ni heartbeats.
- Un agente remoto comienza sin scopes. Asignar scopes desde su contexto en la interfaz; una red nueva siempre queda deshabilitada hasta confirmación explícita.
- El lease autenticado de 15 segundos es obligatorio antes de cada proceso de sondeo remoto; si caduca o no puede renovarse, no iniciar más comandos. No confiar en hora enviada por el agente.
- La invitación es secreto de un solo uso y se muestra una vez. Nunca ponerla en argumentos de proceso, logs, bitácora versionada ni respuestas de catálogo. El estado local del agente debe seguir privado (0600) y su TLS pin debe validarse antes de enviar credenciales.
- El listener de agentes usa HTTPS dedicado en 8443 y solo rutas `/api/agent/v1/*`; no montar UI, inventario ni APIs de usuario en ese puerto.
- Las observaciones remotas deben entrar por lotes acotados y transaccionales. Mantener el orden, deduplicar por agente/arranque/secuencia y rechazar una repetición conflictiva sin reemitir eventos.
- Cada consulta API/SSE contextual valida `agent_id` y que `scope_id` pertenezca a ese agente antes de leer o transmitir inventario.
- Monitor global presenta salud y eventos con su procedencia; no incluye IPAM ni fusiona hosts entre scopes. Hosts/IPAM selecciona un scope dentro del agente.
- Las migraciones administrativas conservan usuarios, scopes runtime, sus estados, revisiones e inventario; no deben activar sondeos ni emitir probes.
- En arranque, runtime aplicado ilegible o de esquema desconocido significa fail-closed antes de abrir/migrar la base de hosts o construir el scheduler. Solo se acepta el formato legacy reconocido para convertir una instalación existente.
- Mantener Configuración del agente separada de TLS, autenticación, retención y preferencias globales del servidor.
