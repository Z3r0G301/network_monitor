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

## Scopes de red

- Un scope se crea, valida y habilita de forma explícita; una ruta observada no autoriza sondeo.
- ARP y MAC son evidencia L2: no atribuir MAC a destinos L3.
- Mantener `scope_id`, identidad de host y procedencia del colector en eventos y resultados.


## Dominio de agentes

- `local` es el único agente ejecutable en esta fase; no crear filas remotas ni simular heartbeat o capacidades remotas.
- Cada consulta API/SSE contextual valida `agent_id` y que `scope_id` pertenezca a ese agente antes de leer o transmitir inventario.
- Monitor global presenta salud y eventos con su procedencia; no incluye IPAM ni fusiona hosts entre scopes. Hosts/IPAM selecciona un scope dentro del agente.
- La migración administrativa a schema 3 conserva scopes runtime, sus estados, revisiones e inventario; no debe activar sondeos ni emitir probes.
- Mantener Configuración del agente separada de TLS, autenticación, retención y preferencias globales del servidor.
