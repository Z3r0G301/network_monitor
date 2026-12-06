# Diseño: configuración por agentes

Fecha: 2026-12-06  
Estado: aprobado por solicitud directa de implementación

## Intención

Organizar la configuración operativa por agente y retirar la edición JSON como
flujo habitual. El servidor local será el primer agente visible y mantendrá
sus scopes actuales. La interfaz quedará preparada para mostrar agentes
remotos cuando exista el flujo de vinculación; no simulará que ya están
soportados.

## Experiencia

- Añadir el módulo **Agentes** a la navegación principal.
- Mostrar el servidor con etiqueta **Este servidor · Agente local**, estado,
  identificador `local` y sus redes asignadas.
- Crear y editar redes mediante campos: nombre, CIDR, L2/L3, interfaz,
  métodos, puertos TCP y opciones avanzadas de sondeo.
- Generar internamente UUID y slug al crear una red; no pedirlos al usuario.
- Crear scopes nuevos deshabilitados. Habilitarlos es una acción separada,
  explícita y confirmada. No habilitar ni añadir redes al desplegar esta UI.
- Guardar una red deshabilitada aplica una revisión atómica de configuración;
  no inicia sondas mientras `enabled` siga en `false`.
- Mantener autenticación administrativa, CSRF y aplicación atómica existente.
- Conservar ajustes globales en Configuración; scopes y asignación pertenecen
  a Agentes.
- Mantener la Configuración runtime solo como diagnóstico de lectura; eliminar
  el editor JSON de la interfaz.

## Límites

Este cambio configura scopes del agente local ya soportado. El enrolamiento,
tokens, heartbeat, transporte y administración de agentes remotos quedan para
otra entrega. La configuración debe rechazar cualquier `collector_id` no local
y los métodos no válidos para L2/L3 tal como lo hace hoy el backend.

## Enfoques

1. Mantener JSON con ejemplos: poco cambio, conserva la barrera de usabilidad.
2. Formulario completo en Configuración: simple de implementar, pero mezcla
   ajustes del servidor con configuración de agentes y no escala.
3. Módulo Agentes con redes como formularios por agente: recomendado y elegido
   por la solicitud de la persona operadora; encaja el servidor y futuros
   agentes bajo la misma navegación.

## Aceptación

- La navegación incluye Agentes y abre una página independiente.
- El servidor local aparece aunque no haya agentes remotos.
- Scopes existentes se pueden revisar y editar sin alterar IDs, slugs ni estado.
- Un scope nuevo se guarda deshabilitado y no dispara tráfico.
- La activación es explícita y pasa las validaciones del backend.
- El usuario nunca necesita editar ni pegar JSON.
