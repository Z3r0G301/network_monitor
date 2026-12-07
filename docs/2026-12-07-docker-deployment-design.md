# Diseño: despliegue Docker para server y agentes

## Intención

Ofrecer una instalación repetible en Docker Compose para Linux que mantenga los
modos actuales `server` y `agent`, facilite el desarrollo con código montado y
persista bases, certificados y estado fuera del ciclo de vida del contenedor.

## Alcance y límites

- El servicio por defecto levanta el modo `server`, con su colector local.
- Una misma imagen puede ejecutar agentes remotos con el modo `agent`.
- El servidor y los agentes preparados para L2 usan `network_mode: host` y
  reciben solo `CAP_NET_RAW`; no se concede `privileged` ni `NET_ADMIN`.
- Datos operativos y estado del agente usan volúmenes nombrados; certificados
  del servidor se montan de solo lectura.
- La primera versión se dirige a Docker Engine sobre Linux. Docker Desktop en
  macOS/Windows no garantiza acceso L2 a la interfaz física.
- Compose no agrega ni habilita scopes; un servidor nuevo inicia con el scope
  de documentación deshabilitado.

## Enfoques considerados

1. **Una imagen con servicios Compose `server` y `agent`**: comparte artefactos,
   instala dependencias de sondeo una vez y refleja los modos actuales. El
   agente queda bajo un profile opcional para que `compose up` no intente
   arrancarlo sin enrolamiento. **Elegido.**
2. **Imagen distinta para server y agente**: menor tamaño por rol, pero duplica
   configuración de build y favorece divergencias de versión. No aporta una
   ventaja suficiente para esta primera entrega.
3. **Separar el colector local del proceso server**: arquitectura más aislada,
   pero requiere cambiar el dominio de agentes y la identidad `local`; excede
   el empaquetado inicial y eleva el riesgo de operación.

## Decisiones de implementación

- Compose usa red host en Linux porque ARP activo requiere la interfaz del host;
  la documentación dejará claro que no hay mapeo de puertos con ese modo.
- Los listeners actuales usan 8088 y 8443, configurables en `.env`; ambos
  binds predeterminados son loopback. Para agentes o navegadores remotos, el
  operador debe configurar los binds a una IP LAN o wildcard y limitar el
  firewall. `SOC_PUBLIC_ORIGIN` debe coincidir con el origen del navegador y
  los SAN del certificado.
- El proceso corre como usuario no root cuyo UID/GID son configurables al build,
  para poder leer la clave TLS del operador y escribir volúmenes nombrados.
- El contenedor es de solo lectura, descarta capabilities por defecto y agrega
  únicamente `NET_RAW`; instala `iproute2`, `iputils-ping` e `iputils-arping`.
- El profile `agent` comparte imagen, red host, capability mínima y un volumen
  de estado propio. El enrolamiento se ejecuta como tarea interactiva con
  `docker compose run`; luego se inicia el servicio persistente.
- `compose.dev.yaml` monta el árbol del repositorio de solo lectura dentro de la
  imagen; cambios Python requieren reiniciar el servicio y los cambios estáticos
  quedan disponibles al refrescar el navegador.

## Validación

Validar el YAML y los contratos de Compose mediante pruebas; ejecutar
`docker compose config` y build si Docker está disponible. Las pruebas no
iniciarán el servidor ni ejecutarán sondas. No se modifica el servicio instalado
ni los scopes actuales.
