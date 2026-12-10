# Distribución de configuración

Estado: **implementada y probada** en contenedores con systemd (master y réplicas, con publicación, flujo, rotación, reinicio sin master y revocación). Sin publicar en una release. Pendientes al final.

## Objetivo

Una instancia de Doppler principal (**master**) contiene la configuración compartida. Las demás instancias (**réplicas**) la obtienen del master o de otra réplica, reciben los cambios en tiempo real y siguen dando servicio aunque el master no esté disponible.

Cada instancia responde por su cuenta. Ninguna réplica depende del master para atender tráfico.

## Principios

1. **Una sola fuente de verdad.** Solo el master publica la configuración compartida. Su clave de firma es la raíz de confianza.
2. **La copia no importa, la firma sí.** Una réplica acepta una configuración si está firmada por la clave que tiene fijada, sin importar de quién la obtuvo.
3. **El servicio sigue vivo.** Una réplica que pierde todas sus fuentes conserva la última configuración aceptada.
4. **Arranque seguro.** Una réplica sin configuración aceptada niega todo hasta sincronizar.

## Modelo

### Instantánea

El master publica una instantánea firmada, como JSON:

```json
{
  "version": 42,
  "issued_at": "2026-12-10T10:00:00Z",
  "config": "ACL:\n  default: block\n  ...",
  "key_next": "<clave pública base64, solo en una rotación>",
  "signature": "<Ed25519, base64>"
}
```

- `config` es el texto de la configuración compartida (YAML). Solo contiene los ajustes compartidos (ver más abajo).
- `key_next` aparece solo en una rotación de clave (ver [Rotación](#rotación-de-la-clave-del-master)).
- La firma cubre la versión, la fecha de emisión, el resumen SHA-256 de `config` y, si existe, `key_next`. Cambiar cualquiera de ellos invalida la firma.

### Master

- Publica la instantánea en el archivo `sync.snapshot_file` con `cmd/snapshot publish`. El comando calcula la versión siguiente, valida la configuración como lo haría una réplica y firma. Se niega a publicar una configuración inválida, una configuración sin cambios (salvo `-force`), o reemplazar un archivo que no es suyo.
- Expone:
  - `GET /config`: la instantánea actual.
  - `GET /config/stream`: un evento `snapshot` al conectarse y otro cada vez que cambia la instantánea. Envía un comentario de keep-alive cada 30 s.
- Si `sync.snapshot_file` está vacío, responde `404` en ambos. Una réplica que lo tiene como fuente sondea en lugar de usar el flujo.
- Su lista `sync.replicas` guarda, por réplica, el hash SHA-256 de su token. Solo esas réplicas pueden leer.

### Réplica

Su configuración local (`config.yml`) contiene:

- `sync.listen`: dirección de un listener TLS propio que sirve solo `GET /config` y `GET /config/stream`. Los puertos del proxy nunca los sirven. Obligatorio si hay `sync.snapshot_file` o `sync.replicas`, y necesita `tls_cert` y `tls_key`.
- `sync.sources`: URLs `https://…/config` del master o de otras réplicas, en orden de preferencia.
- `sync.public_key`: clave pública del master, fijada localmente.
- `sync.token`: token propio para leer la fuente.
- `sync.ca_file`: certificado de la CA que firma el TLS de la fuente. Si se define, reemplaza los certificados del sistema para las fuentes.
- `sync.poll_seconds`: intervalo de sondeo para fuentes sin flujo, de 1 a 3600 s. Por defecto 60.
- `sync.state_file`: archivo con la última instantánea aceptada. Por defecto `/var/lib/doppler/snapshot.json`.
- `sync.replicas`: opcional. Las réplicas que pueden copiar la instantánea de esta instancia. Se añaden con `scripts/set-replica.sh` o el instalador, con `DOPPLER_SERVE_NAME` y `DOPPLER_SERVE_TOKEN_SHA256`; reinstalar la réplica conserva la lista.
- Los valores propios de la instancia: `addr`, `tls_addr`, `tls_cert`, `tls_key`, `public_host`, `pac_port`, `metrics_addr`.

Una réplica con `sync.sources` nunca usa el ACL ni los usuarios del archivo local para el tráfico. Solo usa los de la instantánea.

### Qué se comparte y qué no

| En la instantánea | Solo local |
|---|---|
| `ACL`, `auth.users` (hashes bcrypt), `auth.password`, `limit`, `idle_timeout`, `max_tunnel_seconds`, `max_connections`, `access_log`, `metrics_allow` | `addr`, `tls_addr`, `tls_cert`, `tls_key`, `public_host`, `pac_port`, `metrics_addr`, `sync.*` |

Los certificados y claves TLS nunca viajan en la instantánea. `ACL.default` debe estar escrito explícitamente: un valor omitido haría que la política fallara abierta.

### Réplica que sirve su copia

Una réplica sirve en `GET /config` y `GET /config/stream` la última instantánea que aceptó, con las mismas reglas que el master. Así otras réplicas pueden sincronizarse con ella. Antes de aceptar cualquier instantánea responde `503`. Como la copia va firmada, el receptor la verifica con la clave del master, no con la de la réplica que se la dio.

## Reglas de aceptación

Una réplica acepta una instantánea solo si se cumplen todas estas condiciones, en este orden:

1. La firma es válida con la clave que tiene fijada en ese momento, siguiendo la cadena de rotaciones que trae la instantánea (ver rotación).
2. `version` es mayor que la última versión aceptada. Una versión igual o menor se descarta, aunque esté firmada.
3. Si hay `key_next`, es una clave pública válida y distinta de la actual.
4. La configuración pasa la validación de arranque.
5. La instantánea se guarda en disco antes de hacerse activa. Si el guardado falla, se restaura la configuración anterior y la versión no avanza.

Si varias fuentes ofrecen instantáneas, se intenta cada una en orden y se acepta la primera que cumpla las reglas y sea más nueva que la aceptada.

## Persistencia

La réplica guarda en `sync.state_file`, con permisos `0600` y escritura atómica:

- `rotations`: las instantáneas aceptadas que anunciaron una clave nueva y que preceden a la actual, en orden.
- `snapshot`: la última instantánea aceptada.

El archivo **no contiene claves**. Al arrancar, la réplica parte de la clave de su configuración y acepta cada rotación en orden, con las mismas reglas. Luego verifica la instantánea guardada con la clave que resulta. Así un archivo solo puede restaurar una clave que el master firmó desde la clave fijada. Un archivo que no encadena se rechaza, y la réplica niega todo hasta sincronizar.

Un archivo escrito antes de las rotaciones (la instantánea sola) también se lee.

Al arrancar, la restauración ocurre antes de abrir los listeners.

## Tiempo real

- La réplica sigue el flujo de la primera fuente que lo ofrezca. Al conectarse, recibe la versión actual y luego cada cambio.
- Si una fuente responde `404` al flujo, se considera sin flujo y se sondea cada `sync.poll_seconds`.
- Tras cerrarse la conexión, o si la fuente no responde, la réplica espera antes de reintentar: empieza en 1 s y se duplica hasta `sync.poll_seconds`, con un máximo de **1 hora**. Así, al volver el master, la réplica lo nota como mucho en `poll_seconds`. Si el flujo estuvo activo un minuto o entregó un cambio, reconecta en 1 s.
- Al reconectar, el flujo reenvía la versión actual. Las versiones que la réplica ya tiene se descartan antes de verificarlas. Así una réplica no registra errores de firma por una versión que ya aceptó con la clave anterior.
- Cada descarga tiene un tiempo límite de 15 s. Un flujo no tiene límite, porque el servidor lo quita solo para esa conexión.

## Caída del master

- Las réplicas siguen con su última configuración aceptada, y la conservan tras un reinicio.
- Si ninguna fuente responde, la réplica reintenta con espera creciente. Sus métricas muestran la antigüedad de la última sincronización correcta.
- Las réplicas pueden sincronizarse entre sí si tienen pares configurados.
- El master no tiene failover. Si el master se pierde, no hay otro que publique cambios hasta que se restaure.

## Rotación de la clave del master

La clave pública fijada en las réplicas no cambia hasta que la réplica acepta una rotación. Procedimiento:

1. Generar un nuevo par de claves (`cmd/snapshot keygen`).
2. Publicar una instantánea firmada con la clave **actual** y con `key_next` igual a la nueva clave pública (`publish -next`).
3. Las réplicas que la aceptan cambian a la clave nueva. Desde la siguiente instantánea, el master firma con la clave nueva.

Cada instantánea publicada después del paso 2 lleva `rotations`: la lista de rotaciones anteriores, en orden. Una réplica que estuvo apagada durante el paso 2 la recorre desde la clave que tiene fijada. Solo una rotación que firmó la clave en uso cambia la clave; las anteriores a su clave fijada se omiten. No hace falta tocar su configuración. La cadena también queda en su archivo de estado, así que un reinicio sin master sigue la rotación.

La lista empieza con la primera instantánea publicada por esta versión. Las rotaciones anteriores no están en el archivo: una réplica sin estado que todavía fije una clave anterior no puede seguirlas. Las réplicas nuevas deben instalarse con la clave actual.

Si la clave actual se pierde, no hay forma de firmar una rotación válida. La clave debe tener una copia de respaldo fuera del servidor master.

Probado en contenedores: una réplica apagada durante dos rotaciones y una publicación posterior recibió la versión nueva al arrancar, sin cambios en su configuración. Y tras un reinicio con el master y la réplica de origen apagados, restauró la versión 14 desde su disco y mantuvo la política.

## Seguridad

- **Canal:** HTTPS. La réplica verifica el certificado del master y, además, la firma de cada instantánea.
- **Puerto:** `GET /config` y `GET /config/stream` solo se sirven en `sync.listen`, un puerto TLS separado del proxy. El proxy responde `404` a esas rutas.
- **Lectura:** solo por TLS (`403` si no) y con un token listado en `sync.replicas` (`401` si no). La comparación del token es en tiempo constante. El master guarda solo el hash del token.
- **Respuestas:** `Cache-Control: no-store`. La configuración contiene hashes de contraseñas.
- **Pares:** una réplica acepta una instantánea de un par solo si la firma es válida. Un par comprometido no puede modificar la política, solo servir una copia antigua, y la regla de versión lo impide.
- **Estado en disco:** permisos `0600`, sin claves privadas ni claves públicas que no estén encadenadas.
- **Clave privada del master:** archivo `0600`, solo en el master, con copia de respaldo fuera de él. El archivo de instantánea se escribe `0640`, con el dueño del archivo anterior o, si es nuevo, el del directorio (en una instalación, el usuario del servicio). Así el servicio lo puede leer aunque `publish` corra como root.
- **Logs:** no registran contraseñas ni hashes. Solo versión, fuente y resultado.

## Observabilidad

Las réplicas exponen en `/metrics` (solo si tienen `sync.sources`):

- `doppler_config_version`: versión que está ejecutando. `0` antes de aceptar alguna.
- `doppler_config_age_seconds`: segundos desde la última comprobación correcta de las fuentes (se aplicó una versión o ya estaba al día). Aparece tras la primera comprobación correcta desde el arranque.
- `doppler_config_sync_errors_total{reason}`: `fetch`, `signature`, `invalid_config`, `save`, `restore`, `stream`.

Una alerta sobre `doppler_config_age_seconds` permite detectar réplicas desactualizadas sin depender de que el master esté vivo. Una réplica que arranca con estado guardado y no puede contactar sus fuentes no tiene ese valor: una alerta de ausencia de métrica también la detecta.

## Fuera de alcance

- Elección automática de master (no hay failover de master en esta versión).
- Configuración por usuario o por réplica dentro de la instantánea compartida.
- Interfaz web del administrador (se diseñará aparte, sobre esta base).

## Pendiente

- Certificados generados con la versión anterior de `gen-certs.sh`: no traen `ca.crt`. El instalador no los regenera; hay que volver a generarlos.
