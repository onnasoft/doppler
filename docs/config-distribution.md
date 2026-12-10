# Distribución de configuración

Estado: **propuesta**. Aún no implementada.

## Objetivo

Una instancia de Doppler principal (**master**) contiene la configuración compartida. Las demás instancias (**réplicas**) la obtienen del master o de otra réplica, reciben los cambios en tiempo real y siguen dando servicio aunque el master no esté disponible.

Cada instancia responde por su cuenta. Ninguna réplica depende del master para atender tráfico.

## Principios

1. **Una sola fuente de verdad.** Solo el master edita la configuración compartida. Su clave de firma es la raíz de confianza.
2. **La copia no importa, la firma sí.** Una réplica acepta una configuración si está firmada por el master, sin importar de quién la obtuvo.
3. **El servicio sigue vivo.** Una réplica que pierde todas sus fuentes conserva la última configuración aceptada.
4. **Arranque seguro.** Una réplica sin configuración aceptada arranca con denegación total hasta sincronizar.

## Modelo

### Master

- Mantiene la configuración compartida y la versión actual.
- Publica una **instantánea firmada**:

```json
{
  "version": 42,
  "issued_at": "2026-12-10T10:00:00Z",
  "config": { "...": "configuración compartida" },
  "key_next": null,
  "signature": "<Ed25519 sobre version, issued_at, config y key_next>"
}
```

- Expone `GET /config` (última instantánea) y `GET /config/stream` (flujo de cambios).

### Réplica

- Su configuración local (`config.yml`) contiene:
  - `sync.sources`: URL del master y lista opcional de pares.
  - `sync.public_key`: clave pública del master, fijada localmente.
  - Los valores propios de la instancia: `addr`, `tls_addr`, `tls_cert`, `tls_key`, `public_host`, `pac_port`, `metrics_addr`.
- Mantiene una conexión persistente a una fuente (`GET /config/stream`, Server-Sent Events sobre HTTPS). Si se cae, reconecta con espera creciente.
- Al reconectar pide la versión actual, porque pudo perderse cambios.
- Expone `GET /config` con su última instantánea aceptada, para que otras réplicas la obtengan.

### Qué se comparte y qué no

| En la instantánea | Solo local |
|---|---|
| `ACL`, `auth.users` (hashes bcrypt), `auth.password`, `limit`, `idle_timeout`, `max_tunnel_seconds`, `max_connections`, `access_log`, `metrics_allow` | `addr`, `tls_addr`, `tls_cert`, `tls_key`, `public_host`, `pac_port`, `metrics_addr`, `sync.*` |

Los certificados y claves TLS nunca viajan en la instantánea.

## Reglas de aceptación

Una réplica acepta una instantánea solo si se cumplen todas estas condiciones:

1. La firma es válida con la clave pública fijada, o con una clave certificada por ella (ver rotación).
2. `version` es mayor que la última versión aceptada.
3. La configuración pasa la misma validación que el arranque. Si no, se rechaza y se mantiene la anterior.

Si varias fuentes ofrecen instantáneas, la réplica elige la de mayor versión válida.

## Persistencia

La réplica guarda en disco la última instantánea aceptada (con su firma), por ejemplo en `/var/lib/doppler/config-state.json`. Al arrancar:

1. Si hay una instantánea guardada, la carga y la aplica.
2. Si no hay ninguna, arranca con **denegación total**: `ACL.default: block` sin permisos, hasta sincronizar.
3. Intenta conectarse a las fuentes en segundo plano.

## Tiempo real

- La réplica se conecta al flujo de su fuente. El master envía un evento por cada versión nueva.
- Si no hay conexión, la réplica reintenta con espera creciente (por ejemplo de 1 s hasta 60 s).
- Como respaldo, sondea `GET /config` cada cierto intervalo (por ejemplo 5 minutos). Así una réplica se recupera aunque el flujo falle sin error visible.

## Caída del master

- Las réplicas siguen con su última configuración aceptada.
- Las réplicas se siguen sincronizando entre sí si tienen pares configurados.
- El master se recupera restaurando su clave y su estado. Si pierde la clave, la rotación de emergencia se describe abajo.

## Rotación de la clave del master

La clave pública fijada en las réplicas no cambia. Para rotar:

1. El master genera un nuevo par de claves.
2. Su siguiente instantánea incluye `key_next`: la nueva clave pública, firmada con la clave actual.
3. Las réplicas que la reciben verifican la firma con la clave actual, aceptan `key_next` y la usan a partir de la siguiente versión.

Así la rotación viaja por el mismo canal firmado y no requiere actualizar las réplicas a mano.

Si la clave se pierde, no hay forma de firmar una rotación válida. Por eso la clave debe tener una copia de respaldo, fuera del servidor master.

## Seguridad

- **Canal:** HTTPS. Las réplicas verifican el certificado del master y, además, la firma de cada instantánea.
- **Autenticación del flujo:** cada réplica usa un token propio, emitido por el master, para conectarse a `/config/stream`. El token solo da acceso de lectura a la configuración compartida.
- **Pares:** una réplica acepta una instantánea de un par solo si la firma es válida. Un par comprometido no puede modificar la política, solo servir una copia antigua, y la regla de versión lo impide.
- **Logs:** no registran contraseñas ni hashes. Solo versión, fuente y resultado de la sincronización.

## Observabilidad

Métricas nuevas, por instancia:

- `doppler_config_version`: versión aceptada.
- `doppler_config_age_seconds`: tiempo desde la última sincronización exitosa.
- `doppler_config_sync_errors_total{reason}`: errores por tipo (firma inválida, versión antigua, validación fallida, fuente no disponible).

Una alerta sobre `doppler_config_age_seconds` permite detectar réplicas desactualizadas sin depender de que el master esté vivo.

## Fuera de alcance

- Elección automática de master (no hay failover de master en esta versión).
- Configuración por usuario o por réplica dentro de la instantánea compartida.
- Interfaz web del administrador (se diseñará aparte, sobre esta base).

## Pendiente de decidir

- Intervalo de sondeo y de reconexión por defecto.
- Formato y ubicación de la clave privada en el master (archivo con permisos restringidos, o un gestor de secretos).
- Si `GET /config` de una réplica requiere el mismo token que el flujo.
