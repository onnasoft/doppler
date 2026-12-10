# Doppler: seguimiento de puntos del informe técnico-jurídico

**Fuente:** Informe "Ruta de innovación y protección patentaria" (Lipstick · Doppler · Atlas Dispatch), 03.12.2026, secciones 4, 5, 8, 9 y 10, y Anexos A y B.
**Fecha de este seguimiento:** 2026-12-09.

**Criterio de estado**

- **Cerrado:** resuelto con evidencia verificable en el repositorio (código, README o pruebas) o con decisión documentada.
- **Pendiente:** requiere trabajo, una verificación externa (registros de patentes, abogado, asesor PI) o una decisión de la dirección.

**Resumen:** 36 puntos: 9 cerrados (incluidos 3 parciales o técnicos) y 27 pendientes. Los puntos técnicos de conducta del proxy están cerrados. Lo que sigue abierto es la parte jurídica (FTO, titularidad, licencia), la innovación D-01 y la trazabilidad de divulgaciones.

---

## 1. Conducta del proxy (informe §4, base R2)

| ID | Punto | Estado | Evidencia / nota |
|---|---|---|---|
| R-01 | Resolución DNS única por petición, evaluación de todas las IP devueltas y precedencia de bloqueo. | **Cerrado** | README, "Policy evaluation" (pasos 1–8). Cubierto por `handler/proxy_test.go` según la tabla de pruebas del README. |
| R-02 | La conexión va solo a direcciones ya evaluadas. | **Cerrado** | README, "Policy evaluation": "Connections are made only to the addresses that passed step 3". |
| R-03 | No reutiliza conexiones de destino. | **Cerrado** | README, "Tunnel lifecycle": "Does not reuse destination connections". |
| R-04 | La política no es barrera completa frente a aplicaciones que evitan el proxy. | **Cerrado** | README, "Security Considerations" ("Policies are not a sandbox") y "Limitations" en "Policy evaluation". |

## 2. Doppler | revisión de reivindicaciones y FTO (informe §4, P6–P9)

| ID | Punto | Estado | Evidencia / nota |
|---|---|---|---|
| FTO-01 | Comcast US12363071B2, r.1: uso de TTL del DNS para mantener reglas de firewall. | **Cerrado (técnico)** | Doppler no usa TTL. Se añadió el punto "Does not use DNS TTL" al README. |
| FTO-02 | Comcast US12363071B2: confirmar que no existe creación dinámica de reglas ni cierre por vencimiento de TTL. | **Cerrado (técnico)** | Ningún código Go usa TTL (verificado con búsqueda en el repositorio). Falta confirmación jurídica (ver FTO-03). |
| FTO-03 | FTO de Comcast: revisar el resto de reivindicaciones independientes, familias, patentes de proxies e identidad, y estado jurídico por país. | **Pendiente** | Requiere asesor PI. El informe no identificó toda la reivindicación 1 ni las demás independientes. |
| FTO-04 | Verificar el estado vigente de US12363071B2 (concedida 15.07.2025 según el informe). | **Pendiente** | Verificar en registros oficiales; Google Patents no es certificado. |
| FTO-05 | US7970939B1 (DNS rebinding y fijación de dominio). | **Pendiente** | Análisis de reivindicaciones. El informe indica que la resolución única no es novedad por sí sola. |
| FTO-06 | US9825909B2 (HPE, reaplicación de políticas por clasificación durante la sesión). | **Pendiente** | Relevante solo si se desarrolla la reevaluación activa (D-01). |
| FTO-07 | US8209749B2 (cambios de política durante conexiones VPN). | **Pendiente** | Antecedente contra reivindicaciones amplias de revocación en vivo. Análisis jurídico. |
| FTO-08 | Squid y Cloudflare Gateway como comparadores técnicos. | **Pendiente** | Uso como referencia en pruebas, no como análisis de infracción. |
| FTO-09 | Prioridad FTO del programa: media-alta. | **Pendiente** | Decisión de la dirección tras los filtros del informe (G5). |

## 3. Doppler | innovación D-01 (informe §5)

| ID | Punto | Estado | Evidencia / nota |
|---|---|---|---|
| D-01 | Índice inverso de dependencias entre conexiones, identidad, direcciones verificadas y reglas, para revocación selectiva. | **Pendiente** | Hipótesis no implementada. No se publica en el README (congelamiento de divulgaciones). |
| D-01-a | Limitación actual: un cambio de política no afecta a los túneles abiertos. | **Cerrado (documentado)** | README, "Reload": se añadió que un reload no afecta a túneles abiertos. La mejora sigue pendiente. |
| D-01-b | Plan de medición: revocación p95/p99, escala 1.000–50.000 conexiones, cambios de 1%, 10% y 100%. | **Pendiente** | Requiere prototipo privado. |
| D-01-c | Pruebas de carreras y fallos (cambios simultáneos, DNS múltiple, IPv6, políticas solapadas, pérdida del controlador). | **Pendiente** | Sin prototipo. |
| D-01-d | Umbrales: ≥50% menos CPU por cambio selectivo, p99 ≤1 s, ≥99% de flujos no afectados, cero flujos permitidos indebidamente. | **Pendiente** | Metas propuestas, no resultados. |
| D-02 | Índices compactos; demostrar que no hay falsos negativos con CIDR solapados y dominios compartidos. | **Pendiente** | Alternativa no iniciada. |
| D-03 | Búsqueda de antecedentes: H04L63/02, dynamic policy enforcement, selective session revocation, connection dependency index. | **Pendiente** | Búsqueda no ejecutada. |
| D-04 | Criterio de abandono: si el índice es aplicación obvia de caché o firewall, o la ventaja desaparece con alta densidad de reglas. | **Pendiente** | Se decide tras el prototipo. |

## 4. Titularidad, licencia y divulgaciones (informe §9 y §8)

| ID | Punto | Estado | Evidencia / nota |
|---|---|---|---|
| T-01 | Doppler está alojado en una cuenta personal. Auditar titularidad. | **Pendiente** | Identificar autores, inventores humanos por contribución y cesiones. |
| T-02 | Archivo LICENSE. | **Cerrado** | AGPL-3.0 añadida como `LICENSE` (texto oficial de gnu.org, sha256 `0d96a4ff…abcb0`). Titular: Julio Torres. README actualizado con la licencia y la nota de licencia comercial aparte. |
| T-03 | Licencias de dependencias (`gorilla/mux`, `golang.org/x/crypto`, `golang.org/x/net`, `gopkg.in/yaml.v2`). | **Pendiente** | Revisar avisos y obligaciones. |
| T-04 | Reconstruir la primera accesibilidad pública de Doppler (repositorios, releases, blog, demos). | **Pendiente** | Conservar copias, fechas e historial. Debe hacerse en los días 1–7. |
| T-05 | Inventario de divulgaciones de mecanismos candidatos (D-01). | **Pendiente** | Registrar fechas, URL y commits. |
| T-06 | Congelar nuevas divulgaciones de D-01 hasta decisión del asesor PI. | **Pendiente** | Decisión de la dirección. |
| T-07 | Las ideas del informe no atribuyen inventorship a ningún fundador. | **Cerrado (criterio)** | Dato del informe; no requiere acción técnica. Se verifica al completar la ficha de D-01 (T-08). |
| T-08 | Ficha de invención de D-01: problema, antecedente más cercano, diferencia esencial, efecto técnico, realizaciones, contribuciones, divulgaciones, FTO y decisión. | **Pendiente** | Plantilla del informe §10, sin completar. |

## 5. Plan de I+D y control de evidencia (informe §8)

| ID | Punto | Estado | Evidencia / nota |
|---|---|---|---|
| P-01 | Días 1–7: inventario de divulgaciones, titulares, licencias y secretos. | **Pendiente** | Depende de T-04 y T-05. |
| P-02 | Días 8–20: claim charts con archivo, línea y commit; búsqueda de antecedentes de D-01. | **Pendiente** | No iniciado. |
| P-03 | Días 21–40: baselines reproducibles y prototipo privado de D-01. | **Pendiente** | No iniciado. |
| P-04 | Días 41–60: pruebas repetidas (cinco repeticiones por configuración), con datos brutos publicados internamente. | **Pendiente** | Depende de P-03. |
| P-05 | Días 61–75: análisis de novedad y nivel inventivo; decisión de radicación. | **Pendiente** | Depende de P-02 a P-04. |
| P-06 | Días 76–90: estrategia territorial, presupuesto, FTO y decisión comercial. | **Pendiente** | Depende de FTO-03 y FTO-09. |
| P-07 | Criterios G1–G5 para autorizar la solicitud. | **Pendiente** | G1 (problema y antecedente), G2 (diferencia), G3 (prototipo), G4 (titularidad), G5 (FTO y presupuesto). |

## 6. Fuera del README por decisión

Las hipótesis D-01 y D-02, los umbrales de experimentación, los planes de FTO y los criterios de abandono no se publican en el README. Son material interno del informe y su publicación podría constituir divulgación previa.
