# 1. Arquitectura y diseño del proyecto

**Título académico:** CYBER AI 2.0 — NEXUS: sistema experto de identificación, correlación y evaluación de amenazas y debilidades mediante Prolog.

**Objetivo:** representar conocimientos de ciberseguridad y deducir hipótesis justificadas a partir de evidencias suministradas por el usuario o registros compatibles.

```
Usuario -> HTML/CSS/JS/SVG -> HTTP/JSON -> server.pl
                                            |
                                        input.pl
                                            |
                                        engine.pl <-> knowledge.pl
                                            |
                     navegador <- informe JSON -> history.pl
```

| Capa | Archivo | Responsabilidad |
|---|---|---|
| Conocimiento | knowledge.pl | Hechos de diagnósticos, indicadores, vulnerabilidades, controles, reglas, recomendaciones y relaciones |
| Inferencia | engine.pl | Unificación, listas recursivas, backtracking, explicaciones y correlación |
| Validación | input.pl | Normaliza JSON; convierte firmas EVE en observaciones |
| Servidor | server.pl | SWI-Prolog sirve el HTML y rutas REST |
| Presentación | web/index.html | Robot SVG, formularios, animaciones, visualizaciones |
| Historial | history.pl | Archivos JSON individuales con cierre explícito de flujos |
| Verificación | tests/ | PLUnit, escenarios y pruebas HTTP |

La estructura completa aparece en README.md. No se requiere Python ni intermediario web. El servidor se restringe a localhost; no debe publicarse en Internet. El motor evalúa cada activo por separado y no confunde información ausente con falsedad. Las reglas modelan condiciones de diagnóstico y las recomendaciones son orientativas.

**API:** GET `/`, `/api/catalog`, `/api/scenarios`, `/api/history`, `/api/record?id=...`; POST `/api/analyze` recibe `{case,save}` y devuelve `{case,report,id}`; POST `/api/import` recibe `{text,criticality}` y devuelve `{case,stats}`. No se evalúan consultas Prolog arbitrarias del cliente.
