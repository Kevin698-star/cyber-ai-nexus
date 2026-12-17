# CYBER AI 2.0.2 — NEXUS

**Sistema experto de ciberseguridad mediante programación lógica en SWI-Prolog.** Proyecto académico, orientado a diagnósticos y prevención. Funciona localmente sin Python, Flask, SQLite, APIs generativas, librerías web externas ni claves.

## 1. Arquitectura y carpetas

```
Navegador (HTML + CSS + JavaScript + SVG)
       | HTTP / JSON, mismo origen (127.0.0.1:8080)
       v
Servidor HTTP nativo SWI-Prolog (server.pl)
       | validación y normalización (input.pl)
       v
Motor de inferencia (engine.pl) <--> Base de conocimiento (knowledge.pl)
       | reglas, evidencias, estados, riesgo, preguntas y correlaciones
       v
Informe JSON -> navegador / historial local (history.pl)
```

```
CyberAI_NEXUS/
  iniciar.bat                Arranque en Windows
  verificar.bat              Pruebas unitarias y escenarios
  README.md                  Manual de instalación y uso
  prolog/
    knowledge.pl             Hechos y 38 reglas comentadas
    engine.pl                Inferencia, riesgo y correlación
    input.pl                 Validación de casos e importación EVE
    history.pl               Historial JSON local
    server.pl                Servidor HTTP y API
  web/index.html             HTML, CSS, JS y robot SVG integrados
  datasets/                  60 escenarios, casos JSON y ejemplo EVE
  tests/                     Pruebas Prolog y PowerShell HTTP
  data/                      Historial generado al guardar
  documentacion/             Arquitectura, guiones, entrega y sustentación
  entregas_drive/            Plantilla de organización para las dos entregas
```

Se mantuvo el motor de inferencia de la versión 1 y se añadieron diez diagnósticos. Se sustituyeron dos alternativas estrictamente redundantes, conservando sus identificadores. La base contiene 25 diagnósticos (17 amenazas, 4 vulnerabilidades, 4 deficiencias de control), 66 indicadores, 38 reglas, 25 vulnerabilidades relacionadas, 25 controles, 50 contramedidas y 17 relaciones. Los 60 escenarios son sintéticos; cada escenario tiene expectativas declaradas.

## 2. Instalar y ejecutar en Windows 11

1. Extrae el ZIP completo (no ejecutes desde dentro del ZIP). Abre la carpeta `CyberAI_NEXUS` en VS Code o PowerShell. No mezcles archivos con CyberAI 1.0.
2. Si ya tienes SWI-Prolog 11.0.1, no necesitas reinstalarlo. Comprueba `swipl --version`. Si falta, descarga la versión estable x64 de https://www.swi-prolog.org/download/stable y agrega su binario al PATH.
3. Desde la carpeta del proyecto, ejecuta:

```powershell
swipl --version
swipl -q -s tests/test_all.pl -g run_tests -t halt
```

Las pruebas incluyen el catálogo, la consistencia de reglas, inferencia, incertidumbre, riesgo bajo, 60 escenarios, importación EVE e historial. También puedes hacer doble clic en `verificar.bat`. Si una prueba falla, conserva el error completo.

4. Inicia el servidor:

```powershell
swipl -q -s prolog/server.pl -g main -t halt -- 8080
```

O haz doble clic en `iniciar.bat`. Debe aparecer la dirección local `http://127.0.0.1:8080`. Mantén la consola abierta.

5. En Chrome/Edge visita http://127.0.0.1:8080/ (no abras el HTML por doble clic). Debe mostrar el indicador de conexión y los números 25 / 38 / 66 / 17 obtenidos del catálogo real.

6. Opcional, en una segunda consola PowerShell, manteniendo el servidor activo:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test_http.ps1
```

Comprueba las rutas HTTP, el caso multietapa, la persistencia del historial y el importador. Crea un incidente de prueba en `data/history/`. `Bypass` se aplica únicamente al proceso de PowerShell que invoca el script.

Para detener el servidor presiona Ctrl+C; SWI-Prolog puede mostrar un menú de interrupción. Elige abortar/salir (o cierra la consola). También puedes usar la consola interactiva:

```powershell
swipl -s prolog/server.pl
```

```prolog
?- start(8080).
?- catalog(C), writeln(C.counts).
```

La consola queda disponible mientras el servidor corre. Para detenerlo: `http_stop_server(8080, []).` Si el puerto está ocupado inicia con `-- 8081` y usa la dirección correspondiente. En modo interactivo utiliza `start(8081).`.

## 3. Primera demostración

**Simulador:** selecciona «Incidente multietapa». Esperado: riesgo crítico y una cadena de cinco etapas (escaneo, fuerza bruta, acceso no autorizado, escalada, ransomware). Expande «Ver reglas, evidencias y alternativas» para mostrar los nodos. El caso es sintético, no una prueba de que existan ataques reales.

**Diagnóstico guiado:** elige «Contraseñas débiles». Responde Sí a credenciales débiles y Sí a falta de MFA. Resultado esperado: hipótesis respaldada, riesgo alto en activo normal, regla R30 y recomendaciones. Si contestas «No sé», Prolog conserva el estado desconocido y propone preguntas de seguimiento. Un resultado sin hipótesis respaldadas no significa que el equipo esté seguro.

**Otros riesgos:** en «Servicio remoto sin revisión», responde Sí a las dos preguntas y usa criticidad normal: riesgo bajo. Elige el caso de phishing respaldado para riesgo medio, fuerza bruta para alto y ransomware para crítico. Si solo hay sospechas, el indicador global queda indeterminado (las tarjetas sí muestran su riesgo potencial).

**Registros:** carga `datasets/example_case.json` como caso JSON o `datasets/suricata_demo.jsonl` como EVE. La muestra EVE contiene dos alertas compatibles y un evento ignorado; no confirma por sí sola una amenaza. No carga PCAP ni inspecciona tráfico en vivo.

**Historial:** los análisis finales se guardan como JSON en `data/history/`. Puedes recuperar un informe y exportarlo. No se migra automáticamente la base SQLite de la versión 1. Evita datos reales sensibles en las demostraciones; elimina los archivos de historial cuando no los necesites.

## 4. Solución de errores

| Problema | Solución |
|---|---|
| `swipl` no se reconoce | Abre una nueva terminal; agrega `C:\Program Files\swipl\bin` al PATH o invoca `& 'C:\Program Files\swipl\bin\swipl.exe' -q -s prolog/server.pl -g main -t halt -- 8080`. Ajusta la ruta real. |
| Puerto ocupado | Ejecuta `swipl -q -s prolog/server.pl -g main -t halt -- 8081` y entra a `http://127.0.0.1:8081/`. |
| Error CORS o `Failed to fetch` | No uses Live Server ni `file://`. Abre la URL del servidor SWI-Prolog; frontend y API comparten origen. Comprueba la consola y recarga con Ctrl+F5. |
| Error `source_sink ... does not exist` | Abre la carpeta raíz del ZIP extraído, verifica que existen `prolog/server.pl` y `web/index.html`. |
| HTTP 400 | Revisa el JSON: activos únicos, indicadores existentes, status yes/no, tiempo Unix o ISO; no más de 600 eventos/12 activos. |
| Sin hipótesis respaldadas | Puede faltar evidencia. Revisa preguntas sugeridas o usa un escenario de demostración. |
| Historial no se guarda | Extrae el ZIP a una carpeta con permisos de escritura, no dentro de Program Files ni una carpeta de solo lectura. |
| El archivo EVE no contiene alertas compatibles | Utiliza el archivo de ejemplo o un JSON de caso. El importador reconoce un subconjunto de firmas por texto. |

## 5. Documentos para las entregas

Lee `documentacion/01_arquitectura.md`, `02_motor_prolog.md`, `03_interfaz.md`, `04_manual.md`, `05_guion_video_y_diapositivas.md`, `06_guion_trailer.md`, `07_drive_y_checklist.md` y `08_sustentacion.md` en ese orden. El código completo está en los archivos `.pl` y `web/index.html` (no son fragmentos). Los guiones son materiales listos para grabar; no son videos grabados ni diapositivas PPTX. La estructura Drive es local: no se ha subido ningún archivo a tu cuenta.

## 6. Validación y límites

Consulta `documentacion/09_validacion.md` para conocer las verificaciones efectivamente ejecutadas. En este entorno no se pudo instalar SWI-Prolog por falta de conectividad DNS; por tanto, la ejecución nativa del servidor y las pruebas Prolog de v2 deben validarse en tu equipo antes de entregar. La versión 1 sí pasó sus escenarios Prolog en tu instalación según tu registro anterior. Esta versión no es un producto SOC comercial ni realiza acciones automáticas de bloqueo, escaneo o respuesta. Las reglas y riesgos son heurísticos académicos y no equivalen a CVSS o diagnóstico forense.

## Corrección 2.0.1

Se actualizaron las aserciones de preguntas de seguimiento, recuperación de historial y rutas de correlación en `tests/test_all.pl` para usar `get_dict/3` y evitar acceder a variables sin instanciar. Se conservan las 16 pruebas y los 60 escenarios. Ejecutar `swipl -q -s tests/test_all.pl -g run_tests -t halt` para verificar la corrección; no se ha comprobado aún con el motor real en el entorno de construcción.

## Corrección 2.0.2 — HTTP 500 al terminar el cuestionario

Se sustituyeron los accesos `D.case` y `D.text` en metas pasadas a `handle/1` por `get_dict/3` mediante predicados separados. Se añadieron respuestas JSON de error y pruebas HTTP de cuestionarios de 66 indicadores: sí, no, mixto y desconocido, incluyendo guardado y recuperación. Para aplicar la corrección sobre una instalación existente, detén el servidor y sustituye `prolog/server.pl`, `web/index.html` y `tests/test_http.ps1`; conserva `data/history/`. Reinicia el servidor y recarga la página con Ctrl+F5. Las pruebas HTTP requieren SWI-Prolog en el equipo de ejecución.
