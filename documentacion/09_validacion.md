# Estado de verificación de CYBER AI 2.0

## Comprobaciones ejecutadas en el entorno de construcción

- Sintaxis JavaScript: `node --check` sobre el script integrado, sin errores.
- Catálogo estático: 25 diagnósticos, 66 indicadores, 38 identificadores de reglas únicos; cada regla tiene comentario y usa indicadores declarados. No hay alternativas de la misma hipótesis cuyas condiciones sean subconjunto de otra.
- Datos: los 60 escenarios se pueden leer como JSON y sus referencias a indicadores son válidas.
- Referencias de la arquitectura: servidor HTTP y módulos JSON conforme a documentación oficial de SWI-Prolog.
- Empaquetado: comprobación de integridad ZIP.

## Comprobaciones pendientes en el computador del usuario

No se pudo instalar SWI-Prolog en el entorno de construcción porque el acceso a los repositorios falló por DNS. El navegador automatizado tampoco permitió completar la prueba interactiva: las navegaciones fueron bloqueadas y el intento con respuestas simuladas no terminó dentro del límite. No se afirma que el servidor nativo, la interfaz interactiva o las 60 expectativas estén verificados de extremo a extremo en esta versión.

Ejecuta en tu equipo (ya cuenta con SWI-Prolog 11.0.1):

1. `swipl -q -s tests/test_all.pl -g run_tests -t halt`
2. `swipl -q -s prolog/server.pl -g main -t halt -- 8080`
3. En otra consola: `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test_http.ps1`
4. Abre `http://127.0.0.1:8080/`, prueba las preguntas, el robot, el medidor, el simulador, el historial y el modo móvil.

La versión 1 había pasado las pruebas del motor en el equipo del usuario; v2 agrega funcionalidades y debe volver a validarse. No se garantiza la ejecución sin completar esas comprobaciones.

Referencias técnicas:
- https://www.swi-prolog.org/pldoc/man?section=httpserver
- https://www.swi-prolog.org/pldoc/man?section=jsonsupport

## Parche 2.0.1 (25 de noviembre de 2026)

El usuario ejecutó la versión 2.0 en Windows con SWI-Prolog 11.0.1: 13 de 16 pruebas pasaron; `partial_and_followup`, `history_roundtrip` y `all_60_scenarios` arrojaron `instantiation_error`. Se corrigieron las tres aserciones que consultaban campos de diccionarios usando variables locales todavía no ligadas. Los nuevos predicados de comprobación extraen los campos con `get_dict/3` después de obtener el diccionario mediante `member/2`. Se importa explícitamente `assertion/1` y se conserva la misma cobertura y las 16 pruebas; no se omiten los escenarios. No se alteran las reglas de inferencia ni la interfaz. El parche se revisó estáticamente; todavía no se pudo ejecutar SWI-Prolog en el entorno de construcción. Repetir las pruebas unitarias y HTTP en Windows.
