# 8. Resumen para sustentación oral

1. **Problema:** un registro aislado no confirma un ataque. NEXUS combina evidencias con reglas explícitas y presenta hipótesis explicables.
2. **Arquitectura:** SWI-Prolog sirve el HTML directamente mediante HTTP y JSON; el navegador solo recoge datos y visualiza respuestas. No hay Python ni IA generativa.
3. **Conocimiento:** 25 diagnósticos, 66 indicadores, 38 reglas, 25 vulnerabilidades relacionadas, 25 controles, 50 contramedidas y 17 transiciones.
4. **Lógica:** hechos representan conocimiento; `rule/3` define condiciones necesarias; `proof/3` recorre listas recursivamente; unificación y backtracking exploran alternativas.
5. **Incertidumbre:** se distingue evidencia afirmativa, negativa, desconocida y contradictoria; las hipótesis tienen cinco estados. El riesgo global se deriva de hipótesis respaldadas.
6. **Demostración:** R30 (contraseña débil + no MFA) respalda el diagnóstico y recomendaciones; luego ejecutar el caso multietapa y explicar las condiciones temporales y de origen.
7. **Interfaz:** robot SVG con estados, fondo animado, progreso, radar visual, gauge, nodos de reglas e historial. La animación no constituye un escaneo real.
8. **Validación y límites:** mostrar las pruebas que realmente pasaron en tu computador; 60 escenarios sintéticos, importación EVE limitada, sin bloqueo automático ni confirmación forense.

## Preguntas frecuentes del profesor

**¿Dónde está Prolog?** `knowledge.pl` define hechos y reglas; `engine.pl` aplica inferencia; `server.pl` sirve la web y API. Se puede consultar `knowledge:rule(Id,brute_force,Condiciones).` directamente.

**¿Qué diferencia existe entre hecho y regla?** Un hecho describe conocimiento declarado, por ejemplo un indicador o control. Cada `rule/3` expresa condiciones que el motor evalúa mediante `rule_result/3`. Esta representación declarativa permite agregar nuevas reglas sin duplicar el algoritmo de evaluación.

**¿Por qué no dices «seguro» si no hay amenazas?** Puede faltar información. Ausencia de evidencia no es evidencia de ausencia.

**¿Qué aporta la recursividad?** Recorre condiciones de reglas para construir pruebas y caminos multietapa para buscar correlaciones sin ciclos.

**¿Por qué 38 reglas y 25 diagnósticos?** Algunas amenazas tienen varias combinaciones de evidencia distintas. No todas las observaciones requieren la misma combinación. Hay una regla como mínimo por diagnóstico.

**¿Cómo conectaste el navegador?** `http_handler/3` registra rutas y `http_server/2` escucha en localhost; `http_read_json_dict/3` lee JSON y `reply_json_dict/1` devuelve el informe. JavaScript usa `fetch`.

**¿Qué sucede si los datos son falsos?** El resultado depende de la calidad de las observaciones. Es un sistema académico y el informe requiere validación humana.
