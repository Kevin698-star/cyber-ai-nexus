# 3. Interfaz web completa

El archivo `web/index.html` contiene el código HTML, CSS y JavaScript, además del robot SVG y canvas Matrix. No depende de CDN, imágenes externas ni fuentes de pago.

- NEXUS flota, parpadea, mueve antenas y cambia ojos, boca y color según seis estados: saludo, pensando, analizando, contento, preocupado y alerta.
- El cuestionario permite Sí, No y No sé, navegación anterior, progreso y finalizar antes de responder todo.
- La pantalla de radar representa el procesamiento lógico (no es un escaneo real de red).
- Los resultados presentan tarjetas animadas, indicador semicircular de riesgo, condiciones, explicaciones, contramedidas, nodos de reglas y cadenas multietapa.
- La interfaz es adaptable mediante CSS y respeta `prefers-reduced-motion`. Las respuestas de la API se escapan antes de interpolarlas en HTML.
- El simulador, importación, catálogo e historial mantienen funcionalidades de v1.

**Recorrido visual sugerido para grabación:** iniciar en el panel, comenzar una evaluación de contraseñas, mostrar el cambio de expresión, responder las preguntas, capturar el medidor, expandir una regla, mostrar el caso multietapa y terminar con el catálogo. Las transiciones y estados del robot son visuales; los diagnósticos, preguntas adicionales, riesgos y relaciones vienen de Prolog.
