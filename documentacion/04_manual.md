# 4. Manual de ejecución

El manual completo, instalación, comandos y solución de CORS, puertos, rutas y permisos se encuentra en `README.md` (raíz del proyecto). Secuencia mínima:

1. Extraer el proyecto y abrir PowerShell dentro de `CyberAI_NEXUS`.
2. `swipl --version`
3. `swipl -q -s tests/test_all.pl -g run_tests -t halt`
4. `swipl -q -s prolog/server.pl -g main -t halt -- 8080`
5. Abrir `http://127.0.0.1:8080/`.
6. En otra consola: `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test_http.ps1`.

No es necesario Python ni instalar paquetes con pip. Antes del parcial, confirmar que el navegador carga el catálogo, que la prueba multietapa muestra riesgo crítico y que el historial funciona. Para usar otro puerto, cambia 8080 en el comando y en el navegador; pasa `-Port 8081` al script HTTP. No abras el HTML directamente, porque debe servirse desde el mismo origen que la API.
