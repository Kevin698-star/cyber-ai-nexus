@echo off
cd /d "%~dp0"
where swipl >nul 2>&1 || (echo SWI-Prolog no esta en PATH. & pause & exit /b 1)
swipl -q -s tests/test_all.pl -g run_tests -t halt
if errorlevel 1 (echo ERROR EN PRUEBAS & pause & exit /b 1)
echo PRUEBAS COMPLETADAS
pause
