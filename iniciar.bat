@echo off
cd /d "%~dp0"
where swipl >nul 2>&1 || (echo SWI-Prolog no esta en PATH. & pause & exit /b 1)
swipl -q -s prolog/server.pl -g main -t halt -- 8080
pause
