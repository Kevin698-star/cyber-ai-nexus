# 2. Código Prolog y razonamiento

Código completo: `prolog/knowledge.pl`, `engine.pl`, `input.pl`, `history.pl` y `server.pl`. La base está agrupada por predicado para que se pueda explicar con facilidad. Hay 38 reglas comentadas individualmente, con al menos una por cada uno de los 25 diagnósticos. Algunas hipótesis tienen caminos alternativos no subsumidos entre sí. No se duplican reglas para aumentar la cantidad.

## Representación

- `threat/5`: identificador, nombre, riesgo base, etapa y descripción. `category/2` distingue ataque, vulnerabilidad y deficiencia de control.
- `indicator/2`: condición observable y pregunta al usuario.
- `rule/3`: identificador, diagnóstico y lista de condiciones necesarias (conjunción). `rule_note/2` explica cada regla.
- `vulnerability/3`, `control/3`, `countermeasure/3`: conocimientos relacionados, controles y acciones. No se afirma automáticamente que la vulnerabilidad relacionada exista.
- `transition/2`: relación plausible entre etapas de un incidente.

Ejemplo: R30 requiere `weak_credentials` y `no_mfa`. R15 requiere `mass_file_changes`, `unexpected_encryption` y `ransom_note`. El motor evalúa todas las alternativas mediante `rule_result/3`, selecciona la mejor mediante `best_rule/2` y conserva las alternativas en el informe.

## Estados de la evidencia

`yes`, `no`, `unknown`, `conflict`: una condición se considera afirmativa si se observó; negativa solo si se indicó explícitamente; desconocida si no hay observación; conflicto si hay observaciones afirmativas y negativas. No se utiliza la negación por fallo para afirmar falsedad de un indicador desconocido.

## Estados de la hipótesis

| Estado | Interpretación |
|---|---|
| Respaldada | Todas las condiciones de una regla están afirmadas |
| Sospechosa | Algunas condiciones afirmadas y otras desconocidas |
| Conflicto | Existe evidencia afirmativa y negativa en una condición de la regla |
| Contradicha | Una condición necesaria está negada sin conflicto |
| Desconocida | No hay condiciones afirmadas ni contradicción |

Cuando hay alternativas, prevalece la mejor según estado, cobertura y especificidad. Una regla respaldada no implica confirmación real de un ataque. El riesgo global es el mayor entre hipótesis respaldadas; si no hay ninguna, es indeterminado. Para activo crítico se incrementa un nivel, hasta crítico. En sospechas el riesgo de la tarjeta es potencial, no global. No se calcula probabilidad ni CVSS.

## Demostraciones desde el intérprete

```powershell
swipl -s prolog/engine.pl
```

```prolog
?- knowledge:rule(Id, brute_force, Condiciones).
?- knowledge:rule(Id, weak_password, Condiciones).
?- knowledge:control(ransomware, Id, Control).
?- catalog(C), writeln(C.counts).
```

Presiona `;` para buscar alternativas y `.` para concluir. Para observar un caso, carga también el normalizador:

```prolog
?- [prolog/input].
?- normalize_case(_{name:demo,assets:[_{id:a}],events:[_{asset:a,indicator:failed_logins,status:yes},_{asset:a,indicator:same_origin,status:yes}]}, C), analyze(C,R), writeln(R.overall_risk).
```

Esperado: `high`. El cálculo se hace en Prolog, no en JS.

## Correlación recursiva

`chain_tail/6` busca caminos dirigidos con conjunto de visitados; solo relaciona hipótesis respaldadas del mismo activo con origen conocido común a todas las condiciones, orden temporal y una ventana de 3600 segundos. Usa la primera observación afirmativa de cada condición para ese origen. El modelo puede omitir correlaciones reales con evidencias insuficientes, y una relación no demuestra causalidad. Los datos de los escenarios son sintéticos.
