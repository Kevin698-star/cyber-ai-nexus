# Run with server already started in another PowerShell. No external modules.
param([int]$Port=8080)
$ErrorActionPreference='Stop'
$Base="http://127.0.0.1:$Port"
function Assert-Nexus($Condition,[string]$Message) { if (-not $Condition) { throw $Message }; Write-Host "OK: $Message" -ForegroundColor Green }
$home=Invoke-WebRequest -UseBasicParsing "$Base/"
Assert-Nexus ($home.Content -match 'NEXUS') 'HTML servido por SWI-Prolog'
$catalog=Invoke-RestMethod "$Base/api/catalog"
Assert-Nexus ($catalog.counts.threats -eq 25 -and $catalog.counts.rules -eq 38) 'Catalogo correcto'
$scenarios=Invoke-RestMethod "$Base/api/scenarios"
Assert-Nexus ($scenarios.scenarios.Count -eq 60) '60 escenarios disponibles'
# Reproduce el cuestionario del navegador, sin origen conocido y con tiempo null.
foreach ($mode in @('yes','no','mixed','unknown')) {
    $events=@()
    $i=0
    foreach ($indicator in $catalog.indicators) {
        $i++
        if ($mode -eq 'unknown') { continue }
        $status=$mode
        if ($mode -eq 'mixed') {
            if ($i % 3 -eq 0) { continue }
            if ($i % 3 -eq 1) { $status='yes' } else { $status='no' }
        }
        $events+=@{asset='Equipo principal';indicator=$indicator.id;status=$status;origin='unknown';time=$null;detail='Respuesta del usuario'}
    }
    $case=@{name="Cuestionario 66 - $mode";assets=@(@{id='Equipo principal';criticality='normal'});events=$events}
    $save=($mode -eq 'mixed')
    $body=@{case=$case;save=$save}|ConvertTo-Json -Depth 30 -Compress
    $r=Invoke-RestMethod "$Base/api/analyze" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
    Assert-Nexus ($r.report.counts.events -eq $events.Count -and $r.report.hypotheses.Count -eq 25 -and $r.report.counts.chains -eq 0) "Cuestionario de 66 indicadores ($mode)"
    if ($save) {
        Assert-Nexus (-not [string]::IsNullOrEmpty($r.id)) 'Cuestionario guardado'
        $saved=Invoke-RestMethod "$Base/api/record?id=$($r.id)"
        Assert-Nexus ($saved.report.counts.events -eq $events.Count) 'Cuestionario recuperado del historial'
    }
}
# La falta del campo case debe producir HTTP 400 y no 500.
$code=0
try { $null=Invoke-RestMethod "$Base/api/analyze" -Method Post -ContentType 'application/json' -Body '{}' }
catch { if ($_.Exception.Response) { $code=[int]$_.Exception.Response.StatusCode } else { throw } }
Assert-Nexus ($code -eq 400) 'Solicitud incompleta devuelve HTTP 400'
$chain=$scenarios.scenarios | Where-Object {$_.id -eq 'chain'}
$body=@{case=$chain.case;save=$true}|ConvertTo-Json -Depth 30 -Compress
$result=Invoke-RestMethod "$Base/api/analyze" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
Assert-Nexus ($result.report.overall_risk -eq 'critical' -and $result.report.counts.supported -ge 5 -and $result.report.counts.chains -ge 1) 'Inferencia HTTP multietapa'
$record=Invoke-RestMethod "$Base/api/record?id=$($result.id)"
Assert-Nexus ($record.report.overall_risk -eq 'critical') 'Historial recuperado'
$history=Invoke-RestMethod "$Base/api/history"
Assert-Nexus (@($history.records|Where-Object {$_.id -eq $result.id}).Count -eq 1) 'Historial listado'
$eve=Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot '../datasets/suricata_demo.jsonl')
$importBody=@{text=$eve;criticality='normal'}|ConvertTo-Json -Depth 10 -Compress
$import=Invoke-RestMethod "$Base/api/import" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($importBody))
Assert-Nexus ($import.stats.imported -eq 2 -and $import.stats.ignored -eq 1) 'Importador EVE por HTTP'
Write-Host 'Pruebas HTTP terminadas. Se guardo un incidente de prueba en el historial.'
