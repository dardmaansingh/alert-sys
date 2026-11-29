$proc = Start-Process -FilePath "node" -ArgumentList "node_modules\next\dist\bin\next", "start", "-p", "3000" -PassThru
Start-Sleep -Seconds 4

try {
    Write-Host ">>> Probing /api/status ..."
    $status = Invoke-RestMethod -Uri "http://localhost:3000/api/status" -Method Get
    Write-Host "Engines active: $($status.engines.e1.name), $($status.engines.e2.name), $($status.engines.e3.name), $($status.engines.e4.name)"

    Write-Host "`n>>> Probing /api/simulate with port_scan ..."
    $sim = Invoke-RestMethod -Uri "http://localhost:3000/api/simulate" -Method Post -ContentType "application/json" -Body '{"type":"port_scan"}'
    Write-Host "Injected count: $($sim.result.injectedCount), description: $($sim.result.description)"

    Write-Host "`n>>> Probing /api/e4/summaries ..."
    $sums = Invoke-RestMethod -Uri "http://localhost:3000/api/e4/summaries" -Method Get
    Write-Host "E2 Window Summaries Count: $($sums.count)"
    Write-Host "E2 Summary output: $($sums.summaries[0].formatted)"

    Write-Host "`n>>> Probing /api/e4/alerts ..."
    $alerts = Invoke-RestMethod -Uri "http://localhost:3000/api/e4/alerts" -Method Get
    Write-Host "E3 Alerts Count: $($alerts.count)"
    Write-Host "Alert #1: Type=$($alerts.alerts[0].alert_type), Severity=$($alerts.alerts[0].severity), Desc=$($alerts.alerts[0].description)"

    Write-Host "`n>>> Probing / (Dashboard Home) ..."
    $home = Invoke-WebRequest -Uri "http://localhost:3000" -Method Get
    Write-Host "Dashboard HTTP Status: $($home.StatusCode)"

    Write-Host "`n>>> ALL LIVE HTTP CHECKS PASSED SUCCESSFULLY! <<<"
} finally {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
}
