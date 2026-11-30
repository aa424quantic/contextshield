. "$PSScriptRoot/environment.ps1"
$env:ASPNETCORE_ENVIRONMENT = 'Development'
$env:CONTEXTSHIELD_DATA = Join-Path $script:RepositoryRoot '.local/server'
if (-not (Test-Path (Join-Path $env:CONTEXTSHIELD_DATA 'contextshield.db'))) { throw 'Run Bootstrap first.' }
$output = Join-Path $script:RepositoryRoot '.local/admin-tools'
Invoke-Checked dotnet @('build','services/policy-server','--no-restore','-o',$output)
Invoke-Checked dotnet @((Join-Path $output 'ContextShield.Server.dll'),'--seed-default-policies')
