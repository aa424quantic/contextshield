param([Parameter(Mandatory=$true)][string]$EnrollmentFile)
. "$PSScriptRoot/environment.ps1"
Invoke-Checked "$script:RepositoryRoot/artifacts/agent/ContextShield.Agent.exe" @('--enroll',(Resolve-Path -LiteralPath $EnrollmentFile).Path)
Write-Host 'Delete the downloaded plaintext enrollment file after confirming enrollment.'
