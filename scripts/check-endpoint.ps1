. "$PSScriptRoot/environment.ps1"
Invoke-Checked "$script:RepositoryRoot/artifacts/agent/ContextShield.Agent.exe" @('--status')
