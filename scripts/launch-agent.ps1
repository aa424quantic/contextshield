. "$PSScriptRoot/environment.ps1"
Start-Process -FilePath "$script:RepositoryRoot/artifacts/agent/ContextShield.Agent.exe" -WorkingDirectory $script:RepositoryRoot -WindowStyle Hidden
