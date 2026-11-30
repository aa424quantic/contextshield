$ErrorActionPreference = 'Stop'
$script:RepositoryRoot = Split-Path $PSScriptRoot -Parent
Set-Location $script:RepositoryRoot
$env:DOTNET_CLI_HOME = Join-Path $script:RepositoryRoot '.tools/dotnet-home'
$env:NUGET_PACKAGES = Join-Path $script:RepositoryRoot '.tools/nuget'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_ROOT = Join-Path $script:RepositoryRoot '.tools/dotnet'
if (Test-Path "$env:DOTNET_ROOT/dotnet.exe") { $env:PATH = "$env:DOTNET_ROOT;$env:PATH" }
$localNode = Get-ChildItem (Join-Path $script:RepositoryRoot '.tools') -Directory -Filter 'node-*-win-x64' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($localNode) { $env:PATH = "$($localNode.FullName);$env:PATH" }
function Invoke-Checked { param([string]$Executable, [string[]]$Arguments) & $Executable @Arguments; if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE" } }
