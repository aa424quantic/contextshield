param([Parameter(Mandatory=$true)][ValidatePattern('^[a-p]{32}$')][string]$ExtensionId)
. "$PSScriptRoot/environment.ps1"
$executable = Join-Path $script:RepositoryRoot 'artifacts/agent/ContextShield.Agent.exe'
if (-not (Test-Path $executable)) { throw 'Run scripts/dev.ps1 Build first.' }
$manifest = @{name='ai.contextshield.agent';description='ContextShield local policy inspection';path=$executable;type='stdio';allowed_origins=@("chrome-extension://$ExtensionId/")}
$manifestPath = Join-Path $script:RepositoryRoot '.local/native-host.json'
New-Item -ItemType Directory -Force .local | Out-Null
$manifest | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
foreach ($browser in @('Google\Chrome','Microsoft\Edge')) {
 $key = "HKCU:\Software\$browser\NativeMessagingHosts\ai.contextshield.agent"
 New-Item -Path $key -Force | Out-Null
 Set-Item -Path $key -Value $manifestPath
}
Write-Host 'Native host registered for this user and the specified extension ID.'
