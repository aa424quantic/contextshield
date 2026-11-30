param([string]$Username = 'admin')
. "$PSScriptRoot/environment.ps1"
$env:ASPNETCORE_ENVIRONMENT = 'Development'
$env:CONTEXTSHIELD_DATA = Join-Path $script:RepositoryRoot '.local/server'
if (-not (Test-Path (Join-Path $env:CONTEXTSHIELD_DATA 'contextshield.db'))) { throw 'No existing administrator database found.' }
# Separate output avoids replacing binaries used by the running server.
$output = Join-Path $script:RepositoryRoot '.local/admin-tools'
Invoke-Checked dotnet @('build','services/policy-server','--no-restore','-o',$output)
$first = Read-Host 'New password (16 to 500 characters)' -AsSecureString
$second = Read-Host 'Confirm new password' -AsSecureString
$previousAdmin = $env:CONTEXTSHIELD_ADMIN
$previousPassword = $env:CONTEXTSHIELD_PASSWORD
try {
 $plain = (New-Object System.Management.Automation.PSCredential('reset',$first)).GetNetworkCredential().Password
 $confirmation = (New-Object System.Management.Automation.PSCredential('reset',$second)).GetNetworkCredential().Password
 if ($plain.Length -lt 16 -or $plain.Length -gt 500) { throw 'Use 16 to 500 characters.' }
 if ($plain -cne $confirmation) { throw 'Passwords do not match. Run this command again.' }
 $env:CONTEXTSHIELD_ADMIN = $Username
 $env:CONTEXTSHIELD_PASSWORD = $plain
 Invoke-Checked dotnet @((Join-Path $output 'ContextShield.Server.dll'),'--reset-admin-password')
} finally {
 $env:CONTEXTSHIELD_ADMIN = $previousAdmin
 $env:CONTEXTSHIELD_PASSWORD = $previousPassword
 $plain = $null; $confirmation = $null
 $first.Dispose(); $second.Dispose()
}
