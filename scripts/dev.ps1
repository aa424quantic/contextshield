param([ValidateSet('Setup','Bootstrap','Start','Stop','Test','Build')][string]$Action = 'Start')
. "$PSScriptRoot/environment.ps1"
$env:ASPNETCORE_ENVIRONMENT = 'Development'
$env:ASPNETCORE_URLS = 'http://localhost:5080'
$env:CONTEXTSHIELD_DATA = Join-Path $script:RepositoryRoot '.local/server'
# .local may be owned by a workspace/sandbox account. Modify access is enough
# for logs and process records; routine commands must not rewrite its ACL.
if ($Action -in @('Start','Bootstrap')) {
 if (-not (Test-Path -LiteralPath $env:CONTEXTSHIELD_DATA -PathType Container)) {
  New-Item -ItemType Directory -Force -Path $env:CONTEXTSHIELD_DATA | Out-Null
  # Protect the newly created secret-bearing directory, owned by this user.
  # Never change ownership or permissions on the shared workspace parent.
  $privateAcl = New-Object System.Security.AccessControl.DirectorySecurity
  $privateAcl.SetAccessRuleProtection($true, $false)
  $userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
  foreach ($sid in @($userSid, $systemSid)) {
   $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
   $privateAcl.AddAccessRule($rule)
  }
  try { Set-Acl -LiteralPath $env:CONTEXTSHIELD_DATA -AclObject $privateAcl }
  catch {
   # No server has started yet. Remove only this empty, newly created directory
   # so a retry cannot mistake failed permission setup for completed setup.
   try { [System.IO.Directory]::Delete($env:CONTEXTSHIELD_DATA, $false) } catch { }
   throw
  }
 }
}
switch ($Action) {
 'Setup' {
  if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw 'Install .NET 10 SDK: winget install Microsoft.DotNet.SDK.10' }
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Install Node.js LTS: winget install OpenJS.NodeJS.LTS' }
  Invoke-Checked npm.cmd @('ci')
  Invoke-Checked dotnet @('restore','ContextShield.slnx')
  Invoke-Checked npm.cmd @('exec','playwright','install','chromium')
 }
 'Bootstrap' {
  $env:CONTEXTSHIELD_ADMIN = Read-Host 'Administrator username'
  $secure = Read-Host 'New password (at least 16 characters)' -AsSecureString
  $credential = New-Object System.Management.Automation.PSCredential('bootstrap',$secure)
  $env:CONTEXTSHIELD_PASSWORD = $credential.GetNetworkCredential().Password
  try { Invoke-Checked dotnet @('run','--project','services/policy-server','--','--bootstrap') }
  finally { Remove-Item Env:CONTEXTSHIELD_PASSWORD -ErrorAction SilentlyContinue; $credential = $null; $secure = $null }
 }
 'Start' {
  if (Test-Path .local/processes.json) { throw 'A prior start record exists. Run Stop first.' }
  Invoke-Checked dotnet @('build','services/policy-server','--no-restore')
  $server = Start-Process dotnet -ArgumentList 'services/policy-server/bin/Debug/net10.0/ContextShield.Server.dll' -WorkingDirectory $script:RepositoryRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput .local/server.log -RedirectStandardError .local/server-error.log
  $admin = Start-Process (Get-Command node).Source -ArgumentList 'node_modules/vite/bin/vite.js --config apps/admin-web/vite.config.ts' -WorkingDirectory $script:RepositoryRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput .local/admin.log -RedirectStandardError .local/admin-error.log
  $inspector = Start-Process (Get-Command node).Source -ArgumentList 'node_modules/vite/bin/vite.js --config apps/inspector-web/vite.config.ts' -WorkingDirectory $script:RepositoryRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput .local/inspector.log -RedirectStandardError .local/inspector-error.log
  @($server,$admin,$inspector) | ForEach-Object { @{Id=$_.Id; StartTime=$_.StartTime.ToUniversalTime().ToString('O')} } | ConvertTo-Json | Set-Content .local/processes.json
  Write-Host 'Admin: http://localhost:5173   Inspector: http://localhost:5174'
 }
 'Stop' {
  if (Test-Path .local/processes.json) {
   foreach ($record in (Get-Content .local/processes.json -Raw | ConvertFrom-Json)) {
    $process = Get-Process -Id $record.Id -ErrorAction SilentlyContinue
    if ($process -and $process.StartTime.ToUniversalTime().ToString('O') -eq $record.StartTime) { Stop-Process -Id $process.Id }
   }
   Remove-Item -LiteralPath .local/processes.json
  }
 }
 'Test' { Invoke-Checked dotnet @('test','tests/core'); Invoke-Checked npm.cmd @('run','lint'); Invoke-Checked npm.cmd @('test'); Invoke-Checked npm.cmd @('run','test:browser') }
 'Build' { Invoke-Checked dotnet @('build','ContextShield.slnx','-c','Release'); Invoke-Checked npm.cmd @('run','build'); Invoke-Checked dotnet @('publish','clients/windows-agent','-c','Release','-r','win-x64','--self-contained','true','-o','artifacts/agent'); Invoke-Checked dotnet @('publish','services/policy-server','-c','Release','-o','artifacts/server') }
}
