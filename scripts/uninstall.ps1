param([switch]$RemoveLocalData)
. "$PSScriptRoot/environment.ps1"
foreach ($browser in @('Google\Chrome','Microsoft\Edge')) {
 $key = "HKCU:\Software\$browser\NativeMessagingHosts\ai.contextshield.agent"
 if (Test-Path $key) { Remove-Item -LiteralPath $key }
}
if ($RemoveLocalData) {
 $target = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'ContextShield'))
 $expected = [IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd('\') + '\ContextShield'
 if ($target -ne $expected) { throw 'Unexpected local-data path' }
 if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
}
Write-Host 'Native registration removed. Exit the tray app and remove the extension in your browser. Repository and server database retained.'
