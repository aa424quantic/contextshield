$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$out = Join-Path $root 'artifacts/video'
$ffmpeg = (Get-ChildItem '.local/video-tools/imageio_ffmpeg/binaries' -Filter '*.exe' | Select-Object -First 1).FullName
if (!$ffmpeg) { throw 'Video encoder missing' }
Add-Type -AssemblyName System.Speech
$speech = New-Object System.Speech.Synthesis.SpeechSynthesizer
$speech.SelectVoice('Microsoft Zira Desktop')
$speech.Rate = 0
$scenes = Get-Content (Join-Path $out 'scenes.json') -Raw | ConvertFrom-Json
$concat = @()
$captions = @()
$time = 0.0
$index = 1
function Stamp([double]$seconds) { [TimeSpan]::FromSeconds($seconds).ToString('hh\:mm\:ss\,fff') }
try {
 foreach ($scene in $scenes) {
  $wav = Join-Path $out ($scene.name + '.wav')
  $speech.SetOutputToWaveFile($wav)
  $speech.Speak($scene.narration)
  $speech.SetOutputToNull()
  # System.Speech emits PCM WAV; derive actual duration from its RIFF chunks.
  $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($wav))
  try {
   $reader.BaseStream.Position = 12
   $rate = 0; $size = 0
   while ($reader.BaseStream.Position -lt $reader.BaseStream.Length) {
    $tag = [Text.Encoding]::ASCII.GetString($reader.ReadBytes(4)); $length = $reader.ReadUInt32(); $next = $reader.BaseStream.Position + $length + ($length % 2)
    if ($tag -eq 'fmt ') { $reader.ReadUInt16() | Out-Null; $reader.ReadUInt16() | Out-Null; $reader.ReadUInt32() | Out-Null; $rate = $reader.ReadUInt32() }
    if ($tag -eq 'data') { $size = $length }
    $reader.BaseStream.Position = $next
   }
   $duration = $size / $rate + 1.2
  } finally { $reader.Dispose() }
  $mp4 = Join-Path $out ($scene.name + '.mp4')
  & $ffmpeg -hide_banner -loglevel error -y -loop 1 -framerate 24 -i (Join-Path $out ($scene.name + '.png')) -i $wav -vf 'scale=1440:1000,pad=1920:1080:240:40:color=0x102630' -af apad -t $duration.ToString('0.000',[Globalization.CultureInfo]::InvariantCulture) -c:v libx264 -preset fast -crf 21 -pix_fmt yuv420p -c:a aac -ar 48000 $mp4
  if ($LASTEXITCODE -ne 0) { throw 'Scene encoding failed' }
  $concat += "file '$($scene.name).mp4'"
  $sentences = @($scene.narration -split '(?<=\.)\s+')
  $cursor = $time
  foreach ($sentence in $sentences) {
   $span = ($duration - 1.2) * $sentence.Length / (($sentences | ForEach-Object {$_.Length} | Measure-Object -Sum).Sum)
   $captions += "$index`r`n$(Stamp $cursor) --> $(Stamp ($cursor+$span))`r`n$sentence`r`n"
   $cursor += $span; $index++
  }
  $time += $duration
  Write-Output "Rendered $($scene.name)"
 }
} finally { $speech.Dispose() }
[IO.File]::WriteAllLines((Join-Path $out 'concat.txt'),$concat,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $out 'ContextShield-demo.srt'),($captions -join "`r`n"),[Text.UTF8Encoding]::new($false))
& $ffmpeg -hide_banner -loglevel error -y -f concat -safe 0 -i (Join-Path $out 'concat.txt') -i (Join-Path $out 'ContextShield-demo.srt') -map 0:v -map 0:a -map 1:0 -c copy -c:s mov_text -metadata:s:s:0 language=eng -movflags +faststart (Join-Path $out 'ContextShield-demo-draft.mp4')
if ($LASTEXITCODE -ne 0) { throw 'Final assembly failed' }
Write-Output "Video complete: $([math]::Round($time,1)) seconds"
