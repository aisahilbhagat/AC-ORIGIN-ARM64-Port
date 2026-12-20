# Phase 4 device smoke helper: install (optional), locate the Launch button via
# UI dump, tap it, and capture filtered native logs plus the crash buffer.
param(
    [string] $Apk = 'F:\AC-ORIGIN\phase4\android_app\build\acorigins-bootstrap-arm64.apk',
    [string] $Serial = 'HA21MMD4',
    [string] $Tag = 'launch',
    [int]    $WaitSeconds = 20,
    [switch] $SkipInstall
)
$ErrorActionPreference = 'Stop'
$adb    = 'F:\AC-ORIGIN\tools\android-sdk\platform-tools\adb.exe'
$logDir = 'F:\AC-ORIGIN\phase4\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log      = Join-Path $logDir "device_$Tag.log"
$crashLog = Join-Path $logDir "device_$Tag.crash.log"
$uiDump   = Join-Path $logDir "device_$Tag.ui.xml"

if (-not $SkipInstall) {
    & $adb -s $Serial install -r -g $Apk
    if ($LASTEXITCODE -ne 0) { throw "adb install failed: $LASTEXITCODE" }
}

& $adb -s $Serial logcat -c
& $adb -s $Serial shell am force-stop com.acorigins.port
& $adb -s $Serial shell am start -W -n com.acorigins.port/.MainActivity | Out-Null
Start-Sleep -Seconds 4

& $adb -s $Serial shell uiautomator dump /sdcard/window.xml | Out-Null
& $adb -s $Serial pull /sdcard/window.xml $uiDump | Out-Null
[xml] $ui = Get-Content $uiDump -Raw
$launch = $ui.SelectNodes('//node') |
    Where-Object { $_.text -match '^(LAUNCH|Launch)$' -and $_.enabled -eq 'true' } |
    Select-Object -First 1
if (-not $launch) {
    $texts = $ui.SelectNodes('//node[@text!=""]') | ForEach-Object { $_.text }
    throw "Launch button not enabled. UI texts: $($texts -join ' | ')"
}
$m = [regex]::Match($launch.bounds, '\[(\d+),(\d+)\]\[(\d+),(\d+)\]')
if (-not $m.Success) { throw "bad bounds: $($launch.bounds)" }
$tapX = ([int]$m.Groups[1].Value + [int]$m.Groups[3].Value) / 2
$tapY = ([int]$m.Groups[2].Value + [int]$m.Groups[4].Value) / 2
"tapping Launch at $tapX,$tapY"
& $adb -s $Serial shell input tap $tapX $tapY | Out-Null

Start-Sleep -Seconds $WaitSeconds
$pidValue = (& $adb -s $Serial shell pidof com.acorigins.port) 2>&1
"pid=$pidValue"
& $adb -s $Serial logcat -d -v brief -s ACOrigins:V ACOrigins-VK:V AndroidRuntime:E DEBUG:E libc:F |
    Out-File -Encoding utf8 $log
& $adb -s $Serial logcat -d -b crash -v brief |
    Out-File -Encoding utf8 $crashLog
Get-Content $log -Tail 80
