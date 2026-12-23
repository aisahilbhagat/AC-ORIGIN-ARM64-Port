# Phase 4 one-command iteration cycle (post-rebuild):
#   1. wait for ADB device
#   2. verify_exports.ps1 gate
#   3. build_apk.ps1 -UseBackupDex
#   4. install
#   5. robust launch (retries the UI dump; survives slow unlock / status-bar-only dumps)
#   6. capture filtered logcat + crash buffer
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File F:\AC-ORIGIN\phase4\tools\test_cycle.ps1 -Tag <label> [-WaitSeconds 25] [-SkipBuild] [-SkipVerify]
param(
    [string] $Apk = 'F:\AC-ORIGIN\phase4\android_app\build\acorigins-bootstrap-arm64.apk',
    [string] $Serial = 'HA21MMD4',
    [string] $Tag = 'cycle',
    [int]    $WaitSeconds = 25,
    [switch] $SkipBuild,
    [switch] $SkipVerify
)
$ErrorActionPreference = 'Stop'
$adb    = 'F:\AC-ORIGIN\tools\android-sdk\platform-tools\adb.exe'
$logDir = 'F:\AC-ORIGIN\phase4\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log      = Join-Path $logDir "device_$Tag.log"
$crashLog = Join-Path $logDir "device_$Tag.crash.log"
$uiDump   = Join-Path $logDir "device_$Tag.ui.xml"

# --- 1. wait for device (it may have been powered off) ---
# adb writes daemon startup / offline notices to stderr; under
# $ErrorActionPreference='Stop' PS 5.1 turns that into a terminating error.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& $adb start-server 2>&1 | Out-Null
$deadline = (Get-Date).AddSeconds(90)
$state = ''
do {
    $state = (& $adb -s $Serial get-state 2>&1)
    if ("$state" -eq 'device') { break }
    Start-Sleep -Seconds 3
} while ((Get-Date) -lt $deadline)
$ErrorActionPreference = $prevEap
if ("$state" -ne 'device') { throw "device $Serial not online (state=$state)" }
"device online"

# --- 2. export gate ---
if (-not $SkipBuild) {
    if (-not $SkipVerify) {
        powershell -NoProfile -ExecutionPolicy Bypass -File F:\AC-ORIGIN\phase4\tools\verify_exports.ps1
        if ($LASTEXITCODE -ne 0) { throw "verify_exports FAILED" }
    }
    # --- 3. APK ---
    powershell -NoProfile -ExecutionPolicy Bypass -File F:\AC-ORIGIN\phase4\tools\build_apk.ps1 -UseBackupDex
}

# --- 4. install ---
& $adb -s $Serial install -r -g $Apk | Select-Object -Last 1
if ($LASTEXITCODE -ne 0) { throw "adb install failed: $LASTEXITCODE" }

# --- 5. robust launch ---
& $adb -s $Serial logcat -c
& $adb -s $Serial shell am force-stop com.acorigins.port
& $adb -s $Serial shell am start -W -n com.acorigins.port/.MainActivity | Out-Null
$launch = $null
foreach ($attempt in 1..3) {
    Start-Sleep -Seconds (4 * $attempt)   # 4s, 8s, 12s — tablet unlock races the dump
    & $adb -s $Serial shell uiautomator dump /sdcard/window.xml | Out-Null
    & $adb -s $Serial shell cat /sdcard/window.xml | Out-File -Encoding UTF8 $uiDump
    [xml] $ui = Get-Content $uiDump -Raw
    $launch = $ui.SelectNodes('//node') |
        Where-Object { $_.text -match '^(LAUNCH|Launch)$' -and $_.enabled -eq 'true' } |
        Select-Object -First 1
    if ($launch) { break }
    "launch button not ready (attempt $attempt)"
}
if (-not $launch) { throw "Launch button never enabled. Dump: $uiDump" }
$m = [regex]::Match($launch.bounds, '\[(\d+),(\d+)\]\[(\d+),(\d+)\]')
$tapX = ([int]$m.Groups[1].Value + [int]$m.Groups[3].Value) / 2
$tapY = ([int]$m.Groups[2].Value + [int]$m.Groups[4].Value) / 2
"tapping Launch at $tapX,$tapY"
& $adb -s $Serial logcat -G 8M | Out-Null
& $adb -s $Serial logcat -c
& $adb -s $Serial shell input tap $tapX $tapY | Out-Null

$deadline = (Get-Date).AddSeconds($WaitSeconds)
$sawPid = $false
$pidValue = ''
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
    $pidValue = ((& $adb -s $Serial shell pidof com.acorigins.port) 2>&1) -join ''
    if ($pidValue.Trim()) { $sawPid = $true }
    elseif ($sawPid) { break }   # crashed/exited: dump before logd evicts our lines
}
"pid=$pidValue"
& $adb -s $Serial logcat -d -v brief -s ACOrigins:V ACOrigins-VK:V AndroidRuntime:E DEBUG:E libc:F |
    Out-File -Encoding utf8 $log
& $adb -s $Serial logcat -d -b crash -v brief |
    Out-File -Encoding utf8 $crashLog
Get-Content $log -Tail 80
