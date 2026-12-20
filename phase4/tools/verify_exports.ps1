# Phase 4 - verify the linked ELF: exactly five exports, no undefined user symbols.
# Undefined symbols are classified against the NDK sysroot stubs of every NEEDED
# library, so AAudio/AMedia/Vulkan/libc imports are not mistaken for user symbols.
param(
    [string] $So = 'F:\AC-ORIGIN\phase2\build\libacorigins.so',
    [string] $Nm = 'F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-nm.exe',
    [string] $Readelf = 'F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe',
    [string] $Sysroot = 'F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\sysroot\usr\lib\aarch64-linux-android\29'
)
$ErrorActionPreference = 'Stop'
if (!(Test-Path $So)) { throw "not found: $So" }
if (!(Test-Path $Nm)) { throw "not found: $Nm" }
if (!(Test-Path $Readelf)) { throw "not found: $Readelf" }
if (!(Test-Path $Sysroot)) { throw "not found: $Sysroot" }

$expected = @(
    'JNI_OnLoad',
    'ac_host_main',
    'ac_input_inject_gamepad',
    'ac_input_inject_mouse_delta',
    'ac_register_touch_callback'
) | Sort-Object

$defined = @(& $Nm -D --defined-only --format=posix $So |
    ForEach-Object { ($_ -split '\s+')[0] } |
    Where-Object { $_ } | Sort-Object -Unique)

$missing = @($expected | Where-Object { $defined -notcontains $_ })
$extra   = @($defined | Where-Object { $expected -notcontains $_ })

$undefined = @(& $Nm -D -u --format=posix $So |
    ForEach-Object { ($_ -split '\s+')[0] } |
    Where-Object { $_ } | Sort-Object -Unique)

# Every undefined symbol must be provided by one of the NEEDED system libraries.
$needed = @(& $Readelf -d $So |
    Select-String -Pattern 'NEEDED' |
    ForEach-Object { if ($_.Line -match '\[(.+?)\]') { $Matches[1] } })

$provided = [System.Collections.Generic.HashSet[string]]::new()
$missingStubs = @()
foreach ($lib in $needed) {
    $stub = Join-Path $Sysroot $lib
    if (!(Test-Path $stub)) { $missingStubs += $lib; continue }
    & $Nm -D --defined-only --format=posix $stub | ForEach-Object {
        $n = ($_ -split '\s+')[0]
        if ($n) {
            [void]$provided.Add($n)
            # NDK stubs expose names as `sym@@LIBC`; references use `sym@LIBC`.
            [void]$provided.Add(($n -replace '@.*$', ''))
        }
    }
}

$undefUser = @($undefined | Where-Object {
    $base = $_ -replace '@.*$', ''
    (-not $provided.Contains($_)) -and (-not $provided.Contains($base))
})

"exports_defined : $($defined.Count)"
$defined | ForEach-Object { "  $_" }
"missing         : $($missing.Count)"
$missing | ForEach-Object { "  $_" }
"extra           : $($extra.Count)"
$extra   | ForEach-Object { "  $_" }
"needed_libs     : $($needed.Count)"
$needed | ForEach-Object { "  $_" }
"missing_stubs   : $($missingStubs.Count)"
$missingStubs | ForEach-Object { "  $_" }
"undefined_total : $($undefined.Count)"
"undefined_user  : $($undefUser.Count)"
$undefUser | ForEach-Object { "  $_" }

$fail = ($missing.Count -ne 0) -or ($extra.Count -ne 0) -or
        ($undefUser.Count -ne 0) -or ($missingStubs.Count -ne 0)
if (-not $fail) {
    "RESULT: PASS (exports locked to 5; all undefined imports resolve to NEEDED system libs)"
} else {
    "RESULT: FAIL"
    exit 1
}
$hash = (Get-FileHash -Algorithm SHA256 $So).Hash
$len = (Get-Item $So).Length
"sha256          : $hash"
"size_bytes      : $len"
