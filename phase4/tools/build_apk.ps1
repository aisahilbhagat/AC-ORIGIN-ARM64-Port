# Phase 4 — build, align and sign the thin bootstrap APK (arm64-v8a).
# Requires: Android SDK platform 34 + build-tools 34.0.0, JDK 17+ (21 tested),
# and an already-linked phase2/build/libacorigins.so.
# Usage: powershell -ExecutionPolicy Bypass -File phase4\tools\build_apk.ps1
param(
    # Reuse a prebuilt classes.dex instead of recompiling the Java sources.
    # Used when sources are unavailable (e.g. recovered from a backup APK).
    [switch] $UseBackupDex,
    # Run apksigner verify after signing (off by default for faster dev loops).
    [switch] $Verify
)
$ErrorActionPreference = 'Stop'

$root      = 'F:\AC-ORIGIN'
$sdk       = "$root\tools\android-sdk"
$jdk       = 'C:\Users\sahil\.jdks\ms-21.0.12.1'
$app       = "$root\phase4\android_app"
$buildDir  = "$app\build"
$libSrc    = "$root\phase2\build\libacorigins.so"
$androidJar= "$sdk\platforms\android-34\android.jar"
$aapt2     = "$sdk\build-tools\34.0.0\aapt2.exe"
$d8        = "$sdk\build-tools\34.0.0\d8.bat"
$zipalign  = "$sdk\build-tools\34.0.0\zipalign.exe"
$apksigner = "$sdk\build-tools\34.0.0\apksigner.bat"
$keystore  = "$app\debug.keystore"
$outApk    = "$buildDir\acorigins-bootstrap-arm64.apk"

foreach ($p in @($libSrc, $androidJar, $aapt2, $d8, $zipalign, $apksigner, "$jdk\bin\javac.exe")) {
    if (!(Test-Path $p)) { throw "missing prerequisite: $p" }
}

if (Test-Path $buildDir) { Remove-Item -Recurse -Force $buildDir }
New-Item -ItemType Directory -Force -Path "$buildDir\classes", "$buildDir\dex", "$buildDir\gen" | Out-Null

# 1. Manifest + (empty) resources -> base APK
& $aapt2 link -o "$buildDir\base.apk" -I $androidJar `
    --manifest "$app\AndroidManifest.xml" `
    --java "$buildDir\gen" `
    --min-sdk-version 29 --target-sdk-version 34
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

# 2. Java -> classes.dex (recompiled, or restored from dex_backup)
$backupDex = "$app\dex_backup\classes.dex"
if ($UseBackupDex) {
    if (!(Test-Path $backupDex)) { throw "UseBackupDex set but missing: $backupDex" }
    Copy-Item $backupDex "$buildDir\dex\classes.dex" -Force
    "using prebuilt classes.dex ($((Get-Item $backupDex).Length) bytes)"
} else {
$sources = Get-ChildItem -Recurse -Filter *.java -Path "$app\src", "$buildDir\gen" |
    ForEach-Object { $_.FullName }
if (-not $sources) { throw "no Java sources found" }
$sourceList = "$buildDir\sources.txt"
$sources | Set-Content -Encoding ASCII $sourceList

& "$jdk\bin\javac.exe" --release 17 -encoding UTF-8 `
    -classpath $androidJar -d "$buildDir\classes" "@$sourceList"
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# 3. Dex
$classes = Get-ChildItem -Recurse -Filter *.class -Path "$buildDir\classes" |
    ForEach-Object { $_.FullName }
& $d8 --release --min-api 29 --lib $androidJar --output "$buildDir\dex" @classes
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }
}

# 4. Package dex + native library into the APK
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$unsigned = "$buildDir\unsigned.apk"
Copy-Item "$buildDir\base.apk" $unsigned -Force
$zip = [System.IO.Compression.ZipFile]::Open($unsigned, [System.IO.Compression.ZipArchiveMode]::Update)
try {
    $dex = $zip.CreateEntry('classes.dex', [System.IO.Compression.CompressionLevel]::Optimal)
    $in = [System.IO.File]::OpenRead("$buildDir\dex\classes.dex")
    $out = $dex.Open()
    try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }

    $so = $zip.CreateEntry('lib/arm64-v8a/libacorigins.so',
        [System.IO.Compression.CompressionLevel]::NoCompression)
    $in = [System.IO.File]::OpenRead($libSrc)
    $out = $so.Open()
    try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
} finally {
    $zip.Dispose()
}

# 5. Align and sign (debug key generated once)
& $zipalign -p -f 4 $unsigned "$buildDir\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

if (!(Test-Path $keystore)) {
    & "$jdk\bin\keytool.exe" -genkeypair -keystore $keystore -storepass android `
        -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 `
        -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}

& $apksigner sign --ks $keystore --ks-pass pass:android --key-pass pass:android `
    --out $outApk "$buildDir\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed" }

if ($Verify) {
    & $apksigner verify --print-certs $outApk
    if ($LASTEXITCODE -ne 0) { throw "apksigner verify failed" }
}

"APK built: $outApk"
Get-Item $outApk | Select-Object Length, LastWriteTime
