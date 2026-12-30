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
$jdk       = if ($env:JAVA_HOME) { $env:JAVA_HOME } else { Get-ChildItem "$env:USERPROFILE\.jdks" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName }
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

# 4. Package dex + native library into the APK with true ZIP_STORED (method=0)
#    and 16 KB (0x4000) data-offset alignment for libacorigins.so (postlift188).
#    Note: .NET ZipArchiveMode::Update with NoCompression wrote method=8 deflate-stored
#    in earlier builds, causing zipalign -p to skip alignment. Python zipfile writes
#    method=0 with deterministic TLV extra padding and streams the .so in 8 MB chunks.
$py = "$root\tools\.venv\Scripts\python.exe"
if (!(Test-Path $py)) { $py = 'python' }
$unsigned = "$buildDir\unsigned.apk"
$aligned  = "$buildDir\aligned.apk"
$packPy = @'
import shutil, struct, sys, zipfile

base_apk, dex_path, so_path, out_apk = sys.argv[1:5]
SO_ENTRY = "lib/arm64-v8a/libacorigins.so"
ALIGN_16K = 16384
ALIGN_4 = 4

def make_pad_extra(cur_off, name_bytes, align):
    base_data = cur_off + 30 + len(name_bytes)
    pad = (align - (base_data % align)) % align
    if 0 < pad < 4:
        pad += align
    if pad == 0:
        return b""
    # 0xD935 is Android's zipalign extra-field TLV tag (id, len, zero payload).
    return struct.pack("<HH", 0xD935, pad - 4) + (b"\x00" * (pad - 4))

with zipfile.ZipFile(base_apk, "r") as zbase, \
     zipfile.ZipFile(out_apk, "w", allowZip64=False) as zout:
    for info in zbase.infolist():
        data = zbase.read(info.filename)
        zi = zipfile.ZipInfo(info.filename, date_time=(1981, 1, 1, 1, 1, 2))
        zi.external_attr = info.external_attr
        if info.filename == "resources.arsc":
            zi.compress_type = zipfile.ZIP_STORED
            zi.extra = make_pad_extra(zout.fp.tell(), info.filename.encode("utf-8"), ALIGN_4)
            zout.writestr(zi, data, compress_type=zipfile.ZIP_STORED)
        else:
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    zi_dex = zipfile.ZipInfo("classes.dex", date_time=(1981, 1, 1, 1, 1, 2))
    zi_dex.compress_type = zipfile.ZIP_DEFLATED
    with open(dex_path, "rb") as f:
        zout.writestr(zi_dex, f.read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    so_name_b = SO_ENTRY.encode("utf-8")
    zi_so = zipfile.ZipInfo(SO_ENTRY, date_time=(1981, 1, 1, 1, 1, 2))
    zi_so.compress_type = zipfile.ZIP_STORED
    zi_so.external_attr = 0o100644 << 16
    zi_so.extra = make_pad_extra(zout.fp.tell(), so_name_b, ALIGN_16K)
    with open(so_path, "rb") as fin, zout.open(zi_so, "w", force_zip64=False) as fout:
        shutil.copyfileobj(fin, fout, length=8 * 1024 * 1024)
'@
$packPy | & $py - "$buildDir\base.apk" "$buildDir\dex\classes.dex" $libSrc $unsigned
if ($LASTEXITCODE -ne 0) { throw "python APK pack failed" }

# 5. Verify 4 KB page alignment via zipalign -c -p (preserves 16 KB extra padding) and sign
& $zipalign -c -p 4 $unsigned
if ($LASTEXITCODE -ne 0) { throw "zipalign check failed on unsigned.apk" }
Copy-Item $unsigned $aligned -Force

if (!(Test-Path $keystore)) {
    & "$jdk\bin\keytool.exe" -genkeypair -keystore $keystore -storepass android `
        -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 `
        -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}

& $apksigner sign --ks $keystore --ks-pass pass:android --key-pass pass:android `
    --out $outApk $aligned
if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed" }

# Strict post-sign local-header check (resources.arsc STORED/4B, libacorigins.so STORED/16KB)
$checkPy = @'
import struct, sys, zipfile
apk = sys.argv[1]
with open(apk, "rb") as f, zipfile.ZipFile(apk) as zf:
    seen = {}
    for zi in zf.infolist():
        f.seek(zi.header_offset)
        sig, ver, flag, meth, mt, md, crc, csz, usz, nlen, elen = struct.unpack("<IHHHHHIIIHH", f.read(30))
        off = zi.header_offset + 30 + nlen + elen
        seen[zi.filename] = (meth, flag, csz, usz, off)
        if zi.filename in ("resources.arsc", "lib/arm64-v8a/libacorigins.so"):
            print(f"ENTRY {zi.filename}: meth={meth} flag=0x{flag:x} comp={csz} raw={usz} data_off={off} (%4={off%4} %16384={off%16384})")
    ra = seen.get("resources.arsc")
    so = seen.get("lib/arm64-v8a/libacorigins.so")
    if not ra or ra[0] != 0 or (ra[4] % 4) != 0:
        raise SystemExit("FAIL: resources.arsc not STORED or not 4B aligned")
    if not so or so[0] != 0 or so[2] != so[3] or (so[1] & 0x08) != 0 or (so[4] % 16384) != 0:
        raise SystemExit(f"FAIL: libacorigins.so bad header: {so}")
print("APK_ALIGN_CHECK=PASS")
'@
$checkPy | & $py - $outApk
if ($LASTEXITCODE -ne 0) { throw "APK alignment check failed" }

if ($Verify) {
    & $apksigner verify --print-certs $outApk
    if ($LASTEXITCODE -ne 0) { throw "apksigner verify failed" }
}

"APK built: $outApk"
Get-Item $outApk | Select-Object Length, LastWriteTime
