# Phase 4 — wrap a transcoded asset tree into the LAN download bundle and emit
# the manifest consumed by both the bootstrap APK and the Vulkan backend.
# Usage:
#   powershell -File phase4\tools\make_asset_bundle.ps1 -AssetsDir F:\AC-ORIGIN\phase3\assets_out `
#       -OutDir F:\AC-ORIGIN\phase3\dist -AstcBlock 4x4 -StrippedMips 1
param(
    [Parameter(Mandatory = $true)] [string] $AssetsDir,
    [Parameter(Mandatory = $true)] [string] $OutDir,
    [string] $ArchiveName = 'acorigins-assets.zip',
    [string] $AstcBlock = '4x4',
    [int]    $StrippedMips = 1,
    [int]    $ShadowCascades = 4,
    [bool]   $AoEnabled = $true
)
$ErrorActionPreference = 'Stop'
if (!(Test-Path $AssetsDir)) { throw "assets dir not found: $AssetsDir" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$zipPath = Join-Path $OutDir $ArchiveName
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
# Build the zip manually so entry names use forward slashes. Compress-Archive
# on Windows writes backslash separators, which Android unzips as literal file
# names instead of directories.
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::Open(
    $zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    $base = (Resolve-Path $AssetsDir).Path.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    Get-ChildItem -Recurse -File -Path $AssetsDir | ForEach-Object {
        $rel = $_.FullName.Substring($base.Length) -replace '\\', '/'
        [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $archive, $_.FullName, $rel,
            [System.IO.Compression.CompressionLevel]::Optimal)
    }
} finally {
    $archive.Dispose()
}

$hash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
$size = (Get-Item $zipPath).Length

$manifest = [ordered]@{
    format          = 'acorigins-assets/1'
    archive         = $ArchiveName
    sha256          = $hash
    size_bytes      = $size
    astc_block      = $AstcBlock
    stripped_mips   = $StrippedMips
    shadow_cascades = $ShadowCascades
    ao_enabled      = $AoEnabled
}
$manifestPath = Join-Path $OutDir 'manifest.json'
($manifest | ConvertTo-Json) | Set-Content -Encoding UTF8 $manifestPath

"Bundle : $zipPath"
"Size   : $([math]::Round($size / 1MB, 2)) MiB"
"SHA256 : $hash"
"Manifest written: $manifestPath"
