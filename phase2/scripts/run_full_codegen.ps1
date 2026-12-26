# Full deterministic code generation, sliced to keep peak memory bounded.
$ErrorActionPreference = 'Stop'
$py  = 'F:\AC-ORIGIN\tools\.venv\Scripts\python.exe'
$drv = 'F:\AC-ORIGIN\phase2\scripts\lift_to_cpp20.py'
$log = 'F:\AC-ORIGIN\phase2\logs\codegen_full.log'
$gen = 'F:\AC-ORIGIN\phase2\src\generated'
Set-Content $log "START $(Get-Date -Format o)"
if (Test-Path $gen) { Remove-Item -Recurse -Force $gen }
New-Item -ItemType Directory -Force -Path $gen | Out-Null

function Run-Codegen([string[]]$a) {
    Add-Content $log ("RUN " + ($a -join ' ') + "  " + (Get-Date -Format o))
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $py $drv @a 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $out | Select-Object -Last 2 | Add-Content $log
    if ($code -ne 0) {
        Add-Content $log "FAIL code=$code"
        $out | Select-Object -Last 25 | Add-Content $log
        throw "codegen failed: $($a -join ' ')"
    }
}

# Batch 2/4/5/6/7 fit in one file each; batch 1 in slices of 2000.
foreach ($b in @('batch_02_crt_runtime','batch_04_physics_animation','batch_05_audio',
                 'batch_06_platform_online_io','batch_07_d3d11_render_frontend')) {
    Run-Codegen @('--batch',$b,'--no-clean')
}
for ($off = 0; $off -lt 17964; $off += 2000) {
    Run-Codegen @('--batch','batch_01_math_simd','--offset',"$off",'--limit','2000','--no-clean')
}
# Engine core: ~2,000 functions per shard -> 127 shards (within 120-135).
for ($off = 0; $off -lt 253492; $off += 2000) {
    Run-Codegen @('--batch','batch_03_engine_core','--offset',"$off",'--limit','2000','--no-clean')
}
Run-Codegen @('--side-units','--no-clean')
Add-Content $log "DONE $(Get-Date -Format o)"
