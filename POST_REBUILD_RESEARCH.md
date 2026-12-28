# Post-Rebuild Research Notes (`AC-ORIGIN-ARM64-Port`)

← Back to [README.md](README.md) · Related: [Recompiler Notes](docs/RECOMPILER_NOTES.md) · [Bink 2 & MediaCodec](docs/BINK2_MEDIACODEC.md) · [AnvilNext 2.0 & Vulkan 1.1](docs/ANVIL_AND_VULKAN.md)

Reference checklist created after the `postlift30` rebuild (`.pdata`-split lifter fix + Task B `leaf_step` `C2`/`86`/`87`) — preserved here alongside post-rebuild systemic lifter bugs queued for the next full 142-shard rebuild. Strict research notes only — no source code changed.

Target device: **Lenovo TB320FC** (Snapdragon 8+ Gen 1 / SM8475: Cortex-X2 + A710 + A510, Adreno 730, ~11.5 GB usable RAM, Android 15, UFS 3.1).

---

## 1. Immediate First-Boot Checks (Post-Overnight Rebuild)
1. Confirm `phase4\logs\overnight_rebuild.log` ended with `ALL DONE ... exit=0`, `verify_exports.ps1` = `PASS` (exact 5 exports), and `ac_runtime.hpp` / `global_symbols.hpp` SHA-256 unchanged.
2. Deploy with `test_cycle.ps1 -Tag postlift1 -WaitSeconds 30` (keep all 393 existing `kRvaOverrides` enabled for the baseline run).
3. Expect the `.pdata`-split crash class (`49,457` chained parents across `139 / 142` shards) to vanish; remaining crashes should shift to **real** bring-up milestones: Win32 shims → CPU topology → `CreateWindowEx` → `D3D11CreateDevice` → `.forge` I/O → DXBC→SPIR-V → first Vulkan `Present()`.

---

## 2. ARM64 Static Recompilation Pitfalls (SM8475: Cortex-X2 / A710 / A510)

### 2.1 Memory Ordering (`x86-TSO` vs ARMv8/v9 Weak Ordering)
- x86-64 forbids store→store, load→load, and load→store reordering (only store→load can reorder). ARM64 allows much wider reordering — watch Havok lock-free job queues, spinlocks, and refcounts for subtle hangs/races once multiple worker threads run concurrently.
- Our runtime currently uses `__ATOMIC_SEQ_CST` for locked ops (`ac_runtime.hpp:407–425`, `leaf_step` `0x86`/`0x87`), which is safe for correctness during bring-up; optimize later with `FEAT_LRCPC` (`LDAPR` acquire) only after stability.
- Note: Snapdragon 8+ Gen 1 supports `FEAT_LSE` and `FEAT_LRCPC`, but lacks newer `FEAT_LSE2` / `FEAT_FLAGM` optimizations found on Snapdragon 8 Gen 3+ — keep software fallbacks clean for unaligned atomics and x86 flags.

### 2.2 `cmpxchg16b` & 16-Byte Alignment (Known Warning!)
- **Direct action item:** `phase2\src\runtime\runtime.cpp:24501` (previously line `19144` pre-bring-up) already warns: `-Watomic-alignment` (`__atomic_compare_exchange((U128*)p, ...)` with 8-byte expected alignment vs 16-byte required alignment).
- On x86-64, `cmpxchg16b` requires 16-byte alignment (`#GP` otherwise); on ARM64, exclusive pairs / `CASP` (`caspal`) strictly trap (`SIGBUS` / alignment fault) or fall back to an internal libatomic lock if misaligned. Verify caller alignment (and ensure Clang didn't lower it to a non-lock-free `__atomic_compare_exchange_16` libcall that races or contends globally).

### 2.3 Floating-Point Control (`MXCSR` ↔ `FPCR.FZ` / x87)
- If Havok physics or audio shows NaN cascades, exploding meshes, or massive CPU stalls on denormals, map x86 `MXCSR` FTZ/DAZ/rounding bits (`ldmxcsr`/`stmxcsr`) onto ARM64 `FPCR` (especially `FPCR.FZ` Flush-to-Zero).
- Check thread entry/context switches (`CreateThread` / worker pools) so `FPCR` state stays consistent per thread.
- Keep an eye on x87 80-bit precision (`fpu_ld80` / `fpu_st80` vs `long double` = 128-bit IEEE quad on ARM64 Linux — subtle difference if any code relies on exact 80-bit rounding).

---

## 3. Win32 / AnvilNext 2.0 Boot Shims to Watch
- **CPU Topology:** AnvilNext engines query `GetLogicalProcessorInformationEx` (and sometimes `ZwQuerySystemInformation` / `NtQuerySystemInformation`) to size job-system worker pools and thread affinity masks.
  - Known Wine/Proton quirk: AnvilNext titles can crash, stall, or stutter badly if core counts/topology structs look inconsistent. On SM8475 (1+3+4 = 8 cores, big.LITTLE), return a clean, self-consistent 8-logical-core (or masked) topology with no SMT gaps, and treat `SetThreadAffinityMask` carefully (pinning heavy threads to Cortex-A510 kills perf).
- **Ubisoft / Uplay Loader:** Historical DXVK reports note *AC Origins* refuses to launch properly if Uplay overlay hooks fail/are disabled — double-check our `uplay_r1_loader64` stub responses when reaching launcher/init checks.
- **Timers & TLS:** Confirm `QueryPerformanceCounter` / `rdtsc` monotonicity across big.LITTLE core migration (Linux ARM64 `CNTVCT_EL0` is synchronized and monotonic).

---

## 4. Android 15 Storage, 16 KB Pages & `seccomp` (`.forge` Streaming)
- **16 KB page alignment (already configured):** `-Wl,-z,max-page-size=16384` is already in `CMakeLists.txt` and `link_sym.cmd`. Audit any `mmap` offsets/sizes in `.forge` / custom allocators so none assume 4 KB page granularity on 16 KB kernels.
- **`io_uring` vs `pread64`:** Android's Zygote `seccomp-bpf` blocks `io_uring` (already observed: falling back to `pread64`). For `.forge` streaming on UFS 3.1, prefer multi-threaded worker pools issuing **16 KB–64 KB aligned `pread64`** reads rather than large `mmap` regions (avoids page-cache bloat and address-space fragmentation within ~11.5 GB RAM).

---

## 5. Adreno 730 Vulkan 1.3 Quirks (Stock Driver vs Turnip)

### 5.1 Stock Qualcomm Driver vs Mesa Turnip
- **Stock proprietary driver:** notoriously strict / buggy on `mediump` (`RelaxedPrecision`) truncation, `VK_EXT_extended_dynamic_state` register-bleed/command-buffer crashes, and complex SPIR-V shaders.
- **Mesa Turnip:** generally much more compliant for desktop DX11-style workloads (via `VK_KHR_dynamic_rendering`, descriptor indexing, SPIR-V). Worth keeping Turnip loadability in mind as a fallback if stock `vulkan.adreno.so` hits unrecoverable shader compiler crashes.

### 5.2 Specific Feature Watchlist for `phase4\src\gfx\vk_backend.cpp`
| Vulkan Area | Adreno 730 Risk / Quirk | Mitigation |
|---|---|---|
| **TBDR / Dynamic Rendering (`VK_KHR_dynamic_rendering`)** | Mixing compute dispatches and dynamic rendering without explicit layout transitions/barriers can break GMEM tile persistence (flickering, stale/hallucinated tiles, partial-row corruption). | Always emit explicit attachment load/store ops and image layout barriers around compute ↔ render-pass boundaries. |
| **`textureCompressionBC` (BC1–BC7)** | Border-color, sRGB, and non-4×4-aligned mipmap blits can silently corrupt or fail inside proprietary blitter microcode. | Verify `textureCompressionBC` feature flag at device init; pad/guard 4×4 block boundaries on uploads/copies; keep compute BC-decode fallback option. |
| **`VK_FORMAT_D24_UNORM_S8_UINT`** | Flickering, stencil mask bugs with MSAA, or `DEVICE_LOST` on attachment→shader-read transitions without heavy barriers. | Prefer `VK_FORMAT_D32_SFLOAT_S8_UINT` when supported by format properties (safer path on modern Adreno firmware; matches AnvilNext shadow/depth precision better). |
| **`VK_EXT_extended_dynamic_state` (1/2)** | State bleeding between draws or `vkEndCommandBuffer` crashes on Qualcomm drivers. | Prefer conservative immutable PSOs or redundant explicit state sets if weird culling/depth bleed appears. |
| **Swapchain `preTransform`** | Non-identity `currentTransform` (90°/270° rotation on tablets) causes mismatched viewport/scissor or flicker with HW overlays. | Match `preTransform` explicitly (or handle rotation cleanly in blit/present pass) and test on `HA21MMD4` landscape orientation. |
| **Pipeline Cache / Stutter** | AnvilNext 2.0 compiles huge numbers of shaders; synchronous compilation causes multi-second stalls or ANR/watchdog kills. | Persist `VkPipelineCache` to app storage on disk and plan async PSO compilation (similar to DXVK-Async) once frames render. |

---

## 6. DX11 (`DXBC`) → SPIR-V Translation Caveats
1. **Y-axis inversion:** DX11 NDC `+Y` is down; Vulkan `+Y` is up. Use **negative `VkViewport::height`** (core in Vulkan 1.1 via `VK_KHR_maintenance1`; zero overhead on Adreno 730) and double-check `frontFace` / `cullMode` so winding isn't accidentally inverted.
2. **Depth range `[0, 1]` vs `[-1, 1]`:** DX11 uses `[0, 1]`; Vulkan defaults to `[-1, 1]`. Either remap in vertex shader (`z = 2*z - w` or DXC `-spirv` rule) or check `VK_EXT_depth_clip_control` (`negativeOneToOne = VK_FALSE`) to avoid extra VS math on mobile.
3. **`SV_Position` in pixel shaders:** Verify half-pixel / pixel-center alignment against `FragCoord` if screen-space post-processing or UI shimmers/drifts.
4. **Known mobile/Adreno shader traps:**
   - `sample_d` (explicit gradients) in divergent control flow / non-fragment stages — watch for helper-invocation / precision bugs.
   - `gather` component selection, integer offsets, and PCF shadow comparison modes.
   - `UAV` read/write images & buffer atomics — require strict memory barriers on TBDR GPUs to preserve cache coherency.
   - `VK_EXT_custom_border_color` and `VK_EXT_depth_clip_enable` — query support explicitly before assuming availability; have shader/clamp fallbacks if missing on stock Adreno 730 driver.
5. **Known *AC Origins* DXVK issues to watch for later:** map-screen rendering glitches, VRAM/memory leaks across long sessions, and black-screen/hang bugs tied to deferred/volumetric/shadow-cascade shaders and pipeline compilation spikes. (Keep an explicit cap at 30 FPS initially to prevent thermal throttling / OOM on SM8475.)

---

## 7. `.forge` Archives & Oodle Compression (`phase3/src/io/oodle_bridge.cpp`)
- Ubisoft `.forge` archives pack assets into chunked blocks tagged by compression codec (historically LZO/zlib in older Anvil titles, **Oodle Kraken / Mermaid** in modern AnvilNext 2.0 like *Origins*/*Odyssey*/*Valhalla*).
- Because Oodle (`oo2core_*_win64.dll`) is proprietary (RAD Game Tools / Epic), open-source research references include `powzix/ooz` / Rust `oozextract` (implementing Kraken/Mermaid/Selkie/Leviathan/LZNA decoders) and community `.forge` layout references (`Blacksmith`, `AnvilToolkit`).
- Keep `oodle_bridge.cpp` cleanly decoupled behind block headers (`codec_id`, `comp_size`, `uncomp_size`) so we can validate uncompressed/LZ blocks first, and plug in a legally clean decoder path without touching the lifted engine code.

---

## 8. `AAudio` Low-Latency Audio on SM8475 / Android 15 (`phase3/src/audio/xaudio2_aaudio.cpp`)
- **Scheduler / C-state underruns:** SM8475 (1+3+4 big.LITTLE) under Android 15 can migrate bursty audio callbacks onto Cortex-A510 cores or deep C-states, causing `XRun` glitches. Keep the AAudio callback strictly lock-free / allocation-free / I/O-free (use an SPSC ring buffer between the XAudio2 shim thread and the AAudio callback).
- **MMAP Exclusive vs Shared mode:** Always inspect `AAudioStream_getSharingMode()` after opening — Android Audio HAL may silently downgrade `Exclusive` → `Shared` (especially with Bluetooth routing or contention). Be prepared to adapt buffer geometry or force `Shared` if HAL drops glitch.
- **Buffer sizing & sample rate:** Match the device native sample rate (**48000 Hz**; avoid AudioServer SRC resampling). Size buffers dynamically as `AAudioStream_getFramesPerBurst(stream) * 2` (double-buffered) rather than hardcoding minimum frame counts; Google's **Oboe** `QuirksManager` documents additional Snapdragon-specific workarounds if needed.

---

## 9. Android 15 `lmkd`, Thermal Throttling & `ADPF` (TB320FC, 11.5 GB RAM)
- **`lmkd` uses PSI (Pressure Stall Information):** Rapid multi-GB allocations during open-world loading spikes can trigger memory or I/O stall kills even on a 12 GB RAM tablet. Stream `.forge` chunks incrementally, bound caches, and track native RSS with `adb shell dumpsys meminfo com.acorigins.port`.
- **Avoid raw `sched_setaffinity` / manual `nice`:** OEM Android 15 builds (ZUI 17) often restrict or override manual pinning. Prefer **ADPF Performance Hint Sessions** (`PerformanceHintManager`) for main/render/audio/physics threads, reporting actual vs target frame duration (e.g. `33.3 ms` for 30 FPS cap).
- **Android 15 additions:** Use **Power Efficiency Mode** on hint sessions for background/streaming/menu threads, and poll `getThermalHeadroom()` / `getThermalHeadroomThresholds()` to dynamically scale shadow resolution, view distance, or dynamic res *before* hard thermal throttling hits.

---

## 10. Shrinking the 708 MB `.so` & Cutting Link Time (Post-Stability Only)
- **ARM64 `±128 MB` branch veneer penalty:** With `libacorigins.so` at **708 MB**, direct `BL`/`B` (`R_AARCH64_CALL26` / `JUMP26`) range is exceeded across shards, forcing LLD to synthesize range-extension veneer/trampoline stubs — inflating both link time and memory footprint.
- **Dev vs release flags:**
  - Keep `-Wl,--icf=none` (default) on dev builds — `-Wl,--icf=safe` is multi-pass and hurts link speed on 700 MB inputs; reserve it for release size reduction only.
  - Stick to `-Wl,--hash-style=gnu` or Android default `both` (negligible link cost).
  - Consider **`-Os` / `-Oz` on cold shards** (e.g., `batch_03_engine_core` cold regions) later: shrinking `.text` cuts relocation count and veneer generation, speeding up LLD *and* reducing TLB pressure on SM8475.
  - **Modular `.so` split (long-term option):** Splitting `runtime + shims + vk_backend` from cold lifted shards (or separating `batch_03` into two `.so`s) avoids relinking 708 MB on every `runtime.cpp` edit — huge dev-loop win once the lifted shards stabilize after the overnight rebuild!
- Also remember: once the `.pdata`-split lifter fix boots cleanly past `sub_02BF1ED0`, audit which of the **393** `kRvaOverrides` are now redundant (keep diagnostic/behavior fixes like allocator/locale/crypto overrides, prune pure `.pdata`-stitching overrides gradually).

---

## 11. Deep Dive: `.forge` Container Structure (`scimitar`, v27/v28)
- **Header signature:** starts with 8-byte ASCII magic `"scimitar"` (`0x7363696D69746172`), followed by endian/platform byte and a 4-byte `VERSION` (e.g., v27/v28 in *Origins*-era AnvilNext 2.0; later versions strip human-readable name tables in favor of `FILE_DATA_ID` hashes).
- **Table layout:** header pointers split metadata into `OFFSET_FILE_DATA_HEADER` (`TOTAL_FILE_COUNT`), `OFFSET_INDEX_TABLE` (`INDEX_COUNT`), and `OFFSET_RAW_DATA_TABLE` (entry records with `FILE_DATA_ID`, `RAW_DATA_SIZE`, and chunk offset/compression flag).
- **Chunking:** large payloads are segmented into fixed-window chunks (commonly `0x10000` / 64 KB uncompressed) tagged per-chunk with compression codec (raw vs LZO1X/zlib vs **Oodle Kraken/Mermaid**), `compressed_size`, and `uncompressed_size`.
- **Implementation check for `forge_io_uring.cpp` / `oodle_bridge.cpp`:** verify exact v27/v28 header offsets directly against a real user-supplied `.forge` file on device before assuming struct layouts; issue 16–64 KB aligned `pread64` reads matching UFS 3.1 FTL granularity.

---

## 12. Deep Dive: Win64 `TEB`/`GS` & Futex-Backed Sync Shims
- **Key `GS:` segment offsets (verify against `host_core.cpp` / `ac_runtime.hpp`):**
  - `GS:[0x30]` → self-pointer to linear `TEB`
  - `GS:[0x58]` → pointer to TLS pointer array (`TlsAlloc` slots; heavily used by MSVC + Havok allocators!)
  - `GS:[0x60]` → pointer to `PEB`
  - `GS:[0x1488]` → extended thread/context slot referenced in low-level compatibility layers / exception contexts
- **Mapping Win32 sync primitives directly to Linux `futex` (`SYS_futex`) on Android:**
  - `SRWLOCK` / `WaitOnAddress` → user-space atomic fast path + `FUTEX_WAIT` / `FUTEX_WAKE` slow path (avoids `pthread_mutex_t` allocation/destruction issues since `SRWLOCK` is just 8 bytes zero-initialized, `SRWLOCK_INIT == 0`!).
  - `CONDITION_VARIABLE` → same 8-byte zero-init invariant (`CONDITION_VARIABLE_INIT == 0`); never require constructor calls before first wait/wake.
  - `InitOnceExecuteOnce` → atomic state machine (`0` uninit → `1` in-progress → `2` done) + `FUTEX_WAIT` / `FUTEX_WAKE_ALL` so concurrent callers block safely without busy-spinning.
  - Double-check any `CRITICAL_SECTION` recursive lock counts and spin-count paths (`EnterCriticalSection` / `TryEnterCriticalSection`) so `sub_02E0FD10`-style embedded locks never deadlock under multi-threading.

---

## 13. Deep Dive: `DXBC` (SM5.0) → SPIR-V & `D3D11` Translation Internals
- **`DXBC` FourCC chunks:**
  - `SHEX` — tokenized SM5.0 bytecode instructions (parse this for opcode lowering)
  - `ISGN` / `OSGN` — input/output semantic names, indices, component masks (pipeline vertex layout & stage linkage)
  - `RDEF` — reflection data for constant buffers (`cb#`), SRVs (`t#`), UAVs (`u#`), samplers (`s#`)
- **Constant buffers & packing:** map `b#` to `VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER` (or `_DYNAMIC` with ring-buffer offset). Use DX layout packing rules (`-fvk-use-dx-layout` semantics; watch `std140` 16-byte array/struct padding mismatches vs HLSL `cbuffer` offsets!).
- **`D3D11_MAP_WRITE_DISCARD` + Deferred Contexts:**
  - Implement per-thread / lock-free **ring-buffer sub-allocation** over host-visible coherent `VkBuffer`s so `Map(WRITE_DISCARD)` never stalls waiting on in-flight GPU reads.
  - Track ring-slice reuse with monotonically advancing **timeline semaphores** (`VK_KHR_timeline_semaphore`) or `VkFence` + frame epoch — never wrap around into memory the GPU is still reading.
  - Map `ID3D11Query` (`EVENT`, `OCCLUSION`, `TIMESTAMP`) to `VkQueryPool` / fence completion checks; return `S_FALSE` safely while still pending (never block the main thread indefinitely unless `DONOTFLUSH` is clear).

---

## 14. Deep Dive: `bink2w64.dll` & Zero-Copy `MediaCodec` → Vulkan (`phase3/src/video/bink_mediacodec.cpp`)
- **Bring-up shortcut (first frame milestone):** stubbing `BinkOpen` / `BinkDoFrame` / `BinkCopyToBuffer` (plus async variants `BinkDoFrameAsync` / `BinkDoFrameAsyncMulti` so sync events never deadlock!) gets past logo/intro cutscenes fast.
  - **Pitfall:** many AAA engines crash if `BinkOpen` returns `NULL` for mandatory logos — allocate a small dummy handle struct populated with valid mock `Width`/`Height`/`Frames` and advance frame counter cleanly until closing.
- **Full playback path (later milestone, zero-copy):**
  1. `MediaCodec` outputs to an `ImageReader` / `Surface` created with `HardwareBuffer.USAGE_GPU_SAMPLED_IMAGE`.
  2. Call `AImage_toHardwareBuffer()` in NDK and query `vkGetAndroidHardwareBufferPropertiesANDROID()` (chaining `VkAndroidHardwareBufferFormatPropertiesANDROID`).
  3. Create `VkImage` with `VkExternalMemoryImageCreateInfo` (`VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID`), allocate with `VkImportAndroidHardwareBufferInfoANDROID` + mandatory `VkMemoryDedicatedAllocateInfoKHR`.
  4. Hold `AHardwareBuffer_acquire()` until `VkDeviceMemory` is destroyed.
  5. When `format == VK_FORMAT_UNDEFINED` (opaque YUV/NV12/P010 external format), sample via **`VK_KHR_sampler_ycbcr_conversion`** (`externalFormat`, BT.601/BT.709 matrix) chained onto both `VkSamplerCreateInfo` and `VkImageViewCreateInfo`, with explicit layout transition barriers between producer and Vulkan consumer.

---

## 15. Deep Dive: Modular `.so` Split Architecture on Android Bionic (`linker64`)
- **Why splitting beats `-Wl,--allow-multiple-definition` long-term:**
  - Android's `linker64` uses **eager binding** across `DT_NEEDED` — circular dependencies (`libA.so <-> libB.so`) deadlock or fail symbol resolution if not structured as a strict DAG (and duplicate `.a` static archives cause ODR/state bugs).
  - Our current single 708 MB `libacorigins.so` forces `-Wl,--allow-multiple-definition` (so `runtime.cpp` overrides win over generated shards) and triggers ARM64 `±128 MB` `R_AARCH64_CALL26` veneer generation.
- **Clean DAG split design (only after post-rebuild boot stabilizes):**
  1. `libac_shards.so` — generated shards (`batch_01..07`, `-Os`/`-Oz` for cold shards), exporting `sub_*` symbols minus any functions overridden (or routing overrides strictly via `kRvaOverrides` / `ac_dispatch` table instead of symbol preemption).
  2. `libac_host.so` — `runtime.cpp`, `shim/*`, `phase3/*`, `vk_backend.cpp` (~2 MB, links in **< 2 s**!). Loads `libac_shards.so` cleanly via `DT_NEEDED` (strictly one-way: `host -> shards`, or shared tiny `libac_common.so` holding `g_ac_ctx` / `ac_dispatch` callback pointers set at init).
  3. **Fallback:** keep `phase2/exports.map` locking the public JNI surface to the exact 5 symbols on the top-level library loaded by `System.loadLibrary`.
  4. Avoid `-mcmodel=large` unless truly forced (bloats code size); keeping individual `.so` `.text` sections below **128 MB** avoids branch veneers entirely.

---

## 16. Repo Audit Findings Cross-Checked Against Research (Fix After Reset!)
Real gaps confirmed by inspecting `phase3/PHASE3_EVIDENCE_REPORT.md`, `phase3/include/ac_host_dispatch.h`, and `phase4/src/gfx/vk_backend.hpp` (read-only audit — **no code changed yet**):

| File & Line | Concrete Gap Found | Priority & Fix Direction |
|---|---|---|
| `phase3/src/io/oodle_bridge.cpp` (`PHASE3_EVIDENCE_REPORT.md:39`) | Clean-room stub is a **"simplified LZ77"** decoder, NOT real Oodle Kraken/Mermaid/Selkie/Leviathan. | **High (blocks `.forge` assets):** real compressed `.forge` chunks will fail until a full Kraken/Mermaid decoder (e.g., `ooz`-class) is implemented or assets are pre-decompressed during `transcode_assets.py`. |
| `phase3/src/audio/xaudio2_aaudio.cpp` (`PHASE3_EVIDENCE_REPORT.md:40, 60`) | COM vtables are **not yet wired through `ac_host_tramp_alloc` / `ac_dispatch`** (unlike `vk_backend`). | **High (blocks Wwise init):** *AC Origins* uses Audiokinetic Wwise (`.pck`/`.bnk`, Wwise Vorbis) over XAudio2 — guest vtable calls will crash until routed via `ac_host_dispatch.h`. |
| `phase3/src/video/bink_mediacodec.cpp` (`PHASE3_EVIDENCE_REPORT.md:41`) | Wired to `AMediaExtractor`/`AMediaCodec` **H.265**, not native `.bk2` Bink 2 bitstreams. | **Medium:** pre-transcode `.bk2` → `.mp4`/H.265 in `transcode_assets.py`, or return mock dummy handles for mandatory logo skips (watch `BinkDoFrameAsync*` sync). |
| `phase4/src/gfx/vk_backend.hpp:36` | `ProfileA` sets `target_fps = 40` on SM8475; **40 FPS judders on TB320FC's 144 Hz panel** (`144 / 40 = 3.6`). | **Medium:** switch to `36 FPS` (4×) / `48 FPS` (3×), or explicitly request `120 Hz` display mode when targeting `40 FPS`; integrate `Swappy` / handle `VK_SUBOPTIMAL_KHR` & `VK_ERROR_SURFACE_LOST_KHR` cleanly without destroying `VkSurfaceKHR` on `SUBOPTIMAL`. |
| `phase4/src/gfx/vk_backend.hpp:100–125, 154–159` | `ContextSlot` enum ends at slot `55` (`ResolveSubresource`); `GuestKind` lacks `Adapter`/`Output`/`Query`/`DeferredContext`/`UAV`/`HS`/`DS`/`GS`. | **High (at `D3D11CreateDevice`):** audit slots `56–133` against Windows SDK `d3d11.h` (`ExecuteCommandList=58`, `HSSetShader=60`, `DSSetShader=65`, `CSSetShader≈69–70`, `ClearState=110`). |
| `phase2/src/android_host/host_android.cpp` (`PHASE3_EVIDENCE_REPORT.md:61`) | `JNI_OnLoad` lacks `ExceptionClear()` guard around `FindClass`. | **Low/Cleanliness:** wrap `FindClass` to prevent pending `ClassNotFoundException` propagation. |
| `phase3/src/io/forge_io_uring.cpp` (`PHASE3_EVIDENCE_REPORT.md:62`) | Runtime `ENOSYS`/`ENOMEM` inside `worker_loop()` not dynamically disabling `g_io_uring_available`. | **Low:** add `errno` check (already falls back cleanly at init on Android seccomp). |
| `phase2/src/runtime/runtime.cpp:24501` | `-Watomic-alignment` on 16-byte `__atomic_compare_exchange((U128*)p, ...)` (was line `19144` pre-bring-up). | **Medium (threading correctness):** confirm 16-byte alignment or handle misaligned fallback without races. |

---

## 17. Deep Dive: *AC Origins* Rendering Pipeline, DXBC SM5.0 Opcodes & Win64 SEH/Fibers
- **AnvilNext 2.0 rendering stages to expect in `vk_backend.cpp`:**
  1. **Deferred G-Buffer pass** (albedo, normals, roughness/metalness, depth) → lighting passes with many dynamic point lights.
  2. **Cascaded Shadow Maps (CSM)** — heavy use of `sample_c_lz` (`OpImageSampleCompareExplicitLod` with `LOD = 0.0`) and `gather` PCF.
  3. **Volumetric fog / atmospheric scattering & dust storms** — 3D textures / froxel compute passes (`CSSetShader`, UAV reads/writes, `atomic_iadd`).
  4. **Hardware Tessellation** (sand dunes, footprints, stone blocks) — Hull/Domain shaders (`dcl_tessellator_domain` → Vulkan Tessellation Control/Eval, requires `tessellationShader` feature enabled on Adreno 730!).
- **Key SM5.0 DXBC opcodes → SPIR-V traps:**
  - `ld_structured` → `OpAccessChain` + `OpLoad` on `StorageBuffer` (`std430`/`std140` alignment check)
  - `resinfo` → `OpImageQuerySize` / `OpImageQuerySizeLod` / `OpArrayLength`
  - `sample_c_lz` → `OpImageSampleCompareExplicitLod(..., Lod=0.0)`
  - `deriv_rtx_fine` → `OpDpdxFine` (requires `DerivativeControl` capability; fragment stage only)
  - `atomic_iadd` → `OpAtomicIAdd` (explicit barriers required on Adreno TBDR!)
- **Win64 SEH & Fibers (if hit post-Havok):**
  - Table-driven unwinding (`RtlLookupFunctionEntry`, `__C_specific_handler`, `__CxxFrameHandler3`, `RtlUnwindEx`) relies on exact `.pdata` bounds — the overnight `.pdata`-split lifter fix helps unwind consistency too.
  - If *AC Origins* or middleware calls `ConvertThreadToFiber` / `SwitchToFiber`, keep per-fiber `GS:[0x08]`/`GS:[0x10]` (`StackBase`/`StackLimit` in TEB) updated so stack checks and unwind bounds don't trap.
- **Input / Display Win32 APIs:**
  - `XInputGetState` → bridge both physical Android `InputDevice`/`MotionEvent` and virtual touch overlay via `ac_input_inject_gamepad`.
  - `GetRawInputData` → feed touch-drag / BT mouse deltas via `ac_input_inject_mouse_delta`; `ClipCursor` → safe no-op.
  - `EnumDisplaySettings` → return active Android `DisplayMetrics` / `ProfileConfig` render mode (`1600×900` or `1280×720`) + native refresh rate.
  - `IDXGIAdapter1::EnumOutputs` → report single virtual Adreno/profile adapter matching `ram_ceiling_bytes` (avoid over-reporting VRAM to prevent OOM/`lmkd` kills).

---

## 18. Sources (Consulted 2026-12-24)
- Local read-only audit: `phase3/PHASE3_EVIDENCE_REPORT.md`, `phase3/include/ac_host_dispatch.h`, `phase4/src/gfx/vk_backend.hpp`, `phase4/src/gfx/gfx_bridge.h`
- Adreno 730 / Turnip / BCn / Dynamic Rendering: Mesa Turnip & Qualcomm TBDR/GMEM docs, GitHub `AdrenoToolsDrivers`
- DXVK *AC Origins* issues: `https://github.com/doitsujin/dxvk/issues` (map-screen glitch, memory leaks, startup/overlay notes, `dxbc-spirv` transition)
- ARM64 x86-64 translation: `FEX-Emu` / `Box64` TSO, `FEAT_LRCPC`/`LDAPR`, `FEAT_LSE`/`FEAT_LSE2`, `cmpxchg16b`, `FPCR.FZ`
- Android 15 16 KB pages / `seccomp` / `io_uring` / `pread64`: Android NDK 16 KB page-size guidance
- DXBC → SPIR-V & D3D11: Vulkan `VK_KHR_maintenance1`, `VK_EXT_depth_clip_control`, `VK_EXT_custom_border_color`, `VK_EXT_depth_clip_enable`, DXC `-fvk-use-dx-layout`, `SHEX`/`ISGN`/`OSGN`/`RDEF`, SM5.0 opcodes (`ld_structured`, `resinfo`, `sample_c_lz`, `deriv_rtx_fine`, `atomic_iadd`, HS/DS), `ID3D11DeviceContext` vtable layout (`d3d11.h`)
- `.forge` / Oodle / Wwise: `Blacksmith`, `AnvilToolkit`, `ACExplorer`, `powzix/ooz`, `oozextract`, ZenHAX v27/v28 `.forge`, Audiokinetic Wwise `.pck`/`.bnk` Vorbis
- Win64 internals, SEH, fibers & Linux sync: Geoff Chappell TEB/PEB docs, `GS:[0x30/0x58/0x60/0x1488]`, `__C_specific_handler`/`RtlUnwindEx`/`SwitchToFiber`, Linux `futex(2)` mapping
- Bink 2 & zero-copy Android video: `bink2w64` API lifecycle, NDK `AHardwareBuffer`, `VK_ANDROID_external_memory_android_hardware_buffer`, `VK_KHR_sampler_ycbcr_conversion`
- Android 15 `AAudio` / `lmkd` / `ADPF` / `Swappy`: Android NDK AAudio/Oboe, ADPF Power Efficiency Mode & Thermal Headroom Thresholds, Lenovo TB320FC 144 Hz `VK_SUBOPTIMAL_KHR` / `SURFACE_LOST_KHR`
- LLD / Bionic `linker64` / ARM64 large `.so`: `R_AARCH64_CALL26` ±128 MB veneer behavior, eager `DT_NEEDED` DAG rules, `--icf=safe` vs dev speed, `-Oz`/`-Os` relocation savings

## Systemic `emitter.py` Bugs Discovered Post-Rebuild (Keep for Next Full Rebuild)
1. **`emitter.py:841` (`movq [mem], xmm`, `postlift134`):** Emits `s64(..., u32[0])` instead of `u64[0]`, truncating the upper 32 bits of 64-bit stores across ~408 true memory-dest sites in `.text`.
2. **Scalar SSE memory load width (`sub_00B3EC80`, `postlift155`):** `00b3ee48: f3 0f 59 04 02 mulss xmm0, dword ptr [rdx + rax]` (4-byte scalar load, stride 4) emits `ldr q3, [x11]` (16-byte load) + `fmul v3.4s, v2.4s, v3.4s`, causing page-boundary `SIGSEGV` (`SEGV_MAPERR`). Currently bypassed via `override_00B3EC80` (4-byte scalar reads); audit all scalar `addss`/`subss`/`mulss`/`divss`/`minss`/`maxss`/`sqrtss` memory-operand emitters before the next rebuild.
3. **`emitter.py:475-489` (`call [rsp+N]` / `call reg` push-before-eval, `postlift183`):** Both `X86_OP_MEM` (line `477`) and `X86_OP_REG` (line `487`) call `self.stack_push(out, ...)` *before* evaluating the target operand, shifting `[rsp+disp]` by `-8`. PE `.text` has **689** `ff 54 24` sites. Evaluate target into a temporary before `stack_push()` on the next full rebuild.
4. **Bare-RVA `lea reg, [rip+disp]` vs static `.data` `0x140000000` (`postlift182`):** Lifted `lea [rip+disp]` drops `kImageBase`, breaking pointer equality checks against `0x140000000`-based static `.data` tables (e.g., HSM `0x00869BC0`). Evaluate normalizing static image pointers or auditing `lea [rip+disp]` emission before the next full rebuild.

## Startup Profiling Findings (`postlift184` @ `468c570`, `HA21MMD4`)
- Timed launch (`Start proc` → `BinkOpen(UbisoftLogo.mp4)`): **`360.90s`** (`356.28s` from Launch tap). `loadLibrary`/`JNI_OnLoad`/`HW Gate` took `0.08s`, `shaders.pack` + Vulkan + `VkPipelineCache` (`47,195 B`) took `0.07s`, `map_pe_sections` took `0.07s`, and **`tid 26195` burned `319.72s` (`88.6%`) on 1 core** across `162.6M` `ac_dispatch()` calls (`850k → 423k disp/s`, `VmRSS 2.6→3.4 GiB`, swap `2.07 GiB`).
- **No-rebuild quick wins (`1–3` splits, est. `~80–260s` saved):**
  1. Replace `try_rva_override()` unsorted linear scan (`697` entries, `runtime.cpp:24462-24466`) with a sorted/hash lookup + cache `g_ac_function_table` (`274,678` entries).
  2. Replace global atomic `g_disp_seq.fetch_add(1)` / `g_disp_rva.store()` (`runtime.cpp:125-132`) with thread-local counters sampled by `hb-disp`.
  3. Replace global-mutex `std::vector` scans in `find_cs()`/`find_srw()` (`host_core.cpp:608-651`) with hash/direct slots; switch `sh_ReadFile` (`host_win32.cpp:194-206`) from `fseek`/`fread` to `pread64`.
  4. Reuse `thread_local` scratch buffers (skip zero-fill) in `OodleLZ_Decompress` (`oodle_bridge.cpp:78-88`).
  5. Fix `build_apk.ps1:78-79` ZIP `method=8` deflate-stored (`comp=902,104,535 > raw=901,966,880`, unaligned `data_off=9710`) → true `STORED` (`method=0`) + 16 KB alignment (speeds install & halves disk use).
- **Full-rebuild wins:** `-O2`/`-O3` on generated shards (currently `-O1 -g0` in `CMakeLists.txt:17-60`), plus RELR relocation packing (`279,284` `R_AARCH64_RELATIVE`, `6.7 MB` `.rela.dyn`, currently `0.08s` load).
